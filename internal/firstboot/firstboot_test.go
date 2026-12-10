package firstboot

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sleek-inc/lxc-ui-distro/internal/install"
	"github.com/sleek-inc/lxc-ui-distro/internal/run"
	"github.com/sleek-inc/lxc-ui-distro/internal/sysconf"
)

const sshdT = `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
HostKeyAlgorithms ssh-mldsa44-ed25519
PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519
CASignatureAlgorithms ssh-mldsa44-ed25519
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key
`

func machine(t *testing.T, cfg install.FirstBoot) (string, string) {
	root, creds := t.TempDir(), t.TempDir()
	w := func(p, s string) {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := json.Marshal(cfg)
	w(ConfigFile, string(b))
	w(share+"/deploy/firewall.nft.in", "tcp dport { @SSH_PORTS@ } accept\n")
	w("/etc/credstore.encrypted/cf-token", "sealed")
	w("/etc/credstore.encrypted/ts-authkey", "sealed")
	w("/etc/credstore.encrypted/"+install.FirstBootKeyCred, "sealed")
	w("/etc/ssh/ssh_host_mldsa44_ed25519_key", "k")
	w("/etc/cloudflared/config.yml", "tunnel: x\nprotocol: quic\npost-quantum: true\n")
	if err := sysconf.Write(root); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(creds, "cf-token"), []byte("cfut_SECRET\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(creds, "ts-authkey"), []byte("tskey-auth-SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(creds, install.FirstBootKeyCred), []byte("onetimekey"), 0o600); err != nil {
		t.Fatal(err)
	}
	return root, creds
}

func cfg() install.FirstBoot {
	return install.FirstBoot{ConsoleHostname: "lxc.example.com", AdminEmail: "ops@example.com", AdminUser: "ops",
		Hostname: "lab01", SSHPorts: []int{22}, Unlock: "tpm2", LUKS: "/dev/nvme0n1p2"}
}

func TestFirstBoot(t *testing.T) {
	root, creds := machine(t, cfg())
	rec := &run.Recorder{Outputs: map[string]string{"sshd -T": sshdT}}
	f := &FirstBoot{R: rec, Root: root, Creds: creds, Tunnel: func(context.Context) error { return nil }}
	if err := f.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(rec.Lines(), "\n")
	for _, want := range []string{
		"systemd-cryptenroll --unlock-key-file=" + filepath.Join(creds, install.FirstBootKeyCred) + " --wipe-slot=tpm2 --tpm2-device=auto --tpm2-pcrs=7",
		"cryptsetup luksRemoveKey --batch-mode /dev/nvme0n1p2 " + filepath.Join(creds, install.FirstBootKeyCred),
		"incus admin init --preseed",
		"/usr/local/sbin/lxc-uictl setup pin",
		"nft -c -f /etc/lxc-ui/firewall.nft.new",
		"/usr/local/sbin/lxc-uictl edge apply --hostname lxc.example.com --email ops@example.com",
		"tailscale up --auth-key=file:" + creds + "/ts-authkey --ssh=false --hostname=lab01",
		"tailscale set --ssh=false --webclient=false",
		"/usr/local/sbin/lxc-uictl setup host --ssh-ports 22 --admin ops --kit-dir /home/ops/.claude",
		"/usr/local/sbin/lxc-uictl tenant add ops@example.com\n/usr/local/sbin/lxc-uictl verify",
		"systemctl disable lxcui-firstboot.service",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(all, "SECRET") {
		t.Fatal("token on a command line")
	}
	for _, c := range rec.Cmds {
		if c.Args != nil && len(c.Args) > 1 && c.Args[0] == "edge" && (len(c.Env) != 1 || c.Env[0] != "CLOUDFLARE_API_TOKEN=cfut_SECRET") {
			t.Errorf("token env: %v", c.Env)
		}
		if c.Name == "incus" && c.Args[0] == "admin" && c.Args[1] == "init" && (!strings.Contains(string(c.Stdin), "driver: btrfs") || !strings.Contains(string(c.Stdin), "source: /var/lib/incus/storage-pools/default")) {
			t.Error("preseed must use btrfs")
		}
	}
	fw, _ := os.ReadFile(filepath.Join(root, "/etc/lxc-ui/firewall.nft"))
	if string(fw) != "tcp dport { 22 } accept\n" {
		t.Errorf("firewall: %q", fw)
	}
	for _, gone := range []string{ConfigFile, "/etc/credstore.encrypted/cf-token", "/etc/credstore.encrypted/ts-authkey", "/etc/credstore.encrypted/" + install.FirstBootKeyCred} {
		if _, err := os.Stat(filepath.Join(root, gone)); !os.IsNotExist(err) {
			t.Errorf("%s still there", gone)
		}
	}
	if _, err := os.Stat(filepath.Join(root, DoneFile)); err != nil {
		t.Error("done marker")
	}
}

func TestFirstBootStopsOnVerify(t *testing.T) {
	root, creds := machine(t, cfg())
	rec := &run.Recorder{
		Outputs: map[string]string{"sshd -T": sshdT},
		Errors:  map[string]error{"/usr/local/sbin/lxc-uictl verify": errors.New("18/19 passed")},
	}
	f := &FirstBoot{R: rec, Root: root, Creds: creds, Tunnel: func(context.Context) error { return nil }}
	if err := f.Run(context.Background()); err == nil {
		t.Fatal("verify failure passed")
	}
	// Tokens stay so the next boot can try again.
	if _, err := os.Stat(filepath.Join(root, "/etc/credstore.encrypted/cf-token")); err != nil {
		t.Error("token deleted after a failed first boot")
	}
}

func TestFirstBootStopsWithoutQUIC(t *testing.T) {
	root, creds := machine(t, cfg())
	rec := &run.Recorder{Outputs: map[string]string{"sshd -T": sshdT}}
	f := &FirstBoot{R: rec, Root: root, Creds: creds, Tunnel: func(context.Context) error { return errors.New("timeout") }}
	err := f.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "UDP 7844") {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(strings.Join(rec.Lines(), "\n"), "edge apply") {
		t.Error("edge applied without QUIC")
	}
}

func TestPINKeepsPCR11Only(t *testing.T) {
	c := cfg()
	c.TPMPIN = true
	root, creds := machine(t, c)
	rec := &run.Recorder{Outputs: map[string]string{"sshd -T": sshdT}}
	f := &FirstBoot{R: rec, Root: root, Creds: creds, Tunnel: func(context.Context) error { return nil }}
	if err := f.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(rec.Lines(), "\n"), "cryptenroll") {
		t.Error("re-enrolled with a PIN set")
	}
}

func TestFirstBootTPMWithoutOneTimeKey(t *testing.T) {
	root, creds := machine(t, cfg())
	_ = os.Remove(filepath.Join(creds, install.FirstBootKeyCred))
	rec := &run.Recorder{Outputs: map[string]string{"sshd -T": sshdT}}
	f := &FirstBoot{R: rec, Root: root, Creds: creds, Tunnel: func(context.Context) error { return nil }}
	if err := f.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(rec.Lines(), "\n"), "cryptenroll") {
		t.Error("re-enrolled without a key")
	}
}
