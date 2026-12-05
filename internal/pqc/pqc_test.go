package pqc

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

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

func TestCheck(t *testing.T) {
	root := t.TempDir()
	if err := sysconf.Write(root); err != nil {
		t.Fatal(err)
	}
	w := func(p, s string) {
		full := filepath.Join(root, p)
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	w("etc/ssh/ssh_host_mldsa44_ed25519_key", "k")
	w("etc/cloudflared/config.yml", "protocol: quic\npost-quantum: true\n")
	r := &run.Recorder{Outputs: map[string]string{"sshd -T": sshdT}}
	if f := Failed(Check(context.Background(), r, root)); len(f) != 0 {
		t.Fatalf("%+v", f)
	}
	w("etc/ssh/ssh_host_ed25519_key", "k")
	w("etc/cloudflared/config.yml", "protocol: http2\n")
	f := Failed(Check(context.Background(), r, root))
	if len(f) != 2 || !strings.Contains(f[0].Err.Error(), "ssh_host_ed25519_key") || !strings.Contains(f[1].Err.Error(), "neither") {
		t.Fatalf("%+v", f)
	}
}

func TestGODEBUGRefused(t *testing.T) {
	root := t.TempDir()
	_ = sysconf.Write(root)
	r := &run.Recorder{Outputs: map[string]string{
		"sshd -T": sshdT,
		"systemctl show --property=Environment incus.service lxc-ui.service cloudflared-lxc-ui.service tailscaled.service": "Environment=GODEBUG=tlsmlkem=0\n",
	}}
	for _, f := range Failed(Check(context.Background(), r, root)) {
		if f.Name == "go tls" {
			return
		}
	}
	t.Fatal("tlsmlkem=0 not caught")
}
