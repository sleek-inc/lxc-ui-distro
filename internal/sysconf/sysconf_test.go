package sysconf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteAndDrift(t *testing.T) {
	root := t.TempDir()
	if d := Drift(root); len(d) != 4 {
		t.Fatalf("empty root: drift %v", d)
	}
	if err := Write(root); err != nil {
		t.Fatal(err)
	}
	if d := Drift(root); len(d) != 0 {
		t.Fatalf("after write: drift %v", d)
	}
	fi, err := os.Stat(filepath.Join(root, "etc/sudoers.d/10-admin"))
	if err != nil || fi.Mode().Perm() != 0o440 {
		t.Fatalf("sudoers mode: %v %v", fi.Mode(), err)
	}
	p := filepath.Join(root, "etc/ssl/openssl.cnf")
	if err := os.WriteFile(p, []byte("Groups = X25519\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if d := Drift(root); len(d) != 1 || d[0] != "/etc/ssl/openssl.cnf" {
		t.Fatalf("drift %v", d)
	}
}

func TestPolicyContent(t *testing.T) {
	for _, f := range Files {
		c := string(f.Content())
		switch f.Path {
		case "/etc/ssl/openssl.cnf":
			if !strings.Contains(c, "MinProtocol = TLSv1.3") || strings.Contains(c, ":X25519\n") || strings.Contains(c, "prime256v1") {
				t.Errorf("openssl policy: %s", c)
			}
		case "/etc/sudoers.d/10-admin":
			for _, l := range strings.Split(c, "\n") {
				if strings.HasPrefix(l, "ALL") || strings.HasPrefix(l, "lxcui") {
					t.Errorf("sudoers line %q would fail verify", l)
				}
			}
		}
	}
}

// goodT is `sshd -T` output from OpenSSH 10.6p2 on Arch, measured
// 2026-12-05 in an archlinux container with 10-pqc.conf installed.
const goodT = `Port 22
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
Macs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
CASignatureAlgorithms ssh-mldsa44-ed25519
HostKeyAlgorithms ssh-mldsa44-ed25519
PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519
HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key
AuthenticationMethods publickey
`

// oldT is the lowercase form older sshd -T printed.
const oldT = `port 22
kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
hostkeyalgorithms ssh-mldsa44-ed25519
pubkeyacceptedalgorithms ssh-mldsa44-ed25519
casignaturealgorithms ssh-mldsa44-ed25519
permitrootlogin no
passwordauthentication no
kbdinteractiveauthentication no
hostkey /etc/ssh/ssh_host_mldsa44_ed25519_key
authenticationmethods publickey
`

func TestCheckSSHD(t *testing.T) {
	for _, out := range []string{goodT, oldT} {
		if d := CheckSSHD([]byte(out)); len(d) != 0 {
			t.Fatalf("%v", d)
		}
	}
	bad := strings.Replace(goodT, "sntrup761x25519-sha512", "sntrup761x25519-sha512,curve25519-sha256", 1) +
		"HostKey /etc/ssh/ssh_host_ed25519_key\n"
	if d := CheckSSHD([]byte(bad)); len(d) != 2 {
		t.Fatalf("want kex and hostkey diffs, got %v", d)
	}
}
