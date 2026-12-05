package console

import (
	"bytes"
	"strings"
	"testing"

	"github.com/sleek-inc/lxc-ui-distro/internal/answers"
)

func TestAskScalarListAndSecret(t *testing.T) {
	var out bytes.Buffer
	c := New(strings.NewReader("lab01\nk1\nk2\n\npw\nnope\npw2\npw2\n"), &out)
	host, _ := answers.Lookup("hostname")
	if v, _, err := c.Ask(host, ""); err != nil || v != "lab01" {
		t.Fatalf("scalar: %q %v", v, err)
	}
	keys, _ := answers.Lookup("admin.ssh_authorized_keys")
	if _, l, err := c.Ask(keys, ""); err != nil || len(l) != 2 || l[1] != "k2" {
		t.Fatalf("list: %v %v", l, err)
	}
	luks, _ := answers.Lookup("luks_passphrase")
	// First pair does not match, so it is asked again.
	if v, _, err := c.Ask(luks, ""); err != nil || v != "pw2" {
		t.Fatalf("secret: %q %v", v, err)
	}
	if strings.Contains(out.String(), "pw") {
		t.Errorf("secret echoed in output: %q", out.String())
	}
}

func TestEOF(t *testing.T) {
	c := New(strings.NewReader(""), &bytes.Buffer{})
	host, _ := answers.Lookup("hostname")
	if _, _, err := c.Ask(host, ""); err != ErrEOF {
		t.Fatalf("want ErrEOF, got %v", err)
	}
}

func TestDefaultShown(t *testing.T) {
	var out bytes.Buffer
	c := New(strings.NewReader("\n"), &out)
	f, _ := answers.Lookup("network.mode")
	v, _, _ := c.Ask(f, "dhcp")
	if v != "" || !strings.Contains(out.String(), "[dhcp]") {
		t.Fatalf("%q %q", v, out.String())
	}
}
