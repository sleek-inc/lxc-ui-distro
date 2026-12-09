package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDispatchByName(t *testing.T) {
	var out, errb bytes.Buffer
	if code := dispatch([]string{"/usr/bin/lxcui-nope"}, &out, &errb); code != 2 {
		t.Fatalf("unknown name: code %d", code)
	}
	out.Reset()
	if code := dispatch([]string{"lxcui-install"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "answers") {
		t.Fatalf("usage: %d %q", code, out.String())
	}
}

func TestAnswersCommand(t *testing.T) {
	dir := t.TempDir()
	ud := "#cloud-config\nlxcui:\n  console:\n    cloudflare_token: cfut_SECRET\n  hostname: lab01\n  admin:\n    user: root\n    shell: bash\n"
	if err := os.WriteFile(filepath.Join(dir, "user-data"), []byte(ud), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	code := dispatch([]string{"lxcui-install", "answers", "-cloud-init", filepath.Join(dir, "none"), "-cidata", dir}, &out, &errb)
	if code != 1 {
		t.Fatalf("code %d", code)
	}
	all := out.String() + errb.String()
	if strings.Contains(all, "cfut_SECRET") {
		t.Fatal("token printed")
	}
	for _, want := range []string{"unattended", "line 8: admin.shell: unknown key", "console.hostname: missing", "STOP"} {
		if !strings.Contains(all, want) {
			t.Errorf("output lacks %q:\n%s", want, all)
		}
	}
}

// The release asset and the updater's staged copy run under other names.
func TestDispatchOtherNames(t *testing.T) {
	for _, name := range []string{"/tmp/lxcui-install_linux_amd64", "/usr/local/bin/.lxcui-install.next", "lxcui-install"} {
		var out, errb strings.Builder
		if code := dispatch([]string{name, "version"}, &out, &errb); code != 0 {
			t.Errorf("%s version: code %d, stderr %q", name, code, errb.String())
		}
	}
}
