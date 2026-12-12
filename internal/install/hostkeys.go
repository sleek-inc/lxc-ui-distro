package install

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/sleek-inc/lxc-ui-distro/internal/sshkey"
)

// HostKeyFiles are the installed system's public SSH host keys, as copied
// to the CIDATA partition: the system's own sshd, and the early-boot sshd
// that takes the disk passphrase when there is no TPM. With the stick back
// in a laptop, an admin pins them before the first SSH connection, so that
// connection is not trust on first use.
var HostKeyFiles = map[string]string{
	"/etc/ssh/ssh_host_mldsa44_ed25519_key.pub":          "ssh-host-key.pub",
	"/etc/lxcui/initrd/ssh_host_mldsa44_ed25519_key.pub": "ssh-host-key-early-boot.pub",
}

// CopyHostKeys copies the public host keys from the new system at target
// into the CIDATA directory. Only public keys are copied, and only lines
// that parse as ssh-mldsa44-ed25519 keys. A key the system does not have
// (no early-boot sshd) is skipped.
func CopyHostKeys(target, cidataDir string) error {
	var errs []error
	for src, dst := range HostKeyFiles {
		data, err := os.ReadFile(filepath.Join(target, src))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		line := string(bytes.TrimSpace(data))
		k, err := sshkey.Parse(line)
		if err != nil || k.Type != sshkey.Type {
			errs = append(errs, fmt.Errorf("%s is not an %s public key", src, sshkey.Type))
			continue
		}
		out := filepath.Join(cidataDir, dst)
		if err := os.WriteFile(out, []byte(line+"\n"), 0o644); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
