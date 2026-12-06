package install

import (
	"bytes"
	"fmt"
	"os"

	"go.yaml.in/yaml/v3"
)

// secretKeys are removed from the CIDATA answers once sealed.
var secretKeys = map[string][]string{
	"console":   {"cloudflare_token"},
	"tailscale": {"auth_key"},
	"":          {"luks_passphrase"},
	"unlock":    {"tpm_pin"},
}

// BlankSecrets rewrites a CIDATA user-data file without its secrets: the
// Cloudflare token, the Tailscale key, the disk passphrase and the TPM PIN.
// Everything else stays, so the stick can install the same machine again
// with the secrets typed in or written back.
//
// The file is overwritten in place, not replaced: on FAT, writing a new file
// and renaming it over the old one frees the old clusters with the secrets
// still in them, readable by anyone with the stick. Overwriting the same
// bytes and only then truncating writes over those clusters.
func BlankSecrets(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return err
	}
	if len(root.Content) == 0 {
		return nil
	}
	block := mapGet(root.Content[0], "lxcui")
	if block == nil {
		return nil
	}
	for parent, keys := range secretKeys {
		m := block
		if parent != "" {
			m = mapGet(block, parent)
		}
		if m == nil {
			continue
		}
		for _, k := range keys {
			mapDelete(m, k)
		}
	}
	var buf bytes.Buffer
	buf.WriteString("#cloud-config\n# Secrets were removed by lxcui-install after they were sealed on the installed system.\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(root.Content[0]); err != nil {
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}
	return overwrite(path, buf.Bytes(), len(data))
}

// overwrite writes data over the first max(len(data), oldLen) bytes of path,
// padding with newlines, syncs, then truncates to len(data) and syncs again.
func overwrite(path string, data []byte, oldLen int) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	out := data
	if pad := oldLen - len(data); pad > 0 {
		out = append(append([]byte(nil), data...), bytes.Repeat([]byte("\n"), pad)...)
	}
	if _, err := f.WriteAt(out, 0); err != nil {
		return fmt.Errorf("overwriting %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Truncate(int64(len(data))); err != nil {
		return err
	}
	return f.Sync()
}

func mapGet(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func mapDelete(m *yaml.Node, key string) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return
		}
	}
}
