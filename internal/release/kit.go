package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
)

// Kit unpacks lxc-ui-kit.tar.gz in memory. It holds the Claude Code kit
// (kit/…) and the systemd units and firewall template (deploy/…). Only
// plain files and directories are accepted, every file must be listed in
// SHA256SUMS with a matching digest, and every listed kit/ and deploy/ file
// must be present, as LXC UI's own installer requires.
func (r *Release) Kit() (map[string][]byte, error) {
	data, ok := r.Files["lxc-ui-kit.tar.gz"]
	if !ok {
		return nil, errors.New("release has no kit archive")
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("kit archive: %w", err)
	}
	tr := tar.NewReader(zr)
	files := map[string][]byte{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("kit archive: %w", err)
		}
		name := strings.TrimPrefix(path.Clean(h.Name), "./")
		switch h.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg:
		default:
			return nil, fmt.Errorf("kit archive holds %s, which is not a plain file", name)
		}
		if strings.HasPrefix(name, "/") || strings.HasPrefix(name, "..") {
			return nil, fmt.Errorf("kit archive holds an unsafe path %s", name)
		}
		b, err := io.ReadAll(io.LimitReader(tr, 16<<20))
		if err != nil {
			return nil, err
		}
		if err := r.Sums.Check(name, b); err != nil {
			return nil, fmt.Errorf("kit archive: %w", err)
		}
		files[name] = b
	}
	var missing []string
	for name := range r.Sums {
		if (strings.HasPrefix(name, "kit/") || strings.HasPrefix(name, "deploy/")) && files[name] == nil {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		return nil, fmt.Errorf("kit archive lacks %s", strings.Join(missing, ", "))
	}
	if len(files) == 0 {
		return nil, errors.New("kit archive is empty")
	}
	return files, nil
}
