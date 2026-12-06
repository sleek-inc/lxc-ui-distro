// Package kernel downloads linux-lxcui, the ML-DSA module-signing kernel
// that CI builds from Arch's linux package, and verifies it.
//
// CI publishes each build on this repository's GitHub Pages site, which
// negotiates ML-KEM hybrids:
//
//	kernel/latest                     the newest build's tag
//	kernel/<tag>/SHA256SUMS           sha256sum lines plus the release line
//	kernel/<tag>/SHA256SUMS.mldsa87.sig
//	kernel/<tag>/SHA256SUMS.ed25519.sig
//	kernel/<tag>/linux-lxcui-<pkgver>-<pkgrel>-x86_64.pkg.tar.zst
//
// SHA256SUMS is signed with the same ML-DSA-87 + Ed25519 key pair as LXC UI
// releases and the ISO, and its release line must name the tag, so an older
// signed build cannot be served under a newer tag. Tags are build times,
// vYYYYMMDD.HHMM.0 in UTC, so a later build always has a larger tag and a
// machine can refuse to go back to an older one.
package kernel

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/sleek-inc/lxc-ui-distro/internal/pqtls"
	"github.com/sleek-inc/lxc-ui-distro/internal/release"
)

// DefaultBase is where CI publishes kernel builds.
const DefaultBase = "https://sleek-inc.github.io/lxc-ui-distro/kernel"

// Package is the kernel's package name. pacman's mkinitcpio hook names the
// image /boot/vmlinuz-<Package>.
const Package = "linux-lxcui"

// TagFile is where the installed system records the tag of its kernel.
const TagFile = "/var/lib/lxcui/kernel-tag"

var (
	tagRE  = regexp.MustCompile(`^v(\d{8})\.(\d{4})\.0$`)
	fileRE = regexp.MustCompile(`^linux-lxcui-([0-9][0-9A-Za-z.+_]*-[0-9]+)-x86_64\.pkg\.tar\.zst$`)
)

// ParseTag checks a tag's form.
func ParseTag(tag string) error {
	m := tagRE.FindStringSubmatch(tag)
	if m == nil {
		return fmt.Errorf("%q is not a kernel build tag like v20261206.0512.0", tag)
	}
	if _, err := time.Parse("200601021504", m[1]+m[2]); err != nil {
		return fmt.Errorf("%q is not a kernel build tag: %v", tag, err)
	}
	return nil
}

// Newer reports whether tag a is a later build than b. Both must be valid;
// the fixed-width form makes string order the build order.
func Newer(a, b string) bool { return a > b }

// Build is a verified kernel package held in memory.
type Build struct {
	Tag     string
	File    string // the package's file name
	Version string // pkgver-pkgrel, such as 7.3.7.arch1-1
	Data    []byte
}

// Client downloads kernel builds.
type Client struct {
	R *release.Client
}

// NewClient returns a client on the hybrid-only TLS client that trusts
// keys, or the release keys built in when keys is nil.
func NewClient(keys release.KeySet) (*Client, error) {
	if keys == nil {
		var err error
		if keys, err = release.BuiltIn(); err != nil {
			return nil, err
		}
	}
	return &Client{R: &release.Client{Base: DefaultBase, HTTP: pqtls.Client(15 * time.Minute), Keys: keys, MaxSize: 512 << 20}}, nil
}

// Latest reads the newest build's tag.
func (c *Client) Latest(ctx context.Context) (string, error) {
	b, err := c.R.Get(ctx, "latest")
	if err != nil {
		return "", fmt.Errorf("kernel: %w", err)
	}
	tag := strings.TrimSpace(string(b))
	if err := ParseTag(tag); err != nil {
		return "", fmt.Errorf("kernel: %w", err)
	}
	return tag, nil
}

// Fetch downloads and verifies build tag. notOlder, when set, is the tag
// of the kernel already installed: an older build is refused.
func (c *Client) Fetch(ctx context.Context, tag, notOlder string) (*Build, error) {
	if err := ParseTag(tag); err != nil {
		return nil, fmt.Errorf("kernel: %w", err)
	}
	if notOlder != "" && Newer(notOlder, tag) {
		return nil, fmt.Errorf("kernel: build %s is older than the installed %s (downgrade refused)", tag, notOlder)
	}
	dir := tag + "/"
	sums, _, err := c.R.Manifest(ctx, dir, tag)
	if err != nil {
		return nil, fmt.Errorf("kernel %s: %w", tag, err)
	}
	file, version, err := pick(sums)
	if err != nil {
		return nil, fmt.Errorf("kernel %s: %w", tag, err)
	}
	data, err := c.R.Get(ctx, dir+file)
	if err != nil {
		return nil, fmt.Errorf("kernel %s: %w", tag, err)
	}
	if err := sums.Check(file, data); err != nil {
		return nil, fmt.Errorf("kernel %s: %w", tag, err)
	}
	return &Build{Tag: tag, File: file, Version: version, Data: data}, nil
}

// pick finds the one kernel package the manifest lists.
func pick(s release.Sums) (file, version string, err error) {
	var found []string
	for name := range s {
		if fileRE.MatchString(name) {
			found = append(found, name)
		}
	}
	sort.Strings(found)
	switch len(found) {
	case 0:
		return "", "", errors.New("SHA256SUMS lists no linux-lxcui package")
	case 1:
		return found[0], fileRE.FindStringSubmatch(found[0])[1], nil
	default:
		return "", "", fmt.Errorf("SHA256SUMS lists %d linux-lxcui packages, want one", len(found))
	}
}
