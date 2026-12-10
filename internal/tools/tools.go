// Package tools downloads and verifies releases of the distro's own tools:
// lxcui-install, the one binary behind lxcui-update, lxcui-keyring,
// lxcui-mirrors, lxcui-pqc and lxcui-firstboot.
//
// The release workflow publishes each release on this repository's GitHub
// Pages site, which negotiates ML-KEM hybrids:
//
//	releases/latest                              the newest release's tag
//	releases/<tag>/SHA256SUMS                    sha256sum lines plus the release line
//	releases/<tag>/SHA256SUMS.mldsa87.sig
//	releases/<tag>/SHA256SUMS.ed25519.sig
//	releases/<tag>/lxcui-install_linux_amd64
//
// SHA256SUMS is signed with the release key pair from the root-signed
// keyring, the same one that signs LXC UI, the ISO and the kernel, and its
// release line must name the tag, so an older signed release cannot be
// served under a newer tag. Tags are versions, vMAJOR.MINOR.PATCH, and a
// machine refuses to go back to an older one.
package tools

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sleek-inc/lxc-ui-distro/internal/pqtls"
	"github.com/sleek-inc/lxc-ui-distro/internal/release"
)

// DefaultBase is where the release workflow publishes.
const DefaultBase = "https://sleek-inc.github.io/lxc-ui-distro/releases"

// Binary is the one file a release carries for the installed system.
const Binary = "lxcui-install_linux_amd64"

var tagRE = regexp.MustCompile(`^v(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})\.(0|[1-9]\d{0,5})$`)

// Version is a parsed release tag.
type Version [3]int

// ParseTag parses a release tag such as v0.1.0.
func ParseTag(tag string) (Version, error) {
	m := tagRE.FindStringSubmatch(tag)
	if m == nil {
		return Version{}, fmt.Errorf("%q is not a release tag like v0.1.0", tag)
	}
	var v Version
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	return v, nil
}

// Less reports whether v is an older release than w.
func (v Version) Less(w Version) bool {
	for i := range v {
		if v[i] != w[i] {
			return v[i] < w[i]
		}
	}
	return false
}

func (v Version) String() string { return fmt.Sprintf("v%d.%d.%d", v[0], v[1], v[2]) }

// Installed reads the version a binary was built with. Builds before the
// first release carry a date or "dev": those count as older than every
// release, so the first release replaces them.
func Installed(version string) (Version, bool) {
	v, err := ParseTag(version)
	if err != nil {
		return Version{}, false
	}
	return v, true
}

// Build is a verified release binary held in memory.
type Build struct {
	Tag  string
	Data []byte
}

// Client downloads releases.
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
	return &Client{R: &release.Client{Base: DefaultBase, HTTP: pqtls.Client(5 * time.Minute), Keys: keys, MaxSize: 128 << 20}}, nil
}

// Latest reads the newest release's tag.
func (c *Client) Latest(ctx context.Context) (string, error) {
	b, err := c.R.Get(ctx, "latest")
	if err != nil {
		return "", fmt.Errorf("distro tools: %w", err)
	}
	tag := strings.TrimSpace(string(b))
	if _, err := ParseTag(tag); err != nil {
		return "", fmt.Errorf("distro tools: %w", err)
	}
	return tag, nil
}

// Fetch downloads and verifies release tag. installed, when ok, is the
// version running now: an older release is refused.
func (c *Client) Fetch(ctx context.Context, tag string, installed Version, ok bool) (*Build, error) {
	v, err := ParseTag(tag)
	if err != nil {
		return nil, fmt.Errorf("distro tools: %w", err)
	}
	if ok && v.Less(installed) {
		return nil, fmt.Errorf("distro tools: release %s is older than the installed %s (downgrade refused)", tag, installed)
	}
	dir := tag + "/"
	sums, _, err := c.R.Manifest(ctx, dir, tag)
	if err != nil {
		return nil, fmt.Errorf("distro tools %s: %w", tag, err)
	}
	if _, listed := sums[Binary]; !listed {
		return nil, fmt.Errorf("distro tools %s: SHA256SUMS lists no %s", tag, Binary)
	}
	data, err := c.R.Get(ctx, dir+Binary)
	if err != nil {
		return nil, fmt.Errorf("distro tools %s: %w", tag, err)
	}
	if err := sums.Check(Binary, data); err != nil {
		return nil, fmt.Errorf("distro tools %s: %w", tag, err)
	}
	if len(data) < 4 || string(data[:4]) != "\x7fELF" {
		return nil, fmt.Errorf("distro tools %s: %s is not an ELF binary", tag, Binary)
	}
	return &Build{Tag: tag, Data: data}, nil
}

var pkgFileRE = regexp.MustCompile(`^[a-z0-9][a-z0-9+_.-]*-[0-9][A-Za-z0-9.+_:~]*-[0-9]+(\.[0-9]+)?-(x86_64|any)\.pkg\.tar\.zst$`)

// Package downloads one package file that release tag ships, such as a
// fixed build of an Arch package, and checks it against the release's
// signed SHA256SUMS.
func (c *Client) Package(ctx context.Context, tag, name string) ([]byte, error) {
	if _, err := ParseTag(tag); err != nil {
		return nil, fmt.Errorf("distro release: %w", err)
	}
	if !pkgFileRE.MatchString(name) {
		return nil, fmt.Errorf("distro release %s: %q is not a package file name", tag, name)
	}
	dir := tag + "/"
	sums, _, err := c.R.Manifest(ctx, dir, tag)
	if err != nil {
		return nil, fmt.Errorf("distro release %s: %w", tag, err)
	}
	if _, listed := sums[name]; !listed {
		return nil, fmt.Errorf("distro release %s: SHA256SUMS lists no %s", tag, name)
	}
	data, err := c.R.Get(ctx, dir+name)
	if err != nil {
		return nil, fmt.Errorf("distro release %s: %w", tag, err)
	}
	if err := sums.Check(name, data); err != nil {
		return nil, fmt.Errorf("distro release %s: %w", tag, err)
	}
	// zstd frame magic
	if len(data) < 4 || string(data[:4]) != "\x28\xb5\x2f\xfd" {
		return nil, fmt.Errorf("distro release %s: %s is not a zstd package", tag, name)
	}
	return data, nil
}
