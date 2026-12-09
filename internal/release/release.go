// Package release downloads an LXC UI release and verifies it.
//
// Releases are served from GitHub Pages, which negotiates ML-KEM hybrids
// (github.com does not). SHA256SUMS must carry two valid signatures, ML-DSA-87
// and Ed25519, from the keys embedded in this binary, and must name the tag
// that was asked for, so an older signed release cannot be served under a
// newer tag. Every downloaded file must then match SHA256SUMS. Nothing is
// written to its final place unless all of that holds.
package release

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/sleek-inc/lxc-ui-distro/internal/pqtls"
)

// DefaultBase is where releases are published.
const DefaultBase = "https://sleek-inc.github.io/lxc-ui"

// Context is the ML-DSA signing context for release manifests.
const Context = "sleek-inc/release/v1"

// MinVersion is the oldest release accepted: the first signed one, and the
// first with hybrid-only TLS clients and the post-quantum tunnel config.
var MinVersion = [3]int{0, 3, 0}

//go:embed keys
var keyFS embed.FS

// Keys are the release public keys.
type Keys struct {
	MLDSA   *mldsa.PublicKey
	Ed25519 ed25519.PublicKey
}

// EmbeddedKeys loads the keys built into the binary.
func EmbeddedKeys() (*Keys, error) {
	m, err1 := keyFS.ReadFile("keys/release-mldsa87.pub")
	e, err2 := keyFS.ReadFile("keys/release-ed25519.pub")
	if err1 != nil || err2 != nil {
		return nil, errors.New("this build has no release keys embedded, so no release can be trusted")
	}
	return ParseKeys(m, e)
}

// ParseKeys reads raw public keys.
func ParseKeys(mldsaRaw, ed25519Raw []byte) (*Keys, error) {
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA87(), mldsaRaw)
	if err != nil {
		return nil, fmt.Errorf("ML-DSA-87 release key: %w", err)
	}
	if len(ed25519Raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("Ed25519 release key: %d bytes, want %d", len(ed25519Raw), ed25519.PublicKeySize)
	}
	return &Keys{MLDSA: pk, Ed25519: ed25519.PublicKey(ed25519Raw)}, nil
}

// VerifyManifest checks both signatures over sums. Both are required: a
// forgery must break ML-DSA-87 and Ed25519 at once.
func (k *Keys) VerifyManifest(sums, sigMLDSA, sigEd25519 []byte) error {
	if err := mldsa.Verify(k.MLDSA, sums, sigMLDSA, &mldsa.Options{Context: Context}); err != nil {
		return fmt.Errorf("SHA256SUMS: ML-DSA-87 signature invalid: %w", err)
	}
	if !ed25519.Verify(k.Ed25519, sums, sigEd25519) {
		return errors.New("SHA256SUMS: Ed25519 signature invalid")
	}
	return nil
}

var tagRE = regexp.MustCompile(`^v(\d+)\.(\d+)\.(\d+)$`)

// ParseTag checks a tag's form and that it is at least MinVersion.
func ParseTag(tag string) error {
	m := tagRE.FindStringSubmatch(tag)
	if m == nil {
		return fmt.Errorf("%q is not a release tag like v0.3.0", tag)
	}
	var v [3]int
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	for i := range v {
		if v[i] != MinVersion[i] {
			if v[i] < MinVersion[i] {
				return fmt.Errorf("release %s is older than v%d.%d.%d, the first signed release", tag, MinVersion[0], MinVersion[1], MinVersion[2])
			}
			break
		}
	}
	return nil
}

// Sums is a parsed SHA256SUMS.
type Sums map[string]string // name -> hex digest

// ParseSums reads sha256sum output. Every line must be "<64 hex>  <name>".
func ParseSums(b []byte) (Sums, error) {
	s := Sums{}
	for i, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		sum, name, ok := strings.Cut(line, "  ")
		if !ok || len(sum) != 64 || strings.ToLower(sum) != sum || name == "" || strings.ContainsAny(name, " \t") {
			return nil, fmt.Errorf("SHA256SUMS line %d is malformed", i+1)
		}
		if _, err := hex.DecodeString(sum); err != nil {
			return nil, fmt.Errorf("SHA256SUMS line %d is malformed", i+1)
		}
		if strings.HasPrefix(name, "/") || strings.Contains(name, "..") {
			return nil, fmt.Errorf("SHA256SUMS line %d names an unsafe path", i+1)
		}
		if _, dup := s[name]; dup {
			return nil, fmt.Errorf("SHA256SUMS lists %s twice", name)
		}
		s[name] = sum
	}
	return s, nil
}

// CheckTag requires the manifest's release line to name tag.
func (s Sums) CheckTag(tag string) error {
	want := sha256.Sum256([]byte(tag + "\n"))
	got, ok := s["release"]
	if !ok {
		return errors.New("SHA256SUMS has no release line, so it cannot prove which release it is")
	}
	if got != hex.EncodeToString(want[:]) {
		return fmt.Errorf("SHA256SUMS belongs to a different release than %s (downgrade or mix-up)", tag)
	}
	return nil
}

// Check verifies data against the manifest entry for name.
func (s Sums) Check(name string, data []byte) error {
	want, ok := s[name]
	if !ok {
		return fmt.Errorf("SHA256SUMS does not list %s", name)
	}
	got := sha256.Sum256(data)
	if hex.EncodeToString(got[:]) != want {
		return fmt.Errorf("%s does not match SHA256SUMS", name)
	}
	return nil
}

// ErrNotFound is a download the site does not have (HTTP 404).
var ErrNotFound = errors.New("not published (HTTP 404)")

// Client downloads releases.
type Client struct {
	Base string
	HTTP *http.Client
	Keys KeySet
	// MaxSize bounds any one download.
	MaxSize int64
}

// NewClient returns a client on the hybrid-only TLS client that trusts
// keys, or the keys built in when keys is nil. Truster.Trust finds the
// keys of the newest keyring.
func NewClient(keys KeySet) (*Client, error) {
	if keys == nil {
		var err error
		if keys, err = BuiltIn(); err != nil {
			return nil, err
		}
	}
	return &Client{Base: DefaultBase, HTTP: pqtls.Client(5 * time.Minute), Keys: keys, MaxSize: 256 << 20}, nil
}

func (c *Client) get(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+"/"+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("%s: %w", path, ErrNotFound)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", path, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, c.MaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if int64(len(b)) > c.MaxSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, c.MaxSize)
	}
	return b, nil
}

// Get downloads path under Base, bounded by MaxSize.
func (c *Client) Get(ctx context.Context, path string) ([]byte, error) { return c.get(ctx, path) }

// Manifest downloads dir's SHA256SUMS and both signatures, verifies them
// with the trusted keys and requires the release line to name tag. It
// returns the parsed sums and the manifest exactly as signed.
func (c *Client) Manifest(ctx context.Context, dir, tag string) (Sums, []byte, error) {
	sums, err := c.get(ctx, dir+"SHA256SUMS")
	if err != nil {
		return nil, nil, err
	}
	sigM, err := c.get(ctx, dir+"SHA256SUMS.mldsa87.sig")
	if err != nil {
		return nil, nil, err
	}
	sigE, err := c.get(ctx, dir+"SHA256SUMS.ed25519.sig")
	if err != nil {
		return nil, nil, err
	}
	if err := c.Keys.VerifyManifest(sums, sigM, sigE); err != nil {
		return nil, nil, err
	}
	s, err := ParseSums(sums)
	if err != nil {
		return nil, nil, err
	}
	if err := s.CheckTag(tag); err != nil {
		return nil, nil, err
	}
	return s, sums, nil
}

// Latest reads the newest tag.
func (c *Client) Latest(ctx context.Context) (string, error) {
	b, err := c.get(ctx, "latest")
	if err != nil {
		return "", err
	}
	tag := strings.TrimSpace(string(b))
	if err := ParseTag(tag); err != nil {
		return "", err
	}
	return tag, nil
}

// Release is a verified release held in memory.
type Release struct {
	Tag   string
	Sums  Sums
	Raw   []byte // SHA256SUMS exactly as signed
	Files map[string][]byte
}

// Assets names the files the installer needs for arch.
func Assets(arch string) []string {
	return []string{"lxc-ui_linux_" + arch, "lxc-uictl_linux_" + arch, "lxc-ui-kit.tar.gz"}
}

// Fetch downloads and verifies release tag for arch.
func (c *Client) Fetch(ctx context.Context, tag, arch string) (*Release, error) {
	if err := ParseTag(tag); err != nil {
		return nil, err
	}
	dir := "releases/" + tag + "/"
	s, sums, err := c.Manifest(ctx, dir, tag)
	if err != nil {
		return nil, err
	}
	r := &Release{Tag: tag, Sums: s, Raw: sums, Files: map[string][]byte{}}
	for _, name := range Assets(arch) {
		b, err := c.get(ctx, dir+name)
		if err != nil {
			return nil, err
		}
		if err := s.Check(name, b); err != nil {
			return nil, err
		}
		r.Files[name] = b
	}
	return r, nil
}
