// Command sitecheck verifies a signed directory before a workflow publishes
// it: SHA256SUMS signed ML-DSA-87 + Ed25519 by a release key of the keyring
// built into this checkout, its release line naming TAG, the files named on
// the command line present, and every listed file that is present matching
// its digest. Files the manifest lists but the directory leaves out (the
// ISO, which is too large for GitHub Pages) are allowed.
//
//	go run ./scripts/sitecheck DIR TAG REQUIRED...
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/sleek-inc/lxc-ui-distro/internal/release"
)

func main() {
	if len(os.Args) < 4 {
		fmt.Fprintln(os.Stderr, "usage: sitecheck DIR TAG REQUIRED...")
		os.Exit(2)
	}
	if err := check(os.Args[1], os.Args[2], os.Args[3:]); err != nil {
		fmt.Fprintf(os.Stderr, "sitecheck: %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
}

func check(dir, tag string, required []string) error {
	read := func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, name)) }
	sums, err := read("SHA256SUMS")
	if err != nil {
		return err
	}
	m, err := read("SHA256SUMS.mldsa87.sig")
	if err != nil {
		return err
	}
	e, err := read("SHA256SUMS.ed25519.sig")
	if err != nil {
		return err
	}
	keys, err := release.BuiltIn()
	if err != nil {
		return err
	}
	if err := keys.VerifyManifest(sums, m, e); err != nil {
		return err
	}
	s, err := release.ParseSums(sums)
	if err != nil {
		return err
	}
	if err := s.CheckTag(tag); err != nil {
		return err
	}
	for _, name := range required {
		if _, ok := s[name]; !ok {
			return fmt.Errorf("SHA256SUMS does not list %s", name)
		}
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			return fmt.Errorf("%s is missing", name)
		}
	}
	var names []string
	for name := range s {
		names = append(names, name)
	}
	sort.Strings(names)
	checked := 0
	for _, name := range names {
		if name == "release" {
			continue
		}
		data, err := read(name)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if err := s.Check(name, data); err != nil {
			return err
		}
		checked++
	}
	fmt.Printf("sitecheck: %s %s: signatures and %d file(s) verified\n", dir, tag, checked)
	return nil
}
