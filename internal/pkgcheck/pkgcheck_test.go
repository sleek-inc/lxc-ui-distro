package pkgcheck

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func fake(versions map[string]string, cmp map[string]string) Run {
	return func(_ context.Context, name string, args ...string) ([]byte, error) {
		switch name {
		case "pacman":
			if args[2] == "-Sy" {
				return nil, nil
			}
			v, ok := versions[args[3]]
			if !ok {
				return nil, errors.New("target not found")
			}
			return []byte("Repository      : extra\nName            : " + args[3] + "\nVersion         : " + v + "\n"), nil
		case "vercmp":
			return []byte(cmp[args[0]+" "+args[1]] + "\n"), nil
		}
		return nil, errors.New("unexpected " + name)
	}
}

func TestCheck(t *testing.T) {
	ok := fake(map[string]string{"openssh": "10.6p2-1", "tailscale": "1.106.4-1", "incus": "7.7.0-1"},
		map[string]string{"10.6p2 10.6p2": "0", "1.106.4 1.106": "1", "7.7.0 7.0": "1"})
	if err := Check(context.Background(), ok, "/etc/pacman.conf"); err != nil {
		t.Fatal(err)
	}
	old := fake(map[string]string{"openssh": "10.5p1-2", "tailscale": "1.104.0-1", "incus": "6.0.4-1"},
		map[string]string{"10.5p1 10.6p2": "-1", "1.104.0 1.106": "-1", "6.0.4 7.0": "-1"})
	err := Check(context.Background(), old, "/etc/pacman.conf")
	if err == nil || !strings.Contains(err.Error(), "openssh 10.5p1-2 is older") || !strings.Contains(err.Error(), "tailscale 1.104.0-1") || !strings.Contains(err.Error(), "incus 6.0.4-1") {
		t.Fatalf("got %v", err)
	}
	missing := fake(map[string]string{"openssh": "10.6p2-1", "incus": "7.7.0-1"}, map[string]string{"10.6p2 10.6p2": "0", "7.7.0 7.0": "1"})
	if err := Check(context.Background(), missing, "x"); err == nil || !strings.Contains(err.Error(), "tailscale is not in") {
		t.Fatalf("got %v", err)
	}
}
