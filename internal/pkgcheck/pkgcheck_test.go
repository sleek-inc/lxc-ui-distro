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

func TestKnownBreakage(t *testing.T) {
	base := map[string]string{"openssh": "10.6p2-1", "tailscale": "1.106.4-1", "incus": "7.7.0-1"}
	cmps := map[string]string{"10.6p2 10.6p2": "0", "1.106.4 1.106": "1", "7.7.0 7.0": "1"}
	with := func(sqlite, cowsql string, extra map[string]string) Run {
		v := map[string]string{"sqlite": sqlite, "cowsql": cowsql}
		for k, x := range base {
			v[k] = x
		}
		c := map[string]string{}
		for k, x := range cmps {
			c[k] = x
		}
		for k, x := range extra {
			c[k] = x
		}
		return fake(v, c)
	}
	bad := with("3.55.0-1", "1.15.9-1", map[string]string{"3.55.0 3.55.0": "0", "1.15.9-1 1.15.9-1": "0"})
	// With the distro's fixed package the install goes ahead; the
	// installer puts the fix in.
	if err := Check(context.Background(), bad, "/etc/pacman.conf"); err != nil {
		t.Fatalf("with a fix: %v", err)
	}
	hz, err := Hazards(context.Background(), bad, "--config", "/etc/pacman.conf")
	if err != nil || len(hz) != 1 || hz[0].Fix != FixCowsql || !strings.Contains(hz[0].Text, "sqlite 3.55.0-1 with cowsql 1.15.9-1: Incus cannot start") {
		t.Fatalf("Hazards: %+v %v", hz, err)
	}
	// Without one it stops.
	saved := Broken
	t.Cleanup(func() { Broken = saved })
	Broken = []Breakage{saved[0]}
	Broken[0].Fix = ""
	err = Check(context.Background(), bad, "/etc/pacman.conf")
	if err == nil || !strings.Contains(err.Error(), "sqlite 3.55.0-1 with cowsql 1.15.9-1: Incus cannot start") || !strings.Contains(err.Error(), "first boot") {
		t.Fatalf("got %v", err)
	}
	for name, r := range map[string]Run{
		"old sqlite":      with("3.54.1-1", "1.15.9-1", map[string]string{"3.54.1 3.55.0": "-1", "1.15.9-1 1.15.9-1": "0"}),
		"fixed cowsql":    with("3.55.0-1", "1.15.10-1", map[string]string{"3.55.0 3.55.0": "0", "1.15.10-1 1.15.9-1": "1"}),
		"patched rebuild": with("3.55.0-1", "1.15.9-2", map[string]string{"3.55.0 3.55.0": "0", "1.15.9-2 1.15.9-1": "1"}),
	} {
		if err := Check(context.Background(), r, "/etc/pacman.conf"); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	hz, err = Hazards(context.Background(), bad, "--dbpath", "/tmp/db")
	if err != nil || len(hz) != 1 || hz[0].Fix != "" {
		t.Fatalf("Hazards with --dbpath: %v %v", hz, err)
	}
}
