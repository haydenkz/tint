package config

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestRootStore_SymlinkAttacks runs the sudo code path for real: euid 0 acting for uid 1.
// Run it in a user namespace with a second uid mapped, e.g.
//
//	go test -c -o x.test ./internal/config && unshare --map-root-user --map-auto ./x.test -test.run Root
func TestRootStore_SymlinkAttacks(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs euid 0 (run under unshare --map-root-user --map-auto)")
	}
	const user = 1
	tmp := t.TempDir()
	probe := filepath.Join(tmp, "probe")
	if err := os.WriteFile(probe, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(probe, user, user); err != nil {
		t.Skipf("uid %d not mappable here: %v", user, err)
	}

	home := filepath.Join(tmp, "home")
	cfg := filepath.Join(home, ".config")
	for _, d := range []string{home, cfg} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(d, user, user); err != nil {
			t.Fatal(err)
		}
	}
	victim := filepath.Join(tmp, "victim")
	if err := os.WriteFile(victim, []byte(victimContent), 0o600); err != nil {
		t.Fatal(err)
	}
	victimDir := filepath.Join(tmp, "victimdir")
	if err := os.Mkdir(victimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	assertRootOwned := func(p string) {
		t.Helper()
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if st := fi.Sys().(*syscall.Stat_t); st.Uid != 0 || st.Gid != 0 {
			t.Fatalf("%s ownership changed to %d:%d", p, st.Uid, st.Gid)
		}
	}
	assertUserOwned := func(p string) {
		t.Helper()
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if st := fi.Sys().(*syscall.Stat_t); st.Uid != user || st.Gid != user {
			t.Fatalf("%s owned by %d:%d, want %d:%d", p, st.Uid, st.Gid, user, user)
		}
	}

	s := newStoreWithOwner(filepath.Join(cfg, "tint"), "", user, user)

	// Normal save: everything created is handed to the user.
	if _, err := s.Save(sampleProfile("ok", "/a.conf", "/b.conf")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	for _, p := range []string{s.BaseDir(), s.StacksDir(), filepath.Join(s.StacksDir(), "ok.toml")} {
		assertUserOwned(p)
	}

	// Symlink at the profile path pointing at a root-owned file.
	link := filepath.Join(s.StacksDir(), "y.toml")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save(sampleProfile("y", "/a.conf", "/b.conf")); err != nil {
		t.Fatalf("Save over symlink: %v", err)
	}
	assertRootOwned(victim)
	if b, _ := os.ReadFile(victim); string(b) != victimContent {
		t.Fatalf("victim overwritten")
	}
	assertUserOwned(link)

	// Symlinked confs dir pointing at a root-owned directory.
	if err := os.Symlink(victimDir, s.ConfsDir()); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(home, "src.conf")
	writeSampleConf(t, src)
	if _, err := s.ImportConf(src, "x-outer"); err == nil {
		t.Fatalf("ImportConf through symlinked confs dir must fail")
	}
	assertRootOwned(victimDir)
	if e, _ := os.ReadDir(victimDir); len(e) != 0 {
		t.Fatalf("victim dir written: %v", e)
	}

	// Import of a root-only file is refused.
	if _, err := s.ImportConf(victim, "z"); err == nil {
		t.Fatalf("import of root-only file must be refused")
	}
	rootConf := filepath.Join(tmp, "root.conf")
	writeSampleConf(t, rootConf)
	if _, err := s.ImportConf(rootConf, "z"); err == nil || !strings.Contains(err.Error(), "cannot read") {
		t.Fatalf("want readability refusal for root 0600 conf, got %v", err)
	}

	// ~/.config swapped for a symlink to a root-owned directory: refused, nothing created.
	if err := os.Rename(cfg, cfg+".bak"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victimDir, cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save(sampleProfile("w", "/a.conf", "/b.conf")); err == nil || !strings.Contains(err.Error(), "owned by uid") {
		t.Fatalf("want anchor ownership refusal, got %v", err)
	}
	assertRootOwned(victimDir)
	if e, _ := os.ReadDir(victimDir); len(e) != 0 {
		t.Fatalf("victim dir written: %v", e)
	}
}
