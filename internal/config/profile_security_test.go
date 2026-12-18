package config

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

type ownedFixture struct {
	tmp       string
	configDir string // ~/.config (trust anchor)
	victimDir string
	victim    string
	store     *ProfileStore
}

const victimContent = "root:secret:do-not-touch\n"

// newOwnedFixture builds a store that runs the $SUDO_USER (hasOwner) code path with the
// current uid/gid as the owner, plus a victim file/dir outside the store tree.
func newOwnedFixture(t *testing.T) *ownedFixture {
	t.Helper()
	tmp := t.TempDir()
	f := &ownedFixture{
		tmp:       tmp,
		configDir: filepath.Join(tmp, "home", ".config"),
		victimDir: filepath.Join(tmp, "victimdir"),
		victim:    filepath.Join(tmp, "victim"),
	}
	if err := os.MkdirAll(f.configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(f.victimDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.victim, []byte(victimContent), 0o644); err != nil {
		t.Fatal(err)
	}
	f.store = newStoreWithOwner(filepath.Join(f.configDir, "tint"), filepath.Join(tmp, "sys"), os.Getuid(), os.Getgid())
	return f
}

func (f *ownedFixture) assertVictimUntouched(t *testing.T) {
	t.Helper()
	b, err := os.ReadFile(f.victim)
	if err != nil || string(b) != victimContent {
		t.Fatalf("victim content changed: %q (err=%v)", b, err)
	}
	fi, err := os.Lstat(f.victim)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("victim mode changed: %o", fi.Mode().Perm())
	}
	entries, err := os.ReadDir(f.victimDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("victim dir was written to: %v", entries)
	}
	di, _ := os.Lstat(f.victimDir)
	if di.Mode().Perm() != 0o755 {
		t.Fatalf("victim dir mode changed: %o", di.Mode().Perm())
	}
}

func writeSampleConf(t *testing.T, path string) {
	t.Helper()
	priv := mustGenKey(t)
	pub := mustGenKey(t).PublicKey()
	content := "[Interface]\nPrivateKey = " + priv.String() + "\nAddress = 10.66.0.2/32\n\n[Peer]\nPublicKey = " + pub.String() + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.1:51820\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func sampleProfile(name, outer, inner string) *StackProfile {
	return &StackProfile{
		Stack: StackSettings{Name: name, KillSwitch: true},
		Outer: TunnelSettings{Config: outer},
		Inner: TunnelSettings{Config: inner},
	}
}

func TestOwnedStore_RoundTripAndDeleteImported(t *testing.T) {
	f := newOwnedFixture(t)
	src := filepath.Join(f.tmp, "src.conf")
	writeSampleConf(t, src)

	outer, err := f.store.ImportConf(src, "home-outer")
	if err != nil {
		t.Fatalf("ImportConf: %v", err)
	}
	inner, err := f.store.ImportConf(src, "home-inner")
	if err != nil {
		t.Fatalf("ImportConf: %v", err)
	}
	if _, err := f.store.Save(sampleProfile("home", outer, inner)); err != nil {
		t.Fatalf("Save: %v", err)
	}
	for _, d := range []string{f.store.BaseDir(), f.store.StacksDir(), f.store.ConfsDir()} {
		fi, err := os.Lstat(d)
		if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			t.Fatalf("%s: want 0700 dir, got %v (err=%v)", d, fi.Mode(), err)
		}
	}
	if !f.store.Exists("home") || f.store.Exists("nope") {
		t.Fatalf("Exists mismatch")
	}
	p, err := f.store.Load("home")
	if err != nil || p.Outer.Config != outer || !p.Stack.KillSwitch {
		t.Fatalf("Load: %+v err=%v", p, err)
	}
	list, err := f.store.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("List: %v err=%v", list, err)
	}
	if err := f.store.Delete("home"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	for _, c := range []string{outer, inner} {
		if _, err := os.Lstat(c); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("imported copy %s not removed (err=%v)", c, err)
		}
	}
	if _, err := os.Stat(src); err != nil {
		t.Fatalf("source conf must survive: %v", err)
	}
	if f.store.Exists("home") {
		t.Fatalf("profile still exists")
	}
	// Nothing left behind (temp files included).
	for _, d := range []string{f.store.StacksDir(), f.store.ConfsDir()} {
		if e, _ := os.ReadDir(d); len(e) != 0 {
			t.Fatalf("leftovers in %s: %v", d, e)
		}
	}
}

func TestOwnedStore_SymlinkAtProfilePath(t *testing.T) {
	f := newOwnedFixture(t)
	if err := os.MkdirAll(f.store.StacksDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(f.store.StacksDir(), "x.toml")
	if err := os.Symlink(f.victim, dest); err != nil {
		t.Fatal(err)
	}

	if _, err := f.store.Load("x"); !errors.Is(err, errSymlinkInTree) {
		t.Fatalf("Load through symlink: want errSymlinkInTree, got %v", err)
	}
	if list, err := f.store.List(); err != nil || len(list) != 0 {
		t.Fatalf("List must skip the symlink: %v err=%v", list, err)
	}
	if !f.store.Exists("x") {
		t.Fatalf("Exists must report the occupied name")
	}
	if _, err := f.store.Save(sampleProfile("x", "/a.conf", "/b.conf")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	f.assertVictimUntouched(t)
	fi, err := os.Lstat(dest)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
		t.Fatalf("profile should be a fresh 0600 regular file, got %v err=%v", fi.Mode(), err)
	}
}

func TestOwnedStore_SymlinkAtConfPath(t *testing.T) {
	f := newOwnedFixture(t)
	src := filepath.Join(f.tmp, "src.conf")
	writeSampleConf(t, src)
	if err := os.MkdirAll(f.store.ConfsDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(f.store.ConfsDir(), "x-outer.conf")
	if err := os.Symlink(f.victim, dest); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.ImportConf(src, "x-outer"); err != nil {
		t.Fatalf("ImportConf: %v", err)
	}
	f.assertVictimUntouched(t)
	fi, err := os.Lstat(dest)
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600 {
		t.Fatalf("conf should be a fresh 0600 regular file, got %v err=%v", fi.Mode(), err)
	}
}

func TestOwnedStore_HardlinkAtDestination(t *testing.T) {
	f := newOwnedFixture(t)
	if err := os.MkdirAll(f.store.StacksDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(f.victim, filepath.Join(f.store.StacksDir(), "x.toml")); err != nil {
		t.Skipf("hard links unavailable: %v", err)
	}
	if _, err := f.store.Save(sampleProfile("x", "/a.conf", "/b.conf")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	f.assertVictimUntouched(t)
}

func TestOwnedStore_SymlinkedDirectoriesRefused(t *testing.T) {
	for _, which := range []string{"base", "stacks", "confs"} {
		t.Run(which, func(t *testing.T) {
			f := newOwnedFixture(t)
			src := filepath.Join(f.tmp, "src.conf")
			writeSampleConf(t, src)
			var link string
			switch which {
			case "base":
				link = f.store.BaseDir()
			case "stacks":
				link = f.store.StacksDir()
			case "confs":
				link = f.store.ConfsDir()
			}
			if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(f.victimDir, link); err != nil {
				t.Fatal(err)
			}

			_, saveErr := f.store.Save(sampleProfile("x", "/a.conf", "/b.conf"))
			_, importErr := f.store.ImportConf(src, "x-outer")
			switch which {
			case "base":
				if !errors.Is(saveErr, errSymlinkInTree) || !errors.Is(importErr, errSymlinkInTree) {
					t.Fatalf("want symlink refusal, got save=%v import=%v", saveErr, importErr)
				}
			case "stacks":
				if !errors.Is(saveErr, errSymlinkInTree) || importErr != nil {
					t.Fatalf("got save=%v import=%v", saveErr, importErr)
				}
			case "confs":
				if saveErr != nil || !errors.Is(importErr, errSymlinkInTree) {
					t.Fatalf("got save=%v import=%v", saveErr, importErr)
				}
			}
			if _, err := f.store.List(); which != "confs" && !errors.Is(err, errSymlinkInTree) {
				t.Fatalf("List must refuse a symlinked tree, got %v", err)
			}
			if err := f.store.Delete("x"); err == nil && which != "confs" {
				t.Fatalf("Delete through symlinked tree must fail")
			}
			f.assertVictimUntouched(t)
		})
	}
}

func TestOwnedStore_AnchorNotOwnedByUser(t *testing.T) {
	f := newOwnedFixture(t)
	// Pretend to act for another uid: ~/.config (owned by us) is then not the owner's.
	f.store.ownerUID = os.Getuid() + 12345
	if _, err := f.store.Save(sampleProfile("x", "/a.conf", "/b.conf")); err == nil || !strings.Contains(err.Error(), "owned by uid") {
		t.Fatalf("want ownership refusal, got %v", err)
	}
	if _, err := os.Lstat(f.store.BaseDir()); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("nothing may be created under a foreign anchor (err=%v)", err)
	}
}

func TestOwnedStore_AnchorCreatedWhenMissing(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	s := newStoreWithOwner(filepath.Join(home, ".config", "tint"), "", os.Getuid(), os.Getgid())
	if _, err := s.Save(sampleProfile("x", "/a.conf", "/b.conf")); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if fi, err := os.Lstat(filepath.Join(home, ".config")); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("~/.config not created 0700: %v %v", fi, err)
	}
}

func TestStore_OverwriteTightensPermissions(t *testing.T) {
	for _, owned := range []bool{false, true} {
		f := newOwnedFixture(t)
		s := f.store
		if !owned {
			s = NewStoreAt(f.store.BaseDir(), "")
		}
		if err := os.MkdirAll(s.StacksDir(), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(s.ConfsDir(), 0o755); err != nil {
			t.Fatal(err)
		}
		loose := []string{filepath.Join(s.StacksDir(), "x.toml"), filepath.Join(s.ConfsDir(), "x-outer.conf")}
		for _, l := range loose {
			if err := os.WriteFile(l, []byte("old"), 0o666); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(l, 0o666); err != nil {
				t.Fatal(err)
			}
		}
		src := filepath.Join(f.tmp, "src.conf")
		writeSampleConf(t, src)
		if _, err := s.ImportConf(src, "x-outer"); err != nil {
			t.Fatalf("owned=%v ImportConf: %v", owned, err)
		}
		if _, err := s.Save(sampleProfile("x", "/a.conf", "/b.conf")); err != nil {
			t.Fatalf("owned=%v Save: %v", owned, err)
		}
		for _, l := range loose {
			fi, err := os.Lstat(l)
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Fatalf("owned=%v %s: want 0600, got %v err=%v", owned, l, fi.Mode(), err)
			}
			if b, _ := os.ReadFile(l); string(b) == "old" {
				t.Fatalf("owned=%v %s not replaced", owned, l)
			}
		}
	}
}

func TestModePermits(t *testing.T) {
	const me, grp, other = 1000, 100, 0
	gids := []uint32{grp, 27}
	cases := []struct {
		name     string
		perm     uint32
		uid, gid uint32
		want     uint32
		ok       bool
	}{
		{"owner rw", 0o600, me, other, 4, true},
		{"owner no read", 0o044, me, grp, 4, false}, // owner class wins even if group/other allow
		{"root-only 0600", 0o600, 0, 0, 4, false},
		{"root 0644", 0o644, 0, 0, 4, true},
		{"root 0640 my group", 0o640, 0, grp, 4, true},
		{"root 0640 supplementary group", 0o640, 0, 27, 4, true},
		{"root 0640 foreign group", 0o640, 0, 0, 4, false},
		{"group class excludes other", 0o604, 0, grp, 4, false},
		{"dir 0700 root search", 0o700, 0, 0, 1, false},
		{"dir 0711 root search", 0o711, 0, 0, 1, true},
		{"dir 0750 group search", 0o750, 0, grp, 1, true},
		{"read+exec need both", 0o644, 0, 0, 5, false},
	}
	for _, c := range cases {
		if got := modePermits(c.perm, c.uid, c.gid, me, gids, c.want); got != c.ok {
			t.Errorf("%s: modePermits=%v want %v", c.name, got, c.ok)
		}
	}
}

func TestOwnedStore_ImportReadabilityCheck(t *testing.T) {
	f := newOwnedFixture(t)
	src := filepath.Join(f.tmp, "src.conf")
	writeSampleConf(t, src)

	// Mode 0044 owned by the owner: the owner class applies, so the owner cannot read it
	// (as root the open succeeds and the mode check refuses; as non-root the open fails).
	if err := os.Chmod(src, 0o044); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.ImportConf(src, "a"); err == nil {
		t.Fatalf("import of owner-unreadable file must fail")
	}
	if err := os.Chmod(src, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.ImportConf(src, "a"); err != nil {
		t.Fatalf("import of owner-readable file: %v", err)
	}

	// Acting for another uid: a 0600 file owned by us is not readable by them.
	other := newStoreWithOwner(f.store.BaseDir(), "", os.Getuid()+12345, os.Getgid()+12345)
	if _, err := other.ImportConf(src, "b"); err == nil || !strings.Contains(err.Error(), "cannot read") {
		t.Fatalf("want readability refusal, got %v", err)
	}

	// Non-regular sources (FIFO) are refused without blocking.
	fifo := filepath.Join(f.tmp, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err == nil {
		if _, err := f.store.ImportConf(fifo, "c"); err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("want non-regular refusal, got %v", err)
		}
	}
}

func TestDelete_ImportedCopies(t *testing.T) {
	f := newOwnedFixture(t)
	s := f.store
	src := filepath.Join(f.tmp, "src.conf")
	writeSampleConf(t, src)
	mustImport := func(name string) string {
		t.Helper()
		p, err := s.ImportConf(src, name)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	aOuter := mustImport("a-outer")
	aInner := mustImport("a-inner")
	foreign := mustImport("z-outer") // in ConfsDir but not named after "c"
	outside := filepath.Join(f.tmp, "outside.conf")
	writeSampleConf(t, outside)

	mustSave := func(p *StackProfile) {
		t.Helper()
		if _, err := s.Save(p); err != nil {
			t.Fatal(err)
		}
	}
	mustSave(sampleProfile("a", aOuter, aInner))
	mustSave(sampleProfile("b", outside, aInner)) // shares a-inner
	mustSave(sampleProfile("c", foreign, outside))

	if err := s.Delete("a"); err != nil {
		t.Fatalf("Delete a: %v", err)
	}
	if _, err := os.Lstat(aOuter); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("a-outer should be removed (err=%v)", err)
	}
	if _, err := os.Lstat(aInner); err != nil {
		t.Fatalf("a-inner is still used by b and must survive: %v", err)
	}
	if err := s.Delete("c"); err != nil {
		t.Fatalf("Delete c: %v", err)
	}
	for _, keep := range []string{foreign, outside, src} {
		if _, err := os.Lstat(keep); err != nil {
			t.Fatalf("%s must survive: %v", keep, err)
		}
	}
	if err := s.Delete("b"); err != nil {
		t.Fatalf("Delete b: %v", err)
	}
	if _, err := os.Lstat(aInner); err != nil {
		t.Fatalf("a-inner is not b's own copy and must survive: %v", err)
	}

	// Own-named copy that is referenced by a system profile is spared too.
	sysStacks := filepath.Join(f.tmp, "sys", "stacks")
	if err := os.MkdirAll(sysStacks, 0o755); err != nil {
		t.Fatal(err)
	}
	dOuter := mustImport("d-outer")
	mustSave(sampleProfile("d", dOuter, outside))
	if err := os.WriteFile(filepath.Join(sysStacks, "e.toml"), []byte("[stack]\nname = \"e\"\n[outer]\nconfig = \""+dOuter+"\"\n[inner]\nconfig = \"/x\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("d"); err != nil {
		t.Fatalf("Delete d: %v", err)
	}
	if _, err := os.Lstat(dOuter); err != nil {
		t.Fatalf("d-outer referenced by system profile must survive: %v", err)
	}
}

func TestDelete_Errors(t *testing.T) {
	tmp := t.TempDir()
	s := NewStoreAt(filepath.Join(tmp, "user"), filepath.Join(tmp, "sys"))
	if err := os.MkdirAll(filepath.Join(tmp, "sys", "stacks"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "sys", "stacks", "sysonly.toml"), []byte("[stack]\nname=\"sysonly\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("sysonly"); err == nil || !strings.Contains(err.Error(), "system profile") {
		t.Fatalf("want system-profile error, got %v", err)
	}
	if err := s.Delete("missing"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("want not-exist error, got %v", err)
	}
	if err := s.Delete("../etc"); err == nil {
		t.Fatalf("invalid name must be rejected")
	}
}

func TestExists_SymlinkedStacksDirIsConservative(t *testing.T) {
	f := newOwnedFixture(t)
	if err := os.MkdirAll(f.store.BaseDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(f.victimDir, f.store.StacksDir()); err != nil {
		t.Fatal(err)
	}
	if !f.store.Exists("x") {
		t.Fatalf("Exists must report true when the tree cannot be inspected safely")
	}
	if f.store.Exists("../x") {
		t.Fatalf("invalid names never exist")
	}
}
