package config

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/BurntSushi/toml"
	"golang.org/x/sys/unix"
)

const (
	DefaultOuterInterface   = "tint-out"
	DefaultInnerInterface   = "tint-in"
	DefaultHandshakeTimeout = "10s"
	SystemConfigDir         = "/etc/tint"
)

var validStackName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$`)

// StackProfile defines a named outer+inner WireGuard stack configuration.
type StackProfile struct {
	Stack StackSettings  `toml:"stack"`
	Outer TunnelSettings `toml:"outer"`
	Inner TunnelSettings `toml:"inner"`
	Path  string         `toml:"-"`
}

// StackSettings holds stack-wide behavior options.
type StackSettings struct {
	Name             string `toml:"name"`
	KillSwitch       bool   `toml:"kill_switch"`
	AllowLocalLAN    bool   `toml:"allow_local_lan"`
	HandshakeTimeout string `toml:"handshake_timeout,omitempty"`
}

// TunnelSettings holds per-tunnel configuration & overrides on top of a .conf file.
type TunnelSettings struct {
	Config              string   `toml:"config"`
	Interface           string   `toml:"interface,omitempty"`
	MTU                 int      `toml:"mtu,omitempty"`
	AllowedIPs          []string `toml:"allowed_ips,omitempty"`
	DNS                 []string `toml:"dns,omitempty"`
	DNSDomains          []string `toml:"dns_domains,omitempty"`
	PersistentKeepalive int      `toml:"persistent_keepalive,omitempty"`
}

// HandshakeDuration parses Stack.HandshakeTimeout, defaulting to 10s.
func (p *StackProfile) HandshakeDuration() time.Duration {
	if p.Stack.HandshakeTimeout == "" {
		return 10 * time.Second
	}
	d, err := time.ParseDuration(p.Stack.HandshakeTimeout)
	if err != nil || d < 0 {
		return 10 * time.Second
	}
	return d
}

// ValidateStackName validates a profile name for safe filesystem & display usage.
func ValidateStackName(name string) error {
	if !validStackName.MatchString(name) {
		return fmt.Errorf("invalid stack name %q: must start with alphanumeric and contain only [a-zA-Z0-9._-] (max 48 chars)", name)
	}
	return nil
}

// ProfileStore manages stack profiles and optionally imported .conf files.
type ProfileStore struct {
	userBaseDir string
	sysBaseDir  string
	ownerUID    int
	ownerGID    int
	hasOwner    bool
}

// NewDefaultStore returns a ProfileStore rooted in the active user's XDG config dir
// (honoring $SUDO_USER when run via sudo) with /etc/tintvpn as read-only fallback.
func NewDefaultStore() *ProfileStore {
	baseDir, uid, gid, hasOwner := resolveUserConfigDir()
	return &ProfileStore{
		userBaseDir: baseDir,
		sysBaseDir:  SystemConfigDir,
		ownerUID:    uid,
		ownerGID:    gid,
		hasOwner:    hasOwner,
	}
}

// NewStoreAt creates a ProfileStore rooted at a specific directory (useful for tests).
func NewStoreAt(userBaseDir, sysBaseDir string) *ProfileStore {
	return &ProfileStore{
		userBaseDir: userBaseDir,
		sysBaseDir:  sysBaseDir,
	}
}

// newStoreWithOwner creates a store that acts on behalf of uid/gid exactly like
// NewDefaultStore does under sudo (strict ownership checks, chown of created files).
func newStoreWithOwner(userBaseDir, sysBaseDir string, uid, gid int) *ProfileStore {
	return &ProfileStore{
		userBaseDir: userBaseDir,
		sysBaseDir:  sysBaseDir,
		ownerUID:    uid,
		ownerGID:    gid,
		hasOwner:    true,
	}
}

func pickConfigSubdir(configRoot string) string {
	preferred := filepath.Join(configRoot, "tint")
	legacy := filepath.Join(configRoot, "tintvpn")
	if _, err := os.Stat(preferred); err == nil {
		return preferred
	}
	if _, err := os.Stat(legacy); err == nil {
		return legacy
	}
	return preferred
}

func resolveUserConfigDir() (string, int, int, bool) {
	if os.Geteuid() == 0 {
		if sudoUser := os.Getenv("SUDO_USER"); sudoUser != "" && sudoUser != "root" {
			if u, err := user.Lookup(sudoUser); err == nil && u.HomeDir != "" {
				uid, _ := strconv.Atoi(u.Uid)
				gid, _ := strconv.Atoi(u.Gid)
				return pickConfigSubdir(filepath.Join(u.HomeDir, ".config")), uid, gid, true
			}
		}
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		return pickConfigSubdir(xdg), 0, 0, false
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return SystemConfigDir, 0, 0, false
	}
	return pickConfigSubdir(filepath.Join(home, ".config")), 0, 0, false
}

// BaseDir returns the primary user config directory for TintVPN.
func (s *ProfileStore) BaseDir() string {
	return s.userBaseDir
}

// StacksDir returns the directory where user stack TOML files are stored.
func (s *ProfileStore) StacksDir() string {
	return filepath.Join(s.userBaseDir, "stacks")
}

// ConfsDir returns the directory where imported WireGuard .conf files are stored.
func (s *ProfileStore) ConfsDir() string {
	return filepath.Join(s.userBaseDir, "confs")
}

// List returns all saved stack profiles (user dir takes precedence over /etc/tintvpn).
// Unparsable profile files (and symlinks in the user's stacks dir) are skipped.
func (s *ProfileStore) List() ([]*StackProfile, error) {
	all, err := s.allProfiles()
	if err != nil {
		return nil, err
	}
	byName := make(map[string]*StackProfile)
	for _, p := range all {
		byName[p.Stack.Name] = p
	}

	out := make([]*StackProfile, 0, len(byName))
	for _, p := range byName {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Stack.Name < out[j].Stack.Name
	})
	return out, nil
}

// allProfiles returns every parsable profile file, system dir first, without de-duplication.
func (s *ProfileStore) allProfiles() ([]*StackProfile, error) {
	var out []*StackProfile

	if s.hasSysDir() {
		dir := filepath.Join(s.sysBaseDir, "stacks")
		entries, err := os.ReadDir(dir)
		if err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("read stacks dir %q: %w", dir, err)
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".toml") {
				continue
			}
			if p, err := LoadProfileFile(filepath.Join(dir, e.Name())); err == nil {
				out = append(out, p)
			}
		}
	}

	dir, err := s.openSubdir("stacks", false)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return out, nil
		}
		return nil, fmt.Errorf("read stacks dir %q: %w", s.StacksDir(), err)
	}
	defer dir.Close()
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, fmt.Errorf("read stacks dir %q: %w", s.StacksDir(), err)
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".toml") {
			continue
		}
		if p, err := s.loadUserProfile(dir, e.Name()); err == nil {
			out = append(out, p)
		}
	}
	return out, nil
}

func (s *ProfileStore) hasSysDir() bool {
	return s.sysBaseDir != "" && s.sysBaseDir != s.userBaseDir
}

// Exists reports whether a profile with this name is already saved in the user's stacks directory.
// When that cannot be determined (e.g. the tree contains a symlink) it reports true, so callers
// ask for confirmation; Save then fails with the precise error.
func (s *ProfileStore) Exists(name string) bool {
	if ValidateStackName(name) != nil {
		return false
	}
	dir, err := s.openSubdir("stacks", false)
	if err != nil {
		return !errors.Is(err, fs.ErrNotExist)
	}
	defer dir.Close()
	var st unix.Stat_t
	err = unix.Fstatat(int(dir.Fd()), name+".toml", &st, unix.AT_SYMLINK_NOFOLLOW)
	return !errors.Is(err, fs.ErrNotExist)
}

// Load loads a profile either by direct file path or by stack name.
func (s *ProfileStore) Load(nameOrPath string) (*StackProfile, error) {
	if strings.Contains(nameOrPath, string(filepath.Separator)) || strings.HasSuffix(nameOrPath, ".toml") {
		return LoadProfileFile(nameOrPath)
	}
	candidates := []string{
		filepath.Join(s.StacksDir(), nameOrPath+".toml"),
	}
	if ValidateStackName(nameOrPath) == nil {
		dir, err := s.openSubdir("stacks", false)
		switch {
		case err == nil:
			p, err := s.loadUserProfile(dir, nameOrPath+".toml")
			dir.Close()
			if err == nil || !errors.Is(err, fs.ErrNotExist) {
				return p, err
			}
		case !errors.Is(err, fs.ErrNotExist):
			return nil, err
		}
	}
	if s.hasSysDir() {
		c := filepath.Join(s.sysBaseDir, "stacks", nameOrPath+".toml")
		candidates = append(candidates, c)
		if _, err := os.Stat(c); err == nil {
			return LoadProfileFile(c)
		}
	}
	return nil, fmt.Errorf("stack profile %q not found (searched %s)", nameOrPath, strings.Join(candidates, ", "))
}

// loadUserProfile reads name from the already-opened user stacks dir without following symlinks.
func (s *ProfileStore) loadUserProfile(dir *os.File, name string) (*StackProfile, error) {
	path := filepath.Join(s.StacksDir(), name)
	f, err := openRegularAt(dir, path, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return decodeProfile(path, f)
}

// LoadProfileFile parses a stack profile TOML file from disk.
func LoadProfileFile(path string) (*StackProfile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("decode profile %q: %w", path, err)
	}
	defer f.Close()
	return decodeProfile(path, f)
}

func decodeProfile(path string, r io.Reader) (*StackProfile, error) {
	p := &StackProfile{
		Stack: StackSettings{
			AllowLocalLAN:    true,
			HandshakeTimeout: DefaultHandshakeTimeout,
		},
		Outer: TunnelSettings{
			Interface: DefaultOuterInterface,
		},
		Inner: TunnelSettings{
			Interface: DefaultInnerInterface,
		},
	}

	if _, err := toml.NewDecoder(r).Decode(p); err != nil {
		return nil, fmt.Errorf("decode profile %q: %w", path, err)
	}
	if p.Stack.Name == "" {
		base := filepath.Base(path)
		p.Stack.Name = strings.TrimSuffix(base, filepath.Ext(base))
	}
	if p.Outer.Interface == "" {
		p.Outer.Interface = DefaultOuterInterface
	}
	if p.Inner.Interface == "" {
		p.Inner.Interface = DefaultInnerInterface
	}
	// Resolve relative .conf paths relative to the profile's directory.
	dir := filepath.Dir(path)
	if p.Outer.Config != "" && !filepath.IsAbs(p.Outer.Config) {
		p.Outer.Config = filepath.Join(dir, p.Outer.Config)
	}
	if p.Inner.Config != "" && !filepath.IsAbs(p.Inner.Config) {
		p.Inner.Config = filepath.Join(dir, p.Inner.Config)
	}
	p.Path = path
	return p, nil
}

// Save writes a StackProfile to the user's stacks directory as TOML, replacing any existing
// profile of the same name atomically.
func (s *ProfileStore) Save(p *StackProfile) (string, error) {
	if err := ValidateStackName(p.Stack.Name); err != nil {
		return "", err
	}
	if p.Outer.Config == "" {
		return "", fmt.Errorf("outer config path is required")
	}
	if p.Inner.Config == "" {
		return "", fmt.Errorf("inner config path is required")
	}
	if p.Outer.Interface == "" {
		p.Outer.Interface = DefaultOuterInterface
	}
	if p.Inner.Interface == "" {
		p.Inner.Interface = DefaultInnerInterface
	}
	if p.Stack.HandshakeTimeout == "" {
		p.Stack.HandshakeTimeout = DefaultHandshakeTimeout
	}

	var buf bytes.Buffer
	buf.WriteString("# TintVPN stack profile\n\n")
	if err := toml.NewEncoder(&buf).Encode(p); err != nil {
		return "", fmt.Errorf("encode profile: %w", err)
	}

	dir, err := s.openSubdir("stacks", true)
	if err != nil {
		return "", err
	}
	defer dir.Close()

	dest := filepath.Join(s.StacksDir(), p.Stack.Name+".toml")
	if err := s.writeFileAt(dir, p.Stack.Name+".toml", buf.Bytes()); err != nil {
		return "", fmt.Errorf("write profile %q: %w", dest, err)
	}
	p.Path = dest
	return dest, nil
}

// Delete removes a saved stack profile from the user's stacks directory, together with the
// store's own imported key copies (<ConfsDir>/<name>-outer.conf, <name>-inner.conf) when the
// profile references them and no other saved profile does.
func (s *ProfileStore) Delete(name string) error {
	if err := ValidateStackName(name); err != nil {
		return err
	}
	file := name + ".toml"

	dir, err := s.openSubdir("stacks", false)
	if err == nil {
		defer dir.Close()
		var st unix.Stat_t
		err = unix.Fstatat(int(dir.Fd()), file, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err != nil {
			err = &fs.PathError{Op: "lstat", Path: filepath.Join(s.StacksDir(), file), Err: err}
		}
	}
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("delete profile %q: %w", name, err)
		}
		if s.hasSysDir() {
			sysPath := filepath.Join(s.sysBaseDir, "stacks", file)
			if _, serr := os.Lstat(sysPath); serr == nil {
				return fmt.Errorf("delete profile %q: it is a system profile (%s); only profiles in %s can be deleted here", name, sysPath, s.StacksDir())
			}
		}
		return fmt.Errorf("delete profile %q: not found in %s: %w", name, s.StacksDir(), fs.ErrNotExist)
	}

	// Collect the imported copies the profile references before removing it. A profile that
	// no longer parses keeps its copies (we cannot tell whether it referenced them).
	var copies []string
	if p, perr := s.loadUserProfile(dir, file); perr == nil {
		copies = s.ownedConfCopies(name, p)
	}

	if err := unix.Unlinkat(int(dir.Fd()), file, 0); err != nil {
		return fmt.Errorf("delete profile %q: %w", name, err)
	}
	if len(copies) == 0 {
		return nil
	}

	others, err := s.allProfiles()
	if err != nil {
		return fmt.Errorf("deleted profile %q but kept its imported configs: %w", name, err)
	}
	inUse := make(map[string]bool)
	for _, o := range others {
		inUse[filepath.Clean(o.Outer.Config)] = true
		inUse[filepath.Clean(o.Inner.Config)] = true
	}

	confs, err := s.openSubdir("confs", false)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("deleted profile %q but kept its imported configs: %w", name, err)
	}
	defer confs.Close()
	var errs []error
	for _, c := range copies {
		if inUse[filepath.Join(s.ConfsDir(), c)] {
			continue
		}
		if err := unix.Unlinkat(int(confs.Fd()), c, 0); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove imported config %q: %w", filepath.Join(s.ConfsDir(), c), err))
		}
	}
	return errors.Join(errs...)
}

// ownedConfCopies returns the file names (relative to ConfsDir) of the imported copies that
// belong to profile name and that p references. Nothing else is ever a deletion candidate.
func (s *ProfileStore) ownedConfCopies(name string, p *StackProfile) []string {
	var out []string
	for _, c := range []string{name + "-outer.conf", name + "-inner.conf"} {
		full := filepath.Join(s.ConfsDir(), c)
		if filepath.Clean(p.Outer.Config) == full || filepath.Clean(p.Inner.Config) == full {
			out = append(out, c)
		}
	}
	return out
}

// maxConfSize bounds how much of a source file ImportConf reads.
const maxConfSize = 1 << 20

// ImportConf copies a WireGuard .conf file into ~/.config/tintvpn/confs/ with 0600 permissions.
func (s *ProfileStore) ImportConf(srcPath, destName string) (string, error) {
	if err := ValidateStackName(destName); err != nil {
		return "", fmt.Errorf("invalid config import name %q: %w", destName, err)
	}

	// All checks below are made on the opened descriptor, and the bytes validated are the bytes
	// written, so swapping the path after the checks has no effect. O_NONBLOCK keeps a FIFO
	// from blocking the open; it does not affect regular-file reads.
	src, err := os.OpenFile(srcPath, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("open source config: %w", err)
	}
	defer src.Close()
	fi, err := src.Stat()
	if err != nil {
		return "", fmt.Errorf("stat source config: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("source config %q is not a regular file", srcPath)
	}
	if s.hasOwner {
		if err := s.ownerCanRead(src, fi); err != nil {
			return "", fmt.Errorf("refusing to import %q: %w", srcPath, err)
		}
	}
	data, err := io.ReadAll(io.LimitReader(src, maxConfSize+1))
	if err != nil {
		return "", fmt.Errorf("read source config: %w", err)
	}
	if len(data) > maxConfSize {
		return "", fmt.Errorf("source config %q is larger than %d bytes", srcPath, maxConfSize)
	}
	if _, err := ParseWGConfig(bytes.NewReader(data)); err != nil {
		return "", fmt.Errorf("validate source config before import: parse %q: %w", srcPath, err)
	}

	dir, err := s.openSubdir("confs", true)
	if err != nil {
		return "", err
	}
	defer dir.Close()
	dest := filepath.Join(s.ConfsDir(), destName+".conf")
	if err := s.writeFileAt(dir, destName+".conf", data); err != nil {
		return "", fmt.Errorf("create imported config %q: %w", dest, err)
	}
	return dest, nil
}

// ownerCanRead refuses sources the invoking (sudo) user could not read without root.
//
// Limitations: this is a classic owner/group/other mode-bit check against the user's primary
// and supplementary groups (from the user database). POSIX ACLs, capabilities and LSMs are
// not evaluated, so an ACL grant is refused (fail closed) and an ACL deny that the mode bits
// would allow is not detected. Directory search permission is checked along the path the
// kernel reports for the opened descriptor; a file with several hard links is judged by that
// one path.
func (s *ProfileStore) ownerCanRead(f *os.File, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("cannot determine file ownership")
	}
	gids := s.ownerGroups()
	if !modePermits(uint32(fi.Mode().Perm()), st.Uid, st.Gid, uint32(s.ownerUID), gids, 4) {
		return fmt.Errorf("uid %d cannot read it (owner %d:%d, mode %04o); copy it somewhere you can read, or run without sudo", s.ownerUID, st.Uid, st.Gid, fi.Mode().Perm())
	}
	real, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	if err != nil || !filepath.IsAbs(real) {
		return fmt.Errorf("cannot resolve the opened file's path to verify access: %v", err)
	}
	for dir := filepath.Dir(real); ; dir = filepath.Dir(dir) {
		di, err := os.Lstat(dir)
		if err != nil || !di.IsDir() {
			return fmt.Errorf("cannot verify access to directory %q", dir)
		}
		dst := di.Sys().(*syscall.Stat_t)
		if !modePermits(uint32(di.Mode().Perm()), dst.Uid, dst.Gid, uint32(s.ownerUID), gids, 1) {
			return fmt.Errorf("uid %d cannot traverse directory %q (owner %d:%d, mode %04o)", s.ownerUID, dir, dst.Uid, dst.Gid, di.Mode().Perm())
		}
		if dir == "/" {
			return nil
		}
	}
}

func (s *ProfileStore) ownerGroups() []uint32 {
	gids := []uint32{uint32(s.ownerGID)}
	u, err := user.LookupId(strconv.Itoa(s.ownerUID))
	if err != nil {
		return gids
	}
	ids, err := u.GroupIds()
	if err != nil {
		return gids
	}
	for _, id := range ids {
		if g, err := strconv.ParseUint(id, 10, 32); err == nil {
			gids = append(gids, uint32(g))
		}
	}
	return gids
}

// modePermits applies the POSIX owner/group/other class selection to perm (low 9 bits) and
// reports whether all bits in want (4=read, 2=write, 1=execute/search) are granted to uid.
func modePermits(perm, fileUID, fileGID, uid uint32, gids []uint32, want uint32) bool {
	switch {
	case fileUID == uid:
		return (perm>>6)&want == want
	case containsUint32(gids, fileGID):
		return (perm>>3)&want == want
	default:
		return perm&want == want
	}
}

func containsUint32(xs []uint32, x uint32) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

// --- descriptor-relative file access ---------------------------------------------------------
//
// When running as root for $SUDO_USER (hasOwner), everything under the user's config dir is
// writable by that user, so any path-based operation there can be redirected with a symlink.
// All access below the trust anchor is therefore done one component at a time with openat(2)
// and O_NOFOLLOW relative to an already-verified directory descriptor; symlinks are refused,
// ownership is changed only with fchown on descriptors we opened, and files are replaced by
// rename(2) of a freshly created temp file (never written in place, so neither symlinks nor
// hard links at the destination are followed, and old permissions do not survive).
//
// Trust anchor: the parent of the store dir (normally ~/.config). It may itself be reached
// through symlinks (e.g. a dotfiles setup) but must resolve to a directory owned by the user;
// that rules out redirecting the store into a directory the user does not own (/etc, /root).

// errSymlinkInTree marks a refusal caused by a symlink inside the store tree.
var errSymlinkInTree = errors.New("symbolic links are not allowed inside the tint config directory")

// openSubdir opens <userBaseDir>/<sub> safely, creating missing directories when create is set.
func (s *ProfileStore) openSubdir(sub string, create bool) (*os.File, error) {
	base, err := s.openBase(create)
	if err != nil {
		return nil, err
	}
	defer base.Close()
	return s.openDirAt(base, s.userBaseDir, sub, create)
}

func (s *ProfileStore) openBase(create bool) (*os.File, error) {
	const dirFlags = os.O_RDONLY | syscall.O_DIRECTORY | syscall.O_CLOEXEC
	if !s.hasOwner {
		// The process acts as itself: no privilege boundary on the base path.
		if create {
			if err := os.MkdirAll(s.userBaseDir, 0o700); err != nil {
				return nil, fmt.Errorf("create directory %q: %w", s.userBaseDir, err)
			}
		}
		return os.OpenFile(s.userBaseDir, dirFlags, 0)
	}

	anchorPath := filepath.Dir(s.userBaseDir)
	anchor, err := os.OpenFile(anchorPath, dirFlags, 0)
	switch {
	case err == nil:
		fi, serr := anchor.Stat()
		if serr != nil {
			anchor.Close()
			return nil, serr
		}
		if uid := fi.Sys().(*syscall.Stat_t).Uid; uid != uint32(s.ownerUID) {
			anchor.Close()
			return nil, fmt.Errorf("refusing to use %q: owned by uid %d, expected uid %d", anchorPath, uid, s.ownerUID)
		}
	case errors.Is(err, fs.ErrNotExist) && create:
		// Missing ~/.config: create it inside the (user database supplied) home directory.
		home, herr := os.OpenFile(filepath.Dir(anchorPath), dirFlags, 0)
		if herr != nil {
			return nil, fmt.Errorf("open %q: %w", filepath.Dir(anchorPath), herr)
		}
		anchor, err = s.openDirAt(home, filepath.Dir(anchorPath), filepath.Base(anchorPath), true)
		home.Close()
		if err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	defer anchor.Close()
	return s.openDirAt(anchor, anchorPath, filepath.Base(s.userBaseDir), create)
}

// openDirAt opens the single component name inside parent without following symlinks.
func (s *ProfileStore) openDirAt(parent *os.File, parentPath, name string, create bool) (*os.File, error) {
	path := filepath.Join(parentPath, name)
	pfd := int(parent.Fd())
	created := false
	if create {
		err := unix.Mkdirat(pfd, name, 0o700)
		if err != nil && !errors.Is(err, unix.EEXIST) {
			return nil, fmt.Errorf("create directory %q: %w", path, err)
		}
		created = err == nil
	}
	fd, err := unix.Openat(pfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
			var st unix.Stat_t
			if unix.Fstatat(pfd, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFLNK {
				return nil, fmt.Errorf("refusing to use %q: %w", path, errSymlinkInTree)
			}
			return nil, fmt.Errorf("refusing to use %q: not a directory", path)
		}
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	if created {
		if err := f.Chmod(0o700); err != nil {
			f.Close()
			return nil, fmt.Errorf("chmod %q: %w", path, err)
		}
	}
	if s.hasOwner {
		fi, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, err
		}
		uid := fi.Sys().(*syscall.Stat_t).Uid
		switch {
		case uid == uint32(s.ownerUID):
		case uid == uint32(os.Geteuid()):
			// Created by us (or an earlier root run) inside the user's verified tree: hand it over.
			if create {
				if err := f.Chown(s.ownerUID, s.ownerGID); err != nil {
					f.Close()
					return nil, fmt.Errorf("chown %q: %w", path, err)
				}
			}
		default:
			f.Close()
			return nil, fmt.Errorf("refusing to use %q: owned by uid %d, expected uid %d", path, uid, s.ownerUID)
		}
	}
	return f, nil
}

// openRegularAt opens name inside dir for reading, refusing symlinks and non-regular files.
func openRegularAt(dir *os.File, path, name string) (*os.File, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("refusing to read %q: %w", path, errSymlinkInTree)
		}
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("refusing to read %q: not a regular file", path)
	}
	return f, nil
}

// writeFileAt atomically replaces name inside dir with data (mode 0600, owned by the store
// owner when acting for $SUDO_USER).
func (s *ProfileStore) writeFileAt(dir *os.File, name string, data []byte) error {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := "." + name + ".tmp-" + hex.EncodeToString(rnd[:])
	dfd := int(dir.Fd())
	fd, err := unix.Openat(dfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), filepath.Join(dir.Name(), tmp))
	committed := false
	defer func() {
		if !committed {
			f.Close()
			_ = unix.Unlinkat(dfd, tmp, 0)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return err
	}
	if s.hasOwner {
		if err := f.Chown(s.ownerUID, s.ownerGID); err != nil {
			return err
		}
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := unix.Renameat(dfd, tmp, dfd, name); err != nil {
		return err
	}
	committed = true
	_ = dir.Sync()
	return nil
}
