package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/haydenkz/tint/internal/planner"
)

const (
	DefaultStateDir  = "/run/tintvpn"
	DefaultStateFile = "/run/tintvpn/state.json"
	DefaultLockFile  = "/run/tintvpn/tintvpn.lock"
)

// TunnelState stores non-sensitive runtime metadata for an active tunnel.
type TunnelState struct {
	Interface       string   `json:"interface"`
	ConfigPath      string   `json:"config_path,omitempty"`
	Endpoint        string   `json:"endpoint"`
	ResolvedIP      string   `json:"resolved_ip"`
	Addresses       []string `json:"addresses"`
	MTU             int      `json:"mtu"`
	FwMark          uint32   `json:"fwmark"`
	Table           int      `json:"table"`
	Routes          []string `json:"routes"`
	DNS             []string `json:"dns,omitempty"`
	DNSDomains      []string `json:"dns_domains,omitempty"`
	DefaultDNSRoute bool     `json:"default_dns_route"`
}

// RuntimeState persists active stack metadata in /run/tintvpn/state.json (no private keys).
type RuntimeState struct {
	StackName     string             `json:"stack_name"`
	StartedAt     time.Time          `json:"started_at"`
	DoubleHop     bool               `json:"double_hop"`
	KillSwitch    bool               `json:"kill_switch"`
	AllowLocalLAN bool               `json:"allow_local_lan"`
	Outer         TunnelState        `json:"outer"`
	Inner         TunnelState        `json:"inner"`
	Rules         []planner.RuleSpec `json:"rules"`
	// RulesTagged is true when the rules were installed with tint's ownership tag. It
	// is absent in state written by versions that predate tagging; teardown then also
	// removes the untagged form of each recorded rule.
	RulesTagged          bool `json:"rules_tagged"`
	PrevSrcValidMark     int  `json:"prev_src_valid_mark"`
	ChangedSrcValidMark  bool `json:"changed_src_valid_mark"`
	FirewallTableApplied bool `json:"firewall_table_applied"`
}

// StateStore reads/writes RuntimeState and coordinates exclusive locking.
type StateStore struct {
	dir       string
	statePath string
	lockPath  string
}

// NewStateStore returns a StateStore rooted at dir (defaults to /run/tintvpn).
func NewStateStore(dir string) *StateStore {
	if dir == "" {
		dir = DefaultStateDir
	}
	return &StateStore{
		dir:       dir,
		statePath: filepath.Join(dir, "state.json"),
		lockPath:  filepath.Join(dir, "tintvpn.lock"),
	}
}

func (s *StateStore) Lock() (func(), error) {
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return nil, fmt.Errorf("create state dir %q: %w", s.dir, err)
	}
	f, err := os.OpenFile(s.lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lockfile %q: %w", s.lockPath, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("another tint operation is currently in progress")
		}
		return nil, fmt.Errorf("lock %q: %w", s.lockPath, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

func (s *StateStore) Load() (*RuntimeState, error) {
	data, err := os.ReadFile(s.statePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read state %q: %w", s.statePath, err)
	}
	var st RuntimeState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("parse state %q: %w", s.statePath, err)
	}
	return &st, nil
}

// Save atomically replaces the state file: it writes a uniquely named temp file in
// the same directory, fsyncs it, then renames it over the old file, so readers never
// observe a partial state and a stale or planted fixed-name temp file is never reused.
func (s *StateStore) Save(st *RuntimeState) (retErr error) {
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return fmt.Errorf("create state dir %q: %w", s.dir, err)
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	f, err := os.CreateTemp(s.dir, "state-*.json.tmp")
	if err != nil {
		return fmt.Errorf("create state tmp: %w", err)
	}
	tmp := f.Name()
	defer func() {
		if retErr != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	// State holds no secrets and is read by unprivileged `tint status`.
	if err := f.Chmod(0o644); err != nil {
		return fmt.Errorf("chmod state tmp: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write state tmp: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync state tmp: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close state tmp: %w", err)
	}
	if err := os.Rename(tmp, s.statePath); err != nil {
		return fmt.Errorf("commit state: %w", err)
	}
	return nil
}

func (s *StateStore) Remove() error {
	if err := os.Remove(s.statePath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove state %q: %w", s.statePath, err)
	}
	return nil
}
