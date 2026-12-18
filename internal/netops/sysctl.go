package netops

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const SysctlSrcValidMark = "net.ipv4.conf.all.src_valid_mark"

// ProcSysctlClient reads and writes Linux sysctls under /proc/sys.
type ProcSysctlClient struct{}

func NewProcSysctlClient() *ProcSysctlClient {
	return &ProcSysctlClient{}
}

func sysctlPath(key string) string {
	return filepath.Join("/proc/sys", strings.ReplaceAll(key, ".", "/"))
}

func (s *ProcSysctlClient) GetInt(key string) (int, error) {
	data, err := os.ReadFile(sysctlPath(key))
	if err != nil {
		return 0, fmt.Errorf("read sysctl %s: %w", key, err)
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return 0, fmt.Errorf("parse sysctl %s=%q: %w", key, strings.TrimSpace(string(data)), err)
	}
	return v, nil
}

func (s *ProcSysctlClient) SetInt(key string, val int) error {
	if err := os.WriteFile(sysctlPath(key), []byte(strconv.Itoa(val)+"\n"), 0o644); err != nil {
		return fmt.Errorf("write sysctl %s=%d: %w", key, val, err)
	}
	return nil
}
