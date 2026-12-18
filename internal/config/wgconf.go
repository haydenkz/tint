package config

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// WGConfig represents a parsed standard WireGuard (.conf) configuration file.
type WGConfig struct {
	SourcePath string
	Interface  InterfaceConfig
	Peers      []PeerConfig
	Warnings   []string
}

// InterfaceConfig represents the [Interface] section of a WireGuard .conf file.
type InterfaceConfig struct {
	PrivateKey wgtypes.Key
	HasKey     bool
	Addresses  []netip.Prefix
	DNS        []netip.Addr
	DNSSearch  []string
	MTU        int
	ListenPort int
}

// PeerConfig represents a [Peer] section of a WireGuard .conf file.
type PeerConfig struct {
	PublicKey           wgtypes.Key
	HasPublicKey        bool
	PresharedKey        *wgtypes.Key
	AllowedIPs          []netip.Prefix
	EndpointHost        string
	EndpointPort        int
	EndpointRaw         string
	PersistentKeepalive int
}

// ParseWGConfigFile reads and parses a WireGuard .conf file from disk.
func ParseWGConfigFile(path string) (*WGConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open wireguard config %q: %w", path, err)
	}
	defer f.Close()

	cfg, err := ParseWGConfig(f)
	if err != nil {
		return nil, fmt.Errorf("parse %q: %w", path, err)
	}
	cfg.SourcePath = path
	return cfg, nil
}

// ParseWGConfig parses a standard WireGuard / wg-quick .conf stream.
func ParseWGConfig(r io.Reader) (*WGConfig, error) {
	cfg := &WGConfig{}
	scanner := bufio.NewScanner(r)

	const (
		secNone = iota
		secInterface
		secPeer
	)
	section := secNone
	var currentPeer *PeerConfig
	seenInterface := false
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := stripComment(scanner.Text())
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			name := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			switch name {
			case "interface":
				if seenInterface {
					return nil, fmt.Errorf("line %d: duplicate [Interface] section", lineNum)
				}
				seenInterface = true
				section = secInterface
				currentPeer = nil
			case "peer":
				cfg.Peers = append(cfg.Peers, PeerConfig{})
				currentPeer = &cfg.Peers[len(cfg.Peers)-1]
				section = secPeer
			default:
				return nil, fmt.Errorf("line %d: unknown section [%s]", lineNum, name)
			}
			continue
		}

		eq := strings.IndexByte(line, '=')
		if eq < 0 {
			return nil, fmt.Errorf("line %d: expected key = value, got %q", lineNum, line)
		}
		key := strings.ToLower(strings.TrimSpace(line[:eq]))
		val := strings.TrimSpace(line[eq+1:])

		switch section {
		case secInterface:
			if err := parseInterfaceKey(cfg, key, val, lineNum); err != nil {
				return nil, err
			}
		case secPeer:
			if err := parsePeerKey(currentPeer, key, val, lineNum); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("line %d: key %q outside of [Interface] or [Peer] section", lineNum, key)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}

	if !seenInterface {
		return nil, fmt.Errorf("missing [Interface] section")
	}
	if !cfg.Interface.HasKey {
		return nil, fmt.Errorf("[Interface] missing PrivateKey")
	}
	if len(cfg.Interface.Addresses) == 0 {
		return nil, fmt.Errorf("[Interface] missing Address")
	}
	if len(cfg.Peers) == 0 {
		return nil, fmt.Errorf("missing [Peer] section")
	}
	for i, p := range cfg.Peers {
		if !p.HasPublicKey {
			return nil, fmt.Errorf("[Peer] #%d missing PublicKey", i+1)
		}
	}

	return cfg, nil
}

func stripComment(s string) string {
	if idx := strings.IndexAny(s, "#;"); idx >= 0 {
		return s[:idx]
	}
	return s
}

func parseInterfaceKey(cfg *WGConfig, key, val string, lineNum int) error {
	switch key {
	case "privatekey":
		k, err := wgtypes.ParseKey(val)
		if err != nil {
			return fmt.Errorf("line %d: invalid PrivateKey: %w", lineNum, err)
		}
		cfg.Interface.PrivateKey = k
		cfg.Interface.HasKey = true
	case "address":
		for _, tok := range splitCSV(val) {
			pfx, err := parsePrefixOrAddr(tok)
			if err != nil {
				return fmt.Errorf("line %d: invalid Address %q: %w", lineNum, tok, err)
			}
			cfg.Interface.Addresses = append(cfg.Interface.Addresses, pfx)
		}
	case "dns":
		for _, tok := range splitCSV(val) {
			if addr, err := netip.ParseAddr(tok); err == nil {
				cfg.Interface.DNS = append(cfg.Interface.DNS, addr.Unmap())
			} else {
				cfg.Interface.DNSSearch = append(cfg.Interface.DNSSearch, tok)
			}
		}
	case "mtu":
		mtu, err := strconv.Atoi(val)
		if err != nil || mtu < 576 || mtu > 65535 {
			return fmt.Errorf("line %d: invalid MTU %q", lineNum, val)
		}
		cfg.Interface.MTU = mtu
	case "listenport":
		port, err := strconv.Atoi(val)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("line %d: invalid ListenPort %q", lineNum, val)
		}
		cfg.Interface.ListenPort = port
	case "preup", "postup", "predown", "postdown", "table", "saveconfig", "fwmark":
		cfg.Warnings = append(cfg.Warnings, fmt.Sprintf("ignoring wg-quick directive %q on line %d (TintVPN manages routing/firewall directly)", key, lineNum))
	default:
		cfg.Warnings = append(cfg.Warnings, fmt.Sprintf("ignoring unknown [Interface] key %q on line %d", key, lineNum))
	}
	return nil
}

func parsePeerKey(peer *PeerConfig, key, val string, lineNum int) error {
	switch key {
	case "publickey":
		k, err := wgtypes.ParseKey(val)
		if err != nil {
			return fmt.Errorf("line %d: invalid PublicKey: %w", lineNum, err)
		}
		peer.PublicKey = k
		peer.HasPublicKey = true
	case "presharedkey":
		k, err := wgtypes.ParseKey(val)
		if err != nil {
			return fmt.Errorf("line %d: invalid PresharedKey: %w", lineNum, err)
		}
		peer.PresharedKey = &k
	case "allowedips":
		for _, tok := range splitCSV(val) {
			pfx, err := parsePrefixOrAddr(tok)
			if err != nil {
				return fmt.Errorf("line %d: invalid AllowedIPs %q: %w", lineNum, tok, err)
			}
			peer.AllowedIPs = append(peer.AllowedIPs, pfx.Masked())
		}
	case "endpoint":
		host, portStr, err := net.SplitHostPort(val)
		if err != nil {
			return fmt.Errorf("line %d: invalid Endpoint %q: %w", lineNum, val, err)
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("line %d: invalid Endpoint port %q", lineNum, portStr)
		}
		peer.EndpointHost = host
		peer.EndpointPort = port
		peer.EndpointRaw = val
	case "persistentkeepalive":
		if strings.EqualFold(val, "off") {
			peer.PersistentKeepalive = 0
			return nil
		}
		sec, err := strconv.Atoi(val)
		if err != nil || sec < 0 || sec > 65535 {
			return fmt.Errorf("line %d: invalid PersistentKeepalive %q", lineNum, val)
		}
		peer.PersistentKeepalive = sec
	default:
		// Ignore unknown peer keys gracefully.
	}
	return nil
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parsePrefixOrAddr(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// ParsePrefixList parses a slice of CIDR strings (or comma-separated entries) into netip.Prefix values.
func ParsePrefixList(items []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range items {
		for _, tok := range splitCSV(item) {
			pfx, err := parsePrefixOrAddr(tok)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", tok, err)
			}
			out = append(out, pfx.Masked())
		}
	}
	return out, nil
}

// ParseAddrList parses a slice of IP strings (or comma-separated entries) into netip.Addr values.
func ParseAddrList(items []string) ([]netip.Addr, error) {
	var out []netip.Addr
	for _, item := range items {
		for _, tok := range splitCSV(item) {
			addr, err := netip.ParseAddr(tok)
			if err != nil {
				return nil, fmt.Errorf("invalid IP %q: %w", tok, err)
			}
			out = append(out, addr.Unmap())
		}
	}
	return out, nil
}

// AllAllowedIPs returns the union of AllowedIPs across all peers.
func (c *WGConfig) AllAllowedIPs() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range c.Peers {
		out = append(out, p.AllowedIPs...)
	}
	return out
}

// PrimaryEndpoint returns the first non-empty peer endpoint string.
func (c *WGConfig) PrimaryEndpoint() string {
	for _, p := range c.Peers {
		if p.EndpointRaw != "" {
			return p.EndpointRaw
		}
	}
	return ""
}

// HasDefaultRouteV4 reports whether any peer allows 0.0.0.0/0.
func (c *WGConfig) HasDefaultRouteV4() bool {
	for _, p := range c.AllAllowedIPs() {
		if p.Addr().Is4() && p.Bits() == 0 {
			return true
		}
	}
	return false
}

// HasDefaultRouteV6 reports whether any peer allows ::/0.
func (c *WGConfig) HasDefaultRouteV6() bool {
	for _, p := range c.AllAllowedIPs() {
		if p.Addr().Is6() && p.Bits() == 0 {
			return true
		}
	}
	return false
}

// CoversAddr reports whether any peer's AllowedIPs contains addr.
func (c *WGConfig) CoversAddr(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range c.AllAllowedIPs() {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// HasIPv4Address reports whether the interface has at least one IPv4 address.
func (c *WGConfig) HasIPv4Address() bool {
	for _, a := range c.Interface.Addresses {
		if a.Addr().Is4() {
			return true
		}
	}
	return false
}

// HasIPv6Address reports whether the interface has at least one IPv6 address.
func (c *WGConfig) HasIPv6Address() bool {
	for _, a := range c.Interface.Addresses {
		if a.Addr().Is6() {
			return true
		}
	}
	return false
}

// Clone returns a deep copy of the WGConfig so overrides never mutate the parsed original.
func (c *WGConfig) Clone() *WGConfig {
	cp := *c
	cp.Interface.Addresses = append([]netip.Prefix(nil), c.Interface.Addresses...)
	cp.Interface.DNS = append([]netip.Addr(nil), c.Interface.DNS...)
	cp.Interface.DNSSearch = append([]string(nil), c.Interface.DNSSearch...)
	cp.Warnings = append([]string(nil), c.Warnings...)
	cp.Peers = make([]PeerConfig, len(c.Peers))
	for i, p := range c.Peers {
		cp.Peers[i] = p
		cp.Peers[i].AllowedIPs = append([]netip.Prefix(nil), p.AllowedIPs...)
		if p.PresharedKey != nil {
			k := *p.PresharedKey
			cp.Peers[i].PresharedKey = &k
		}
	}
	return &cp
}
