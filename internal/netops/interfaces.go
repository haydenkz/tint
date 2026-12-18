package netops

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/haydenkz/tint/internal/planner"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// WGPeerConfig defines a single peer configuration to apply to a kernel WG device.
type WGPeerConfig struct {
	PublicKey           wgtypes.Key
	PresharedKey        *wgtypes.Key
	Endpoint            *net.UDPAddr
	AllowedIPs          []netip.Prefix
	PersistentKeepalive time.Duration
}

// WGDeviceConfig defines the configuration to apply to a kernel WireGuard device.
type WGDeviceConfig struct {
	PrivateKey   wgtypes.Key
	ListenPort   int
	FirewallMark int
	Peers        []WGPeerConfig
}

// WGPeerStatus holds live kernel telemetry for a WireGuard peer.
type WGPeerStatus struct {
	PublicKey         string    `json:"public_key"`
	Endpoint          string    `json:"endpoint"`
	LastHandshakeTime time.Time `json:"last_handshake_time"`
	ReceiveBytes      int64     `json:"receive_bytes"`
	TransmitBytes     int64     `json:"transmit_bytes"`
}

// WGDeviceStatus holds live kernel telemetry for a WireGuard device.
type WGDeviceStatus struct {
	Name         string         `json:"name"`
	PublicKey    string         `json:"public_key"`
	ListenPort   int            `json:"listen_port"`
	FirewallMark int            `json:"firewall_mark"`
	Peers        []WGPeerStatus `json:"peers"`
}

// WGClient controls kernel WireGuard devices via wgctrl.
type WGClient interface {
	ConfigureDevice(iface string, cfg WGDeviceConfig) error
	DeviceStatus(iface string) (*WGDeviceStatus, error)
	// Devices lists every WireGuard device visible in the current network namespace.
	Devices() ([]WGDeviceStatus, error)
	Close() error
}

// NetlinkClient controls Linux links, addresses, routing tables, and policy rules.
type NetlinkClient interface {
	CreateWGLink(iface string, mtu int) error
	DeleteLink(iface string) error
	LinkExists(iface string) (bool, error)
	AddAddress(iface string, addr netip.Prefix) error
	SetLinkUp(iface string) error
	AddRoute(iface string, dst netip.Prefix, table int) error
	FlushTable(table int) error
	AddRule(rule planner.RuleSpec) error
	DelRule(rule planner.RuleSpec) error
	ListRulesByPriorityRange(minPrio, maxPrio int) ([]planner.RuleSpec, error)
}

// FirewallConfig describes the parameters for rendering the inet tintvpn nftables table.
type FirewallConfig struct {
	OuterInterface string
	InnerInterface string
	OuterMark      uint32
	InnerMark      uint32
	OuterEndpoints []net.UDPAddr
	KillSwitch     bool
	AllowLocalLAN  bool
}

// FirewallClient manages the isolated inet tintvpn nftables table.
type FirewallClient interface {
	Render(cfg FirewallConfig) string
	Apply(cfg FirewallConfig) error
	Remove() error
	Available() bool
}

// DNSClient manages per-link DNS configuration via systemd-resolved (resolvectl).
type DNSClient interface {
	ConfigureLink(iface string, servers []netip.Addr, domains []string, defaultRoute bool) error
	RevertLink(iface string) error
	CompetingDefaultDNSLinks(exclude ...string) ([]string, error)
	Available() bool
}

// SysctlClient manages kernel sysctl parameters needed for policy routing.
type SysctlClient interface {
	GetInt(key string) (int, error)
	SetInt(key string, val int) error
}

// EndpointResolver resolves WireGuard endpoint hostnames to IP addresses.
type EndpointResolver interface {
	ResolveSystem(ctx context.Context, host string, preferV4 bool) (netip.Addr, error)
	ResolveViaDNS(ctx context.Context, host string, dnsServers []netip.Addr, preferV4 bool) (netip.Addr, error)
}
