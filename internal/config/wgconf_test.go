package config

import (
	"net/netip"
	"strings"
	"testing"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func mustGenKey(t *testing.T) wgtypes.Key {
	t.Helper()
	k, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return k
}

func TestParseWGConfig_MullvadDualStack(t *testing.T) {
	priv := mustGenKey(t)
	pub := mustGenKey(t).PublicKey()
	psk := mustGenKey(t)

	raw := `
# Mullvad WireGuard config
[Interface]
PrivateKey = ` + priv.String() + `
Address = 10.66.12.34/32, fc00:bbbb:bbbb:bb01::1:234/128
DNS = 10.64.0.1, home.arpa
MTU = 1420
PostUp = echo hi # should emit warning

[Peer]
PublicKey = ` + pub.String() + `
PresharedKey = ` + psk.String() + `
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = us-nyc-wg-001.relays.mullvad.net:51820
PersistentKeepalive = 25
`

	cfg, err := ParseWGConfig(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseWGConfig failed: %v", err)
	}
	if cfg.Interface.PrivateKey != priv {
		t.Fatalf("private key mismatch")
	}
	if len(cfg.Interface.Addresses) != 2 {
		t.Fatalf("expected 2 addresses, got %d", len(cfg.Interface.Addresses))
	}
	if len(cfg.Interface.DNS) != 1 || cfg.Interface.DNS[0] != netip.MustParseAddr("10.64.0.1") {
		t.Fatalf("unexpected DNS: %v", cfg.Interface.DNS)
	}
	if len(cfg.Interface.DNSSearch) != 1 || cfg.Interface.DNSSearch[0] != "home.arpa" {
		t.Fatalf("unexpected DNSSearch: %v", cfg.Interface.DNSSearch)
	}
	if cfg.Interface.MTU != 1420 {
		t.Fatalf("expected MTU 1420, got %d", cfg.Interface.MTU)
	}
	if len(cfg.Warnings) != 1 {
		t.Fatalf("expected 1 warning for PostUp, got %v", cfg.Warnings)
	}
	if len(cfg.Peers) != 1 {
		t.Fatalf("expected 1 peer, got %d", len(cfg.Peers))
	}
	p := cfg.Peers[0]
	if p.PublicKey != pub {
		t.Fatalf("public key mismatch")
	}
	if p.PresharedKey == nil || *p.PresharedKey != psk {
		t.Fatalf("preshared key mismatch")
	}
	if p.EndpointHost != "us-nyc-wg-001.relays.mullvad.net" || p.EndpointPort != 51820 {
		t.Fatalf("unexpected endpoint: %s:%d", p.EndpointHost, p.EndpointPort)
	}
	if p.PersistentKeepalive != 25 {
		t.Fatalf("expected keepalive 25, got %d", p.PersistentKeepalive)
	}
	if !cfg.HasDefaultRouteV4() || !cfg.HasDefaultRouteV6() {
		t.Fatalf("expected dual-stack default routes")
	}
	if !cfg.CoversAddr(netip.MustParseAddr("203.0.113.5")) {
		t.Fatalf("expected outer config to cover public IPv4")
	}
}

func TestParseWGConfig_IPv6EndpointAndRepeatedKeys(t *testing.T) {
	priv := mustGenKey(t)
	pub := mustGenKey(t).PublicKey()

	raw := `
[Interface]
PrivateKey = ` + priv.String() + `
Address = 10.200.0.2
Address = fd00::2/64
DNS = 192.168.1.2
DNS = 192.168.1.3

[Peer]
PublicKey = ` + pub.String() + `
AllowedIPs = 192.168.1.0/24
AllowedIPs = 10.10.0.5
Endpoint = [2001:db8::1]:51821
PersistentKeepalive = off
`

	cfg, err := ParseWGConfig(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("ParseWGConfig failed: %v", err)
	}
	if len(cfg.Interface.Addresses) != 2 || cfg.Interface.Addresses[0].Bits() != 32 {
		t.Fatalf("unexpected addresses: %v", cfg.Interface.Addresses)
	}
	if len(cfg.Interface.DNS) != 2 {
		t.Fatalf("expected 2 DNS servers, got %v", cfg.Interface.DNS)
	}
	if cfg.Peers[0].EndpointHost != "2001:db8::1" || cfg.Peers[0].EndpointPort != 51821 {
		t.Fatalf("unexpected IPv6 endpoint: %s:%d", cfg.Peers[0].EndpointHost, cfg.Peers[0].EndpointPort)
	}
	if cfg.HasDefaultRouteV4() {
		t.Fatalf("did not expect default route")
	}
	if !cfg.CoversAddr(netip.MustParseAddr("192.168.1.50")) || !cfg.CoversAddr(netip.MustParseAddr("10.10.0.5")) {
		t.Fatalf("expected allowed IPs to cover LAN hosts")
	}
}

func TestParseWGConfig_InvalidErrors(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"no_peer", "[Interface]\nPrivateKey = " + mustGenKey(t).String() + "\nAddress = 10.0.0.1/32\n"},
		{"bad_key", "[Interface]\nPrivateKey = not-a-key\nAddress = 10.0.0.1/32\n[Peer]\nPublicKey = " + mustGenKey(t).PublicKey().String()},
		{"bad_endpoint", "[Interface]\nPrivateKey = " + mustGenKey(t).String() + "\nAddress = 10.0.0.1/32\n[Peer]\nPublicKey = " + mustGenKey(t).PublicKey().String() + "\nEndpoint = missingport"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseWGConfig(strings.NewReader(tc.raw)); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
