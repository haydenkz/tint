package netops

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"

	"github.com/haydenkz/tint/internal/planner"
)

const NFTTableName = "tintvpn"

// NFTFirewallClient implements FirewallClient via atomic `nft -f -` transactions.
type NFTFirewallClient struct {
	nftPath string
}

// NewNFTFirewallClient creates an nftables client using the system `nft` binary.
func NewNFTFirewallClient() *NFTFirewallClient {
	p, err := exec.LookPath("nft")
	if err != nil {
		p = ""
	}
	return &NFTFirewallClient{nftPath: p}
}

func (f *NFTFirewallClient) Available() bool {
	return f.nftPath != ""
}

// validateFirewallInterfaceName checks that name is a valid interface name that
// can be embedded verbatim in an nft quoted string. nft has no escape sequences
// inside quotes, so a '"' cannot be represented at all, and a '*' (or the '\'
// used to escape it) would turn an exact oifname match into a wildcard match.
func validateFirewallInterfaceName(name string) error {
	if err := planner.ValidateInterfaceName(name); err != nil {
		return err
	}
	if strings.ContainsAny(name, "\"\\*") {
		return fmt.Errorf("interface name %q contains a character that cannot be used in an nftables rule", name)
	}
	return nil
}

func validateFirewallConfig(cfg FirewallConfig) error {
	if err := validateFirewallInterfaceName(cfg.OuterInterface); err != nil {
		return fmt.Errorf("outer interface: %w", err)
	}
	if err := validateFirewallInterfaceName(cfg.InnerInterface); err != nil {
		return fmt.Errorf("inner interface: %w", err)
	}
	return nil
}

// nftIfname renders an interface name as an nft quoted string. Callers must have
// validated it with validateFirewallInterfaceName.
func nftIfname(name string) string {
	return `"` + name + `"`
}

// Render generates the complete atomic nftables script for table inet tintvpn.
// If an interface name cannot be represented safely, the result contains only
// comments (no table definition), so it can never be mistaken for a usable policy.
func (f *NFTFirewallClient) Render(cfg FirewallConfig) string {
	if err := validateFirewallConfig(cfg); err != nil {
		// %q keeps the (untrusted) name on a single comment line.
		return fmt.Sprintf("# tint: refusing to render table inet %s: %q\n", NFTTableName, err.Error())
	}
	outer := nftIfname(cfg.OuterInterface)
	tunnels := fmt.Sprintf("{ %s, %s }", outer, nftIfname(cfg.InnerInterface))

	var b strings.Builder
	// Idempotent atomic replace: create if missing, delete, then define cleanly.
	fmt.Fprintf(&b, "add table inet %s\n", NFTTableName)
	fmt.Fprintf(&b, "delete table inet %s\n", NFTTableName)
	fmt.Fprintf(&b, "table inet %s {\n", NFTTableName)

	// 1. Restore fwmark from conntrack in prerouting (priority mangle = -150,
	//    after conntrack (-200) and before routing + strict rp_filter=1 checks).
	b.WriteString("    chain prerouting {\n")
	b.WriteString("        type filter hook prerouting priority mangle; policy accept;\n")
	fmt.Fprintf(&b, "        ct mark { 0x%08x, 0x%08x } meta mark set ct mark\n", cfg.OuterMark, cfg.InnerMark)
	b.WriteString("    }\n\n")

	// 2. Save outer/inner WireGuard socket fwmarks onto conntrack entries.
	b.WriteString("    chain output_mangle {\n")
	b.WriteString("        type filter hook output priority mangle; policy accept;\n")
	fmt.Fprintf(&b, "        meta mark { 0x%08x, 0x%08x } ct mark set meta mark\n", cfg.OuterMark, cfg.InnerMark)
	b.WriteString("    }\n\n")

	// 3. Output filtering: mandatory inner anti-leak guard + optional full kill-switch.
	b.WriteString("    chain output_filter {\n")
	b.WriteString("        type filter hook output priority filter; policy accept;\n")
	b.WriteString("        # Mandatory anti-leak: inner WG packets may ONLY exit via the outer tunnel.\n")
	fmt.Fprintf(&b, "        meta mark 0x%08x oifname != %s counter drop\n", cfg.InnerMark, outer)

	if cfg.KillSwitch {
		b.WriteString("\n        # Kill-switch: block all non-tunnel traffic leaving physical interfaces.\n")
		b.WriteString("        oifname \"lo\" accept\n")
		fmt.Fprintf(&b, "        oifname %s accept\n", tunnels)

		for _, ep := range cfg.OuterEndpoints {
			if ep.IP == nil {
				continue
			}
			if ip4 := ep.IP.To4(); ip4 != nil {
				fmt.Fprintf(&b, "        meta mark 0x%08x ip daddr %s udp dport %d accept\n", cfg.OuterMark, ip4.String(), ep.Port)
			} else {
				fmt.Fprintf(&b, "        meta mark 0x%08x ip6 daddr %s udp dport %d accept\n", cfg.OuterMark, ep.IP.String(), ep.Port)
			}
		}

		// Link attachment must survive the kill-switch even with the LAN blocked,
		// otherwise the outer endpoint (or its gateway) can never be resolved.
		// ND is only valid with hop limit 255 and MLD with hop limit 1, so neither
		// rule can carry traffic beyond the local link. MLD reports are needed so
		// MLD-snooping switches keep delivering solicited-node multicast (i.e.
		// neighbour solicitations for our own addresses) to this host.
		b.WriteString("        # Link attachment: IPv6 ND, MLD reports, DHCPv4/DHCPv6 client.\n")
		b.WriteString("        ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept\n")
		b.WriteString("        ip6 hoplimit 1 icmpv6 type { mld-listener-report, mld-listener-done, mld2-listener-report } accept\n")
		b.WriteString("        meta nfproto ipv4 udp sport 68 udp dport 67 accept\n")
		b.WriteString("        meta nfproto ipv6 udp sport 546 udp dport 547 accept\n")

		if cfg.AllowLocalLAN {
			b.WriteString("        # Allow local LAN, link-local and multicast.\n")
			writeLocalLANAccepts(&b)
		}
		b.WriteString("        counter drop\n")
	}
	b.WriteString("    }\n")

	// 4. Forwarded traffic (containers, VMs, routing) never traverses the output
	//    hook, so the kill-switch needs its own forward chain.
	if cfg.KillSwitch {
		b.WriteString("\n    chain forward_filter {\n")
		b.WriteString("        type filter hook forward priority filter; policy accept;\n")
		fmt.Fprintf(&b, "        meta mark 0x%08x oifname != %s counter drop\n", cfg.InnerMark, outer)
		fmt.Fprintf(&b, "        oifname %s accept\n", tunnels)
		fmt.Fprintf(&b, "        iifname %s ct state established,related accept\n", tunnels)
		if cfg.AllowLocalLAN {
			writeLocalLANAccepts(&b)
		}
		b.WriteString("        counter drop\n")
		b.WriteString("    }\n")
	}

	b.WriteString("}\n")
	return b.String()
}

func writeLocalLANAccepts(b *strings.Builder) {
	b.WriteString("        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } accept\n")
	b.WriteString("        ip6 daddr { fe80::/10, fc00::/7, ff00::/8 } accept\n")
}

func (f *NFTFirewallClient) Apply(cfg FirewallConfig) error {
	if err := validateFirewallConfig(cfg); err != nil {
		return fmt.Errorf("refusing to apply nftables table: %w", err)
	}
	if !f.Available() {
		return fmt.Errorf("nft binary not found in PATH")
	}
	return f.runNFT(f.Render(cfg))
}

func (f *NFTFirewallClient) Remove() error {
	if !f.Available() {
		return nil
	}
	script := fmt.Sprintf("add table inet %s\ndelete table inet %s\n", NFTTableName, NFTTableName)
	return f.runNFT(script)
}

func (f *NFTFirewallClient) runNFT(script string) error {
	cmd := exec.Command(f.nftPath, "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft apply failed: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}
