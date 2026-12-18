package planner

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/haydenkz/tint/internal/config"
)

const (
	OuterMark  uint32 = 0x00746901
	InnerMark  uint32 = 0x00746902
	OuterTable int    = 51910
	InnerTable int    = 51920

	PrioOuterBypass    = 10100
	PrioInnerViaOuter  = 10200
	PrioInnerBlackhole = 10210
	PrioInnerSpecific  = 10300
	PrioLocalLAN       = 10400
	PrioInnerDefault   = 10450
	PrioOuterDefault   = 10500

	// PrioOuterDNSPin pins the outer tunnel's own DNS servers to the outer table so
	// that inner routes (including a double-hop default route) can never capture them.
	PrioOuterDNSPin = 10250
	// PrioFamilyGuard terminates an address family that the outer tunnel does not carry.
	PrioFamilyGuard = 10510

	// PrioRangeMin..PrioRangeMax bound every rule priority this package may emit.
	PrioRangeMin = 10100
	PrioRangeMax = 10599

	DefaultOuterMTU          = 1420
	NestedOverheadMTU        = 80
	MinMTU                   = 1280
	DefaultInnerKeepaliveSec = 25
)

// StackPlan is the fully validated, deterministic execution plan for a nested WG stack.
type StackPlan struct {
	StackName        string
	KillSwitch       bool
	AllowLocalLAN    bool
	HandshakeTimeout time.Duration
	DoubleHop        bool
	Outer            TunnelPlan
	Inner            TunnelPlan
	Rules            []RuleSpec
	Warnings         []string
}

// TunnelPlan holds resolved configuration for either the outer or inner tunnel.
type TunnelPlan struct {
	Role            string // "outer" or "inner"
	Interface       string
	ConfigPath      string
	WG              *config.WGConfig
	MTU             int
	FwMark          uint32
	Table           int
	Routes          []netip.Prefix
	DNS             []netip.Addr
	DNSDomains      []string
	DefaultDNSRoute bool
}

// RuleSpec describes a single Linux policy routing rule (ip rule).
type RuleSpec struct {
	Stage             string // "outer" or "inner"
	Family            int    // 4 or 6
	Priority          int
	FwMark            uint32
	Table             int
	SuppressPrefixlen int // -1 when unused
	Blackhole         bool
	Unreachable       bool         // "unreachable" action; mutually exclusive with Blackhole
	Dst               netip.Prefix // "to <prefix>" selector; the zero value matches any destination
	Description       string
}

// Build validates and compiles a StackProfile + parsed outer/inner WGConfigs into a StackPlan.
func Build(profile *config.StackProfile, outerRaw, innerRaw *config.WGConfig) (*StackPlan, error) {
	if profile == nil {
		return nil, fmt.Errorf("profile is nil")
	}
	if outerRaw == nil || innerRaw == nil {
		return nil, fmt.Errorf("both outer and inner WireGuard configs are required")
	}

	outerIface := profile.Outer.Interface
	if outerIface == "" {
		outerIface = config.DefaultOuterInterface
	}
	innerIface := profile.Inner.Interface
	if innerIface == "" {
		innerIface = config.DefaultInnerInterface
	}

	if err := validateInterfaceName(outerIface); err != nil {
		return nil, fmt.Errorf("outer interface: %w", err)
	}
	if err := validateInterfaceName(innerIface); err != nil {
		return nil, fmt.Errorf("inner interface: %w", err)
	}
	if outerIface == innerIface {
		return nil, fmt.Errorf("outer and inner interfaces must be distinct (both %q)", outerIface)
	}

	outerWG := outerRaw.Clone()
	innerWG := innerRaw.Clone()

	var warnings []string
	for _, w := range outerWG.Warnings {
		warnings = append(warnings, fmt.Sprintf("outer .conf: %s", w))
	}
	for _, w := range innerWG.Warnings {
		warnings = append(warnings, fmt.Sprintf("inner .conf: %s", w))
	}

	if err := applyTunnelOverrides(outerWG, profile.Outer, "outer", &warnings); err != nil {
		return nil, err
	}
	if err := applyTunnelOverrides(innerWG, profile.Inner, "inner", &warnings); err != nil {
		return nil, err
	}

	if outerWG.PrimaryEndpoint() == "" {
		return nil, fmt.Errorf("outer config has no peer Endpoint")
	}
	if innerWG.PrimaryEndpoint() == "" {
		return nil, fmt.Errorf("inner config has no peer Endpoint")
	}

	// Ensure inner tunnel maintains keepalive through outer NAT unless explicitly set.
	if profile.Inner.PersistentKeepalive == 0 {
		for i := range innerWG.Peers {
			if innerWG.Peers[i].PersistentKeepalive == 0 {
				innerWG.Peers[i].PersistentKeepalive = DefaultInnerKeepaliveSec
			}
		}
	}

	// Compute outer & auto-clamped inner MTU.
	outerMTU := DefaultOuterMTU
	if outerWG.Interface.MTU > 0 {
		outerMTU = outerWG.Interface.MTU
	}
	if profile.Outer.MTU > 0 {
		outerMTU = profile.Outer.MTU
	}
	if outerMTU < MinMTU {
		return nil, fmt.Errorf("outer MTU %d is below IPv6 minimum %d", outerMTU, MinMTU)
	}

	recommendedInnerMTU := outerMTU - NestedOverheadMTU
	// IPv6 requires a link MTU of at least 1280, so only an inner tunnel that carries
	// IPv6 is held at that floor; an IPv4-only inner tunnel gets the true fitting value.
	if recommendedInnerMTU < MinMTU && innerCarriesIPv6(innerWG) {
		recommendedInnerMTU = MinMTU
		warnings = append(warnings, fmt.Sprintf("inner MTU held at the IPv6 minimum %d although only %d fits inside outer MTU %d (- %d bytes WG overhead); inner packets will be fragmented", MinMTU, outerMTU-NestedOverheadMTU, outerMTU, NestedOverheadMTU))
	}

	var innerMTU int
	switch {
	case profile.Inner.MTU > 0:
		innerMTU = profile.Inner.MTU
		if innerMTU > outerMTU-60 {
			warnings = append(warnings, fmt.Sprintf("explicit inner MTU %d exceeds safe nested maximum %d (outer MTU %d); large packets may fragment or stall", innerMTU, outerMTU-60, outerMTU))
		}
	case innerWG.Interface.MTU > 0:
		if innerWG.Interface.MTU > recommendedInnerMTU {
			innerMTU = recommendedInnerMTU
			warnings = append(warnings, fmt.Sprintf("auto-clamping inner MTU from %d to %d (outer MTU %d - %d bytes WG overhead)", innerWG.Interface.MTU, innerMTU, outerMTU, NestedOverheadMTU))
		} else {
			innerMTU = innerWG.Interface.MTU
		}
	default:
		innerMTU = recommendedInnerMTU
	}

	outerRoutes := dedupPrefixes(outerWG.AllAllowedIPs())
	innerRoutes := dedupPrefixes(innerWG.AllAllowedIPs())
	if len(outerRoutes) == 0 {
		return nil, fmt.Errorf("outer config has no AllowedIPs")
	}
	if len(innerRoutes) == 0 {
		return nil, fmt.Errorf("inner config has no AllowedIPs")
	}

	// Check literal IP inner endpoints against outer AllowedIPs right now.
	for _, p := range innerWG.Peers {
		if p.EndpointHost == "" {
			continue
		}
		if ip, err := netip.ParseAddr(p.EndpointHost); err == nil {
			if !outerWG.CoversAddr(ip) {
				return nil, fmt.Errorf("outer AllowedIPs does not cover inner endpoint %s; inner tunnel cannot route through outer", ip)
			}
		}
	}

	doubleHop := innerWG.HasDefaultRouteV4() || innerWG.HasDefaultRouteV6()
	if doubleHop {
		warnings = append(warnings, "inner tunnel contains a default route (0.0.0.0/0 or ::/0) — running in full double-hop mode; set inner allowed_ips for split-tunnel LAN access")
	}

	// Build DNS specs.
	outerDNS := outerWG.Interface.DNS
	outerDomains := []string{"~."}
	outerDefaultDNS := len(outerDNS) > 0

	innerDNS := innerWG.Interface.DNS
	innerDomains := normalizeRoutingDomains(profile.Inner.DNSDomains)
	if len(innerDomains) == 0 && len(innerWG.Interface.DNSSearch) > 0 {
		innerDomains = normalizeRoutingDomains(innerWG.Interface.DNSSearch)
	}
	innerDefaultDNS := false
	if len(innerDNS) > 0 && len(innerDomains) == 0 {
		if doubleHop {
			innerDomains = []string{"~."}
			innerDefaultDNS = true
			outerDefaultDNS = false
			outerDomains = nil
		} else {
			warnings = append(warnings, "inner config specifies DNS servers without dns_domains; skipping inner DNS to prevent hijacking general internet DNS (set dns_domains e.g. home.arpa for split DNS)")
			innerDNS = nil
		}
	}

	if len(outerDNS) == 0 {
		if !innerDefaultDNS {
			warnings = append(warnings, "outer config has no DNS servers: tint does not change the system resolver, so DNS is not tunnelled by tint and general queries keep going to the system's existing resolver (often the local router)")
		}
		for _, p := range innerWG.Peers {
			if p.EndpointHost == "" {
				continue
			}
			if _, err := netip.ParseAddr(p.EndpointHost); err != nil {
				warnings = append(warnings, fmt.Sprintf("inner endpoint hostname %q will be resolved via the system resolver (outer config has no DNS), so the lookup leaves outside the tunnel; set outer DNS or use a literal IP endpoint", p.EndpointHost))
			}
		}
	}

	// Outer DNS servers the outer tunnel actually carries get pinned to the outer table
	// (see buildRules), so inner routes can no longer capture them.
	var outerDNSPins []netip.Addr
	for _, d := range outerDNS {
		d = d.Unmap()
		if !outerWG.CoversAddr(d) {
			warnings = append(warnings, fmt.Sprintf("outer DNS server %s is not covered by outer AllowedIPs; queries to it are sent outside the outer tunnel", d))
			continue
		}
		outerDNSPins = append(outerDNSPins, d)
		if doubleHop {
			if outerDefaultDNS {
				warnings = append(warnings, fmt.Sprintf("DNS queries to outer resolver %s travel through the outer tunnel only (pinned past the inner hop); set inner DNS to resolve through the double hop", d))
			}
		} else if innerWG.CoversAddr(d) {
			warnings = append(warnings, fmt.Sprintf("inner AllowedIPs overlaps outer DNS server %s; it is pinned to the outer tunnel, so the host with that address on the inner network is unreachable", d))
		}
	}
	for _, a := range outerWG.Interface.Addresses {
		if innerWG.CoversAddr(a.Addr()) && !doubleHop {
			warnings = append(warnings, fmt.Sprintf("inner AllowedIPs overlaps outer tunnel IP %s", a.Addr()))
		}
	}
	for _, d := range innerDNS {
		if !innerWG.CoversAddr(d) {
			warnings = append(warnings, fmt.Sprintf("inner DNS server %s is not covered by inner AllowedIPs; queries to it are sent outside the inner tunnel", d))
		}
		for _, o := range outerDNSPins {
			if o == d.Unmap() {
				warnings = append(warnings, fmt.Sprintf("inner DNS server %s is also the outer DNS server; it is pinned to the outer tunnel and inner queries to it will not reach the inner network", d))
			}
		}
	}

	outerV4 := outerWG.HasDefaultRouteV4()
	outerV6 := outerWG.HasDefaultRouteV6()
	guardFamily := 0
	switch {
	case outerV4 && !outerV6:
		guardFamily = 6
	case outerV6 && !outerV4:
		guardFamily = 4
	}
	if guardFamily != 0 {
		warnings = append(warnings, fmt.Sprintf("outer tunnel carries no IPv%d default route: IPv%d traffic not routed into a tunnel is blocked (unreachable) while the stack is up, so it cannot leak unencrypted", guardFamily, guardFamily))
	}

	stackName := profile.Stack.Name
	if stackName == "" {
		stackName = "ad-hoc"
	}

	plan := &StackPlan{
		StackName:        stackName,
		KillSwitch:       profile.Stack.KillSwitch,
		AllowLocalLAN:    profile.Stack.AllowLocalLAN,
		HandshakeTimeout: profile.HandshakeDuration(),
		DoubleHop:        doubleHop,
		Outer: TunnelPlan{
			Role:            "outer",
			Interface:       outerIface,
			ConfigPath:      profile.Outer.Config,
			WG:              outerWG,
			MTU:             outerMTU,
			FwMark:          OuterMark,
			Table:           OuterTable,
			Routes:          outerRoutes,
			DNS:             outerDNS,
			DNSDomains:      outerDomains,
			DefaultDNSRoute: outerDefaultDNS,
		},
		Inner: TunnelPlan{
			Role:            "inner",
			Interface:       innerIface,
			ConfigPath:      profile.Inner.Config,
			WG:              innerWG,
			MTU:             innerMTU,
			FwMark:          InnerMark,
			Table:           InnerTable,
			Routes:          innerRoutes,
			DNS:             innerDNS,
			DNSDomains:      innerDomains,
			DefaultDNSRoute: innerDefaultDNS,
		},
		Warnings: warnings,
	}

	plan.Rules = buildRules(plan, outerDNSPins, guardFamily)
	return plan, nil
}

func innerCarriesIPv6(wg *config.WGConfig) bool {
	if wg.HasIPv6Address() {
		return true
	}
	for _, p := range wg.AllAllowedIPs() {
		if p.Addr().Is6() && !p.Addr().Is4In6() {
			return true
		}
	}
	return false
}

func addrFamily(a netip.Addr) int {
	if a.Is4() {
		return 4
	}
	return 6
}

func applyTunnelOverrides(wg *config.WGConfig, ts config.TunnelSettings, role string, warnings *[]string) error {
	if len(ts.AllowedIPs) > 0 {
		pfxs, err := config.ParsePrefixList(ts.AllowedIPs)
		if err != nil {
			return fmt.Errorf("%s allowed_ips override: %w", role, err)
		}
		if len(wg.Peers) > 1 {
			*warnings = append(*warnings, fmt.Sprintf("%s allowed_ips override applied to first peer only (%d peers present)", role, len(wg.Peers)))
		}
		wg.Peers[0].AllowedIPs = pfxs
	}
	if len(ts.DNS) > 0 {
		addrs, err := config.ParseAddrList(ts.DNS)
		if err != nil {
			return fmt.Errorf("%s dns override: %w", role, err)
		}
		wg.Interface.DNS = addrs
	}
	if ts.PersistentKeepalive > 0 {
		for i := range wg.Peers {
			wg.Peers[i].PersistentKeepalive = ts.PersistentKeepalive
		}
	}
	return nil
}

func buildRules(p *StackPlan, outerDNSPins []netip.Addr, guardFamily int) []RuleSpec {
	var rules []RuleSpec
	for _, fam := range []int{4, 6} {
		// Stage 1: Outer rules (installed before inner endpoint DNS resolution).
		rules = append(rules,
			RuleSpec{
				Stage:             "outer",
				Family:            fam,
				Priority:          PrioOuterBypass,
				FwMark:            OuterMark,
				Table:             254, // main
				SuppressPrefixlen: -1,
				Description:       "Outer WG encrypted UDP packets -> main table (physical NIC)",
			},
			RuleSpec{
				Stage:             "outer",
				Family:            fam,
				Priority:          PrioInnerViaOuter,
				FwMark:            InnerMark,
				Table:             OuterTable,
				SuppressPrefixlen: -1,
				Description:       "Inner WG encrypted UDP packets -> outer tunnel table",
			},
			RuleSpec{
				Stage:             "outer",
				Family:            fam,
				Priority:          PrioInnerBlackhole,
				FwMark:            InnerMark,
				SuppressPrefixlen: -1,
				Blackhole:         true,
				Description:       "Anti-leak hard stop: drop inner WG packets if outer table has no route",
			},
		)
		for _, d := range outerDNSPins {
			if addrFamily(d) != fam {
				continue
			}
			rules = append(rules, RuleSpec{
				Stage:             "outer",
				Family:            fam,
				Priority:          PrioOuterDNSPin,
				Table:             OuterTable,
				SuppressPrefixlen: -1,
				Dst:               netip.PrefixFrom(d, d.BitLen()),
				Description:       "Outer DNS server -> outer tunnel (never captured by inner routes)",
			})
		}
		if p.AllowLocalLAN {
			rules = append(rules, RuleSpec{
				Stage:             "outer",
				Family:            fam,
				Priority:          PrioLocalLAN,
				Table:             254, // main
				SuppressPrefixlen: 0,
				Description:       "Allow local physical LAN routes from main table",
			})
		}
		rules = append(rules, RuleSpec{
			Stage:             "outer",
			Family:            fam,
			Priority:          PrioOuterDefault,
			Table:             OuterTable,
			SuppressPrefixlen: -1,
			Description:       "Default internet traffic -> outer tunnel",
		})
		if fam == guardFamily {
			rules = append(rules, RuleSpec{
				Stage:             "outer",
				Family:            fam,
				Priority:          PrioFamilyGuard,
				SuppressPrefixlen: -1,
				Unreachable:       true,
				Description:       "Family guard: outer tunnel does not carry this family; block instead of leaking via main",
			})
		}

		// Stage 2: Inner rules (installed once inner interface & routes exist).
		rules = append(rules,
			RuleSpec{
				Stage:             "inner",
				Family:            fam,
				Priority:          PrioInnerSpecific,
				Table:             InnerTable,
				SuppressPrefixlen: 0,
				Description:       "Specific inner AllowedIPs (LAN subnets) -> inner tunnel",
			},
			RuleSpec{
				Stage:             "inner",
				Family:            fam,
				Priority:          PrioInnerDefault,
				Table:             InnerTable,
				SuppressPrefixlen: -1,
				Description:       "Inner default route (when double-hop) -> inner tunnel",
			},
		)
	}
	return rules
}

// ValidateInterfaceName reports whether name is acceptable for a managed interface.
func ValidateInterfaceName(name string) error {
	return validateInterfaceName(name)
}

func validateInterfaceName(name string) error {
	if name == "" {
		return fmt.Errorf("interface name cannot be empty")
	}
	if len(name) > 15 {
		return fmt.Errorf("interface name %q exceeds Linux 15-char limit", name)
	}
	if name == "." || name == ".." {
		return fmt.Errorf("interface name %q is reserved", name)
	}
	// The name is interpolated into nft scripts and resolvectl arguments, so only a
	// conservative character set is accepted.
	for i := 0; i < len(name); i++ {
		c := name[i]
		alnum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if i == 0 && !alnum {
			return fmt.Errorf("interface name %q must start with a letter or digit", name)
		}
		if !alnum && c != '_' && c != '.' && c != '-' {
			return fmt.Errorf("interface name %q contains invalid character %q (allowed: letters, digits, '_', '.', '-')", name, rune(c))
		}
	}
	return nil
}

func normalizeRoutingDomains(domains []string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, raw := range domains {
		for _, tok := range strings.Split(raw, ",") {
			d := strings.TrimSpace(tok)
			if d == "" {
				continue
			}
			if !strings.HasPrefix(d, "~") {
				d = "~" + d
			}
			if !seen[d] {
				seen[d] = true
				out = append(out, d)
			}
		}
	}
	return out
}

func dedupPrefixes(in []netip.Prefix) []netip.Prefix {
	seen := make(map[netip.Prefix]bool, len(in))
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		m := p.Masked()
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

// FormatSummary renders a human-readable summary of the stack plan for --dry-run and TUI preview.
func FormatSummary(p *StackPlan) string {
	var b strings.Builder
	mode := "Split-Tunnel Inner (Internet -> Outer, LAN -> Inner)"
	if p.DoubleHop {
		mode = "Full Double-Hop (All Traffic -> Inner -> Outer)"
	}

	fmt.Fprintf(&b, "Stack: %s\n", p.StackName)
	fmt.Fprintf(&b, "Mode : %s\n", mode)
	fmt.Fprintf(&b, "Guards: Inner Anti-Leak=ON | Kill-Switch=%v | Allow Local LAN=%v\n\n",
		boolLabel(p.KillSwitch), boolLabel(p.AllowLocalLAN))

	writeTunnel := func(label string, t TunnelPlan) {
		fmt.Fprintf(&b, "%s (%s)\n", label, t.Interface)
		fmt.Fprintf(&b, "  Endpoint : %s\n", t.WG.PrimaryEndpoint())
		fmt.Fprintf(&b, "  Addresses: %s\n", joinPrefixes(t.WG.Interface.Addresses))
		fmt.Fprintf(&b, "  MTU      : %d\n", t.MTU)
		fmt.Fprintf(&b, "  FwMark   : 0x%08x  Table: %d\n", t.FwMark, t.Table)
		fmt.Fprintf(&b, "  Routes   : %s\n", joinPrefixes(t.Routes))
		if len(t.DNS) > 0 {
			fmt.Fprintf(&b, "  DNS      : %s (domains: %s, default-route: %v)\n",
				joinAddrs(t.DNS), strings.Join(t.DNSDomains, " "), t.DefaultDNSRoute)
		} else {
			fmt.Fprintf(&b, "  DNS      : (none)\n")
		}
		b.WriteByte('\n')
	}

	writeTunnel("OUTER TUNNEL", p.Outer)
	writeTunnel("INNER TUNNEL", p.Inner)

	b.WriteString("POLICY ROUTING RULES (IPv4 & IPv6, priority order)\n")
	for _, line := range summarizeRules(p.Rules) {
		b.WriteString(line)
	}

	if len(p.Warnings) > 0 {
		b.WriteString("\nWARNINGS\n")
		for _, w := range p.Warnings {
			fmt.Fprintf(&b, "  ! %s\n", w)
		}
	}

	return b.String()
}

// RuleLine is one row of the policy-rule table: a rule, or a v4 and v6 pair
// that differ only in family, described in `ip rule` terms.
type RuleLine struct {
	Priority    int
	Families    string // "v4", "v6" or "v4+v6"
	Selector    string // "fwmark 0x…", "to <prefix>" or "from all"
	Action      string // "lookup <table> …", "blackhole" or "unreachable"
	Description string
}

// summarizeRules renders one line per rule for FormatSummary.
func summarizeRules(rules []RuleSpec) []string {
	lines := SummarizeRules(rules)
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		out = append(out, fmt.Sprintf("  %5d %-7s %-18s %-34s # %s\n", l.Priority, "["+l.Families+"]", l.Selector, l.Action, l.Description))
	}
	return out
}

// SummarizeRules lists the rules in priority order, merging a v4 and v6 rule
// that differ only in family into a single v4+v6 line so single-family rules
// stay visible.
func SummarizeRules(rules []RuleSpec) []RuleLine {
	type entry struct {
		r    RuleSpec
		fams map[int]bool
	}
	var entries []*entry
	index := make(map[RuleSpec]*entry)
	for _, r := range rules {
		key := r
		key.Family = 0
		if e, ok := index[key]; ok {
			e.fams[r.Family] = true
			continue
		}
		e := &entry{r: r, fams: map[int]bool{r.Family: true}}
		index[key] = e
		entries = append(entries, e)
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].r.Priority < entries[j].r.Priority })

	out := make([]RuleLine, 0, len(entries))
	for _, e := range entries {
		r := e.r
		fam := "v4"
		switch {
		case e.fams[4] && e.fams[6]:
			fam = "v4+v6"
		case e.fams[6]:
			fam = "v6"
		}
		action := fmt.Sprintf("lookup %d", r.Table)
		if r.Table == 254 {
			action = "lookup main"
		}
		if r.SuppressPrefixlen == 0 {
			action += " suppress_prefixlength 0"
		}
		if r.Blackhole {
			action = "blackhole"
		}
		if r.Unreachable {
			action = "unreachable"
		}
		var sel []string
		if r.FwMark != 0 {
			sel = append(sel, fmt.Sprintf("fwmark 0x%08x", r.FwMark))
		}
		if r.Dst.IsValid() {
			sel = append(sel, "to "+r.Dst.String())
		}
		selector := "from all"
		if len(sel) > 0 {
			selector = strings.Join(sel, " ")
		}
		out = append(out, RuleLine{Priority: r.Priority, Families: fam, Selector: selector, Action: action, Description: r.Description})
	}
	return out
}

func boolLabel(v bool) string {
	if v {
		return "ON"
	}
	return "OFF"
}

func joinPrefixes(pfxs []netip.Prefix) string {
	s := make([]string, len(pfxs))
	for i, p := range pfxs {
		s[i] = p.String()
	}
	return strings.Join(s, ", ")
}

func joinAddrs(addrs []netip.Addr) string {
	s := make([]string, len(addrs))
	for i, a := range addrs {
		s[i] = a.String()
	}
	return strings.Join(s, ", ")
}
