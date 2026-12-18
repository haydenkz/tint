package netops

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/haydenkz/tint/internal/planner"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// LinuxNetlinkClient implements NetlinkClient using vishvananda/netlink.
type LinuxNetlinkClient struct{}

// NewLinuxNetlinkClient returns a netlink client talking to the active netns.
func NewLinuxNetlinkClient() *LinuxNetlinkClient {
	return &LinuxNetlinkClient{}
}

func (n *LinuxNetlinkClient) CreateWGLink(iface string, mtu int) error {
	link := &netlink.Wireguard{
		LinkAttrs: netlink.LinkAttrs{
			Name: iface,
			MTU:  mtu,
		},
	}
	if err := netlink.LinkAdd(link); err != nil {
		return fmt.Errorf("create wireguard link %q: %w", iface, err)
	}
	// Explicitly set MTU in case kernel defaulted it.
	if mtu > 0 {
		created, err := netlink.LinkByName(iface)
		if err != nil {
			return fmt.Errorf("lookup created link %q: %w", iface, err)
		}
		if err := netlink.LinkSetMTU(created, mtu); err != nil {
			return fmt.Errorf("set MTU %d on %q: %w", mtu, iface, err)
		}
	}
	return nil
}

func (n *LinuxNetlinkClient) DeleteLink(iface string) error {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(err, &notFound) {
			return nil
		}
		return fmt.Errorf("lookup link %q for delete: %w", iface, err)
	}
	if err := netlink.LinkDel(link); err != nil {
		return fmt.Errorf("delete link %q: %w", iface, err)
	}
	return nil
}

func (n *LinuxNetlinkClient) LinkExists(iface string) (bool, error) {
	_, err := netlink.LinkByName(iface)
	if err != nil {
		var notFound netlink.LinkNotFoundError
		if errors.As(err, &notFound) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (n *LinuxNetlinkClient) AddAddress(iface string, addr netip.Prefix) error {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return fmt.Errorf("lookup link %q: %w", iface, err)
	}
	ipNet := prefixToHostIPNet(addr)
	nlAddr := &netlink.Addr{IPNet: &ipNet}
	if err := netlink.AddrReplace(link, nlAddr); err != nil {
		return fmt.Errorf("add address %s to %q: %w", addr, iface, err)
	}
	return nil
}

func (n *LinuxNetlinkClient) SetLinkUp(iface string) error {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return fmt.Errorf("lookup link %q: %w", iface, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("set link %q up: %w", iface, err)
	}
	return nil
}

// TintRuleProtocol is the FRA_PROTOCOL ("proto") value stamped on every policy
// routing rule tint creates. It is how tint recognises its own rules: rules in the
// managed priority range without this tag belong to someone else and are never
// listed for cleanup. 116 ('t') is not assigned in linux/rtnetlink.h or
// /etc/iproute2/rt_protos.
const TintRuleProtocol uint8 = 116

// TintRouteProtocol is the rtm_protocol value stamped on routes tint adds, so they
// show up as "proto 116" in `ip route show table ...`.
const TintRouteProtocol = netlink.RouteProtocol(TintRuleProtocol)

// tintRuleDumpRetries bounds retries of a rule/route dump that the kernel reports as
// interrupted (the table changed while it was being dumped).
const tintRuleDumpRetries = 5

func (n *LinuxNetlinkClient) AddRoute(iface string, dst netip.Prefix, table int) error {
	link, err := netlink.LinkByName(iface)
	if err != nil {
		return fmt.Errorf("lookup link %q: %w", iface, err)
	}
	ipNet := prefixToIPNet(dst)
	route := &netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       &ipNet,
		Table:     table,
		Scope:     netlink.SCOPE_LINK,
		Protocol:  TintRouteProtocol,
	}
	if dst.Bits() == 0 {
		route.Scope = netlink.SCOPE_UNIVERSE
	}
	if err := netlink.RouteReplace(route); err != nil {
		return fmt.Errorf("add route %s dev %s table %d: %w", dst, iface, table, err)
	}
	return nil
}

// FlushTable deletes every IPv4 and IPv6 route in the given table, whoever added it.
// The reserved tables (default, main, local, unspec) are refused: flushing them would
// take down the host's own networking.
func (n *LinuxNetlinkClient) FlushTable(table int) error {
	if table <= 0 || (table >= unix.RT_TABLE_DEFAULT && table <= unix.RT_TABLE_LOCAL) {
		return fmt.Errorf("flush table %d: refusing to flush a reserved or invalid table", table)
	}
	var errs []error
	for _, fam := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		var (
			routes []netlink.Route
			err    error
		)
		for attempt := 0; attempt < tintRuleDumpRetries; attempt++ {
			routes, err = netlink.RouteListFiltered(fam, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE)
			if !errors.Is(err, netlink.ErrDumpInterrupted) {
				break
			}
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("list routes in table %d (family %d): %w", table, fam, err))
			continue
		}
		for i := range routes {
			if routes[i].Table != table {
				continue
			}
			if err := netlink.RouteDel(&routes[i]); err != nil && !isNetlinkNotFound(err) {
				errs = append(errs, fmt.Errorf("delete route %s table %d: %w", routes[i].Dst, table, err))
			}
		}
	}
	return errors.Join(errs...)
}

// AddRule installs spec as a tint-owned rule. It is idempotent: an identical rule
// that already exists is not an error.
//
// The request is built here rather than via netlink.RuleAdd because vishvananda/netlink
// v1.3.1 silently drops FRA_SUPPRESS_PREFIXLEN for table ids >= 256.
func (n *LinuxNetlinkClient) AddRule(spec planner.RuleSpec) error {
	if err := tintExecRule(unix.RTM_NEWRULE, unix.NLM_F_CREATE|unix.NLM_F_EXCL|unix.NLM_F_ACK, spec); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return nil
		}
		return fmt.Errorf("add ip rule (prio %d, fam %d): %w", spec.Priority, spec.Family, err)
	}
	return nil
}

// DelRule deletes the tint-owned rule matching spec. A rule that is already gone is
// not an error. Because the request carries the ownership tag, an identical-looking
// rule created by someone else is never matched.
func (n *LinuxNetlinkClient) DelRule(spec planner.RuleSpec) error {
	if err := tintExecRule(unix.RTM_DELRULE, unix.NLM_F_ACK, spec); err != nil {
		if isNetlinkNotFound(err) {
			return nil
		}
		return fmt.Errorf("del ip rule (prio %d, fam %d): %w", spec.Priority, spec.Family, err)
	}
	return nil
}

// ListRulesByPriorityRange returns the tint-owned rules (FRA_PROTOCOL ==
// TintRuleProtocol) whose priority lies in [minPrio, maxPrio], for IPv4 and IPv6.
func (n *LinuxNetlinkClient) ListRulesByPriorityRange(minPrio, maxPrio int) ([]planner.RuleSpec, error) {
	var out []planner.RuleSpec
	var errs []error
	for _, fam := range []int{4, 6} {
		rules, err := tintDumpRules(fam)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, r := range rules {
			if !r.owned || r.spec.Priority < minPrio || r.spec.Priority > maxPrio {
				continue
			}
			out = append(out, r.spec)
		}
	}
	return out, errors.Join(errs...)
}

// ListUntaggedRulesByPriorityRange returns the rules in [minPrio, maxPrio] that do NOT
// carry tint's ownership tag. tint versions that predate rule tagging installed their
// rules this way, so callers must decide which of these are really tint's before
// removing them. Rules using selectors tint never sets are not returned.
func (n *LinuxNetlinkClient) ListUntaggedRulesByPriorityRange(minPrio, maxPrio int) ([]planner.RuleSpec, error) {
	var out []planner.RuleSpec
	var errs []error
	for _, fam := range []int{4, 6} {
		rules, err := tintDumpRules(fam)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, r := range rules {
			if r.owned || r.foreignSelectors || r.spec.Priority < minPrio || r.spec.Priority > maxPrio {
				continue
			}
			out = append(out, r.spec)
		}
	}
	return out, errors.Join(errs...)
}

// RemoveUntaggedRules deletes kernel rules without tint's ownership tag that have the
// same family, priority, fwmark, destination and action as one of specs, and returns how
// many were removed. It exists for stacks brought up by tint versions that did not tag
// their rules. Those versions lost suppress_prefixlength for table ids >= 256, so for
// such tables a kernel rule without it also counts as a match.
func (n *LinuxNetlinkClient) RemoveUntaggedRules(specs []planner.RuleSpec) (int, error) {
	removed := 0
	var errs []error
	for _, fam := range []int{4, 6} {
		var want []planner.RuleSpec
		for _, s := range specs {
			if s.Family == fam {
				want = append(want, s)
			}
		}
		if len(want) == 0 {
			continue
		}
		rules, err := tintDumpRules(fam)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, r := range rules {
			if r.owned || r.foreignSelectors || !tintMatchesAnyShape(r.spec, want) {
				continue
			}
			// Delete exactly the rule that was dumped (its own suppress value and tag).
			if err := tintExecRuleAs(unix.RTM_DELRULE, unix.NLM_F_ACK, r.spec, r.protocol); err != nil {
				if isNetlinkNotFound(err) {
					continue
				}
				errs = append(errs, fmt.Errorf("del untagged ip rule (prio %d, fam %d): %w", r.spec.Priority, fam, err))
				continue
			}
			removed++
		}
	}
	return removed, errors.Join(errs...)
}

// tintMatchesAnyShape reports whether rule is the kernel form of one of specs (ignoring
// the display-only Stage/Description). For table ids >= 256 the rule may have lost its
// suppress_prefixlength, which is how pre-tagging versions actually installed it.
func tintMatchesAnyShape(rule planner.RuleSpec, specs []planner.RuleSpec) bool {
	for _, s := range specs {
		if rule.Family != s.Family || rule.Priority != s.Priority || rule.FwMark != s.FwMark ||
			rule.Blackhole != s.Blackhole || rule.Unreachable != s.Unreachable || rule.Dst != s.Dst {
			continue
		}
		if rule.Blackhole || rule.Unreachable {
			return true
		}
		if rule.Table != s.Table {
			continue
		}
		if rule.SuppressPrefixlen == s.SuppressPrefixlen || (s.Table >= 256 && rule.SuppressPrefixlen < 0) {
			return true
		}
	}
	return false
}

func isNetlinkNotFound(err error) bool {
	return errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ESRCH)
}

// tintRuleRequest is the wire form of one RTM_{NEW,DEL}RULE request: the fib_rule_hdr
// (which shares rtmsg's layout: Protocol/Scope are res1/res2, Type is the action)
// followed by its attributes.
type tintRuleRequest struct {
	hdr   *nl.RtMsg
	attrs []*nl.RtAttr
}

func tintFamily(fam int) (uint8, error) {
	switch fam {
	case 4:
		return unix.AF_INET, nil
	case 6:
		return unix.AF_INET6, nil
	default:
		return 0, fmt.Errorf("invalid rule family %d (want 4 or 6)", fam)
	}
}

// tintBuildRuleRequest maps a RuleSpec onto a fib rule request tagged with
// TintRuleProtocol. Every field of the spec is encoded explicitly, for any table id.
func tintBuildRuleRequest(spec planner.RuleSpec) (*tintRuleRequest, error) {
	return tintBuildRuleRequestAs(spec, TintRuleProtocol)
}

// tintBuildRuleRequestAs is tintBuildRuleRequest with an explicit originator tag;
// protocol 0 sends no FRA_PROTOCOL at all (the form untagged legacy rules have).
func tintBuildRuleRequestAs(spec planner.RuleSpec, protocol uint8) (*tintRuleRequest, error) {
	family, err := tintFamily(spec.Family)
	if err != nil {
		return nil, err
	}
	if spec.Priority < 0 || int64(spec.Priority) > int64(^uint32(0)) {
		return nil, fmt.Errorf("invalid rule priority %d", spec.Priority)
	}
	if spec.Blackhole && spec.Unreachable {
		return nil, fmt.Errorf("rule prio %d: blackhole and unreachable are mutually exclusive", spec.Priority)
	}

	hdr := &nl.RtMsg{}
	hdr.Family = family
	req := &tintRuleRequest{hdr: hdr}
	add := func(attrType int, data []byte) {
		req.attrs = append(req.attrs, nl.NewRtAttr(attrType, data))
	}

	switch {
	case spec.Blackhole:
		hdr.Type = nl.FR_ACT_BLACKHOLE
	case spec.Unreachable:
		hdr.Type = nl.FR_ACT_UNREACHABLE
	default:
		if spec.Table <= 0 || int64(spec.Table) > int64(^uint32(0)) {
			return nil, fmt.Errorf("rule prio %d: invalid table %d", spec.Priority, spec.Table)
		}
		hdr.Type = nl.FR_ACT_TO_TBL
		if spec.Table < 256 {
			hdr.Table = uint8(spec.Table)
		} else {
			hdr.Table = unix.RT_TABLE_UNSPEC
		}
		add(nl.FRA_TABLE, nl.Uint32Attr(uint32(spec.Table)))
		// Suppression only acts on the result of a table lookup, so it is meaningless
		// (and not sent) for blackhole/unreachable rules.
		if spec.SuppressPrefixlen >= 0 {
			maxBits := 32
			if spec.Family == 6 {
				maxBits = 128
			}
			if spec.SuppressPrefixlen > maxBits {
				return nil, fmt.Errorf("rule prio %d: invalid suppress_prefixlength %d", spec.Priority, spec.SuppressPrefixlen)
			}
			add(nl.FRA_SUPPRESS_PREFIXLEN, nl.Uint32Attr(uint32(spec.SuppressPrefixlen)))
		}
	}

	if spec.Dst.IsValid() {
		addr := spec.Dst.Addr()
		if (spec.Family == 4) != addr.Is4() {
			return nil, fmt.Errorf("rule prio %d: destination %s does not match family %d", spec.Priority, spec.Dst, spec.Family)
		}
		m := spec.Dst.Masked()
		hdr.Dst_len = uint8(m.Bits())
		add(nl.FRA_DST, m.Addr().AsSlice())
	}

	add(nl.FRA_PRIORITY, nl.Uint32Attr(uint32(spec.Priority)))
	if spec.FwMark != 0 {
		add(nl.FRA_FWMARK, nl.Uint32Attr(spec.FwMark))
		add(nl.FRA_FWMASK, nl.Uint32Attr(0xffffffff))
	}
	if protocol != 0 {
		add(nl.FRA_PROTOCOL, nl.Uint8Attr(protocol))
	}
	return req, nil
}

func tintExecRule(msgType, flags int, spec planner.RuleSpec) error {
	return tintExecRuleAs(msgType, flags, spec, TintRuleProtocol)
}

func tintExecRuleAs(msgType, flags int, spec planner.RuleSpec, protocol uint8) error {
	r, err := tintBuildRuleRequestAs(spec, protocol)
	if err != nil {
		return err
	}
	req := nl.NewNetlinkRequest(msgType, flags)
	req.AddData(r.hdr)
	for _, a := range r.attrs {
		req.AddData(a)
	}
	_, err = req.Execute(unix.NETLINK_ROUTE, 0)
	return err
}

// tintDumpedRule is one kernel rule decoded into RuleSpec form plus its owner tag.
type tintDumpedRule struct {
	spec     planner.RuleSpec
	protocol uint8
	owned    bool
	// foreignSelectors is set when the rule matches on something RuleSpec cannot
	// express (source prefix, interfaces, uid/port ranges, ...). tint never creates
	// such rules, so they are never treated as tint's.
	foreignSelectors bool
}

func tintDumpRules(fam int) ([]tintDumpedRule, error) {
	family, err := tintFamily(fam)
	if err != nil {
		return nil, err
	}
	var msgs [][]byte
	for attempt := 0; attempt < tintRuleDumpRetries; attempt++ {
		req := nl.NewNetlinkRequest(unix.RTM_GETRULE, unix.NLM_F_DUMP)
		hdr := &nl.RtMsg{}
		hdr.Family = family
		req.AddData(hdr)
		msgs, err = req.Execute(unix.NETLINK_ROUTE, unix.RTM_NEWRULE)
		if !errors.Is(err, nl.ErrDumpInterrupted) {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("dump ip rules (family %d): %w", fam, err)
	}
	out := make([]tintDumpedRule, 0, len(msgs))
	for _, m := range msgs {
		r, err := tintParseRule(fam, m)
		if err != nil {
			return nil, fmt.Errorf("parse ip rule (family %d): %w", fam, err)
		}
		out = append(out, r)
	}
	return out, nil
}

// tintParseRule decodes one RTM_NEWRULE dump message into RuleSpec form.
func tintParseRule(fam int, b []byte) (tintDumpedRule, error) {
	if len(b) < unix.SizeofRtMsg {
		return tintDumpedRule{}, fmt.Errorf("short rule message (%d bytes)", len(b))
	}
	hdr := nl.DeserializeRtMsg(b)
	attrs, err := nl.ParseRouteAttr(b[unix.SizeofRtMsg:])
	if err != nil {
		return tintDumpedRule{}, err
	}
	r := tintDumpedRule{spec: planner.RuleSpec{Family: fam, SuppressPrefixlen: -1}}
	table := int(hdr.Table)
	for _, a := range attrs {
		v := a.Value
		switch a.Attr.Type {
		case nl.FRA_TABLE:
			if len(v) >= 4 {
				table = int(native32(v))
			}
		case nl.FRA_PRIORITY:
			if len(v) >= 4 {
				r.spec.Priority = int(native32(v))
			}
		case nl.FRA_FWMARK:
			if len(v) >= 4 {
				r.spec.FwMark = native32(v)
			}
		case nl.FRA_SUPPRESS_PREFIXLEN:
			if len(v) >= 4 {
				if s := native32(v); s != 0xffffffff {
					r.spec.SuppressPrefixlen = int(s)
				}
			}
		case nl.FRA_DST:
			addr, ok := netip.AddrFromSlice(v)
			if !ok {
				return tintDumpedRule{}, fmt.Errorf("bad FRA_DST length %d", len(v))
			}
			pfx, err := addr.Prefix(int(hdr.Dst_len))
			if err != nil {
				return tintDumpedRule{}, fmt.Errorf("bad FRA_DST: %w", err)
			}
			r.spec.Dst = pfx
		case nl.FRA_PROTOCOL:
			if len(v) >= 1 {
				r.protocol = v[0]
			}
		case nl.FRA_SRC, nl.FRA_IIFNAME, nl.FRA_OIFNAME, nl.FRA_GOTO, nl.FRA_FLOW, nl.FRA_TUN_ID,
			nl.FRA_L3MDEV, nl.FRA_UID_RANGE, nl.FRA_IP_PROTO, nl.FRA_SPORT_RANGE, nl.FRA_DPORT_RANGE:
			r.foreignSelectors = true
		}
	}
	if hdr.Src_len != 0 || hdr.Tos != 0 {
		r.foreignSelectors = true
	}
	switch hdr.Type {
	case nl.FR_ACT_BLACKHOLE:
		r.spec.Blackhole = true
	case nl.FR_ACT_UNREACHABLE:
		r.spec.Unreachable = true
	default:
		r.spec.Table = table
	}
	r.owned = r.protocol == TintRuleProtocol
	return r, nil
}

func native32(b []byte) uint32 {
	return nl.NativeEndian().Uint32(b[:4])
}

func prefixToIPNet(pfx netip.Prefix) net.IPNet {
	m := pfx.Masked()
	addr := m.Addr()
	var ip net.IP
	var mask net.IPMask
	if addr.Is4() {
		a4 := addr.As4()
		ip = net.IP(a4[:])
		mask = net.CIDRMask(m.Bits(), 32)
	} else {
		a16 := addr.As16()
		ip = net.IP(a16[:])
		mask = net.CIDRMask(m.Bits(), 128)
	}
	return net.IPNet{IP: ip, Mask: mask}
}

func prefixToHostIPNet(pfx netip.Prefix) net.IPNet {
	addr := pfx.Addr().Unmap()
	var ip net.IP
	var mask net.IPMask
	if addr.Is4() {
		a4 := addr.As4()
		ip = net.IP(a4[:])
		mask = net.CIDRMask(pfx.Bits(), 32)
	} else {
		a16 := addr.As16()
		ip = net.IP(a16[:])
		mask = net.CIDRMask(pfx.Bits(), 128)
	}
	return net.IPNet{IP: ip, Mask: mask}
}
