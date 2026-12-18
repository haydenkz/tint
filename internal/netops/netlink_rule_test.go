package netops

import (
	"fmt"
	"net"
	"net/netip"
	"testing"

	"github.com/haydenkz/tint/internal/planner"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// tintRuleShapes returns every rule shape TintVPN installs, for one family.
func tintRuleShapes(fam int) []planner.RuleSpec {
	lan := netip.MustParsePrefix("192.168.77.0/24")
	if fam == 6 {
		lan = netip.MustParsePrefix("fd00:77::/64")
	}
	return []planner.RuleSpec{
		{Family: fam, Priority: 10100, FwMark: 0xca6c, Table: 254, SuppressPrefixlen: -1},
		{Family: fam, Priority: 10200, FwMark: 0xca6d, Table: 51921, SuppressPrefixlen: -1},
		{Family: fam, Priority: 10210, FwMark: 0xca6d, SuppressPrefixlen: -1, Blackhole: true},
		{Family: fam, Priority: 10250, Dst: lan, Table: 51921, SuppressPrefixlen: -1},
		{Family: fam, Priority: 10300, Table: 51920, SuppressPrefixlen: 0},
		{Family: fam, Priority: 10400, Table: 254, SuppressPrefixlen: 0},
		{Family: fam, Priority: 10450, Table: 51920, SuppressPrefixlen: -1},
		{Family: fam, Priority: 10510, SuppressPrefixlen: -1, Unreachable: true},
	}
}

// tintSerializeRule renders a built request the way the kernel echoes it in a dump.
func tintSerializeRule(r *tintRuleRequest) []byte {
	b := append([]byte(nil), r.hdr.Serialize()...)
	for _, a := range r.attrs {
		b = append(b, a.Serialize()...)
	}
	return b
}

func tintAttrMap(t *testing.T, r *tintRuleRequest) map[uint16][]byte {
	t.Helper()
	out := map[uint16][]byte{}
	for _, a := range r.attrs {
		if _, dup := out[a.Type]; dup {
			t.Fatalf("duplicate attribute %d", a.Type)
		}
		out[a.Type] = a.Data
	}
	return out
}

func TestNetlinkBuildRuleRequestShapes(t *testing.T) {
	for _, fam := range []int{4, 6} {
		for _, spec := range tintRuleShapes(fam) {
			r, err := tintBuildRuleRequest(spec)
			if err != nil {
				t.Fatalf("fam %d prio %d: %v", fam, spec.Priority, err)
			}
			wantFam := uint8(unix.AF_INET)
			if fam == 6 {
				wantFam = unix.AF_INET6
			}
			if r.hdr.Family != wantFam {
				t.Errorf("prio %d: family %d, want %d", spec.Priority, r.hdr.Family, wantFam)
			}
			if r.hdr.Protocol != 0 || r.hdr.Scope != 0 {
				t.Errorf("prio %d: fib_rule_hdr reserved bytes must be zero", spec.Priority)
			}
			attrs := tintAttrMap(t, r)
			if p := attrs[nl.FRA_PROTOCOL]; len(p) != 1 || p[0] != TintRuleProtocol {
				t.Errorf("prio %d: missing ownership tag, got %v", spec.Priority, p)
			}
			if p := attrs[nl.FRA_PRIORITY]; len(p) != 4 || native32(p) != uint32(spec.Priority) {
				t.Errorf("prio %d: bad FRA_PRIORITY %v", spec.Priority, p)
			}
			sp, hasSuppress := attrs[nl.FRA_SUPPRESS_PREFIXLEN]
			if spec.SuppressPrefixlen >= 0 {
				if !hasSuppress || native32(sp) != uint32(spec.SuppressPrefixlen) {
					t.Errorf("prio %d table %d: suppress_prefixlength not encoded", spec.Priority, spec.Table)
				}
			} else if hasSuppress {
				t.Errorf("prio %d: unexpected suppress attribute", spec.Priority)
			}
			switch {
			case spec.Blackhole:
				if r.hdr.Type != nl.FR_ACT_BLACKHOLE {
					t.Errorf("prio %d: action %d, want blackhole", spec.Priority, r.hdr.Type)
				}
			case spec.Unreachable:
				if r.hdr.Type != nl.FR_ACT_UNREACHABLE {
					t.Errorf("prio %d: action %d, want unreachable", spec.Priority, r.hdr.Type)
				}
			default:
				if r.hdr.Type != nl.FR_ACT_TO_TBL {
					t.Errorf("prio %d: action %d, want to_tbl", spec.Priority, r.hdr.Type)
				}
				if tb := attrs[nl.FRA_TABLE]; len(tb) != 4 || native32(tb) != uint32(spec.Table) {
					t.Errorf("prio %d: bad FRA_TABLE %v", spec.Priority, tb)
				}
				wantHdrTable := uint8(spec.Table)
				if spec.Table >= 256 {
					wantHdrTable = unix.RT_TABLE_UNSPEC
				}
				if r.hdr.Table != wantHdrTable {
					t.Errorf("prio %d: header table %d, want %d", spec.Priority, r.hdr.Table, wantHdrTable)
				}
			}
			if spec.FwMark != 0 {
				if m := attrs[nl.FRA_FWMARK]; len(m) != 4 || native32(m) != spec.FwMark {
					t.Errorf("prio %d: bad FRA_FWMARK %v", spec.Priority, m)
				}
			} else if _, ok := attrs[nl.FRA_FWMARK]; ok {
				t.Errorf("prio %d: unexpected FRA_FWMARK", spec.Priority)
			}
			if spec.Dst.IsValid() {
				d := attrs[nl.FRA_DST]
				if r.hdr.Dst_len != uint8(spec.Dst.Bits()) || !net.IP(d).Equal(net.IP(spec.Dst.Addr().AsSlice())) {
					t.Errorf("prio %d: bad dst %v/%d", spec.Priority, d, r.hdr.Dst_len)
				}
			} else if _, ok := attrs[nl.FRA_DST]; ok || r.hdr.Dst_len != 0 {
				t.Errorf("prio %d: unexpected dst", spec.Priority)
			}

			// The dump parser must decode the same bytes back to the same spec.
			got, err := tintParseRule(fam, tintSerializeRule(r))
			if err != nil {
				t.Fatalf("prio %d: parse: %v", spec.Priority, err)
			}
			if !got.owned || got.spec != spec {
				t.Errorf("round trip mismatch:\n got %+v owned=%v\nwant %+v", got.spec, got.owned, spec)
			}
		}
	}
}

func TestNetlinkBuildRuleRequestRejects(t *testing.T) {
	cases := map[string]planner.RuleSpec{
		"bad family":            {Family: 5, Priority: 10100, Table: 254, SuppressPrefixlen: -1},
		"both drop actions":     {Family: 4, Priority: 10100, Blackhole: true, Unreachable: true, SuppressPrefixlen: -1},
		"no table":              {Family: 4, Priority: 10100, SuppressPrefixlen: -1},
		"negative priority":     {Family: 4, Priority: -1, Table: 254, SuppressPrefixlen: -1},
		"v6 dst in v4 rule":     {Family: 4, Priority: 10100, Table: 254, SuppressPrefixlen: -1, Dst: netip.MustParsePrefix("fd00::/8")},
		"v4 dst in v6 rule":     {Family: 6, Priority: 10100, Table: 254, SuppressPrefixlen: -1, Dst: netip.MustParsePrefix("10.0.0.0/8")},
		"suppress too long v4":  {Family: 4, Priority: 10100, Table: 254, SuppressPrefixlen: 33},
		"suppress too long v6":  {Family: 6, Priority: 10100, Table: 254, SuppressPrefixlen: 129},
		"v4-mapped dst v4 rule": {Family: 4, Priority: 10100, Table: 254, SuppressPrefixlen: -1, Dst: netip.MustParsePrefix("::ffff:10.0.0.0/104")},
	}
	for name, spec := range cases {
		if _, err := tintBuildRuleRequest(spec); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestNetlinkBuildRuleRequestMasksDst(t *testing.T) {
	r, err := tintBuildRuleRequest(planner.RuleSpec{Family: 4, Priority: 10100, Table: 254, SuppressPrefixlen: -1, Dst: netip.MustParsePrefix("10.1.2.3/8")})
	if err != nil {
		t.Fatal(err)
	}
	got, err := tintParseRule(4, tintSerializeRule(r))
	if err != nil {
		t.Fatal(err)
	}
	if got.spec.Dst != netip.MustParsePrefix("10.0.0.0/8") {
		t.Fatalf("dst %v, want 10.0.0.0/8", got.spec.Dst)
	}
}

func TestNetlinkDropActionIgnoresSuppress(t *testing.T) {
	r, err := tintBuildRuleRequest(planner.RuleSpec{Family: 4, Priority: 10210, FwMark: 1, Blackhole: true, SuppressPrefixlen: 0})
	if err != nil {
		t.Fatal(err)
	}
	attrs := tintAttrMap(t, r)
	if _, ok := attrs[nl.FRA_SUPPRESS_PREFIXLEN]; ok {
		t.Fatal("suppress must not be sent on a blackhole rule")
	}
	if _, ok := attrs[nl.FRA_TABLE]; ok {
		t.Fatal("table must not be sent on a blackhole rule")
	}
}

func TestNetlinkParseRuleForeignAndHeaderTable(t *testing.T) {
	// A foreign rule: no protocol tag, table only in the 8-bit header, no suppress.
	hdr := &nl.RtMsg{}
	hdr.Family = unix.AF_INET
	hdr.Table = 200
	hdr.Type = nl.FR_ACT_TO_TBL
	b := append([]byte(nil), hdr.Serialize()...)
	b = append(b, nl.NewRtAttr(nl.FRA_PRIORITY, nl.Uint32Attr(10300)).Serialize()...)
	b = append(b, nl.NewRtAttr(nl.FRA_SUPPRESS_PREFIXLEN, nl.Uint32Attr(0xffffffff)).Serialize()...)
	b = append(b, nl.NewRtAttr(nl.FRA_PROTOCOL, nl.Uint8Attr(unix.RTPROT_BOOT)).Serialize()...)
	got, err := tintParseRule(4, b)
	if err != nil {
		t.Fatal(err)
	}
	if got.owned {
		t.Fatal("untagged rule reported as tint-owned")
	}
	want := planner.RuleSpec{Family: 4, Priority: 10300, Table: 200, SuppressPrefixlen: -1}
	if got.spec != want {
		t.Fatalf("got %+v, want %+v", got.spec, want)
	}
	if _, err := tintParseRule(4, b[:3]); err == nil {
		t.Fatal("expected error on short message")
	}
}

func TestNetlinkFlushTableRefusesReservedTables(t *testing.T) {
	n := NewLinuxNetlinkClient()
	for _, table := range []int{-1, 0, unix.RT_TABLE_DEFAULT, unix.RT_TABLE_MAIN, unix.RT_TABLE_LOCAL} {
		if err := n.FlushTable(table); err == nil {
			t.Errorf("FlushTable(%d): expected refusal", table)
		}
	}
}

func TestNetlinkPrefixConversions(t *testing.T) {
	cases := []struct {
		in        string
		net, host string
	}{
		{"10.8.0.2/24", "10.8.0.0/24", "10.8.0.2/24"},
		{"0.0.0.0/0", "0.0.0.0/0", "0.0.0.0/0"},
		{"fd00::2/64", "fd00::/64", "fd00::2/64"},
		{"::/0", "::/0", "::/0"},
		{"192.168.1.1/32", "192.168.1.1/32", "192.168.1.1/32"},
	}
	for _, c := range cases {
		p := netip.MustParsePrefix(c.in)
		n := prefixToIPNet(p)
		if n.String() != c.net {
			t.Errorf("prefixToIPNet(%s) = %s, want %s", c.in, n.String(), c.net)
		}
		h := prefixToHostIPNet(p)
		ones, _ := h.Mask.Size()
		if got := fmt.Sprintf("%s/%d", h.IP, ones); got != c.host {
			t.Errorf("prefixToHostIPNet(%s) = %s, want %s", c.in, got, c.host)
		}
	}
	// v4 prefixes must produce 4-byte IPs so the kernel sees AF_INET.
	if n := prefixToIPNet(netip.MustParsePrefix("10.0.0.0/8")); len(n.IP) != 4 || len(n.Mask) != 4 {
		t.Errorf("v4 IPNet has %d/%d byte ip/mask", len(n.IP), len(n.Mask))
	}
}
