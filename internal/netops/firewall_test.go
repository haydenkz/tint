package netops

import (
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/haydenkz/tint/internal/planner"
)

const (
	fwTestAntiLeak  = `meta mark 0x00746902 oifname != "tint-out" counter drop`
	fwTestTunnels   = `oifname { "tint-out", "tint-in" } accept`
	fwTestND        = "ip6 hoplimit 255 icmpv6 type { nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert } accept"
	fwTestMLD       = "ip6 hoplimit 1 icmpv6 type { mld-listener-report, mld-listener-done, mld2-listener-report } accept"
	fwTestDHCP4     = "meta nfproto ipv4 udp sport 68 udp dport 67 accept"
	fwTestDHCP6     = "meta nfproto ipv6 udp sport 546 udp dport 547 accept"
	fwTestLAN4      = "ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } accept"
	fwTestLAN6      = "ip6 daddr { fe80::/10, fc00::/7, ff00::/8 } accept"
	fwTestFwdReturn = `iifname { "tint-out", "tint-in" } ct state established,related accept`
)

func fwTestConfig(killSwitch, allowLAN bool, eps ...string) FirewallConfig {
	cfg := FirewallConfig{
		OuterInterface: "tint-out",
		InnerInterface: "tint-in",
		OuterMark:      planner.OuterMark,
		InnerMark:      planner.InnerMark,
		KillSwitch:     killSwitch,
		AllowLocalLAN:  allowLAN,
	}
	for _, ep := range eps {
		a, err := net.ResolveUDPAddr("udp", ep)
		if err != nil {
			panic(err)
		}
		cfg.OuterEndpoints = append(cfg.OuterEndpoints, *a)
	}
	return cfg
}

// fwTestChain returns the body lines (trimmed, without the type line) of a chain.
func fwTestChain(t *testing.T, script, name string) ([]string, bool) {
	t.Helper()
	lines := strings.Split(script, "\n")
	for i, l := range lines {
		if strings.TrimSpace(l) != "chain "+name+" {" {
			continue
		}
		var body []string
		for _, bl := range lines[i+1:] {
			bl = strings.TrimSpace(bl)
			if bl == "}" {
				return body, true
			}
			if bl == "" || strings.HasPrefix(bl, "#") || strings.HasPrefix(bl, "type ") {
				continue
			}
			body = append(body, bl)
		}
		t.Fatalf("chain %s not terminated:\n%s", name, script)
	}
	return nil, false
}

func fwTestEqual(t *testing.T, what string, got, want []string, script string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("%s mismatch\n--- got ---\n%s\n--- want ---\n%s\n--- script ---\n%s",
			what, strings.Join(got, "\n"), strings.Join(want, "\n"), script)
	}
}

func TestNFTFirewallRender_Matrix(t *testing.T) {
	fw := &NFTFirewallClient{}
	endpointSets := map[string][]string{
		"none":     nil,
		"ipv4":     {"198.51.100.1:51820"},
		"ipv6":     {"[2001:db8::1]:51821"},
		"multiple": {"198.51.100.1:51820", "[2001:db8::1]:51821", "203.0.113.7:443"},
	}
	epRules := map[string][]string{
		"none": nil,
		"ipv4": {"meta mark 0x00746901 ip daddr 198.51.100.1 udp dport 51820 accept"},
		"ipv6": {"meta mark 0x00746901 ip6 daddr 2001:db8::1 udp dport 51821 accept"},
		"multiple": {
			"meta mark 0x00746901 ip daddr 198.51.100.1 udp dport 51820 accept",
			"meta mark 0x00746901 ip6 daddr 2001:db8::1 udp dport 51821 accept",
			"meta mark 0x00746901 ip daddr 203.0.113.7 udp dport 443 accept",
		},
	}

	for _, ks := range []bool{false, true} {
		for _, lan := range []bool{false, true} {
			for epName, eps := range endpointSets {
				t.Run(fmt.Sprintf("ks=%v/lan=%v/ep=%s", ks, lan, epName), func(t *testing.T) {
					script := fw.Render(fwTestConfig(ks, lan, eps...))

					if !strings.HasPrefix(script, "add table inet tintvpn\ndelete table inet tintvpn\ntable inet tintvpn {\n") {
						t.Errorf("script does not start with the atomic replace preamble:\n%s", script)
					}
					if strings.Contains(script, "} }") {
						t.Errorf("script contains '} }' on one line (nft syntax error)")
					}

					pre, ok := fwTestChain(t, script, "prerouting")
					if !ok {
						t.Fatalf("missing prerouting chain")
					}
					fwTestEqual(t, "prerouting", pre, []string{"ct mark { 0x00746901, 0x00746902 } meta mark set ct mark"}, script)
					mangle, ok := fwTestChain(t, script, "output_mangle")
					if !ok {
						t.Fatalf("missing output_mangle chain")
					}
					fwTestEqual(t, "output_mangle", mangle, []string{"meta mark { 0x00746901, 0x00746902 } ct mark set meta mark"}, script)

					out, ok := fwTestChain(t, script, "output_filter")
					if !ok {
						t.Fatalf("missing output_filter chain")
					}
					wantOut := []string{fwTestAntiLeak}
					if ks {
						wantOut = append(wantOut, `oifname "lo" accept`, fwTestTunnels)
						wantOut = append(wantOut, epRules[epName]...)
						wantOut = append(wantOut, fwTestND, fwTestMLD, fwTestDHCP4, fwTestDHCP6)
						if lan {
							wantOut = append(wantOut, fwTestLAN4, fwTestLAN6)
						}
						wantOut = append(wantOut, "counter drop")
					}
					fwTestEqual(t, "output_filter", out, wantOut, script)

					fwd, ok := fwTestChain(t, script, "forward_filter")
					if ok != ks {
						t.Fatalf("forward_filter present=%v, want %v:\n%s", ok, ks, script)
					}
					if ks {
						wantFwd := []string{fwTestAntiLeak, fwTestTunnels, fwTestFwdReturn}
						if lan {
							wantFwd = append(wantFwd, fwTestLAN4, fwTestLAN6)
						}
						wantFwd = append(wantFwd, "counter drop")
						fwTestEqual(t, "forward_filter", fwd, wantFwd, script)
						if !strings.Contains(script, "type filter hook forward priority filter; policy accept;") {
							t.Errorf("forward_filter is not hooked on forward:\n%s", script)
						}
					}
				})
			}
		}
	}
}

func TestNFTFirewallRender_InvalidNamesRenderNoTable(t *testing.T) {
	fw := &NFTFirewallClient{}
	for _, bad := range []string{`tint"out`, "tint-*", `tint\x`, "", "tint out", "a/b", "this-name-is-too-long"} {
		for _, outer := range []bool{true, false} {
			cfg := fwTestConfig(true, false, "198.51.100.1:51820")
			if outer {
				cfg.OuterInterface = bad
			} else {
				cfg.InnerInterface = bad
			}
			script := fw.Render(cfg)
			for _, l := range strings.Split(strings.TrimRight(script, "\n"), "\n") {
				if !strings.HasPrefix(l, "#") {
					t.Errorf("name %q (outer=%v): rendered a non-comment line %q", bad, outer, l)
				}
			}
			if err := fw.Apply(cfg); err == nil {
				t.Errorf("name %q (outer=%v): Apply accepted an invalid interface name", bad, outer)
			}
		}
	}
}

func TestNFTFirewallApply_InvalidNameNeverRunsNFT(t *testing.T) {
	// A path that would fail loudly if executed: Apply must reject before running it.
	fw := &NFTFirewallClient{nftPath: "/nonexistent/nft-must-not-run"}
	cfg := fwTestConfig(true, true)
	cfg.InnerInterface = `x"; flush ruleset; "`
	err := fw.Apply(cfg)
	if err == nil || strings.Contains(err.Error(), "nft apply failed") {
		t.Fatalf("Apply error = %v, want a validation error before running nft", err)
	}
}
