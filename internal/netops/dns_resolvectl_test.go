package netops

import (
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// Modelled on systemd 262 output, plus older-style variants.
const resolvectlStatusSample = `Global
           Protocols: -LLMNR -mDNS DNSOverTLS=opportunistic
                      DNSSEC=no/unsupported
    resolv.conf mode: stub
  Current DNS Server: 1.1.1.1#cloudflare-dns.com
         DNS Servers: 1.1.1.1#cloudflare-dns.com 1.0.0.1#cloudflare-dns.com
                      2606:4700:4700::1111#cloudflare-dns.com
          DNS Domain: ~.

Link 4 (wlp194s0)
    Current Scopes: DNS
         Protocols: +DefaultRoute -LLMNR -mDNS DNSOverTLS=opportunistic
                    DNSSEC=no/unsupported
Current DNS Server: 192.168.1.1
       DNS Servers: 192.168.1.1 fd00::1
        DNS Domain: lan
     Default Route: yes

Link 7 (wg-mullvad)
    Current Scopes: DNS
         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
Current DNS Server: 10.64.0.1
       DNS Servers: 10.64.0.1
        DNS Domain: ~.
     Default Route: yes

Link 8 (tailscale0)
    Current Scopes: DNS
         Protocols: -DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
       DNS Servers: 100.100.100.100
        DNS Domain: ts.net ~.
     Default Route: no

Link 9 (corp-vpn)
    Current Scopes: DNS
         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
       DNS Servers: 10.1.0.53
        DNS Domain: corp.example
                    ~.

Link 10 (tint-out)
    Current Scopes: DNS
         Protocols: +DefaultRoute -LLMNR -mDNS -DNSOverTLS DNSSEC=no/unsupported
       DNS Servers: 10.64.0.1
        DNS Domain: ~.
     Default Route: yes

Link 11 (br-107a7ad5b4f7)
    Current Scopes: none
         Protocols: -DefaultRoute -LLMNR -mDNS DNSOverTLS=opportunistic
                    DNSSEC=no/unsupported
     Default Route: no

Link 12 (old-style)
      Current Scopes: DNS
DefaultRoute setting: yes
         DNS Servers: 10.2.0.1
          DNS Domain: ~.
`

func TestParseResolvectlCompetingLinks(t *testing.T) {
	got := parseResolvectlCompetingLinks(resolvectlStatusSample, "tint-out", "tint-in")
	want := []string{"wg-mullvad", "corp-vpn", "old-style"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("competing links = %v, want %v", got, want)
	}

	if got := parseResolvectlCompetingLinks(resolvectlStatusSample); !reflect.DeepEqual(got, []string{"wg-mullvad", "corp-vpn", "tint-out", "old-style"}) {
		t.Fatalf("without exclusions = %v", got)
	}
}

func TestParseResolvectlCompetingLinks_GlobalOnlyAndEmpty(t *testing.T) {
	globalOnly := "Global\n          DNS Domain: ~.\n     Default Route: yes\n"
	if got := parseResolvectlCompetingLinks(globalOnly); len(got) != 0 {
		t.Fatalf("the Global section is not a link, got %v", got)
	}
	if got := parseResolvectlCompetingLinks(""); len(got) != 0 {
		t.Fatalf("empty output, got %v", got)
	}
	// Global after a link must not inherit that link's state.
	s := "Link 3 (eth0)\n  DNS Domain: lan\nGlobal\n  DNS Domain: ~.\n  Default Route: yes\n"
	if got := parseResolvectlCompetingLinks(s); len(got) != 0 {
		t.Fatalf("Global leaked into previous link, got %v", got)
	}
}

// fakeResolvectl installs a shell script that logs its arguments and, for the
// subcommand named in failOn, prints stderr and exits 1.
func fakeResolvectl(t *testing.T, failOn, stderr string) (*ResolvectlDNSClient, string) {
	t.Helper()
	dir := t.TempDir()
	logPath := filepath.Join(dir, "calls.log")
	script := "#!/bin/sh\n" +
		"echo \"$*\" >> '" + logPath + "'\n" +
		"if [ \"$1\" = '" + failOn + "' ]; then echo '" + stderr + "' >&2; exit 1; fi\n"
	bin := filepath.Join(dir, "resolvectl")
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return &ResolvectlDNSClient{bin: bin}, logPath
}

func readCalls(t *testing.T, logPath string) []string {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func TestRevertLink_Errors(t *testing.T) {
	// "lo" always exists, so only the error message decides.
	cases := []struct {
		name, stderr string
		wantErr      bool
	}{
		{"ok", "", false},
		{"no such device", `Failed to resolve interface "lo": No such device`, false},
		{"link not known", "Failed to revert interface configuration: Link 1 not known", false},
		{"real failure", "Failed to revert interface configuration: Access denied", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			failOn := "revert"
			if tc.stderr == "" {
				failOn = "never"
			}
			d, logPath := fakeResolvectl(t, failOn, tc.stderr)
			err := d.RevertLink("lo")
			if (err != nil) != tc.wantErr {
				t.Fatalf("RevertLink err = %v, wantErr %v", err, tc.wantErr)
			}
			if calls := readCalls(t, logPath); !reflect.DeepEqual(calls, []string{"revert lo"}) {
				t.Fatalf("calls = %v", calls)
			}
		})
	}
}

func TestRevertLink_InterfaceGoneWithUnknownWording(t *testing.T) {
	d, _ := fakeResolvectl(t, "revert", "some future wording")
	if err := d.RevertLink("tint-gone-xyz"); err != nil {
		t.Fatalf("missing interface must be treated as reverted, got %v", err)
	}
}

func TestConfigureLink_Strictness(t *testing.T) {
	servers := []netip.Addr{netip.MustParseAddr("10.64.0.1")}
	for _, step := range []string{"dns", "domain", "default-route"} {
		d, _ := fakeResolvectl(t, step, "boom")
		if err := d.ConfigureLink("tint-out", servers, []string{"~."}, true); err == nil {
			t.Errorf("failing %q step was ignored", step)
		}
	}

	d, logPath := fakeResolvectl(t, "dnsovertls", "unsupported")
	if err := d.ConfigureLink("tint-out", servers, []string{"~."}, true); err != nil {
		t.Fatalf("dnsovertls failure must be tolerated, got %v", err)
	}
	want := []string{"dns tint-out 10.64.0.1", "domain tint-out ~.", "default-route tint-out yes", "dnsovertls tint-out no"}
	if calls := readCalls(t, logPath); !reflect.DeepEqual(calls, want) {
		t.Fatalf("calls = %v, want %v", calls, want)
	}
}
