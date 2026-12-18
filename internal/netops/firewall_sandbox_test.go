package netops

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/haydenkz/tint/internal/planner"
)

// These tests need root over a throwaway network namespace, e.g.
//   go test -c -o fw.test ./internal/netops && unshare -Urn ./fw.test -test.run Sandbox
// They modify the namespace's nftables ruleset and links, so never run them as
// real root on a host.

func fwSandbox(t *testing.T, tools ...string) *NFTFirewallClient {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root in a throwaway network namespace (unshare -Urn)")
	}
	fw := NewNFTFirewallClient()
	if !fw.Available() {
		t.Skip("nft not installed")
	}
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	// Refuse to run in a namespace that already has a ruleset (likely the host).
	out, err := exec.Command(fw.nftPath, "list", "ruleset").CombinedOutput()
	if err != nil {
		t.Fatalf("nft list ruleset: %v\n%s", err, out)
	}
	if strings.TrimSpace(string(out)) != "" {
		t.Skip("network namespace already has an nftables ruleset; run inside unshare -Urn")
	}
	return fw
}

func fwRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return string(out)
}

func TestFirewallSandbox_AllVariantsLoadAndRemove(t *testing.T) {
	fw := fwSandbox(t)
	endpointSets := [][]string{
		nil,
		{"198.51.100.1:51820"},
		{"[2001:db8::1]:51821"},
		{"198.51.100.1:51820", "[2001:db8::1]:51821", "203.0.113.7:443"},
	}
	for _, ks := range []bool{false, true} {
		for _, lan := range []bool{false, true} {
			for i, eps := range endpointSets {
				t.Run(fmt.Sprintf("ks=%v/lan=%v/ep=%d", ks, lan, i), func(t *testing.T) {
					cfg := fwTestConfig(ks, lan, eps...)
					// Apply twice: the script must be an idempotent atomic replace.
					for n := 0; n < 2; n++ {
						if err := fw.Apply(cfg); err != nil {
							t.Fatalf("Apply #%d: %v\n%s", n+1, err, fw.Render(cfg))
						}
					}
					listed := fwRun(t, fw.nftPath, "list", "table", "inet", NFTTableName)
					wantChains := []string{"chain prerouting", "chain output_mangle", "chain output_filter"}
					if ks {
						wantChains = append(wantChains, "chain forward_filter", "hook forward", "icmpv6 type", "udp sport 546 udp dport 547")
					}
					for _, w := range wantChains {
						if !strings.Contains(listed, w) {
							t.Errorf("listed table missing %q:\n%s", w, listed)
						}
					}
					if !ks && strings.Contains(listed, "forward") {
						t.Errorf("forward chain present without kill-switch:\n%s", listed)
					}
					if err := fw.Remove(); err != nil {
						t.Fatalf("Remove: %v", err)
					}
					if tables := fwRun(t, fw.nftPath, "list", "tables"); strings.Contains(tables, NFTTableName) {
						t.Fatalf("table still present after Remove: %s", tables)
					}
					if err := fw.Remove(); err != nil {
						t.Fatalf("second Remove must be a no-op: %v", err)
					}
				})
			}
		}
	}
}

// TestFirewallSandbox_KillSwitchAllowsIPv6NeighbourDiscovery: with the kill-switch
// on and the LAN blocked, an IPv6-only host must still resolve the outer
// endpoint's link-layer address, or the outer tunnel can never handshake.
func TestFirewallSandbox_KillSwitchAllowsIPv6NeighbourDiscovery(t *testing.T) {
	fw := fwSandbox(t, "ip", "unshare", "nsenter")

	pid, inPeer := fwPeerNamespace(t)

	fwRun(t, "ip", "link", "add", "tfw-a", "type", "veth", "peer", "name", "tfw-b")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "tfw-a").Run() })
	fwRun(t, "ip", "link", "set", "tfw-b", "netns", pid)
	fwRun(t, "ip", "link", "set", "lo", "up")
	fwRun(t, "ip", "-6", "addr", "add", "2001:db8:7::1/64", "dev", "tfw-a", "nodad")
	fwRun(t, "ip", "link", "set", "tfw-a", "up")
	inPeer("ip", "link", "set", "lo", "up")
	inPeer("ip", "-6", "addr", "add", "2001:db8:7::2/64", "dev", "tfw-b", "nodad")
	inPeer("ip", "link", "set", "tfw-b", "up")

	cfg := fwTestConfig(true, false, "[2001:db8:7::2]:51820")
	if err := fw.Apply(cfg); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	t.Cleanup(func() { _ = fw.Remove() })

	// Emulate the outer WireGuard socket: fwmark OuterMark, UDP to the endpoint.
	conn, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: net.ParseIP("2001:db8:7::2"), Port: 51820})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, int(planner.OuterMark))
	}); err != nil || sockErr != nil {
		t.Fatalf("SO_MARK: %v %v", err, sockErr)
	}

	deadline := time.Now().Add(5 * time.Second)
	var neigh string
	for time.Now().Before(deadline) {
		_, _ = conn.Write([]byte("handshake-initiation"))
		neigh = fwRun(t, "ip", "-6", "neigh", "show", "2001:db8:7::2", "dev", "tfw-a")
		if strings.Contains(neigh, "lladdr") && !strings.Contains(neigh, "INCOMPLETE") && !strings.Contains(neigh, "FAILED") {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !strings.Contains(neigh, "lladdr") {
		t.Fatalf("neighbour resolution of the endpoint failed under the kill-switch: %q\n%s",
			neigh, fwRun(t, fw.nftPath, "list", "table", "inet", NFTTableName))
	}

	// The kill-switch must still drop unrelated traffic to the same peer.
	before := fwDropCounter(t, fw)
	other, err := net.DialUDP("udp6", nil, &net.UDPAddr{IP: net.ParseIP("2001:db8:7::2"), Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	_, _ = other.Write([]byte("leak?")) // EPERM is expected: the drop is reported to the sender
	if after := fwDropCounter(t, fw); after <= before {
		t.Fatalf("unmarked UDP to the peer was not dropped (counter %d -> %d)", before, after)
	}
}

// fwPeerNamespace starts a child in a fresh network namespace and returns its pid
// (usable with `ip link set X netns <pid>`) and a runner for commands inside it.
func fwPeerNamespace(t *testing.T) (string, func(args ...string) string) {
	t.Helper()
	peer := exec.Command("unshare", "-n", "sleep", "60")
	if err := peer.Start(); err != nil {
		t.Fatalf("start peer namespace: %v", err)
	}
	t.Cleanup(func() { _ = peer.Process.Kill(); _ = peer.Wait() })
	pid := fmt.Sprint(peer.Process.Pid)
	self, _ := os.Readlink("/proc/self/ns/net")
	for i := 0; ; i++ {
		ns, _ := os.Readlink("/proc/" + pid + "/ns/net")
		if ns != "" && ns != self {
			break
		}
		if i > 100 {
			t.Fatalf("peer did not unshare its network namespace")
		}
		time.Sleep(20 * time.Millisecond)
	}
	return pid, func(args ...string) string {
		return fwRun(t, "nsenter", append([]string{"-t", pid, "-n", "--"}, args...)...)
	}
}

// TestFirewallSandbox_KillSwitchForwardPath: this namespace routes between a
// "container" namespace (10.9.0.0/24) and an uplink namespace that is reachable
// both on a private LAN (192.168.77.0/24) and a public range (198.51.100.0/24).
// Under the kill-switch, forwarded traffic to the public range must be dropped,
// and LAN traffic must pass only when AllowLocalLAN is set.
func TestFirewallSandbox_KillSwitchForwardPath(t *testing.T) {
	fw := fwSandbox(t, "ip", "unshare", "nsenter", "ping")
	ctrPid, inCtr := fwPeerNamespace(t)
	upPid, inUp := fwPeerNamespace(t)

	fwRun(t, "ip", "link", "set", "lo", "up")
	fwRun(t, "ip", "link", "add", "tfw-c", "type", "veth", "peer", "name", "tfw-cp")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "tfw-c").Run() })
	fwRun(t, "ip", "link", "add", "tfw-u", "type", "veth", "peer", "name", "tfw-up")
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", "tfw-u").Run() })
	fwRun(t, "ip", "link", "set", "tfw-cp", "netns", ctrPid)
	fwRun(t, "ip", "link", "set", "tfw-up", "netns", upPid)
	fwRun(t, "ip", "addr", "add", "10.9.0.1/24", "dev", "tfw-c")
	fwRun(t, "ip", "addr", "add", "192.168.77.1/24", "dev", "tfw-u")
	fwRun(t, "ip", "addr", "add", "198.51.100.1/24", "dev", "tfw-u")
	fwRun(t, "ip", "link", "set", "tfw-c", "up")
	fwRun(t, "ip", "link", "set", "tfw-u", "up")
	if err := os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0o644); err != nil {
		t.Fatalf("enable forwarding: %v", err)
	}
	inCtr("ip", "link", "set", "lo", "up")
	inCtr("ip", "addr", "add", "10.9.0.2/24", "dev", "tfw-cp")
	inCtr("ip", "link", "set", "tfw-cp", "up")
	inCtr("ip", "route", "add", "default", "via", "10.9.0.1")
	inUp("ip", "link", "set", "lo", "up")
	inUp("ip", "addr", "add", "192.168.77.2/24", "dev", "tfw-up")
	inUp("ip", "addr", "add", "198.51.100.2/24", "dev", "tfw-up")
	inUp("ip", "link", "set", "tfw-up", "up")
	inUp("ip", "route", "add", "10.9.0.0/24", "via", "192.168.77.1")

	reach := func(dst string) bool {
		args := []string{"-t", ctrPid, "-n", "--", "ping", "-c", "1", "-W", "1", dst}
		return exec.Command("nsenter", args...).Run() == nil
	}
	// Sanity: without the table both destinations are reachable.
	if !reach("192.168.77.2") || !reach("198.51.100.2") {
		t.Fatalf("topology broken before applying the firewall")
	}

	for _, lan := range []bool{false, true} {
		if err := fw.Apply(fwTestConfig(true, lan, "198.51.100.2:51820")); err != nil {
			t.Fatalf("Apply: %v", err)
		}
		if reach("198.51.100.2") {
			t.Errorf("lan=%v: forwarded traffic to a public address bypassed the kill-switch", lan)
		}
		if got := reach("192.168.77.2"); got != lan {
			t.Errorf("lan=%v: forwarded traffic to the private LAN reachable=%v, want %v", lan, got, lan)
		}
	}
	if err := fw.Remove(); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if !reach("198.51.100.2") {
		t.Errorf("forwarding not restored after Remove")
	}
}

// fwDropCounter returns the packet count of output_filter's final "counter drop".
func fwDropCounter(t *testing.T, fw *NFTFirewallClient) int {
	t.Helper()
	listed := fwRun(t, fw.nftPath, "list", "chain", "inet", NFTTableName, "output_filter")
	n := -1
	for _, l := range strings.Split(listed, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "counter packets ") && strings.HasSuffix(l, " drop") {
			_, _ = fmt.Sscanf(l, "counter packets %d", &n)
		}
	}
	if n < 0 {
		t.Fatalf("no final drop counter in:\n%s", listed)
	}
	return n
}
