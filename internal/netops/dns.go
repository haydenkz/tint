package netops

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"strings"
)

// ResolvectlDNSClient implements DNSClient via systemd-resolved's `resolvectl`.
type ResolvectlDNSClient struct {
	bin string
}

// NewResolvectlDNSClient creates a DNSClient backed by resolvectl.
func NewResolvectlDNSClient() *ResolvectlDNSClient {
	p, err := exec.LookPath("resolvectl")
	if err != nil {
		p = ""
	}
	return &ResolvectlDNSClient{bin: p}
}

func (d *ResolvectlDNSClient) Available() bool {
	return d.bin != ""
}

func (d *ResolvectlDNSClient) ConfigureLink(iface string, servers []netip.Addr, domains []string, defaultRoute bool) error {
	if !d.Available() {
		return fmt.Errorf("resolvectl not found in PATH")
	}
	if len(servers) == 0 {
		return nil
	}

	dnsArgs := append([]string{"dns", iface}, addrsToStrings(servers)...)
	if err := d.run(dnsArgs...); err != nil {
		return fmt.Errorf("resolvectl dns %s: %w", iface, err)
	}

	if len(domains) > 0 {
		domArgs := append([]string{"domain", iface}, domains...)
		if err := d.run(domArgs...); err != nil {
			return fmt.Errorf("resolvectl domain %s: %w", iface, err)
		}
	}

	defVal := "no"
	if defaultRoute {
		defVal = "yes"
	}
	if err := d.run("default-route", iface, defVal); err != nil {
		return fmt.Errorf("resolvectl default-route %s: %w", iface, err)
	}

	// Disable DNSOverTLS per-link so internal VPN DNS servers (e.g. Mullvad 10.64.0.1
	// or home LAN DNS) don't fail or fall back when global DoT is opportunistic.
	_ = d.run("dnsovertls", iface, "no")

	return nil
}

// RevertLink drops tint's per-link DNS configuration. A link that no longer
// exists has no resolved state left, so that case is success (teardown calls
// this after links may already be gone); every other failure is returned.
func (d *ResolvectlDNSClient) RevertLink(iface string) error {
	if !d.Available() {
		return nil
	}
	err := d.run("revert", iface)
	if err == nil || resolvectlLinkGone(iface, err) {
		return nil
	}
	return fmt.Errorf("resolvectl revert %s: %w", iface, err)
}

// resolvectlLinkGone reports whether a failed resolvectl call failed because the
// link does not exist (any more).
func resolvectlLinkGone(iface string, err error) bool {
	msg := strings.ToLower(err.Error())
	for _, s := range []string{"no such device", "no such link", "unknown link", "not known"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	// Wording differs across systemd versions: also trust the kernel's view.
	if _, lerr := net.InterfaceByName(iface); lerr != nil && strings.Contains(lerr.Error(), "no such network interface") {
		return true
	}
	return false
}

// CompetingDefaultDNSLinks parses `resolvectl status` to find any non-excluded
// links currently advertising the global routing domain `~.` with Default Route: yes.
func (d *ResolvectlDNSClient) CompetingDefaultDNSLinks(exclude ...string) ([]string, error) {
	if !d.Available() {
		return nil, nil
	}
	cmd := exec.Command(d.bin, "status")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return nil, fmt.Errorf("resolvectl status: %w: %s", err, msg)
		}
		return nil, fmt.Errorf("resolvectl status: %w", err)
	}
	return parseResolvectlCompetingLinks(string(out), exclude...), nil
}

// parseResolvectlCompetingLinks extracts, from `resolvectl status` output, the
// links (not in exclude) that carry the `~.` routing domain and are a default
// DNS route ("Default Route: yes", or "+DefaultRoute" in Protocols on systemd
// versions that omit the former). The "Global" section is not a link.
func parseResolvectlCompetingLinks(status string, exclude ...string) []string {
	excluded := make(map[string]bool, len(exclude))
	for _, e := range exclude {
		excluded[e] = true
	}

	var competing []string
	var curLink, curKey string
	hasTildeDot := false
	defaultRoute := ""

	flush := func() {
		if curLink != "" && !excluded[curLink] && hasTildeDot && defaultRoute == "yes" {
			competing = append(competing, curLink)
		}
		curLink, curKey, hasTildeDot, defaultRoute = "", "", false, ""
	}

	for _, line := range strings.Split(status, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			curKey = ""
			continue
		}
		// Section headers: "Global" or "Link N (name)". (Labels are right-aligned,
		// so the longest one also starts in column 0; don't rely on indentation.)
		if trimmed == "Global" {
			flush()
			continue
		}
		if name, ok := resolvectlLinkHeader(trimmed); ok {
			flush()
			curLink = name
			continue
		}
		if curLink == "" {
			continue
		}

		value := trimmed
		if key, rest, ok := strings.Cut(trimmed, ":"); ok && resolvectlStatusKey(key) && (rest == "" || rest[0] == ' ') {
			curKey, value = key, strings.TrimSpace(rest)
		}
		// Lines without a "Key:" prefix continue the previous key's value.
		switch {
		case strings.HasPrefix(curKey, "DNS Domain"):
			for _, tok := range strings.Fields(value) {
				if tok == "~." {
					hasTildeDot = true
				}
			}
		case curKey == "Default Route" || curKey == "DefaultRoute setting":
			if strings.EqualFold(value, "yes") {
				defaultRoute = "yes"
			} else {
				defaultRoute = "no"
			}
		case curKey == "Protocols" && defaultRoute == "":
			for _, tok := range strings.Fields(value) {
				if tok == "+DefaultRoute" {
					defaultRoute = "yes"
				}
			}
		}
	}
	flush()
	return competing
}

// resolvectlLinkHeader parses a "Link N (name)" section header.
func resolvectlLinkHeader(s string) (string, bool) {
	rest, ok := strings.CutPrefix(s, "Link ")
	if !ok {
		return "", false
	}
	idx, name, ok := strings.Cut(rest, " (")
	if !ok || idx == "" || !strings.HasSuffix(name, ")") || len(name) < 2 {
		return "", false
	}
	for _, r := range idx {
		if r < '0' || r > '9' {
			return "", false
		}
	}
	return strings.TrimSuffix(name, ")"), true
}

// resolvectlStatusKey reports whether s looks like a resolvectl status label
// (letters and spaces only), as opposed to a continuation value such as an
// IPv6 server address.
func resolvectlStatusKey(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r == ' ' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return false
		}
	}
	return true
}

func (d *ResolvectlDNSClient) run(args ...string) error {
	cmd := exec.Command(d.bin, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func addrsToStrings(addrs []netip.Addr) []string {
	out := make([]string, len(addrs))
	for i, a := range addrs {
		out[i] = a.String()
	}
	return out
}
