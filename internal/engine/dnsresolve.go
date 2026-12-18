package engine

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// NetEndpointResolver resolves hostnames using either the system resolver (outer)
// or a direct DNS server dialer (inner via outer DNS) to avoid ISP DNS leaks.
type NetEndpointResolver struct{}

func NewNetEndpointResolver() *NetEndpointResolver {
	return &NetEndpointResolver{}
}

func (r *NetEndpointResolver) ResolveSystem(ctx context.Context, host string, preferV4 bool) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap(), nil
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("resolve %q via system DNS: %w", host, err)
	}
	return pickAddr(ips, preferV4)
}

func (r *NetEndpointResolver) ResolveViaDNS(ctx context.Context, host string, dnsServers []netip.Addr, preferV4 bool) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap(), nil
	}
	if len(dnsServers) == 0 {
		return r.ResolveSystem(ctx, host, preferV4)
	}

	var lastErr error
	for _, srv := range dnsServers {
		srvAddr := net.JoinHostPort(srv.String(), "53")
		res := &net.Resolver{
			PreferGo: true,
			Dial: func(dctx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{Timeout: 4 * time.Second}
				return d.DialContext(dctx, network, srvAddr)
			},
		}
		qctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		ips, err := res.LookupNetIP(qctx, "ip", host)
		cancel()
		if err != nil {
			lastErr = err
			continue
		}
		addr, err := pickAddr(ips, preferV4)
		if err == nil {
			return addr, nil
		}
		lastErr = err
	}
	return netip.Addr{}, fmt.Errorf("resolve inner endpoint %q via outer DNS %v: %w", host, dnsServers, lastErr)
}

func pickAddr(ips []netip.Addr, preferV4 bool) (netip.Addr, error) {
	if len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("no IP addresses returned")
	}
	for _, ip := range ips {
		u := ip.Unmap()
		if preferV4 && u.Is4() {
			return u, nil
		}
		if !preferV4 && u.Is6() {
			return u, nil
		}
	}
	return ips[0].Unmap(), nil
}
