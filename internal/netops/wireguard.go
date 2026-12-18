package netops

import (
	"errors"
	"fmt"
	"net"

	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// KernelWGClient implements WGClient via golang.zx2c4.com/wireguard/wgctrl.
type KernelWGClient struct {
	client *wgctrl.Client
}

// NewKernelWGClient opens a wgctrl netlink client.
func NewKernelWGClient() (*KernelWGClient, error) {
	c, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("init wgctrl client: %w", err)
	}
	return &KernelWGClient{client: c}, nil
}

// errWGClientClosed is returned when a KernelWGClient has no wgctrl client (nil
// receiver or zero value not built by NewKernelWGClient).
var errWGClientClosed = errors.New("wireguard control client is not open")

func (w *KernelWGClient) wgctrl() (*wgctrl.Client, error) {
	if w == nil || w.client == nil {
		return nil, errWGClientClosed
	}
	return w.client, nil
}

func (w *KernelWGClient) ConfigureDevice(iface string, cfg WGDeviceConfig) error {
	c, err := w.wgctrl()
	if err != nil {
		return fmt.Errorf("wgctrl configure %q: %w", iface, err)
	}
	fwMark := cfg.FirewallMark
	wgCfg := wgtypes.Config{
		PrivateKey:   &cfg.PrivateKey,
		FirewallMark: &fwMark,
		ReplacePeers: true,
		Peers:        make([]wgtypes.PeerConfig, 0, len(cfg.Peers)),
	}
	if cfg.ListenPort > 0 {
		lp := cfg.ListenPort
		wgCfg.ListenPort = &lp
	}

	for _, p := range cfg.Peers {
		allowed := make([]net.IPNet, 0, len(p.AllowedIPs))
		for _, pfx := range p.AllowedIPs {
			allowed = append(allowed, prefixToIPNet(pfx))
		}
		pc := wgtypes.PeerConfig{
			PublicKey:         p.PublicKey,
			PresharedKey:      p.PresharedKey,
			Endpoint:          p.Endpoint,
			ReplaceAllowedIPs: true,
			AllowedIPs:        allowed,
		}
		if p.PersistentKeepalive > 0 {
			ka := p.PersistentKeepalive
			pc.PersistentKeepaliveInterval = &ka
		}
		wgCfg.Peers = append(wgCfg.Peers, pc)
	}

	if err := c.ConfigureDevice(iface, wgCfg); err != nil {
		return fmt.Errorf("wgctrl configure %q: %w", iface, err)
	}
	return nil
}

func (w *KernelWGClient) DeviceStatus(iface string) (*WGDeviceStatus, error) {
	c, err := w.wgctrl()
	if err != nil {
		return nil, fmt.Errorf("wgctrl device %q: %w", iface, err)
	}
	dev, err := c.Device(iface)
	if err != nil {
		return nil, fmt.Errorf("wgctrl device %q: %w", iface, err)
	}
	return deviceToStatus(dev), nil
}

func deviceToStatus(dev *wgtypes.Device) *WGDeviceStatus {
	st := &WGDeviceStatus{
		Name:         dev.Name,
		PublicKey:    dev.PublicKey.String(),
		ListenPort:   dev.ListenPort,
		FirewallMark: dev.FirewallMark,
		Peers:        make([]WGPeerStatus, 0, len(dev.Peers)),
	}
	for _, p := range dev.Peers {
		ep := ""
		if p.Endpoint != nil {
			ep = p.Endpoint.String()
		}
		st.Peers = append(st.Peers, WGPeerStatus{
			PublicKey:         p.PublicKey.String(),
			Endpoint:          ep,
			LastHandshakeTime: p.LastHandshakeTime,
			ReceiveBytes:      p.ReceiveBytes,
			TransmitBytes:     p.TransmitBytes,
		})
	}
	return st
}

func (w *KernelWGClient) Devices() ([]WGDeviceStatus, error) {
	c, err := w.wgctrl()
	if err != nil {
		return nil, fmt.Errorf("wgctrl list devices: %w", err)
	}
	devs, err := c.Devices()
	if err != nil {
		return nil, fmt.Errorf("wgctrl list devices: %w", err)
	}
	out := make([]WGDeviceStatus, 0, len(devs))
	for _, dev := range devs {
		if dev == nil {
			continue
		}
		out = append(out, *deviceToStatus(dev))
	}
	return out, nil
}

func (w *KernelWGClient) Close() error {
	if w == nil || w.client == nil {
		return nil
	}
	return w.client.Close()
}
