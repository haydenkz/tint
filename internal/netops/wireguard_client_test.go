package netops

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestWireguardNilClientReturnsErrors(t *testing.T) {
	for name, w := range map[string]*KernelWGClient{"nil receiver": nil, "zero value": {}} {
		if err := w.ConfigureDevice("wg0", WGDeviceConfig{}); !errors.Is(err, errWGClientClosed) {
			t.Errorf("%s ConfigureDevice: %v", name, err)
		}
		if _, err := w.DeviceStatus("wg0"); !errors.Is(err, errWGClientClosed) {
			t.Errorf("%s DeviceStatus: %v", name, err)
		}
		if _, err := w.Devices(); !errors.Is(err, errWGClientClosed) {
			t.Errorf("%s Devices: %v", name, err)
		}
		if err := w.Close(); err != nil {
			t.Errorf("%s Close: %v", name, err)
		}
	}
}

func TestWireguardKernelConfigureAndList(t *testing.T) {
	tintRequireRootNetns(t)
	const iface = "tintwgtest0"
	n := NewLinuxNetlinkClient()
	if err := n.CreateWGLink(iface, 1420); err != nil {
		t.Fatalf("CreateWGLink: %v", err)
	}
	t.Cleanup(func() { _ = n.DeleteLink(iface) })

	w, err := NewKernelWGClient()
	if err != nil {
		t.Fatalf("NewKernelWGClient: %v", err)
	}
	defer w.Close()

	priv, _ := wgtypes.GeneratePrivateKey()
	peerPriv, _ := wgtypes.GeneratePrivateKey()
	psk, _ := wgtypes.GenerateKey()
	cfg := WGDeviceConfig{
		PrivateKey:   priv,
		ListenPort:   51999,
		FirewallMark: 0xca6c,
		Peers: []WGPeerConfig{{
			PublicKey:           peerPriv.PublicKey(),
			PresharedKey:        &psk,
			Endpoint:            &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 51820},
			AllowedIPs:          []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")},
			PersistentKeepalive: 25 * time.Second,
		}},
	}
	if err := w.ConfigureDevice(iface, cfg); err != nil {
		t.Fatalf("ConfigureDevice: %v", err)
	}
	st, err := w.DeviceStatus(iface)
	if err != nil {
		t.Fatalf("DeviceStatus: %v", err)
	}
	if st.PublicKey != priv.PublicKey().String() || st.ListenPort != 51999 || st.FirewallMark != 0xca6c {
		t.Errorf("unexpected status %+v", st)
	}
	if len(st.Peers) != 1 || st.Peers[0].PublicKey != peerPriv.PublicKey().String() || st.Peers[0].Endpoint != "192.0.2.1:51820" {
		t.Errorf("unexpected peers %+v", st.Peers)
	}

	devs, err := w.Devices()
	if err != nil {
		t.Fatalf("Devices: %v", err)
	}
	found := false
	for _, d := range devs {
		if d.Name == iface {
			found = true
		}
	}
	if !found {
		t.Errorf("Devices() did not include %s: %+v", iface, devs)
	}

	if _, err := w.DeviceStatus("tintnope0"); err == nil {
		t.Error("DeviceStatus on a missing device must fail")
	}
}
