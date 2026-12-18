package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProfileStore_RoundTripAndImport(t *testing.T) {
	tmp := t.TempDir()
	store := NewStoreAt(filepath.Join(tmp, "user"), filepath.Join(tmp, "sys"))

	// Write a sample valid .conf to test ImportConf.
	priv := mustGenKey(t)
	pub := mustGenKey(t).PublicKey()
	srcConf := filepath.Join(tmp, "mullvad.conf")
	confContent := "[Interface]\nPrivateKey = " + priv.String() + "\nAddress = 10.66.0.2/32\n\n[Peer]\nPublicKey = " + pub.String() + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.1:51820\n"
	if err := os.WriteFile(srcConf, []byte(confContent), 0o600); err != nil {
		t.Fatal(err)
	}

	imported, err := store.ImportConf(srcConf, "mullvad-outer")
	if err != nil {
		t.Fatalf("ImportConf failed: %v", err)
	}
	info, err := os.Stat(imported)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on imported conf, got %o", info.Mode().Perm())
	}

	p := &StackProfile{
		Stack: StackSettings{
			Name:          "mullvad-home",
			KillSwitch:    true,
			AllowLocalLAN: true,
		},
		Outer: TunnelSettings{
			Config:    imported,
			Interface: "tint-out",
		},
		Inner: TunnelSettings{
			Config:              srcConf,
			Interface:           "tint-in",
			AllowedIPs:          []string{"192.168.1.0/24"},
			DNS:                 []string{"192.168.1.2"},
			DNSDomains:          []string{"home.arpa", "lan"},
			PersistentKeepalive: 25,
		},
	}

	savedPath, err := store.Save(p)
	if err != nil {
		t.Fatalf("Save failed: %v", err)
	}
	if savedPath == "" {
		t.Fatalf("expected non-empty saved path")
	}

	list, err := store.List()
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(list) != 1 || list[0].Stack.Name != "mullvad-home" {
		t.Fatalf("unexpected list: %+v", list)
	}

	loaded, err := store.Load("mullvad-home")
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if !loaded.Stack.KillSwitch || !loaded.Stack.AllowLocalLAN {
		t.Fatalf("stack settings mismatch: %+v", loaded.Stack)
	}
	if len(loaded.Inner.DNSDomains) != 2 || loaded.Inner.DNSDomains[0] != "home.arpa" {
		t.Fatalf("inner dns domains mismatch: %+v", loaded.Inner.DNSDomains)
	}
	if loaded.Inner.PersistentKeepalive != 25 {
		t.Fatalf("expected keepalive 25, got %d", loaded.Inner.PersistentKeepalive)
	}

	if err := store.Delete("mullvad-home"); err != nil {
		t.Fatalf("Delete failed: %v", err)
	}
	list, err = store.List()
	if err != nil || len(list) != 0 {
		t.Fatalf("expected empty list after delete, got %v (err=%v)", list, err)
	}
}
