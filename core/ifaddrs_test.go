package core

import (
	"net/netip"
	"testing"
)

// SetLocalInterfaces：渡したアドレスが、手元の住所の候補・LAN の検査・範囲に使われ、nil で OS に戻ること（Android、§27）。
func TestSetLocalInterfaces(t *testing.T) {
	defer SetLocalInterfaces(nil)
	SetLocalInterfaces([]IfaceAddr{
		{Name: "wlan0", Prefix: netip.MustParsePrefix("192.168.7.20/24")},
		{Name: "tun0", Prefix: netip.MustParsePrefix("10.95.0.2/32")},
	})
	got := interfaceAddrs(true)
	if len(got) != 2 || got[0].Prefix.String() != "192.168.7.20/24" {
		t.Fatal(got)
	}
	lan := lanPrefixes([]netip.Prefix{netip.MustParsePrefix("10.95.0.0/16")})
	if len(lan) != 1 || lan[0].Name != "wlan0" {
		t.Fatal("LAN", lan)
	}
	m := &Mesh{}
	pf := m.localPrefixes()
	if len(pf) != 2 || pf[0].String() != "192.168.7.0/24" {
		t.Fatal("範囲", pf)
	}
	SetLocalInterfaces([]IfaceAddr{})
	if len(interfaceAddrs(true)) != 0 {
		t.Fatal("空を渡したら、アドレスなし")
	}
	SetLocalInterfaces(nil)
	if localIfaces.Load() != nil {
		t.Fatal("nil で OS に戻らない")
	}
}
