package core

import (
	"net"
	"net/netip"
	"sync/atomic"
)

// IfaceAddr は、この端末のインターフェースのアドレス1つ（名前と、範囲つきのアドレス）。
type IfaceAddr struct {
	Name   string
	Prefix netip.Prefix // アドレス（ホスト部つき）と範囲の長さ
}

// localIfaces は、アプリが渡したインターフェースのアドレス（nil なら OS に聞く）。
var localIfaces atomic.Pointer[[]IfaceAddr]

// SetLocalInterfaces は、手元の住所の候補・LAN の検査に使うアドレスを外から渡す（Android、DESIGN §27）。
// Android 11 からはアプリが netlink を使えず、net.Interfaces が失敗するため、アプリが ConnectivityManager の
// LinkProperties から渡す（動いている間も、変わるたびに呼んでよい）。nil なら OS に聞く（ほかの OS は呼ばない）。
// 渡すのは、上がっていてループバックでないものだけ。
func SetLocalInterfaces(l []IfaceAddr) {
	if l == nil {
		localIfaces.Store(nil)
		return
	}
	c := append([]IfaceAddr{}, l...)
	localIfaces.Store(&c)
}

// interfaceAddrs は、この端末のインターフェースのアドレス。upOnly なら、上がっていてループバックでないものだけ。
func interfaceAddrs(upOnly bool) []IfaceAddr {
	if p := localIfaces.Load(); p != nil {
		return *p // 渡されたものは、もとから上がっていてループバックでないものだけ
	}
	ifaces, _ := net.Interfaces()
	var out []IfaceAddr
	for _, ifc := range ifaces {
		if upOnly && (ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0) {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			bits, _ := ipn.Mask.Size()
			out = append(out, IfaceAddr{Name: ifc.Name, Prefix: netip.PrefixFrom(ip.Unmap(), bits)})
		}
	}
	return out
}
