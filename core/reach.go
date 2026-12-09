package core

import (
	"net/netip"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/tun"
)

// reachTun は、WireGuard が復号して OS（または netstack）へ渡すパケットのうち、
// 送り元がつながってよい相手（allowed、applyRoster が決める）でないものを捨てる（DESIGN §20）。
// ふだんは WireGuard の相手の設定（AllowedIPs）だけで足りる。これは念のための二重の守り。
type reachTun struct {
	tun.Device
	allowed *atomic.Pointer[map[netip.Addr]bool]
}

func (t *reachTun) Write(bufs [][]byte, offset int) (int, error) {
	allowed := t.allowed.Load()
	ok := func(b []byte) bool {
		src, ok := packetSrc(b[offset:])
		return ok && allowed != nil && (*allowed)[src]
	}
	keep := bufs
	for i, b := range bufs {
		if !ok(b) {
			// 捨てるものがあるときだけ、残すものを別に集める（ふだんはそのまま渡す）
			keep = append([][]byte(nil), bufs[:i]...)
			for _, b := range bufs[i+1:] {
				if ok(b) {
					keep = append(keep, b)
				}
			}
			break
		}
	}
	if len(keep) == 0 {
		return len(bufs), nil
	}
	if _, err := t.Device.Write(keep, offset); err != nil {
		return 0, err
	}
	return len(bufs), nil
}

// packetSrc は IP パケットの送り元（IPv4 と IPv6）。
func packetSrc(p []byte) (netip.Addr, bool) {
	if len(p) >= 20 && p[0]>>4 == 4 {
		return netip.AddrFrom4([4]byte(p[12:16])), true
	}
	if len(p) >= 40 && p[0]>>4 == 6 {
		return netip.AddrFrom16([16]byte(p[8:24])).Unmap(), true
	}
	return netip.Addr{}, false
}
