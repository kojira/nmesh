package core

import (
	"net/netip"
	"sync/atomic"

	"golang.zx2c4.com/wireguard/tun"
)

// reachTun は、WireGuard が復号して OS（または netstack）へ渡すパケットのうち、
// 送り元がつながってよい相手（allowed、applyRoster が決める）でないものを捨てる（DESIGN §20）。
// ふだんは WireGuard の相手の設定（AllowedIPs）だけで足りる。これは念のための二重の守り。
//
// ネットワークどうしをつながない（DESIGN §21.2）ため、出入口でも確かめる：
//   - 入るとき（Write：WireGuard → OS）：宛先が、このネットワークでの自分の IP（self）のものだけ。
//   - 出るとき（Read：OS → WireGuard）：送り元が、このネットワークでの自分の IP のものだけ。
//
// self がまだ決まっていない（nil）ときは、宛先・送り元は確かめない（名簿に自分が載るまで WireGuard は起動しない）。
type reachTun struct {
	tun.Device
	allowed *atomic.Pointer[map[netip.Addr]bool]
	self    *atomic.Pointer[netip.Addr]
	routes  *atomic.Pointer[[]netip.Prefix] // 使う側として入れた経路の範囲（§22.2）：送り元がここなら、via から返ってきたもの
	exit    *atomic.Pointer[netip.Prefix]   // 出口を使っている間の、このネットワークの範囲（§25）：その外の IPv4 の送り元は、出口から返ってきたもの
	dropped atomic.Uint64                   // 出入口で捨てた数（テストと調べもの用）
}

func (t *reachTun) selfAddr() (netip.Addr, bool) {
	if t.self == nil {
		return netip.Addr{}, false
	}
	a := t.self.Load()
	if a == nil {
		return netip.Addr{}, false
	}
	return *a, true
}

// Read は OS から WireGuard へ出るパケットのうち、送り元がこのネットワークでの自分の IP でないものを捨てる。
func (t *reachTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		n, err := t.Device.Read(bufs, sizes, offset)
		self, ok := t.selfAddr()
		if n == 0 || !ok {
			return n, err
		}
		k := 0
		for i := 0; i < n; i++ {
			src, ok := packetSrc(bufs[i][offset : offset+sizes[i]])
			if !ok || src != self {
				t.dropped.Add(1)
				continue
			}
			if dst, ok := packetDst(bufs[i][offset : offset+sizes[i]]); ok && dst == self {
				// 自分宛て（macOS の utun は自分の IP 宛てを OS の中で返さず、tun へ出す）：そのまま OS へ返す
				if _, err := t.Device.Write([][]byte{bufs[i][:offset+sizes[i]]}, offset); err != nil {
					t.dropped.Add(1)
				}
				continue
			}
			if k != i {
				// バッファは WireGuard の要素と組なので、入れ替えずに中身を写す
				copy(bufs[k][offset:], bufs[i][offset:offset+sizes[i]])
				sizes[k] = sizes[i]
			}
			k++
		}
		if k > 0 || err != nil {
			return k, err
		}
	}
}

func (t *reachTun) Write(bufs [][]byte, offset int) (int, error) {
	allowed := t.allowed.Load()
	self, haveSelf := t.selfAddr()
	ok := func(b []byte) bool {
		src, ok := packetSrc(b[offset:])
		if !ok || allowed == nil || !(*allowed)[src] && !t.fromRoute(src) && !t.fromExit(src) {
			return false
		}
		if haveSelf {
			dst, ok := packetDst(b[offset:])
			return ok && dst == self
		}
		return true
	}
	keep := bufs
	for i, b := range bufs {
		if !ok(b) {
			t.dropped.Add(1)
			// 捨てるものがあるときだけ、残すものを別に集める（ふだんはそのまま渡す）
			keep = append([][]byte(nil), bufs[:i]...)
			for _, b := range bufs[i+1:] {
				if ok(b) {
					keep = append(keep, b)
				} else {
					t.dropped.Add(1)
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

// packetDst は IP パケットの宛先（IPv4 と IPv6）。
func packetDst(p []byte) (netip.Addr, bool) {
	if len(p) >= 20 && p[0]>>4 == 4 {
		return netip.AddrFrom4([4]byte(p[16:20])), true
	}
	if len(p) >= 40 && p[0]>>4 == 6 {
		return netip.AddrFrom16([16]byte(p[24:40])).Unmap(), true
	}
	return netip.Addr{}, false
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

// fromExit は、出口を使っていて、src がこのネットワークの範囲の外の IPv4 か（WireGuard の AllowedIPs の 0.0.0.0/0 は出口の相手だけ、§25）。
func (t *reachTun) fromExit(src netip.Addr) bool {
	if t.exit == nil {
		return false
	}
	p := t.exit.Load()
	return p != nil && src.Is4() && !p.Contains(src)
}

// fromRoute は、src が使う側として入れた経路の範囲か（WireGuard の AllowedIPs で、via からだけ来る、§22.2）。
func (t *reachTun) fromRoute(src netip.Addr) bool {
	if t.routes == nil {
		return false
	}
	ps := t.routes.Load()
	if ps == nil {
		return false
	}
	for _, p := range *ps {
		if p.Contains(src) {
			return true
		}
	}
	return false
}
