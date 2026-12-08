package core

import (
	"encoding/binary"
	"net"
	"net/netip"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// ---- packetflow（iOS）の署名役の道（DESIGN.md §19.1「どこで動かすか」）----
//
// iOS の拡張では OS のソケットをメッシュ IP で待ち受けられるか確かではないので、core の中の小さな TCP
// （netstack）でリレーを動かす。netstack は署名役を始めたときだけ作る。
//   - メッシュから（WireGuard が復号したもの）：自分のメッシュ IP の TCP 443 宛ては、OS へ渡さずに netstack へ。
//     netstack の答えは WireGuard へ。
//   - 同じ iPhone から：OS は自分のメッシュ IP には折り返してしまうので、署名役用のアドレス（signerIP）の TCP 443 を
//     取る。送り元は自分のメッシュ IP で、netstack も同じアドレスを持つため、そのままでは捨てられる。そこで送り元を
//     トンネル内の DNS のアドレス（localIP。netstack には持たせない）に書き換え、答えの宛先を自分のメッシュ IP に戻して
//     OS へ渡す。リレーは localIP からの接続を、この端末自身として扱う。

type signerTun struct {
	meIP, signerIP, localIP netip.Addr
	dev                     tun.Device
	tnet                    *netstack.Net
	toMesh                  func([]byte) // WireGuard へ
	toOS                    func([]byte) // OS へ
	once                    sync.Once
}

func newSignerTun(meIP, signerIP, localIP netip.Addr, mtu int, toMesh, toOS func([]byte)) (*signerTun, error) {
	dev, tnet, err := netstack.CreateNetTUN([]netip.Addr{meIP, signerIP}, nil, mtu)
	if err != nil {
		return nil, err
	}
	s := &signerTun{meIP: meIP, signerIP: signerIP, localIP: localIP, dev: dev, tnet: tnet, toMesh: toMesh, toOS: toOS}
	go s.readLoop(mtu)
	return s, nil
}

func (s *signerTun) readLoop(mtu int) {
	bufs := [][]byte{make([]byte, mtu+64)}
	sizes := []int{0}
	for {
		n, err := s.dev.Read(bufs, sizes, 0)
		if err != nil {
			return
		}
		for i := 0; i < n; i++ {
			pkt := bufs[i][:sizes[i]]
			if len(pkt) < 20 || pkt[0]>>4 != 4 {
				continue
			}
			if netip.AddrFrom4([4]byte(pkt[16:20])) == s.localIP {
				out := append([]byte(nil), pkt...)
				rewriteIPv4(out, s.signerIP, s.meIP)
				s.toOS(out)
				continue
			}
			s.toMesh(append([]byte(nil), pkt...))
		}
	}
}

// tcpDst は IPv4 の TCP（フラグメントでない）の宛先。
func tcpDst(pkt []byte) (netip.Addr, uint16, bool) {
	if len(pkt) < 20 || pkt[0]>>4 != 4 || pkt[9] != 6 {
		return netip.Addr{}, 0, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+20 || binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
		return netip.Addr{}, 0, false
	}
	return netip.AddrFrom4([4]byte(pkt[16:20])), binary.BigEndian.Uint16(pkt[ihl+2 : ihl+4]), true
}

// fromMesh は WireGuard から OS へ渡すパケットのうち、自分のメッシュ IP の TCP 443 を netstack へ入れる。
func (s *signerTun) fromMesh(pkt []byte) bool {
	dst, port, ok := tcpDst(pkt)
	if !ok || dst != s.meIP || port != 443 {
		return false
	}
	s.dev.Write([][]byte{append([]byte(nil), pkt...)}, 0)
	return true
}

// fromOS は OS から来たパケットのうち、署名役用のアドレスの TCP 443 を netstack へ入れる（送り元を localIP に）。
// 署名役用のアドレスのほかのものは捨てる（WireGuard へは出さない）。
func (s *signerTun) fromOS(pkt []byte) bool {
	if len(pkt) < 20 || pkt[0]>>4 != 4 || netip.AddrFrom4([4]byte(pkt[16:20])) != s.signerIP {
		return false
	}
	_, port, ok := tcpDst(pkt)
	if !ok || port != 443 || netip.AddrFrom4([4]byte(pkt[12:16])) != s.meIP {
		return true
	}
	b := append([]byte(nil), pkt...)
	rewriteIPv4(b, s.localIP, s.signerIP)
	s.dev.Write([][]byte{b}, 0)
	return true
}

// listen は、自分のメッシュ IP と署名役用のアドレスの 443 を 1 つの待ち受けにまとめる。
func (s *signerTun) listen() (net.Listener, error) {
	a, err := s.tnet.ListenTCPAddrPort(netip.AddrPortFrom(s.meIP, 443))
	if err != nil {
		return nil, err
	}
	b, err := s.tnet.ListenTCPAddrPort(netip.AddrPortFrom(s.signerIP, 443))
	if err != nil {
		a.Close()
		return nil, err
	}
	return newMergedListener(a, b), nil
}

// mergedListener は 2 つの待ち受けを 1 つにまとめる。
type mergedListener struct {
	ls   []net.Listener
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
}

func newMergedListener(ls ...net.Listener) *mergedListener {
	m := &mergedListener{ls: ls, ch: make(chan net.Conn), done: make(chan struct{})}
	for _, l := range ls {
		go func(l net.Listener) {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				select {
				case m.ch <- c:
				case <-m.done:
					c.Close()
					return
				}
			}
		}(l)
	}
	return m
}

func (m *mergedListener) Accept() (net.Conn, error) {
	select {
	case c := <-m.ch:
		return c, nil
	case <-m.done:
		return nil, net.ErrClosed
	}
}

func (m *mergedListener) Close() error {
	m.once.Do(func() {
		close(m.done)
		for _, l := range m.ls {
			l.Close()
		}
	})
	return nil
}

func (m *mergedListener) Addr() net.Addr { return m.ls[0].Addr() }

func (s *signerTun) Close() { s.once.Do(func() { s.dev.Close() }) }

// rewriteIPv4 は IPv4 の送り元と宛先を書き換え、IP と TCP・UDP のチェックサムを計算し直す。
func rewriteIPv4(pkt []byte, src, dst netip.Addr) {
	ihl := int(pkt[0]&0x0f) * 4
	s4, d4 := src.As4(), dst.As4()
	copy(pkt[12:16], s4[:])
	copy(pkt[16:20], d4[:])
	pkt[10], pkt[11] = 0, 0
	binary.BigEndian.PutUint16(pkt[10:12], ipChecksum(pkt[:ihl], 0))
	total := int(binary.BigEndian.Uint16(pkt[2:4]))
	if total > len(pkt) || total < ihl {
		return
	}
	seg := pkt[ihl:total]
	off := -1
	switch pkt[9] {
	case 6:
		if len(seg) >= 20 {
			off = 16
		}
	case 17:
		if len(seg) >= 8 {
			off = 6
		}
	}
	if off < 0 {
		return
	}
	seg[off], seg[off+1] = 0, 0
	var ph uint32
	ph += uint32(binary.BigEndian.Uint16(s4[0:2])) + uint32(binary.BigEndian.Uint16(s4[2:4]))
	ph += uint32(binary.BigEndian.Uint16(d4[0:2])) + uint32(binary.BigEndian.Uint16(d4[2:4]))
	ph += uint32(pkt[9]) + uint32(len(seg))
	cs := ipChecksum(seg, ph)
	if pkt[9] == 17 && cs == 0 {
		cs = 0xffff
	}
	binary.BigEndian.PutUint16(seg[off:off+2], cs)
}

// startSignerTun は packetflow で、署名役の netstack を作り、PacketTun の道につなぐ（署名役を始めたときだけ）。
func (n *Node) startSignerTun(m *Mesh) (net.Listener, func(netip.Addr) (Member, bool), error) {
	n.mu.Lock()
	t := n.ptun
	n.mu.Unlock()
	m.mu.Lock()
	cidr, me := m.roster.CIDR, *m.me
	m.mu.Unlock()
	pfx, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, nil, err
	}
	meIP, err := netip.ParseAddr(me.IP)
	if err != nil {
		return nil, nil, err
	}
	st, err := newSignerTun(meIP, signerHost(pfx), lastHost(pfx), m.st.Cfg.MTU, func(b []byte) { t.toMesh(b) }, t.emit)
	if err != nil {
		return nil, nil, err
	}
	l, err := st.listen()
	if err != nil {
		st.Close()
		return nil, nil, err
	}
	t.setSignerTun(st)
	m.mu.Lock()
	m.signerIP = st.signerIP.String()
	m.mu.Unlock()
	m.onStop(func() { l.Close(); st.Close() })
	lookup := func(ip netip.Addr) (Member, bool) {
		if ip == st.localIP {
			return me, true // 同じ iPhone から（署名役用のアドレス）
		}
		return m.memberByIP(ip)
	}
	return l, lookup, nil
}
