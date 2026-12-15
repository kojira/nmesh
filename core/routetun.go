package core

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// routeTun は、via の端末で、WireGuard と OS（reachTun）の間に入る（DESIGN §22.3）。
//   - Write（WireGuard → OS）：宛先が自分の経路の範囲のパケットは、OS へ渡さず、自分の netstack（gVisor）で受ける。
//     送り元が経路を使ってよい端末でなければ捨てる。自分のメッシュ IP の UDP 53 は、経路の名前の問い合わせとして答える。
//   - Read（OS → WireGuard）：OS から来たパケットと、netstack が返すパケットを、まとめて WireGuard へ渡す。
//
// netstack は、最初に経路のパケットが来たときに作る（経路のない端末では作らない）。
type routeTun struct {
	tun.Device // reachTun
	m          *Mesh
	mtu        int

	in     chan []byte // OS（reachTun）から読んだパケット
	out    chan []byte // netstack と名前の答え
	closed chan struct{}
	once   sync.Once
	readMu sync.Mutex
	errMu  sync.Mutex
	err    error

	stMu sync.Mutex
	st   *stack.Stack
	ep   *channel.Endpoint

	dropped atomic.Uint64
}

const routeUDPIdle = 60 * time.Second

func newRouteTun(m *Mesh, inner tun.Device, mtu int) *routeTun {
	t := &routeTun{Device: inner, m: m, mtu: mtu, in: make(chan []byte, 256), out: make(chan []byte, 256), closed: make(chan struct{})}
	go t.pump()
	return t
}

// pump は、OS から来たパケットを読み続ける（Read が netstack の分と合わせて渡せるように）。
func (t *routeTun) pump() {
	n := t.Device.BatchSize()
	if n < 1 {
		n = 1
	}
	// OS の tun は、先頭に余白が要る（macOS の utun は4バイト、Linux の virtio は10バイト）。WireGuard と同じだけ空ける
	const off = device.MessageTransportHeaderSize
	bufs := make([][]byte, n)
	sizes := make([]int, n)
	for i := range bufs {
		bufs[i] = make([]byte, device.MaxMessageSize)
	}
	for {
		k, err := t.Device.Read(bufs, sizes, off)
		for i := 0; i < k; i++ {
			if isRelayProto(bufs[i][off : off+sizes[i]]) {
				t.dropped.Add(1) // 中継のプロトコル（§23）は OS からは受けない。中継役が送り直す分は emit から入る
				continue
			}
			p := append([]byte(nil), bufs[i][off:off+sizes[i]]...)
			select {
			case t.in <- p:
			case <-t.closed:
				return
			}
		}
		if err != nil {
			t.errMu.Lock()
			t.err = err
			t.errMu.Unlock()
			t.Close()
			return
		}
	}
}

func (t *routeTun) BatchSize() int { return 8 }

func (t *routeTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	var first []byte
	select {
	case first = <-t.in:
	case first = <-t.out:
	case <-t.closed:
		t.errMu.Lock()
		defer t.errMu.Unlock()
		if t.err != nil {
			return 0, t.err
		}
		return 0, os.ErrClosed
	}
	n := 0
	put := func(p []byte) {
		if len(p) > len(bufs[n])-offset {
			t.dropped.Add(1)
			return
		}
		sizes[n] = copy(bufs[n][offset:], p)
		n++
	}
	put(first)
	for n < len(bufs) {
		select {
		case p := <-t.in:
			put(p)
			continue
		case p := <-t.out:
			put(p)
			continue
		default:
		}
		break
	}
	return n, nil
}

func (t *routeTun) Write(bufs [][]byte, offset int) (int, error) {
	vt := t.m.viaRoutes.Load()
	if !vt.active() {
		return t.Device.Write(bufs, offset)
	}
	var keep [][]byte
	took := false
	for i, b := range bufs {
		if t.take(vt, b[offset:]) {
			if !took {
				keep = append(keep, bufs[:i]...)
				took = true
			}
			continue
		}
		if took {
			keep = append(keep, b)
		}
	}
	if !took {
		return t.Device.Write(bufs, offset)
	}
	if len(keep) > 0 {
		if _, err := t.Device.Write(keep, offset); err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}

// take は、p が経路のパケットならここで扱って true を返す（使えない端末のものは捨てる）。
func (t *routeTun) take(vt *viaTable, p []byte) bool {
	if len(p) < 20 || p[0]>>4 != 4 {
		return false
	}
	src, dst := netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20]))
	ihl := int(p[0]&0x0f) * 4
	udp53 := p[9] == 17 && len(p) >= ihl+8 && binary.BigEndian.Uint16(p[ihl+2:ihl+4]) == 53
	if !vt.claims(dst, udp53) {
		return false
	}
	if dst == vt.self && udp53 {
		// 経路の名前の問い合わせ（使えない端末には何も返さない）
		if vt.anyUser(src) {
			pkt := append([]byte(nil), p...)
			go t.answerDNS(pkt, src)
		} else {
			t.dropped.Add(1)
		}
		return true
	}
	if !vt.allowsFlow(src, dst) || t.m.viaBlocked(dst) || p[9] != 6 && p[9] != 17 && !vt.inRoute(dst) {
		t.dropped.Add(1) // 出口（§25）は ICMP などを扱わない（netstack に答えさせない）
		return true
	}
	st, ep := t.stack()
	if st == nil {
		t.dropped.Add(1)
		return true
	}
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), p...))})
	ep.InjectInbound(header.IPv4ProtocolNumber, pkb)
	pkb.DecRef()
	return true
}

// answerDNS は、経路の名前の問い合わせ（UDP 53）に答える（§22.3）。
func (t *routeTun) answerDNS(pkt []byte, src netip.Addr) {
	ihl := int(pkt[0]&0x0f) * 4
	if binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
		return
	}
	ulen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6]))
	if ulen < 8 || ihl+ulen > len(pkt) {
		return
	}
	var req dns.Msg
	if err := req.Unpack(pkt[ihl+8 : ihl+ulen]); err != nil {
		return
	}
	resp := t.m.viaDNSAnswer(src, &req)
	if resp == nil {
		return
	}
	body, err := resp.Pack()
	if err != nil {
		return
	}
	sport := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
	t.emit(udp4Packet([4]byte(pkt[16:20]), src.As4(), 53, sport, body))
}

func (t *routeTun) emit(p []byte) {
	select {
	case t.out <- p:
	case <-t.closed:
	default:
		t.dropped.Add(1)
	}
}

// stack は経路の netstack を返す（なければ作る）。
func (t *routeTun) stack() (*stack.Stack, *channel.Endpoint) {
	t.stMu.Lock()
	defer t.stMu.Unlock()
	select {
	case <-t.closed:
		return nil, nil
	default:
	}
	if t.st != nil {
		return t.st, t.ep
	}
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	ep := channel.New(512, uint32(t.mtu), "")
	if err := s.CreateNIC(1, ep); err != nil {
		t.m.logf(T("経路の netstack を作れません: %v"), err)
		return nil, nil
	}
	s.SetPromiscuousMode(1, true) // どの宛先のパケットも受ける
	s.SetSpoofing(1, true)        // 外の宛先のアドレスで答える
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	sack := tcpip.TCPSACKEnabled(true)
	s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	tf := tcp.NewForwarder(s, 0, 256, t.handleTCP)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tf.HandlePacket)
	uf := udp.NewForwarder(s, t.handleUDP)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, uf.HandlePacket)
	t.st, t.ep = s, ep
	go func() {
		ctx, cancel := context.WithCancel(context.Background())
		go func() { <-t.closed; cancel() }()
		for {
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			pkt.DecRef()
			b := append([]byte(nil), v.AsSlice()...)
			v.Release()
			t.emit(b)
		}
	}()
	t.m.logf("%s", T("経路: 通す側の netstack を起動しました"))
	return s, ep
}

func flowAddrs(id stack.TransportEndpointID) (src, dst netip.AddrPort) {
	s, _ := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	d, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	return netip.AddrPortFrom(s, id.RemotePort), netip.AddrPortFrom(d, id.LocalPort)
}

// handleTCP は、経路の TCP の流れを受け、OS でつなぐ（§22.3）。
func (t *routeTun) handleTCP(r *tcp.ForwarderRequest) {
	src, dst := flowAddrs(r.ID())
	vt := t.m.viaRoutes.Load()
	if vt == nil || !vt.allowsFlow(src.Addr(), dst.Addr()) || t.m.viaBlocked(dst.Addr()) {
		r.Complete(true)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	out, err := t.m.routeDialer()(ctx, "tcp", dst.String())
	cancel()
	if err != nil {
		r.Complete(true)
		return
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		out.Close()
		r.Complete(true)
		return
	}
	r.Complete(false)
	in := gonet.NewTCPConn(&wq, ep)
	go func() {
		defer in.Close()
		defer out.Close()
		pipe(in, out)
	}()
}

// handleUDP は、経路の UDP の流れごとに OS のソケットを1つ作る。使わなくなって routeUDPIdle たてば閉じる。
func (t *routeTun) handleUDP(r *udp.ForwarderRequest) {
	src, dst := flowAddrs(r.ID())
	vt := t.m.viaRoutes.Load()
	if vt == nil || !vt.allowsFlow(src.Addr(), dst.Addr()) || t.m.viaBlocked(dst.Addr()) {
		return
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		return
	}
	in := gonet.NewUDPConn(&wq, ep)
	go func() {
		defer in.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		out, err := t.m.routeDialer()(ctx, "udp", dst.String())
		cancel()
		if err != nil {
			return
		}
		defer out.Close()
		var last atomic.Int64
		last.Store(time.Now().UnixNano())
		done := make(chan struct{})
		copyIdle := func(dstC, srcC net.Conn) {
			buf := make([]byte, 65535)
			for {
				srcC.SetReadDeadline(time.Now().Add(routeUDPIdle))
				n, err := srcC.Read(buf)
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() && time.Since(time.Unix(0, last.Load())) < routeUDPIdle {
						continue
					}
					break
				}
				last.Store(time.Now().UnixNano())
				if _, err := dstC.Write(buf[:n]); err != nil {
					break
				}
			}
			select {
			case done <- struct{}{}:
			default:
			}
		}
		go copyIdle(out, in)
		go copyIdle(in, out)
		select {
		case <-done:
		case <-t.closed:
		}
	}()
}

func (t *routeTun) Close() error {
	t.once.Do(func() {
		close(t.closed)
		t.stMu.Lock()
		if t.st != nil {
			t.st.Close()
			t.ep.Close()
		}
		t.stMu.Unlock()
		t.Device.Close()
	})
	return nil
}

// routeDialer は、via が OS でつなぐ関数（テストで差し替える）。
func (m *Mesh) routeDialer() func(ctx context.Context, network, addr string) (net.Conn, error) {
	m.mu.Lock()
	d := m.routeDial
	m.mu.Unlock()
	if d != nil {
		return d
	}
	var nd net.Dialer
	return nd.DialContext
}

// viaBlocked は、via が dst へつながないか：この端末の nmesh のネットワークの範囲や、
// 使う側として入れた経路の範囲（ネットワークどうしをつながない、§21.9）。
func (m *Mesh) viaBlocked(dst netip.Addr) bool {
	m.mu.Lock()
	f := m.viaDeny
	var own netip.Prefix
	if m.roster != nil {
		own, _ = netip.ParsePrefix(m.roster.CIDR)
	}
	m.mu.Unlock()
	if own.IsValid() && own.Contains(dst) {
		return true
	}
	if m.inClientRoute(dst) {
		return true
	}
	return f != nil && f(dst)
}
