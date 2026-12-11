package core

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// PacketTun は、OS のインターフェースの代わりに、関数でパケットを受け渡す tun.Device。
// iOS の NEPacketTunnelProvider.packetFlow とつなぐために使う（packetflow モード）。
//   - WireGuard が復号したパケット（メッシュ → OS）は、SetWriter で渡した関数に1つずつ渡す。
//   - OS から来たパケット（OS → メッシュ）は Inject で入れる。
type PacketTun struct {
	mtu     int
	in      chan []byte
	events  chan tun.Event
	closed  chan struct{}
	once    sync.Once
	writer  atomic.Pointer[func([]byte)]
	filter  func([]byte) bool // true ならその場で処理済み（WireGuard へは渡さない）
	dropped atomic.Uint64

	// ping（Node.Ping）：自分で入れた ICMP エコーの応答は、OS へ渡さずここで受け取る
	pingMu   sync.Mutex
	pingID   uint16
	pingSeq  uint16
	pingWait map[uint16]chan struct{}

	// 経路の名前の問い合わせ（Exchange、§22.2）：送り元のポートごとに答えを待つ
	dnsMu   sync.Mutex
	dnsWait map[uint16]chan []byte
}

const (
	packetTunBatch = 8   // 1回の Read で WireGuard に渡す最大数
	packetTunQueue = 256 // OS から来て、まだ WireGuard が読んでいないパケットの上限。超えたら捨てる
)

var (
	errPacketTunClosed error = Msg("packet tun は閉じています")
	errPacketTooBig    error = Msg("パケットが MTU より大きい")
)

func NewPacketTun(mtu int) *PacketTun {
	t := &PacketTun{mtu: mtu, in: make(chan []byte, packetTunQueue), events: make(chan tun.Event, 1), closed: make(chan struct{}),
		pingID: uint16(rand.Intn(1<<16-1) + 1), pingWait: map[uint16]chan struct{}{}, dnsWait: map[uint16]chan []byte{}}
	t.events <- tun.EventUp
	return t
}

// SetWriter は、メッシュから OS へ渡すパケットの受け取り先を決める。nil なら捨てる。
// 渡すスライスは呼び出しの間だけ有効（WireGuard が使い回す）。
func (t *PacketTun) SetWriter(w func([]byte)) {
	if w == nil {
		t.writer.Store(nil)
		return
	}
	t.writer.Store(&w)
}

// Inject は OS から来たパケット（IP ヘッダから）を WireGuard へ渡す。中身はコピーする。
// 待ちが packetTunQueue を超えたら、ふつうの NIC と同じように捨てる。
func (t *PacketTun) Inject(pkt []byte) error {
	if len(pkt) > t.mtu {
		t.dropped.Add(1)
		return errPacketTooBig
	}
	if len(pkt) == 0 {
		return nil
	}
	select {
	case <-t.closed:
		return errPacketTunClosed
	default:
	}
	if t.filter != nil && t.filter(pkt) {
		return nil
	}
	b := append([]byte(nil), pkt...)
	select {
	case t.in <- b:
	default:
		t.dropped.Add(1)
	}
	return nil
}

// Dropped は、待ちがあふれたか MTU を超えたために捨てたパケットの数。
func (t *PacketTun) Dropped() uint64 { return t.dropped.Load() }

// emit はメッシュ側から OS へパケットを渡す（DNS の答えなど、WireGuard を通らないもの）。
func (t *PacketTun) emit(pkt []byte) {
	if w := t.writer.Load(); w != nil {
		(*w)(pkt)
	}
}

// ---- ping ----

// Ping は src から dst へ ICMP エコーを1つ WireGuard へ入れ、応答までの時間を返す。
func (t *PacketTun) Ping(ctx context.Context, src, dst netip.Addr) (time.Duration, error) {
	if !src.Is4() || !dst.Is4() {
		return 0, errors.New(T("IPv4 だけ"))
	}
	ch := make(chan struct{}, 1)
	t.pingMu.Lock()
	t.pingSeq++
	seq := t.pingSeq
	t.pingWait[seq] = ch
	t.pingMu.Unlock()
	defer func() {
		t.pingMu.Lock()
		delete(t.pingWait, seq)
		t.pingMu.Unlock()
	}()
	pkt := icmpEcho4(src.As4(), dst.As4(), t.pingID, seq, []byte("nmesh-ping"))
	t0 := time.Now()
	select {
	case t.in <- pkt:
	case <-t.closed:
		return 0, errPacketTunClosed
	default:
		return 0, errors.New(T("送れません（待ちがあふれています）"))
	}
	dl, ok := ctx.Deadline()
	if !ok {
		dl = t0.Add(3 * time.Second)
	}
	timer := time.NewTimer(time.Until(dl))
	defer timer.Stop()
	select {
	case <-ch:
		return time.Since(t0), nil
	case <-timer.C:
		return 0, errors.New(T("タイムアウト"))
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-t.closed:
		return 0, errPacketTunClosed
	}
}

// takePingReply は、Ping が出したエコーへの応答なら受け取って true を返す。
func (t *PacketTun) takePingReply(b []byte) bool {
	if len(b) < 28 || b[0]>>4 != 4 || b[9] != 1 {
		return false
	}
	ihl := int(b[0]&0x0f) * 4
	if len(b) < ihl+8 || b[ihl] != 0 || binary.BigEndian.Uint16(b[ihl+4:]) != t.pingID {
		return false
	}
	seq := binary.BigEndian.Uint16(b[ihl+6:])
	t.pingMu.Lock()
	ch := t.pingWait[seq]
	t.pingMu.Unlock()
	if ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	return true
}

// icmpEcho4 は IPv4 + ICMP エコー要求のパケットを作る。
func icmpEcho4(src, dst [4]byte, id, seq uint16, data []byte) []byte {
	n := 20 + 8 + len(data)
	b := make([]byte, n)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(n))
	b[8] = 64
	b[9] = 1
	copy(b[12:16], src[:])
	copy(b[16:20], dst[:])
	binary.BigEndian.PutUint16(b[10:12], ipChecksum(b[:20], 0))
	ic := b[20:]
	ic[0] = 8
	binary.BigEndian.PutUint16(ic[4:6], id)
	binary.BigEndian.PutUint16(ic[6:8], seq)
	copy(ic[8:], data)
	binary.BigEndian.PutUint16(ic[2:4], ipChecksum(ic, 0))
	return b
}

// ---- tun.Device ----

func (t *PacketTun) File() *os.File { return nil }

func (t *PacketTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	var first []byte
	select {
	case <-t.closed:
		return 0, os.ErrClosed
	default:
	}
	select {
	case first = <-t.in:
	case <-t.closed:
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
		default:
		}
		break
	}
	return n, nil
}

func (t *PacketTun) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-t.closed:
		return 0, os.ErrClosed
	default:
	}
	for _, b := range bufs {
		if t.takePingReply(b[offset:]) || t.takeDNSReply(b[offset:]) {
			continue
		}
		t.emit(b[offset:])
	}
	return len(bufs), nil
}

func (t *PacketTun) MTU() (int, error)        { return t.mtu, nil }
func (t *PacketTun) Name() (string, error)    { return "packetflow", nil }
func (t *PacketTun) Events() <-chan tun.Event { return t.events }
func (t *PacketTun) BatchSize() int           { return packetTunBatch }

func (t *PacketTun) Close() error {
	t.once.Do(func() {
		close(t.closed)
		close(t.events)
	})
	return nil
}

var _ tun.Device = (*PacketTun)(nil)

// ---- 経路の名前の問い合わせ（§22.2） ----

// Exchange は、src から dst の UDP 53 へ名前の問い合わせ body を WireGuard へ入れ、答えの中身を返す。
func (t *PacketTun) Exchange(ctx context.Context, src, dst netip.Addr, body []byte) ([]byte, error) {
	if !src.Is4() || !dst.Is4() {
		return nil, errors.New(T("IPv4 だけ"))
	}
	ch := make(chan []byte, 1)
	t.dnsMu.Lock()
	var port uint16
	for i := 0; i < 16; i++ {
		p := uint16(rand.Intn(16384) + 49152)
		if t.dnsWait[p] == nil {
			port = p
			break
		}
	}
	if port == 0 {
		t.dnsMu.Unlock()
		return nil, errors.New(T("問い合わせが多すぎます"))
	}
	t.dnsWait[port] = ch
	t.dnsMu.Unlock()
	defer func() {
		t.dnsMu.Lock()
		delete(t.dnsWait, port)
		t.dnsMu.Unlock()
	}()
	select {
	case t.in <- udp4Packet(src.As4(), dst.As4(), port, 53, body):
	case <-t.closed:
		return nil, errPacketTunClosed
	default:
		return nil, errors.New(T("送れません（待ちがあふれています）"))
	}
	select {
	case b := <-ch:
		return b, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.closed:
		return nil, errPacketTunClosed
	}
}

// takeDNSReply は、Exchange が待っている答え（送り元のポート 53、宛先のポートが待ちのもの）なら受け取る。
func (t *PacketTun) takeDNSReply(b []byte) bool {
	if len(b) < 28 || b[0]>>4 != 4 || b[9] != 17 {
		return false
	}
	ihl := int(b[0]&0x0f) * 4
	if len(b) < ihl+8 || binary.BigEndian.Uint16(b[ihl:]) != 53 {
		return false
	}
	dport := binary.BigEndian.Uint16(b[ihl+2:])
	t.dnsMu.Lock()
	ch := t.dnsWait[dport]
	t.dnsMu.Unlock()
	if ch == nil {
		return false
	}
	ulen := int(binary.BigEndian.Uint16(b[ihl+4:]))
	if ulen < 8 || ihl+ulen > len(b) {
		return true
	}
	select {
	case ch <- append([]byte(nil), b[ihl+8:ihl+ulen]...):
	default:
	}
	return true
}
