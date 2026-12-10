package core

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/miekg/dns"
)

// TunnelDNSIP は、packetflow（iOS）のトンネルの中で、全部のネットワークの名前に答えるアドレス（DESIGN §21.3）。
// 198.18.0.0/15 は試験用の予約で、ふつうのネットワークでは使われない。
var TunnelDNSIP = netip.MustParseAddr("198.18.0.53")

// Router は packetflow の振り分け役（DESIGN §21.2）。packetFlow は1つしかないので：
//   - OS → メッシュ：宛先がどのネットワークの範囲かで、そのネットワークの PacketTun へ渡す。どこにも入らなければ捨てる。
//     TunnelDNSIP の UDP 53 は、WireGuard に渡さずその場で答える（ドメインで振り分ける）。
//   - メッシュ → OS：各ネットワークの PacketTun が、同じ書き出し先（SetWriter）へ書く。
type Router struct {
	mu      sync.Mutex
	routes  []route
	writer  func([]byte)
	dnsIP   netip.Addr
	answer  func(*dns.Msg) *dns.Msg
	dropped atomic.Uint64
}

type route struct {
	id  string
	pfx netip.Prefix
	t   *PacketTun
}

// NewRouter は DNS の答え役（answer）を持つ振り分け役を作る。
func NewRouter(dnsIP netip.Addr, answer func(*dns.Msg) *dns.Msg) *Router {
	return &Router{dnsIP: dnsIP, answer: answer}
}

// Add はネットワーク id の範囲 pfx を、t へ向ける（同じ id があれば置き換える）。
func (r *Router) Add(id string, pfx netip.Prefix, t *PacketTun) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.removeLocked(id)
	r.routes = append(r.routes, route{id: id, pfx: pfx.Masked(), t: t})
	t.SetWriter(r.writer)
}

// Remove はネットワーク id の経路を外す。
func (r *Router) Remove(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.removeLocked(id)
}

func (r *Router) removeLocked(id string) {
	for i, x := range r.routes {
		if x.id == id {
			r.routes = append(r.routes[:i], r.routes[i+1:]...)
			return
		}
	}
}

// SetWriter は、メッシュから OS へ渡すパケットの受け取り先。
func (r *Router) SetWriter(w func([]byte)) {
	r.mu.Lock()
	r.writer = w
	ts := make([]*PacketTun, 0, len(r.routes))
	for _, x := range r.routes {
		ts = append(ts, x.t)
	}
	r.mu.Unlock()
	for _, t := range ts {
		t.SetWriter(w)
	}
}

// Dropped は、どのネットワークにも入らなかったので捨てたパケットの数。
func (r *Router) Dropped() uint64 { return r.dropped.Load() }

// errNoRoute は、宛先がどのネットワークの範囲にも入らない。
var errNoRoute = errors.New("どのネットワークの範囲でもありません")

// Inject は OS から来たパケットを振り分ける。
func (r *Router) Inject(pkt []byte) error {
	if reply, ok := tunnelDNSReply(r.answer, r.dnsIP, pkt); ok {
		if reply != nil {
			r.mu.Lock()
			w := r.writer
			r.mu.Unlock()
			if w != nil {
				w(reply)
			}
		}
		return nil
	}
	dst, ok := packetDst(pkt)
	if !ok {
		r.dropped.Add(1)
		return nil
	}
	r.mu.Lock()
	var t *PacketTun
	for _, x := range r.routes {
		if x.pfx.Contains(dst) {
			t = x.t
			break
		}
	}
	r.mu.Unlock()
	if t == nil {
		r.dropped.Add(1)
		return errNoRoute
	}
	return t.Inject(pkt)
}

// tunnelDNSReply は、pkt が dnsIP の UDP 53 宛てなら答えのパケット（捨てるときは nil）と true を返す。
func tunnelDNSReply(answer func(*dns.Msg) *dns.Msg, dnsIP netip.Addr, pkt []byte) ([]byte, bool) {
	if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 17 {
		return nil, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 {
		return nil, false
	}
	if netip.AddrFrom4([4]byte(pkt[16:20])) != dnsIP || binary.BigEndian.Uint16(pkt[ihl+2:ihl+4]) != 53 {
		return nil, false
	}
	if binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
		return nil, true // フラグメントは捨てる
	}
	ulen := int(binary.BigEndian.Uint16(pkt[ihl+4 : ihl+6]))
	if ulen < 8 || ihl+ulen > len(pkt) {
		return nil, true
	}
	var req dns.Msg
	if err := req.Unpack(pkt[ihl+8 : ihl+ulen]); err != nil {
		return nil, true
	}
	body, err := answer(&req).Pack()
	if err != nil {
		return nil, true
	}
	src := [4]byte(pkt[12:16])
	sport := binary.BigEndian.Uint16(pkt[ihl : ihl+2])
	return udp4Packet(dnsIP.As4(), src, 53, sport, body), true
}
