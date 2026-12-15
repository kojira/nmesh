package core

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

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
	// wrongSrc は、宛先のネットワークでの自分の IP でない送り元のパケットの数（§21.10 の確かめ：iOS が、
	// 範囲 B への接続の送り元に B の自分のアドレスを選ぶか）。reachTun が捨てる。最初の1つと、その後は
	// 増えるたびに間を空けてログに出す（実機の tunnel.log で見る）。
	wrongSrc  atomic.Uint64
	wrongLast atomic.Int64
	logf      func(string, ...any)
	// slowDNS は、その問い合わせを別に答えるか（経路の名前、§22.2）。NewRouter のあとで決める
	slowDNS func(pkt []byte) bool
	// exit は、どのネットワークの範囲にも経路にも入らない IPv4 を渡すネットワーク（出口、§25）。空なら捨てる
	exit string
}

type route struct {
	id    string
	pfx   netip.Prefix
	extra []netip.Prefix // このネットワークの経路（§22.2）
	self  netip.Addr     // このネットワークでの自分の IP
	t     *PacketTun
}

// NewRouter は DNS の答え役（answer）を持つ振り分け役を作る。
func NewRouter(dnsIP netip.Addr, answer func(*dns.Msg) *dns.Msg) *Router {
	return &Router{dnsIP: dnsIP, answer: answer}
}

// SetLogger は、送り元の違うパケットを見つけたときのログの出し先（§21.10）。
func (r *Router) SetLogger(f func(string, ...any)) {
	r.mu.Lock()
	r.logf = f
	r.mu.Unlock()
}

// Add はネットワーク id の範囲 pfx を、t へ向ける（同じ id があれば置き換える）。self はこのネットワークでの自分の IP。
func (r *Router) Add(id string, pfx netip.Prefix, self netip.Addr, t *PacketTun) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.removeLocked(id)
	r.routes = append(r.routes, route{id: id, pfx: pfx.Masked(), self: self, t: t})
	t.SetWriter(r.writer)
}

// SetRoutes は、ネットワーク id へ向ける経路の範囲（§22.2）を決める。
func (r *Router) SetRoutes(id string, ps []netip.Prefix) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i := range r.routes {
		if r.routes[i].id == id {
			r.routes[i].extra = slices.Clone(ps)
		}
	}
}

// SetExit は、どのネットワークにも入らない IPv4 を、ネットワーク id（出口を使うネットワーク）へ渡すか（§25）。
// on が false なら、id が今の出口のときだけやめる。
func (r *Router) SetExit(id string, on bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if on {
		r.exit = id
	} else if r.exit == id {
		r.exit = ""
	}
}

// Remove はネットワーク id の経路を外す。
func (r *Router) Remove(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.removeLocked(id)
	if r.exit == id {
		r.exit = ""
	}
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

// WrongSource は、宛先のネットワークでの自分の IP でない送り元のパケットの数（§21.10）。
func (r *Router) WrongSource() uint64 { return r.wrongSrc.Load() }

// errNoRoute は、宛先がどのネットワークの範囲にも入らない。
var errNoRoute error = Msg("どのネットワークの範囲でもありません")

// Inject は OS から来たパケットを振り分ける。
func (r *Router) Inject(pkt []byte) error {
	if r.slowDNS != nil && isTunnelDNS(r.dnsIP, pkt) && r.slowDNS(pkt) {
		// 経路の名前（§22.2）：via へ問い合わせるので、packetFlow の読み取りを止めないよう別に答える
		p := append([]byte(nil), pkt...)
		go func() {
			if reply, _ := tunnelDNSReply(r.answer, r.dnsIP, p); reply != nil {
				r.mu.Lock()
				w := r.writer
				r.mu.Unlock()
				if w != nil {
					w(reply)
				}
			}
		}()
		return nil
	}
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
	var hit *route
	for i := range r.routes {
		if r.routes[i].pfx.Contains(dst) || slices.ContainsFunc(r.routes[i].extra, func(p netip.Prefix) bool { return p.Contains(dst) }) {
			hit = &r.routes[i]
			break
		}
	}
	if hit == nil && r.exit != "" && dst.Is4() {
		// 出口（§25）：IPv4 だけ。IPv6 は捨てる（外へ漏らさない）
		for i := range r.routes {
			if r.routes[i].id == r.exit {
				hit = &r.routes[i]
				break
			}
		}
	}
	var t *PacketTun
	var self netip.Addr
	if hit != nil {
		t, self = hit.t, hit.self
	}
	logf := r.logf
	r.mu.Unlock()
	if t == nil {
		r.dropped.Add(1)
		return errNoRoute
	}
	if src, ok := packetSrc(pkt); ok && self.IsValid() && src != self {
		r.noteWrongSource(src, dst, self, logf)
	}
	return t.Inject(pkt)
}

// noteWrongSource は、OS が宛先のネットワークでの自分の IP でない送り元を選んだことを数え、ログに出す（§21.10）。
// このパケットは、そのネットワークの出口（reachTun）で捨てられる。ログは最初の1つと、その後は1分に1回まで。
func (r *Router) noteWrongSource(src, dst, self netip.Addr, logf func(string, ...any)) {
	n := r.wrongSrc.Add(1)
	now := time.Now().Unix()
	last := r.wrongLast.Load()
	if logf == nil || (n > 1 && now-last < 60) || !r.wrongLast.CompareAndSwap(last, now) {
		return
	}
	logf(T("packetflow: 送り元の違うパケット（§21.10 の確かめ）：%s → %s。このネットワークでの自分の IP は %s。捨てます（これまで %d 個）。続くなら、iOS が送り元のアドレスを宛先で選んでいません"), src, dst, self, n)
}

// isTunnelDNS は、pkt が dnsIP の UDP 53 宛てか。
func isTunnelDNS(dnsIP netip.Addr, pkt []byte) bool {
	if len(pkt) < 28 || pkt[0]>>4 != 4 || pkt[9] != 17 {
		return false
	}
	ihl := int(pkt[0]&0x0f) * 4
	return ihl >= 20 && len(pkt) >= ihl+8 && netip.AddrFrom4([4]byte(pkt[16:20])) == dnsIP && binary.BigEndian.Uint16(pkt[ihl+2:ihl+4]) == 53
}

// dnsQuestionName は、UDP の DNS のパケットの問い合わせの名前（小文字、最後の点なし）。
func dnsQuestionName(pkt []byte) string {
	ihl := int(pkt[0]&0x0f) * 4
	var req dns.Msg
	if req.Unpack(pkt[ihl+8:]) != nil || len(req.Question) != 1 {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(req.Question[0].Name, "."))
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
