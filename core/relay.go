package core

import (
	"context"
	"encoding/binary"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"golang.zx2c4.com/wireguard/tun"
)

// 端末どうしの中継（DESIGN §23）。管理者が名簿で relay を付けたメンバー（中継役 R）が、
// 直接つながらない A と B のあいだのパケットを、自分の WireGuard で受けて送り直す。
//
//   - A は、B 宛てのパケットを IP-in-IP（プロトコル 4、外側 A→R、内側 A→B）で包み、R へ送る。
//     WireGuard の AllowedIPs は変えない（外側の宛先は R のメッシュ IP なので、WireGuard は R へ送る）。
//   - R は、外側の送り元と内側の送り元が同じ A で、A と B が reach でつながってよく、自分が B と直接つながっているときだけ、
//     外側を R→B に書き換えて B へ送る。それ以外は捨てる。中継の中継はしない。
//   - B は、外側の送り元が名簿の中継役で、内側の宛先が自分のときだけ、外側を外して内側を渡す（reachTun が送り元をもう一度確かめる）。
//   - R は 5 秒ごとに、直接つながっている相手へ「中継できる相手」の一覧（プロトコル 253、WireGuard の中）を送る。Nostr は使わない。
//
// 名簿に中継役が1人もいなければ、何もしない（今のネットワークは何も変わらない）。

const (
	ipProtoIPIP       = 4
	ipProtoRelayHello = 253 // 試験用の番号（RFC 3692）。WireGuard の中だけで使う
	relayHelloMagic   = "NMRH"
	relayTick         = 2 * time.Second
	relayHelloEvery   = 5 * time.Second
	relayHelloTTL     = 20 * time.Second
	relayOverhead     = 20 // 外側の IPv4 ヘッダ
)

// relayGrace は、起動・つなぎ直しのあと、まず直接を試す時間（テストで縮める）。
var relayGrace atomic.Int64

func init() { relayGrace.Store(int64(20 * time.Second)) }

// relayHello は、中継役から届いた「中継できる相手」（メッシュ IP）と、届いた時刻。
type relayHello struct {
	reach map[netip.Addr]bool
	at    time.Time
}

// relayPlan は、今の中継の決まり（名簿・つながり・中継役の知らせから relayLoop が決める）。パケットごとに読む。
type relayPlan struct {
	self    netip.Addr
	me      Member
	members map[netip.Addr]Member // メッシュ IP → メンバー
	forward bool                  // 自分が中継する（名簿で relay、tun か userspace）
	live    map[netip.Addr]bool   // 自分と直接つながっている相手
	via     map[netip.Addr]netip.Addr
	viaName map[netip.Addr]string // 宛先 → 中継役の名前（状態に出す）
}

// relayCand は、中継役を選ぶときの候補。
type relayCand struct {
	name    string
	ip      netip.Addr
	live    bool // 自分と直接つながっている
	reaches bool // その中継役が、宛先と直接つながっていると知らせてきた（知らせが新しい）
}

// pickRelay は、宛先 dst への中継役を決める：自分と直接つながっていて、dst と直接つながっていると知らせてきた中継役のうち、
// 名前の順で最初のもの（大文字小文字を区別しない。決まった順に選ぶので、両側で揺れない）。なければ false。
func pickRelay(me, dst *Member, cands []relayCand, roster map[netip.Addr]Member) (relayCand, bool) {
	if !canTalk(me, dst) {
		return relayCand{}, false // 中継しても、reach が許さない2台はつながらない
	}
	var ok []relayCand
	for _, c := range cands {
		r, found := roster[c.ip]
		if !found || !r.Relay || !c.live || !c.reaches || r.Pubkey == me.Pubkey || r.Pubkey == dst.Pubkey {
			continue
		}
		if !canTalk(me, &r) || !canTalk(&r, dst) {
			continue
		}
		ok = append(ok, c)
	}
	if len(ok) == 0 {
		return relayCand{}, false
	}
	sort.Slice(ok, func(i, j int) bool {
		a, b := strings.ToLower(ok[i].name), strings.ToLower(ok[j].name)
		if a != b {
			return a < b
		}
		return ok[i].ip.Less(ok[j].ip)
	})
	return ok[0], true
}

// forwardOK は、中継役の自分が、外側の送り元 outer からの、内側 src→dst のパケットを送り直してよいか。
func (p *relayPlan) forwardOK(outer, src, dst netip.Addr) bool {
	if p == nil || !p.forward || outer != src || src == dst || src == p.self || dst == p.self || !p.live[dst] {
		return false
	}
	a, okA := p.members[src]
	b, okB := p.members[dst]
	return okA && okB && canTalk(&p.me, &a) && canTalk(&p.me, &b) && canTalk(&a, &b)
}

// acceptOK は、中継役 outer から届いた、内側 src→dst のパケットを、自分宛てとして受け取ってよいか。
func (p *relayPlan) acceptOK(outer, src, dst netip.Addr) bool {
	if p == nil || dst != p.self || outer == p.self || src == p.self || src == outer {
		return false
	}
	r, okR := p.members[outer]
	a, okA := p.members[src]
	return okR && okA && r.Relay && canTalk(&p.me, &r) && canTalk(&p.me, &a) && canTalk(&r, &a)
}

// viaOf は、宛先 dst への中継役（中継していなければ false）。p が nil でもよい。
func (p *relayPlan) viaOf(dst netip.Addr) (string, bool) {
	if p == nil {
		return "", false
	}
	n, ok := p.viaName[dst]
	return n, ok
}

// hasRelay は、名簿に中継役がいるか。
func hasRelay(r *Roster) bool {
	if r == nil {
		return false
	}
	for _, mem := range r.Members {
		if mem.Relay {
			return true
		}
	}
	return false
}

// relayCapable は、このモードで中継役になれるか（iOS の packetflow はならない。名簿で relay でも使わない）。
func relayCapable(mode string) bool { return mode != "packetflow" }

// updateRelayPlan は、名簿・つながり・中継役の知らせから、今の中継の決まりを作り直す。
// since は、直接を試し始めた時刻（relayLoop の始まり）。そこから relayGrace のあいだは中継へ切り替えない。
func (m *Mesh) updateRelayPlan(now, since time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.me == nil || !hasRelay(m.roster) {
		m.relayPlan.Store(nil)
		return
	}
	self, err := netip.ParseAddr(m.me.IP)
	if err != nil {
		m.relayPlan.Store(nil)
		return
	}
	p := &relayPlan{self: self, me: *m.me, members: map[netip.Addr]Member{}, live: map[netip.Addr]bool{},
		via: map[netip.Addr]netip.Addr{}, viaName: map[netip.Addr]string{}}
	p.forward = m.me.Relay && relayCapable(m.st.Cfg.Mode)
	for _, mem := range m.roster.Members {
		if a, err := netip.ParseAddr(mem.IP); err == nil {
			p.members[a] = mem
		}
	}
	for _, q := range m.peers {
		if q.ip.IsValid() && m.liveLocked(q, now) {
			p.live[q.ip] = true
		}
	}
	for ip, h := range m.relayHellos {
		if now.Sub(h.at) > relayHelloTTL {
			delete(m.relayHellos, ip)
		}
	}
	var cands []relayCand
	for ip, mem := range p.members {
		if mem.Relay {
			cands = append(cands, relayCand{name: mem.Name, ip: ip, live: p.live[ip]})
		}
	}
	old := m.relayPlan.Load()
	grace := time.Duration(relayGrace.Load())
	for _, q := range m.peers {
		// 直接つながらない相手：ふつうのホールパンチの期限が過ぎてから中継へ。パンチは今までどおり続き、
		// その間も中継は続ける（直接つながったら、次の作り直しで直接へ戻る）
		if !q.ip.IsValid() || p.live[q.ip] {
			continue
		}
		if _, relaying := old.viaOf(q.ip); !relaying && (now.Before(q.punchUntil) || now.Sub(since) < grace || now.Sub(m.netChangedAt) < grace) {
			continue
		}
		dst, ok := p.members[q.ip]
		if !ok {
			continue
		}
		for i := range cands {
			h := m.relayHellos[cands[i].ip]
			cands[i].reaches = h != nil && h.reach[q.ip]
		}
		if c, ok := pickRelay(&p.me, &dst, cands, p.members); ok {
			p.via[q.ip] = c.ip
			p.viaName[q.ip] = c.name
		}
	}
	m.relayPlan.Store(p)
	for ip, name := range p.viaName {
		if old == nil || old.viaName[ip] != name {
			m.logf(T("%s へは %s を通して中継します（直接つながるまで）"), p.members[ip].Name, name)
		}
	}
	if old != nil {
		for ip := range old.via {
			if _, still := p.via[ip]; !still && p.live[ip] {
				m.logf(T("%s と直接つながりました。中継をやめます"), p.members[ip].Name)
			}
		}
	}
}

// relayLoop は、名簿に中継役がいるあいだ、中継の決まりを作り直し、自分が中継役なら知らせを送る。
func (m *Mesh) relayLoop(ctx context.Context) {
	t := time.NewTicker(relayTick)
	defer t.Stop()
	var lastHello time.Time
	start := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		m.mu.Lock()
		any := hasRelay(m.roster)
		m.mu.Unlock()
		if !any {
			m.relayPlan.Store(nil)
			continue
		}
		m.refreshStats()
		now := time.Now()
		m.updateRelayPlan(now, start)
		if p := m.relayPlan.Load(); p != nil && p.forward && now.Sub(lastHello) >= relayHelloEvery {
			lastHello = now
			m.sendRelayHellos(p)
		}
	}
}

// sendRelayHellos は、直接つながっている相手それぞれへ、その相手のために中継できる相手の一覧を送る。
func (m *Mesh) sendRelayHellos(p *relayPlan) {
	out := m.relayOut
	if out == nil {
		return
	}
	for to := range p.live {
		a, ok := p.members[to]
		if !ok {
			continue
		}
		body := []byte(relayHelloMagic)
		for ip := range p.live {
			if b, ok := p.members[ip]; ok && ip != to && canTalk(&a, &b) {
				x := ip.As4()
				body = append(body, x[:]...)
			}
		}
		out(ipv4Packet(p.self.As4(), to.As4(), ipProtoRelayHello, body))
	}
}

// takeRelayHello は、中継役 from からの知らせを覚える。
func (m *Mesh) takeRelayHello(p *relayPlan, from netip.Addr, body []byte) {
	if len(body) < len(relayHelloMagic) || string(body[:len(relayHelloMagic)]) != relayHelloMagic {
		return
	}
	r, ok := p.members[from]
	if !ok || !r.Relay || !canTalk(&p.me, &r) {
		return
	}
	h := &relayHello{reach: map[netip.Addr]bool{}, at: time.Now()}
	for b := body[len(relayHelloMagic):]; len(b) >= 4; b = b[4:] {
		h.reach[netip.AddrFrom4([4]byte(b[:4]))] = true
	}
	m.mu.Lock()
	if m.relayHellos == nil {
		m.relayHellos = map[netip.Addr]*relayHello{}
	}
	m.relayHellos[from] = h
	m.mu.Unlock()
}

// ipv4Packet は IPv4 のパケットを作る（ヘッダのチェックサム付き）。
func ipv4Packet(src, dst [4]byte, proto byte, payload []byte) []byte {
	b := make([]byte, 20+len(payload))
	writeIPv4Header(b, src, dst, proto, len(b))
	copy(b[20:], payload)
	return b
}

func writeIPv4Header(b []byte, src, dst [4]byte, proto byte, total int) {
	b[0] = 0x45
	b[1] = 0
	binary.BigEndian.PutUint16(b[2:4], uint16(total))
	binary.BigEndian.PutUint32(b[4:8], 0)
	b[8] = 64
	b[9] = proto
	b[10], b[11] = 0, 0
	copy(b[12:16], src[:])
	copy(b[16:20], dst[:])
	binary.BigEndian.PutUint16(b[10:12], ipChecksum(b[:20], 0))
}

// relayTun は、WireGuard のすぐ内側に入る（いちばん外）。名簿に中継役がいなければ、そのまま通す。
//   - Read（OS → WireGuard）：中継で送る宛先のパケットを IP-in-IP で包む。OS から来たプロトコル 4・253 は、ここか routeTun で捨てる。
//   - Write（WireGuard → OS）：プロトコル 4 は、自分宛てなら外して渡し、中継役なら送り直す。253 は中継役の知らせ。どちらも OS へは渡さない。
type relayTun struct {
	tun.Device
	m         *Mesh
	fromApp   bool          // packetflow：OS（アプリ）から来たプロトコル 4・253 を捨てる（tun・userspace は routeTun が捨てる）
	forwarded atomic.Uint64 // 中継役として送り直した数
	relayed   atomic.Uint64 // 中継役へ包んで送った数
	accepted  atomic.Uint64 // 中継役から受け取った数
	dropped   atomic.Uint64
}

func newRelayTun(m *Mesh, inner tun.Device, fromApp bool) *relayTun {
	return &relayTun{Device: inner, m: m, fromApp: fromApp}
}

// isRelayProto は、中継が WireGuard の中で使うプロトコル（4・253）の IPv4 パケットか。
func isRelayProto(p []byte) bool {
	return len(p) >= 20 && p[0]>>4 == 4 && (p[9] == ipProtoIPIP || p[9] == ipProtoRelayHello)
}

func (t *relayTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		n, err := t.Device.Read(bufs, sizes, offset)
		if n == 0 {
			return n, err
		}
		plan := t.m.relayPlan.Load()
		k := 0
		for i := 0; i < n; i++ {
			pkt := bufs[i][offset : offset+sizes[i]]
			relayProto := isRelayProto(pkt)
			if relayProto && t.fromApp {
				t.dropped.Add(1)
				continue
			}
			size := sizes[i]
			if !relayProto && plan != nil && len(plan.via) > 0 && len(pkt) >= 20 && pkt[0]>>4 == 4 && len(bufs[i]) >= offset+size+relayOverhead {
				if r, ok := plan.via[netip.AddrFrom4([4]byte(pkt[16:20]))]; ok {
					copy(bufs[i][offset+relayOverhead:], pkt)
					size += relayOverhead
					writeIPv4Header(bufs[i][offset:], plan.self.As4(), r.As4(), ipProtoIPIP, size)
					t.relayed.Add(1)
				}
			}
			if k != i {
				copy(bufs[k][offset:], bufs[i][offset:offset+size])
			}
			sizes[k] = size
			k++
		}
		if k > 0 || err != nil {
			return k, err
		}
	}
}

func (t *relayTun) Write(bufs [][]byte, offset int) (int, error) {
	var keep [][]byte
	changed := false
	for i, b := range bufs {
		pkt := b[offset:]
		if !isRelayProto(pkt) {
			if changed {
				keep = append(keep, b)
			}
			continue
		}
		if !changed {
			keep = append(keep, bufs[:i]...)
			changed = true
		}
		if inner := t.take(pkt); inner > 0 {
			keep = append(keep, b[inner:]) // 外側を外したもの（[offset:] が内側のパケット）
		}
	}
	if !changed {
		return t.Device.Write(bufs, offset)
	}
	if len(keep) > 0 {
		if _, err := t.Device.Write(keep, offset); err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}

// take は、WireGuard が渡したプロトコル 4・253 のパケットを扱う。自分宛ての中身を OS へ渡すときは、外側の長さ（>0）を返す。
func (t *relayTun) take(pkt []byte) int {
	plan := t.m.relayPlan.Load()
	ihl := int(pkt[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(pkt[2:4]))
	if plan == nil || ihl < 20 || total != len(pkt) || binary.BigEndian.Uint16(pkt[6:8])&0x3fff != 0 {
		t.dropped.Add(1)
		return 0
	}
	outer := netip.AddrFrom4([4]byte(pkt[12:16]))
	if netip.AddrFrom4([4]byte(pkt[16:20])) != plan.self {
		t.dropped.Add(1)
		return 0
	}
	if pkt[9] == ipProtoRelayHello {
		t.m.takeRelayHello(plan, outer, pkt[ihl:])
		return 0
	}
	in := pkt[ihl:]
	if len(in) < 20 || in[0]>>4 != 4 || int(binary.BigEndian.Uint16(in[2:4])) != len(in) || isRelayProto(in) {
		// 中の中継（中継の中継）は扱わない
		t.dropped.Add(1)
		return 0
	}
	src, dst := netip.AddrFrom4([4]byte(in[12:16])), netip.AddrFrom4([4]byte(in[16:20]))
	if dst == plan.self {
		if !plan.acceptOK(outer, src, dst) {
			t.dropped.Add(1)
			return 0
		}
		t.accepted.Add(1)
		return ihl
	}
	if !plan.forwardOK(outer, src, dst) || t.m.relayOut == nil {
		t.dropped.Add(1)
		return 0
	}
	fwd := make([]byte, 20+len(in))
	writeIPv4Header(fwd, plan.self.As4(), dst.As4(), ipProtoIPIP, len(fwd))
	copy(fwd[20:], in)
	t.forwarded.Add(1)
	t.m.relayOut(fwd)
	return 0
}
