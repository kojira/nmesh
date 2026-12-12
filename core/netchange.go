package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// ネットワークが変わったとき（Wi-Fi → モバイル回線など）のつなぎ直し。
//
// 変わったことは、NetworkChanged()（iOS の NWPathMonitor）と、5秒ごとの手元の住所の見回りで知る。
// NetworkChanged は続けて何度も来るので、netDebounce だけ待ってから1回だけ確かめる。
// 本当に変わっていたら（手元の住所か、外から見えた住所が違う）、reconnect で次をする：
//   - リレーの接続を捨てる。購読を張り直し、送信も新しくつないだ接続で行う
//   - WireGuard の UDP ソケットを開き直す（同じポート）。STUN もやり直す
//   - 相手の住所を、今送れる種類（IPv4 / IPv6）の候補から選び直し、ホールパンチをやり直す
//   - すぐ問い合わせ（REQ）を送り、相手に新しい住所を知らせる

const netDebounce = 1500 * time.Millisecond

// relayPublishTimeout は、1回の送信で、リレーごとに待つ長さ（つなぐところも含む）。
const relayPublishTimeout = 10 * time.Second

// relayReconnectQueryGap は、リレーにつなぎ直したときの問い合わせの最短の間（何本も続けてつなぎ直したとき）。
const relayReconnectQueryGap = 10 * time.Second

// debouncer は、続けて来た知らせを、最後の知らせから wait たったときの1回にまとめる。
type debouncer struct {
	wait time.Duration
	at   time.Time // この時刻を過ぎたら実行する（ゼロなら待っていない）
}

func (d *debouncer) poke(now time.Time) { d.at = now.Add(d.wait) }

func (d *debouncer) pending() bool { return !d.at.IsZero() }

// due は実行する時刻を過ぎていれば true を返し、待ちを解く（1回だけ true になる）。
func (d *debouncer) due(now time.Time) bool {
	if d.at.IsZero() || now.Before(d.at) {
		return false
	}
	d.at = time.Time{}
	return true
}

// localRoutes は、IPv4 と IPv6 のそれぞれで、外へ出る経路があるか。
type localRoutes struct {
	known  bool
	v4, v6 bool
}

// probeRoutes は経路があるかを確かめる（UDP の connect だけで、パケットは送らない）。
func probeRoutes() localRoutes {
	try := func(network, addr string) bool {
		c, err := net.Dial(network, addr)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}
	return localRoutes{known: true, v4: try("udp4", "8.8.8.8:53"), v6: try("udp6", "[2001:4860:4860::8888]:53")}
}

// usableLocked は、その住所の種類（IPv4 / IPv6）へ、今送れるか。
// 送れない種類の候補（モバイル回線で IPv6 がないなど）は、送らずに飛ばす。
func (m *Mesh) usableLocked(ap netip.AddrPort) bool {
	r := m.routes
	a := ap.Addr()
	if !r.known || a.IsPrivate() || a.IsLoopback() {
		return true // 同じ LAN やこの機械の中へは、既定の経路がなくても届く
	}
	if a.Is4() {
		return r.v4
	}
	return r.v6
}

const noRouteHold = time.Minute

func (p *peer) noRouteRecently(ap netip.AddrPort) bool {
	t, ok := p.noRoute[ap]
	return ok && time.Since(t) < noRouteHold
}

// pickEndpointLocked は WireGuard の送り先を選ぶ。
// パンチで確かめた住所 > 今送れる候補（同じ LAN > IPv6 グローバル > パブリック IPv4 > 別の LAN のプライベート）。
// 別の LAN のプライベートアドレスは、送れても届かないことが多い（Wi-Fi からモバイル回線へ移ったあとの家の LAN など）ので最後にする。
// 「経路なし」になった住所は避ける。選べなければゼロ値。
func (m *Mesh) pickEndpointLocked(p *peer) netip.AddrPort {
	if best := m.bestConfirmedLocked(p); best.IsValid() && !p.noRouteRecently(best) {
		return best
	}
	local := m.localPrefixes()
	rank := func(a netip.Addr) int {
		for _, pf := range local {
			if pf.Bits() > 0 && pf.Contains(a) {
				return 0
			}
		}
		switch {
		case a.IsPrivate():
			return 3
		case a.Is6():
			return 1
		}
		return 2
	}
	var out netip.AddrPort
	best := 99
	for _, c := range p.cands {
		if !m.usableLocked(c) || p.noRouteRecently(c) {
			continue
		}
		if r := rank(c.Addr()); r < best {
			out, best = c, r
		}
	}
	return out
}

// keepEndpointLocked は、ネットワークが変わったあとも、その送り先を使い続けてよいか。
// 別の LAN のプライベートアドレス（前の Wi-Fi の LAN など）と、今送れない種類のアドレスは使わない。
func (m *Mesh) keepEndpointLocked(ep netip.AddrPort) bool {
	if !ep.IsValid() || !m.usableLocked(ep) {
		return false
	}
	if !ep.Addr().IsPrivate() {
		return true
	}
	for _, pf := range m.localPrefixes() {
		if pf.Bits() > 0 && pf.Contains(ep.Addr()) {
			return true
		}
	}
	return false
}

// markNoRoute は、その住所へ「経路なし」で送れなかったことを覚え、
// WireGuard がそこへ送っていたら、次の候補に切り替える。
func (m *Mesh) markNoRoute(to netip.AddrPort) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.peers {
		hit := p.endpoint == to
		for _, c := range p.cands {
			if c == to {
				hit = true
			}
		}
		if !hit {
			continue
		}
		first := !p.noRouteRecently(to)
		if p.noRoute == nil {
			p.noRoute = map[netip.AddrPort]time.Time{}
		}
		p.noRoute[to] = time.Now()
		delete(p.confirmed, to)
		if p.endpoint != to {
			continue
		}
		if ep := m.pickEndpointLocked(p); ep.IsValid() && ep != to {
			p.endpoint = ep
			m.ipcPeerLocked(p, true)
			m.logf(T("%s へ送れません（経路なし）。%s を試します"), to, ep)
		} else if first {
			m.clearEndpointLocked(p)
			m.logf(T("%s へ送れません（経路なし）。ほかに送れる候補がないので、相手の新しい住所を待ちます"), to)
		}
	}
}

// clearEndpointLocked は、送れない住所へ WireGuard が送り続けないよう、相手を住所なしで入れ直す。
// 相手から届けば、WireGuard はその送り元を住所にする。
func (m *Mesh) clearEndpointLocked(p *peer) {
	if m.dev == nil || p.wgPub == "" {
		return
	}
	m.dev.IpcSet("public_key=" + p.wgPub + "\nremove=true\n")
	p.endpoint = netip.AddrPort{}
	p.rx, p.tx = 0, 0
	m.ipcPeerLocked(p, false)
}

// resetPeersLocked は、こちらのネットワークが変わったあと、相手ごとの住所を選び直す。
// 前に確かめた住所は当てにならないので忘れ、ホールパンチをやり直す。
func (m *Mesh) resetPeersLocked(now time.Time) {
	for _, p := range m.peers {
		p.confirmed = map[netip.AddrPort]time.Time{}
		p.noRoute = nil
		if p.wgPub == "" {
			continue
		}
		p.punchUntil = now.Add(30 * time.Second)
		if m.keepEndpointLocked(p.endpoint) {
			// グローバルなアドレスで、今のネットワークからも送れる：そのまま（パンチの返事でよりよい住所へ移る）
			continue
		}
		ep := m.pickEndpointLocked(p)
		if !ep.IsValid() {
			if p.endpoint.IsValid() && !m.usableLocked(p.endpoint) {
				m.clearEndpointLocked(p)
				m.logf(T("%s: 今のネットワークから送れる住所がありません。新しい住所を待ちます"), p.name)
			}
			continue
		}
		if ep != p.endpoint {
			p.endpoint = ep
			m.ipcPeerLocked(p, true)
			m.logf(T("%s: 住所を選び直しました → %s"), p.name, ep)
		}
	}
}

// reconnect は、ネットワークが変わったあとのつなぎ直し（ファイル冒頭の説明）。
// 外から見えた住所の問い合わせは呼ぶ側（refreshExternal）が、ソケットを開き直したあとに行う。
func (m *Mesh) reconnect(why string) {
	m.logf(T("ネットワークが変わりました（%s）。つなぎ直します"), why)
	m.refreshStats() // 変わる前に届いていた分を、変わったあとの受信と数えないように
	now := time.Now()
	m.mu.Lock()
	m.netChangedAt = now
	m.routes = probeRoutes()
	dev := m.dev
	m.mu.Unlock()

	m.resetRelays()
	m.guard.reset() // 前のネットワークでの時間切れで、新しい接続を止めない

	if dev != nil {
		before := m.bind.localPort()
		if err := dev.BindUpdate(); err != nil {
			// 同じポートで開けなかった：空いているポートで開く
			m.logf(T("UDP %d を開き直せません（%v）。別のポートで開きます"), before, err)
			if err := dev.IpcSet("listen_port=0\n"); err != nil {
				m.logf(T("UDP を開き直せません: %v"), err)
			}
		}
		m.mu.Lock()
		m.port = m.bind.localPort()
		m.mu.Unlock()
		if p := m.bind.localPort(); p != before {
			m.logf(T("UDP のポートが変わりました: %d → %d"), before, p)
		}
	}

	m.mu.Lock()
	m.resetPeersLocked(now)
	m.mu.Unlock()
}

// resetRelays はリレーとの接続をすべて捨て、購読を張り直す。
// iOS では経路が変わっても古い websocket がすぐにはエラーにならないため、こちらから閉じる。
// 購読の goroutine を止めて終わるのを待ってから閉じ（relaysub.go）、新しい接続で購読を始め直す。
// 送信（SimplePool.EnsureRelay）も、新しい経路でつなぎ直す。
func (m *Mesh) resetRelays() {
	m.closeRelays()
	m.subs.resume()
}

// closeRelays は購読の goroutine を止め（終わるのを待つ）、プールにある接続をすべて閉じる。
func (m *Mesh) closeRelays() {
	m.subs.stop()
	var urls []string
	m.pool.Relays.Range(func(url string, _ *nostr.Relay) bool {
		urls = append(urls, url)
		return true
	})
	for _, u := range urls {
		m.dropRelay(u)
	}
}

// dropRelay は1つのリレーの接続を捨てる。閉じる処理（websocket の close）は、
// 死んだ接続では待たされるので、別の goroutine で行う。
func (m *Mesh) dropRelay(url string) {
	r, ok := m.pool.Relays.LoadAndDelete(nostr.NormalizeURL(url))
	if ok && r != nil {
		go r.Close()
	}
}

// relayConnBroken は、送信の失敗が接続の不調によるものか（つなぎ直したほうがよいか）。
func relayConnBroken(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "connection closed") || strings.Contains(s, "not connected")
}
