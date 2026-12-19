package core

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// トンネルの DNS（TunnelDNSIP）が、メッシュ・経路・出口のどれでもない名前を、外へ出るネットワークの DNS へ渡す（Android、DESIGN §27）。
// Android の VpnService はドメインごとに DNS を分けられず、VPN に DNS を入れると全部の名前がトンネルに来るため。
// アプリの通信は VPN の外（addDisallowedApplication）なので、ここからの問い合わせはトンネルに戻らない。
// iOS は matchDomains でメッシュの名前だけを送るので、呼ばない（nil のまま、今までどおり REFUSED）。

// upstreamDNS は、ほかの名前を渡す DNS サーバー（nil なら渡さない）。
var upstreamDNS atomic.Pointer[[]netip.Addr]

// SetUpstreamDNS は、メッシュの外の名前を渡す DNS サーバーを決める（外へ出るネットワークが変わるたびに呼んでよい）。
// 空なら、渡す先がない（SERVFAIL）。nil なら渡さない（REFUSED。iOS と CLI）。
func SetUpstreamDNS(l []netip.Addr) {
	if l == nil {
		upstreamDNS.Store(nil)
		return
	}
	c := append([]netip.Addr{}, l...)
	upstreamDNS.Store(&c)
}

// upstreamDNSOn は、メッシュの外の名前を外の DNS へ渡すか。
func upstreamDNSOn() bool { return upstreamDNS.Load() != nil }

// tunnelDNSMax は、トンネルの DNS の答えの UDP の中身の上限（MTU 1280 から IPv4 と UDP の頭を引いたもの）。
const tunnelDNSMax = 1280 - 28

// upstreamExchange は、テストが差し替える（サーバー1つに問い合わせる）。
var upstreamExchange = func(ctx context.Context, server netip.Addr, req *dns.Msg) (*dns.Msg, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", netip.AddrPortFrom(server, 53).String())
	if err != nil {
		return nil, err
	}
	return exchangeConn(ctx, c, req)
}

// forwardUpstream は、req を外の DNS サーバーへ順に聞き、最初の答えを返す。どれも答えなければ SERVFAIL。
// 答えは、問い合わせの EDNS の大きさ（なければ 512）とトンネルの MTU に収まるように切り詰める（TC が立つ）。
func forwardUpstream(req *dns.Msg) *dns.Msg {
	fail := new(dns.Msg)
	fail.SetRcode(req, dns.RcodeServerFailure)
	p := upstreamDNS.Load()
	if p == nil {
		return fail
	}
	for _, s := range *p {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		resp, err := upstreamExchange(ctx, s, req)
		cancel()
		if err != nil || resp == nil {
			continue
		}
		resp.Id = req.Id
		size := dns.MinMsgSize
		if o := req.IsEdns0(); o != nil && int(o.UDPSize()) > size {
			size = int(o.UDPSize())
		}
		resp.Truncate(min(size, tunnelDNSMax))
		return resp
	}
	return fail
}
