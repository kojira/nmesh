package core

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// TestUpstreamDNS：Android のトンネルの DNS（§27）。メッシュの名前はその場で答え、ほかの名前は外の DNS へ渡す
// （答えない DNS は飛ばす）。渡す先を決めていなければ今までどおり REFUSED。出口を使っているときは出口へ。
func TestUpstreamDNS(t *testing.T) {
	ma := &Mesh{roster: &Roster{Domain: "home.mesh", CIDR: "10.77.0.0/16", Members: []Member{{Pubkey: "me", Name: "phone", IP: "10.77.0.1"}, {Pubkey: "p", Name: "mac", IP: "10.77.0.2"}}}}
	ma.me = &ma.roster.Members[0]
	n := &Node{nets: map[string]*netRun{"a": {id: "a", m: ma, done: make(chan struct{})}}}
	ask := func(name string) *dns.Msg {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		return n.dnsAnswer(q)
	}
	var asked []string
	old := upstreamExchange
	upstreamExchange = func(_ context.Context, server netip.Addr, req *dns.Msg) (*dns.Msg, error) {
		asked = append(asked, server.String())
		if server.String() == "192.0.2.1" {
			return nil, errors.New("no answer")
		}
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Id = 999 // 問い合わせの Id に戻す
		resp.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("203.0.113.7")}}
		return resp, nil
	}
	t.Cleanup(func() { upstreamExchange = old; SetUpstreamDNS(nil) })

	if r := ask("example.com."); r.Rcode != dns.RcodeRefused || len(asked) != 0 {
		t.Fatal("決めていないのに渡した", r.Rcode, asked)
	}
	SetUpstreamDNS([]netip.Addr{})
	if r := ask("example.com."); r.Rcode != dns.RcodeServerFailure {
		t.Fatal("渡す先がないのに答えた", r.Rcode)
	}
	SetUpstreamDNS([]netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")})
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	q.Id = 42
	r := n.dnsAnswer(q)
	if r.Rcode != dns.RcodeSuccess || r.Id != 42 || len(r.Answer) != 1 || strings.Join(asked, ",") != "192.0.2.1,192.0.2.2" {
		t.Fatal("外の DNS の答え", r, asked)
	}
	asked = nil
	if r := ask("mac.home.mesh."); r.Rcode != dns.RcodeSuccess || r.Answer[0].(*dns.A).A.String() != "10.77.0.2" || len(asked) != 0 {
		t.Fatal("メッシュの名前", r, asked)
	}
	if r := ask("nobody.home.mesh."); r.Rcode != dns.RcodeNameError || len(asked) != 0 {
		t.Fatal("メッシュのドメインの知らない名前を外へ渡した", r.Rcode, asked)
	}
	// 経路の名前の末尾（§22.2、例 ts.net）は via に聞く（外の DNS には渡さない）
	var viaAsked []string
	ma.clientRoutes = []clientRoute{{via: "mac", viaIP: netip.MustParseAddr("10.77.0.2"), dns: []string{"ts.net"}}}
	ma.dnsExchange = func(_ context.Context, via netip.Addr, req *dns.Msg) (*dns.Msg, error) {
		viaAsked = append(viaAsked, via.String())
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("100.101.102.103")}}
		return resp, nil
	}
	if r := ask("host.tail-x.ts.net."); r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || len(asked) != 0 || strings.Join(viaAsked, ",") != "10.77.0.2" {
		t.Fatal("経路の名前", r, asked, viaAsked)
	}
	if !n.meshName("host.ts.net") {
		t.Fatal("経路の名前を meshName にしない")
	}
	// 振り分け役の slowDNS：外へ渡す名前は別に答える（packetFlow の読み取りを止めない）。メッシュの名前はその場で
	if !n.meshName("mac.home.mesh") || n.meshName("example.com") {
		t.Fatal("meshName")
	}
	// 出口を使っているとき、外の名前は出口へ（外の DNS には渡さない）
	ma.clientExit = &clientExit{name: "mac"}
	if m := n.exitDNSFor("example.com"); m != ma {
		t.Fatal("出口へ渡さない")
	}
	if n.exitDNSFor("mac.home.mesh") != nil {
		t.Fatal("メッシュの名前を出口へ渡した")
	}
}

// TestForwardUpstreamTruncates：外の DNS の大きな答えは、トンネルの MTU と問い合わせの大きさに収める（TC）。
func TestForwardUpstreamTruncates(t *testing.T) {
	old := upstreamExchange
	upstreamExchange = func(_ context.Context, _ netip.Addr, req *dns.Msg) (*dns.Msg, error) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		for i := 0; i < 200; i++ {
			resp.Answer = append(resp.Answer, &dns.TXT{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60}, Txt: []string{strings.Repeat("x", 50)}})
		}
		return resp, nil
	}
	t.Cleanup(func() { upstreamExchange = old; SetUpstreamDNS(nil) })
	SetUpstreamDNS([]netip.Addr{netip.MustParseAddr("192.0.2.2")})
	q := new(dns.Msg)
	q.SetQuestion("big.example.", dns.TypeTXT)
	q.SetEdns0(4096, false)
	r := forwardUpstream(q)
	b, err := r.Pack()
	if err != nil || len(b) > tunnelDNSMax || !r.Truncated {
		t.Fatal("切り詰めていない", len(b), r.Truncated, err)
	}
	q2 := new(dns.Msg)
	q2.SetQuestion("big.example.", dns.TypeTXT)
	if b, _ := forwardUpstream(q2).Pack(); len(b) > dns.MinMsgSize {
		t.Fatal("EDNS なしで 512 を超えた", len(b))
	}
}
