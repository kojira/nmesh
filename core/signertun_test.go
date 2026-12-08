package core

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// pump は netstack の tun.Device から読んだパケットを to に渡す。
func pump(dev tun.Device, to func([]byte)) {
	bufs := [][]byte{make([]byte, 2000)}
	sizes := []int{0}
	for {
		n, err := dev.Read(bufs, sizes, 0)
		if err != nil {
			return
		}
		for i := 0; i < n; i++ {
			to(append([]byte(nil), bufs[i][:sizes[i]]...))
		}
	}
}

// packetflow の署名役の道（§19.1）：
//   - メッシュの端末（10.77.0.2）から自分のメッシュ IP の 443 へ → netstack のリレー。送り元はそのまま。
//   - 同じ iPhone（OS、送り元は自分のメッシュ IP）から署名役用のアドレスの 443 へ → netstack のリレー。送り元は
//     この端末自身（localIP）。答えは OS へ、送り元を署名役用のアドレスに戻して。
//   - 署名役用のアドレスのほかのポートは、WireGuard へ出さずに捨てる。
func TestSignerTunPaths(t *testing.T) {
	meIP, signerIP, localIP := netip.MustParseAddr("10.77.0.3"), netip.MustParseAddr("10.77.255.253"), netip.MustParseAddr("10.77.255.254")
	peerIP := netip.MustParseAddr("10.77.0.2")
	osDev, osNet, err := netstack.CreateNetTUN([]netip.Addr{meIP}, nil, 1280) // この iPhone の OS の代わり
	if err != nil {
		t.Fatal(err)
	}
	defer osDev.Close()
	peerDev, peerNet, err := netstack.CreateNetTUN([]netip.Addr{peerIP}, nil, 1280) // メッシュの相手の代わり
	if err != nil {
		t.Fatal(err)
	}
	defer peerDev.Close()
	pt := NewPacketTun(1280)
	pt.SetWriter(func(b []byte) { osDev.Write([][]byte{append([]byte(nil), b...)}, 0) })
	st, err := newSignerTun(meIP, signerIP, localIP, 1280, func(b []byte) { peerDev.Write([][]byte{b}, 0) }, pt.emit)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	pt.setSignerTun(st)
	// OS → PacketTun.Inject（署名役用のアドレスなら netstack、ほかは WireGuard の待ちへ）
	go pump(osDev, func(b []byte) { pt.Inject(b) })
	// 相手 → WireGuard が復号した体で PacketTun.Write（自分のメッシュ IP の 443 なら netstack）
	go pump(peerDev, func(b []byte) { pt.Write([][]byte{b}, 0) })

	l, err := st.listen()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, remoteAddr(r).String()) }))

	get := func(n *netstack.Net, to netip.Addr) (string, error) {
		hc := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return n.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(to, 443))
		}}}
		resp, err := hc.Get("http://x/")
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return string(b), err
	}
	if got, err := get(peerNet, meIP); err != nil || got != peerIP.String() {
		t.Fatal("メッシュから", got, err)
	}
	if got, err := get(osNet, signerIP); err != nil || got != localIP.String() {
		t.Fatal("同じ iPhone から", got, err)
	}
	before := len(pt.in)
	pt.Inject(udp4Packet(meIP.As4(), signerIP.As4(), 1, 80, []byte("x")))
	if len(pt.in) != before {
		t.Fatal("署名役用のアドレスのほかのポートを WireGuard へ出した")
	}
}

// 署名役を始めたら、トンネル内の DNS は自分の名前だけ署名役用のアドレスで答える。ほかの端末はメッシュ IP のまま。
func TestTunnelDNSSignerAddress(t *testing.T) {
	m := &Mesh{st: &State{Pub: "pub-me"}, roster: &Roster{Domain: "mesh", Members: []Member{{Pubkey: "pub-me", Name: "phone", IP: "10.77.0.3"}, {Pubkey: "pub-b", Name: "mac", IP: "10.77.0.2"}}}}
	ask := func(name string) string {
		q := new(dns.Msg)
		q.SetQuestion(name, dns.TypeA)
		r := m.dnsAnswer(q)
		if len(r.Answer) != 1 {
			t.Fatal(name, r)
		}
		return r.Answer[0].(*dns.A).A.String()
	}
	if ask("phone.mesh.") != "10.77.0.3" {
		t.Fatal("署名役の前")
	}
	m.signerIP = "10.77.255.253"
	if ask("phone.mesh.") != "10.77.255.253" || ask("mac.mesh.") != "10.77.0.2" {
		t.Fatal("署名役のあと")
	}
}
