package core

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.zx2c4.com/wireguard/conn/bindtest"
	"golang.zx2c4.com/wireguard/device"
)

func TestPacketTunReadBatchAndMTU(t *testing.T) {
	pt := NewPacketTun(1280)
	if ev := <-pt.Events(); ev != 1 { // tun.EventUp
		t.Fatal(ev)
	}
	if err := pt.Inject(make([]byte, 1281)); err != errPacketTooBig {
		t.Fatal(err)
	}
	for i := 0; i < packetTunBatch+2; i++ {
		pt.Inject([]byte{0x45, byte(i)})
	}
	const off = 16
	bufs := make([][]byte, pt.BatchSize())
	for i := range bufs {
		bufs[i] = make([]byte, off+1280)
	}
	sizes := make([]int, len(bufs))
	n, err := pt.Read(bufs, sizes, off)
	if err != nil || n != packetTunBatch {
		t.Fatal(n, err)
	}
	for i := 0; i < n; i++ {
		if sizes[i] != 2 || bufs[i][off+1] != byte(i) {
			t.Fatal(i, sizes[i], bufs[i][off:off+2])
		}
	}
	if n, _ := pt.Read(bufs, sizes, off); n != 2 {
		t.Fatal(n)
	}
	if pt.Dropped() != 1 {
		t.Fatal(pt.Dropped())
	}
	// 待ちがあふれたら捨てる（ブロックしない）
	for i := 0; i < packetTunQueue+5; i++ {
		pt.Inject([]byte{0x45})
	}
	if pt.Dropped() != 6 {
		t.Fatal(pt.Dropped())
	}
	pt.Close()
	if _, err := pt.Read(bufs, sizes, off); err == nil {
		t.Fatal("閉じたあとも読めた")
	}
	if err := pt.Inject([]byte{0x45}); err != errPacketTunClosed {
		t.Fatal(err)
	}
	pt.Close() // 2回目も平気
}

func TestPacketTunWriteOffset(t *testing.T) {
	pt := NewPacketTun(1280)
	var got [][]byte
	pt.SetWriter(func(b []byte) { got = append(got, append([]byte(nil), b...)) })
	n, err := pt.Write([][]byte{{9, 9, 1, 2}, {9, 9, 3}}, 2)
	if err != nil || n != 2 || !bytes.Equal(got[0], []byte{1, 2}) || !bytes.Equal(got[1], []byte{3}) {
		t.Fatal(n, err, got)
	}
	pt.SetWriter(nil)
	pt.Write([][]byte{{1}}, 0) // 受け取り先がなければ捨てる
	if len(got) != 2 {
		t.Fatal(got)
	}
}

// 2つの WireGuard を、メモリ上の UDP（bindtest）と PacketTun でつなぎ、
// 片方へ入れた IP パケットが、もう片方の書き出し先に届くことを確かめる。
func TestPacketTunThroughWireGuard(t *testing.T) {
	binds := bindtest.NewChannelBinds()
	var sk [2]string
	var pk [2]string
	for i := range sk {
		sk[i] = newWgKey()
		pk[i], _ = wgPublic(sk[i])
	}
	ips := [2]string{"10.77.0.2", "10.77.0.3"}
	tuns := [2]*PacketTun{NewPacketTun(1280), NewPacketTun(1280)}
	got := make(chan []byte, 4)
	tuns[1].SetWriter(func(b []byte) { got <- append([]byte(nil), b...) })
	var devs [2]*device.Device
	for i := range devs {
		devs[i] = device.NewDevice(tuns[i], binds[i], device.NewLogger(device.LogLevelError, fmt.Sprintf("dev%d: ", i)))
		o := 1 - i
		// bindtest では、dev0 から dev1 へは 127.0.0.1:1、dev1 から dev0 へは 127.0.0.1:2
		cfg := fmt.Sprintf("private_key=%s\npublic_key=%s\nallowed_ip=%s/32\nendpoint=127.0.0.1:%d\n", sk[i], pk[o], ips[o], i+1)
		if err := devs[i].IpcSet(cfg); err != nil {
			t.Fatal(err)
		}
		if err := devs[i].Up(); err != nil {
			t.Fatal(err)
		}
		defer devs[i].Close()
	}
	pkt := udp4Packet(netip.MustParseAddr(ips[0]).As4(), netip.MustParseAddr(ips[1]).As4(), 5000, 6000, []byte("hello nmesh"))
	deadline := time.After(5 * time.Second)
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		// 最初の1つはハンドシェイクの間に捨てられることがあるので、届くまで送り直す
		if err := tuns[0].Inject(pkt); err != nil {
			t.Fatal(err)
		}
		select {
		case b := <-got:
			if !bytes.Equal(b, pkt) {
				t.Fatalf("中身が違う: %x", b)
			}
			return
		case <-tick.C:
		case <-deadline:
			t.Fatal("届かない")
		}
	}
}

func TestTunnelDNS(t *testing.T) {
	ros := &Roster{Domain: "mesh", Members: []Member{{Pubkey: "me", Name: "me", IP: "10.77.0.2"}, {Name: "box", IP: "10.77.0.9"}}}
	m := &Mesh{roster: ros, me: &ros.Members[0]}
	pt := NewPacketTun(1280)
	var out []byte
	pt.SetWriter(func(b []byte) { out = append([]byte(nil), b...) })
	dnsIP := lastHost(netip.MustParsePrefix("10.77.0.0/16"))
	if dnsIP.String() != "10.77.255.254" {
		t.Fatal(dnsIP)
	}
	pt.filter = func(p []byte) bool { return m.answerTunnelDNS(pt, dnsIP, p) }
	q := new(dns.Msg)
	q.SetQuestion("box.mesh.", dns.TypeA)
	body, _ := q.Pack()
	me := netip.MustParseAddr("10.77.0.2").As4()
	pt.Inject(udp4Packet(me, dnsIP.As4(), 40000, 53, body))
	if len(out) < 28 {
		t.Fatal("答えがない")
	}
	if ipChecksum(out[:20], 0) != 0 {
		t.Fatal("IP チェックサム")
	}
	if [4]byte(out[12:16]) != dnsIP.As4() || [4]byte(out[16:20]) != me || binary.BigEndian.Uint16(out[22:24]) != 40000 {
		t.Fatal(hex.EncodeToString(out[:28]))
	}
	var r dns.Msg
	if err := r.Unpack(out[28:]); err != nil || len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "10.77.0.9" {
		t.Fatal(err, r.String())
	}
	// DNS 宛てでないものは WireGuard へ
	if m.answerTunnelDNS(pt, dnsIP, udp4Packet(me, [4]byte{10, 77, 0, 3}, 1, 53, body)) {
		t.Fatal("ほかの宛先を横取りした")
	}
}
