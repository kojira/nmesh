package core

import (
	"encoding/binary"
	"net/netip"
)

// packetflow モードの DNS。iOS では DNS サーバーのポートを選べない（53 固定）ため、
// メッシュ範囲の中の1つのアドレス（dnsIP）宛ての UDP 53 を、WireGuard へ渡さずにここで答える。
// IPv4 の UDP だけ。TCP の DNS や IP のフラグメントは扱わない（名前1つの問い合わせには足りる）。

func (m *Mesh) answerTunnelDNS(t *PacketTun, dnsIP netip.Addr, pkt []byte) bool {
	reply, ok := tunnelDNSReply(m.dnsAnswer, dnsIP, pkt)
	if reply != nil {
		t.emit(reply)
	}
	return ok
}

// udp4Packet は IPv4 + UDP のパケットを作る（チェックサム付き）。
func udp4Packet(src, dst [4]byte, sport, dport uint16, payload []byte) []byte {
	n := 20 + 8 + len(payload)
	b := make([]byte, n)
	b[0] = 0x45
	binary.BigEndian.PutUint16(b[2:4], uint16(n))
	b[8] = 64
	b[9] = 17
	copy(b[12:16], src[:])
	copy(b[16:20], dst[:])
	binary.BigEndian.PutUint16(b[10:12], ipChecksum(b[:20], 0))
	u := b[20:]
	binary.BigEndian.PutUint16(u[0:2], sport)
	binary.BigEndian.PutUint16(u[2:4], dport)
	binary.BigEndian.PutUint16(u[4:6], uint16(8+len(payload)))
	copy(u[8:], payload)
	// 疑似ヘッダ
	var ph uint32
	ph += uint32(binary.BigEndian.Uint16(src[0:2])) + uint32(binary.BigEndian.Uint16(src[2:4]))
	ph += uint32(binary.BigEndian.Uint16(dst[0:2])) + uint32(binary.BigEndian.Uint16(dst[2:4]))
	ph += 17 + uint32(len(u))
	cs := ipChecksum(u, ph)
	if cs == 0 {
		cs = 0xffff
	}
	binary.BigEndian.PutUint16(u[6:8], cs)
	return b
}

func ipChecksum(b []byte, sum uint32) uint16 {
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}
