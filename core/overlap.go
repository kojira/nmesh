package core

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// ぶつかりの検査（DESIGN §21.2）：範囲（CIDR）、ドメイン、LAN、予約の範囲。

var (
	tailscaleRange = netip.MustParsePrefix("100.64.0.0/10")
	tunnelDNSRange = netip.MustParsePrefix("198.18.0.0/15") // iOS のトンネルの DNS（198.18.0.53）とNIP-46 署名だけのときのアドレス
)

// lanIface は、この端末のインターフェースのアドレス（LAN の検査に使う）。
type lanIface struct {
	Name   string
	Prefix netip.Prefix
}

// lanPrefixes は、この端末のインターフェースの IPv4 のアドレス（ループバックと、own に含まれる nmesh 自身のものを除く）。
func lanPrefixes(own []netip.Prefix) []lanIface {
	ifaces, _ := net.Interfaces()
	var out []lanIface
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if !ip.Is4() || ip.IsLinkLocalUnicast() {
				continue
			}
			bits, _ := ipn.Mask.Size()
			p := netip.PrefixFrom(ip, bits)
			mine := false
			for _, o := range own {
				if o.Contains(ip) {
					mine = true
				}
			}
			if !mine {
				out = append(out, lanIface{Name: ifc.Name, Prefix: p})
			}
		}
	}
	return out
}

func prefixesOverlap(a, b netip.Prefix) bool { return a.Overlaps(b) }

// domainsClash は、同じか、片方がもう片方の末尾（ラベルの区切りで）か。大文字小文字は区別しない。
func domainsClash(a, b string) bool {
	a, b = strings.ToLower(strings.TrimSuffix(a, ".")), strings.ToLower(strings.TrimSuffix(b, "."))
	if a == "" || b == "" {
		return false
	}
	return a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a)
}

// checkConflicts は、cidr・domain（どちらも空なら調べない）が、ほかのネットワーク（others）、LAN、予約の範囲とぶつからないか。
// selfID は自分のネットワーク ID（others の中の自分は飛ばす。空なら飛ばさない）。
func checkConflicts(cidr, domain, selfID string, others []NetEntry, lan []lanIface) error {
	return checkConflictsSuggest(cidr, domain, selfID, others, lan, true)
}

func checkConflictsSuggest(cidr, domain, selfID string, others []NetEntry, lan []lanIface, suggest bool) error {
	example := func() string {
		if !suggest {
			return ""
		}
		return fmt.Sprintf(T("（例 %s）"), suggestCIDR(others, lan))
	}
	if cidr != "" {
		p, err := netip.ParsePrefix(cidr)
		if err != nil || !p.Addr().Is4() {
			return fmt.Errorf(T("範囲 %q が不正です"), cidr)
		}
		p = p.Masked()
		for _, o := range others {
			if o.ID == selfID || o.CIDR == "" {
				continue
			}
			op, err := netip.ParsePrefix(o.CIDR)
			if err == nil && prefixesOverlap(p, op) {
				return fmt.Errorf(T("このネットワークの範囲 %s は、この端末の別のネットワーク『%s』（%s）と重なります。管理者に、ほかの範囲%sでネットワークを作り直してもらってください"), p, displayName(o), o.CIDR, example())
			}
		}
		if prefixesOverlap(p, tailscaleRange) {
			return fmt.Errorf(T("このネットワークの範囲 %s は、Tailscale の範囲（%s）と重なります"), p, tailscaleRange)
		}
		if prefixesOverlap(p, tunnelDNSRange) {
			return fmt.Errorf(T("このネットワークの範囲 %s は、nmesh が使う予約の範囲（%s）と重なります"), p, tunnelDNSRange)
		}
		for _, l := range lan {
			if p.Contains(l.Prefix.Addr()) {
				return fmt.Errorf(T("このネットワークの範囲 %s は、この端末の LAN（%s、%s）と重なります。管理者に、ほかの範囲%sでネットワークを作り直してもらってください"), p, l.Name, l.Prefix.Masked(), example())
			}
		}
	}
	if domain != "" {
		for _, o := range others {
			if o.ID == selfID {
				continue
			}
			if domainsClash(domain, o.Domain) {
				return domainClashError{fmt.Errorf(T("名前 %s は、別のネットワーク『%s』（%s）とぶつかります"), domain, displayName(o), o.Domain)}
			}
		}
	}
	return nil
}

func displayName(e NetEntry) string {
	if e.Name != "" {
		return e.Name
	}
	return e.ID
}

// checkNetworkConflicts は、この端末のほかのネットワークとのぶつかりだけを調べる（LAN と予約の範囲は見ない）。
func checkNetworkConflicts(cidr, domain, selfID string, others []NetEntry) error {
	if cidr != "" {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			return fmt.Errorf(T("範囲 %q が不正です"), cidr)
		}
		for _, o := range others {
			if o.ID == selfID || o.CIDR == "" {
				continue
			}
			if op, err := netip.ParsePrefix(o.CIDR); err == nil && p.Masked().Overlaps(op) {
				return fmt.Errorf(T("このネットワークの範囲 %s は、この端末の別のネットワーク『%s』（%s）と重なります"), p.Masked(), displayName(o), o.CIDR)
			}
		}
	}
	return checkConflictsSuggest("", domain, selfID, others, nil, false)
}

// pickCIDR は、10.64.0.0〜10.191.0.0 の /16 から乱数で、ほかのネットワークと LAN に重ならないものを選ぶ（§21.2）。
func pickCIDR(others []NetEntry, lan []lanIface) (string, error) {
	var b [4]byte
	rand.Read(b[:])
	start := int(binary.BigEndian.Uint32(b[:]) % 128)
	for i := 0; i < 128; i++ {
		c := fmt.Sprintf("10.%d.0.0/16", 64+(start+i)%128)
		if checkConflictsSuggest(c, "", "", others, lan, false) == nil {
			return c, nil
		}
	}
	return "", errors.New(T("空いている範囲が見つかりません（--cidr で指定してください）"))
}

// suggestCIDR はエラー文の例に出す範囲。
func suggestCIDR(others []NetEntry, lan []lanIface) string {
	for i := 0; i < 128; i++ {
		c := fmt.Sprintf("10.%d.0.0/16", 91+i%101)
		if checkConflictsSuggest(c, "", "", others, lan, false) == nil {
			return c
		}
	}
	return "10.91.0.0/16"
}

// domainClashError は、ドメインがほかのネットワークとぶつかるとき（作るときに --domain の案内を足す）。
type domainClashError struct{ error }

func (e domainClashError) Unwrap() error { return e.error }
