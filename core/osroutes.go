package core

import (
	"net/netip"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

// osRoute は OS の経路表の1行（IPv4）。
type osRoute struct {
	Prefix netip.Prefix
	Iface  string
}

// osRoutesV4 は OS の経路表（IPv4）を読む（経路を入れる前に、ほかの VPN の経路とぶつからないかを見る、§22.2）。テストで差し替える。
var osRoutesV4 = func() []osRoute {
	switch runtime.GOOS {
	case "darwin":
		out, err := exec.Command("netstat", "-rn", "-f", "inet").Output()
		if err != nil {
			return nil
		}
		return parseNetstatRoutes(string(out))
	case "linux":
		out, err := exec.Command("ip", "-4", "route", "show", "table", "all").Output()
		if err != nil {
			return nil
		}
		return parseIPRoutes(string(out))
	}
	return nil
}

// parseNetstatRoutes は macOS の `netstat -rn -f inet` を読む。宛先は "100.64/10"、"10.77"（略した形はオクテットの数×8）、"default" など。
func parseNetstatRoutes(s string) []osRoute {
	var out []osRoute
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		p, ok := parseBSDDest(f[0])
		if !ok {
			continue
		}
		out = append(out, osRoute{Prefix: p, Iface: f[3]})
	}
	return out
}

func parseBSDDest(d string) (netip.Prefix, bool) {
	if d == "default" {
		return netip.PrefixFrom(netip.IPv4Unspecified(), 0), true
	}
	d, _, _ = strings.Cut(d, "%")
	addr, bitsStr, hasBits := strings.Cut(d, "/")
	parts := strings.Split(addr, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return netip.Prefix{}, false
	}
	var b [4]byte
	for i, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 || v > 255 {
			return netip.Prefix{}, false
		}
		b[i] = byte(v)
	}
	bits := len(parts) * 8
	if hasBits {
		v, err := strconv.Atoi(bitsStr)
		if err != nil || v < 0 || v > 32 {
			return netip.Prefix{}, false
		}
		bits = v
	}
	return netip.PrefixFrom(netip.AddrFrom4(b), bits).Masked(), true
}

// parseIPRoutes は Linux の `ip -4 route show table all` を読む。
func parseIPRoutes(s string) []osRoute {
	var out []osRoute
	for _, line := range strings.Split(s, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if f[0] == "local" || f[0] == "broadcast" || f[0] == "unreachable" || f[0] == "blackhole" || f[0] == "throw" {
			continue
		}
		var p netip.Prefix
		if f[0] == "default" {
			p = netip.PrefixFrom(netip.IPv4Unspecified(), 0)
		} else if strings.Contains(f[0], "/") {
			x, err := netip.ParsePrefix(f[0])
			if err != nil {
				continue
			}
			p = x.Masked()
		} else if a, err := netip.ParseAddr(f[0]); err == nil {
			p = netip.PrefixFrom(a, 32)
		} else {
			continue
		}
		iface := ""
		for i := 1; i+1 < len(f); i++ {
			if f[i] == "dev" {
				iface = f[i+1]
			}
		}
		out = append(out, osRoute{Prefix: p, Iface: iface})
	}
	return out
}

// osRouteClash は、pfx と同じか、その中のもっと細かい経路が、ours 以外のインターフェースにあれば、その経路を返す。
// 既定の経路や、pfx を含むもっと広い経路は問題にしない（pfx の方が細かいので勝つ）。
func osRouteClash(pfx netip.Prefix, routes []osRoute, ours func(iface string) bool) (osRoute, bool) {
	for _, r := range routes {
		if r.Prefix.Bits() >= pfx.Bits() && pfx.Contains(r.Prefix.Addr()) && !ours(r.Iface) {
			if r.Prefix.Bits() == 32 && strings.HasPrefix(r.Iface, "lo") {
				continue
			}
			return r, true
		}
	}
	return osRoute{}, false
}
