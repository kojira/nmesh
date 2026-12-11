package core

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
)

// Route は、名簿のメンバー（Via）を通して外のネットワークへ届く経路（DESIGN §22）。
type Route struct {
	Via   string   `json:"via"`             // 通す端末の名前
	CIDRs []string `json:"cidrs"`           // 届く先の範囲（IPv4）
	DNS   []string `json:"dns,omitempty"`   // Via が名前を引く末尾（例 ts.net）
	Users []string `json:"users,omitempty"` // 使ってよい端末の名前。空なら reach が空のメンバー全員
}

// routeReserved は、経路の範囲にできない範囲（§22.1）。
var routeReserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	tunnelDNSRange,
	netip.MustParsePrefix("224.0.0.0/3"),
}

// parseRouteCIDR は経路の範囲を読む（IPv4、予約の範囲と重ならない）。
func parseRouteCIDR(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil || !p.Addr().Is4() {
		return netip.Prefix{}, fmt.Errorf(T("経路の範囲 %q が不正です（IPv4 の CIDR）"), s)
	}
	p = p.Masked()
	for _, r := range routeReserved {
		if p.Overlaps(r) {
			return netip.Prefix{}, fmt.Errorf(T("経路の範囲 %s は、予約の範囲 %s と重なります"), p, r)
		}
	}
	return p, nil
}

// normDNSSuffix は "ts.net." を "ts.net" にする。不正なら空。
func normDNSSuffix(s string) string {
	s = strings.ToLower(strings.Trim(strings.TrimSpace(s), "."))
	if s == "" || len(s) > 253 {
		return ""
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 {
			return ""
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return ""
			}
		}
	}
	return s
}

// prefixes は経路の範囲（読めないものは除く）。
func (rt *Route) prefixes() []netip.Prefix {
	var out []netip.Prefix
	for _, c := range rt.CIDRs {
		if p, err := parseRouteCIDR(c); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// validateRoutes は名簿の経路を確かめる（受け取るときと、管理者が足すとき）。
func (r *Roster) validateRoutes() error {
	netP, _ := netip.ParsePrefix(r.CIDR)
	seenVia := map[string]bool{}
	var seenP []netip.Prefix
	var seenDNS []string
	for _, rt := range r.Routes {
		via := r.byName(rt.Via)
		if via == nil {
			return fmt.Errorf(T("経路の端末が名簿にありません: %s"), rt.Via)
		}
		if seenVia[strings.ToLower(via.Name)] {
			return fmt.Errorf(T("経路の端末が重複: %s"), via.Name)
		}
		seenVia[strings.ToLower(via.Name)] = true
		if len(rt.CIDRs) == 0 {
			return fmt.Errorf(T("%s の経路に範囲がありません"), via.Name)
		}
		for _, c := range rt.CIDRs {
			p, err := parseRouteCIDR(c)
			if err != nil {
				return err
			}
			if netP.IsValid() && p.Overlaps(netP) {
				return fmt.Errorf(T("経路の範囲 %s は、このネットワークの範囲 %s と重なります"), p, r.CIDR)
			}
			for _, o := range seenP {
				if p.Overlaps(o) {
					return fmt.Errorf(T("経路の範囲 %s は、ほかの経路の範囲 %s と重なります"), p, o)
				}
			}
			seenP = append(seenP, p)
		}
		for _, d := range rt.DNS {
			n := normDNSSuffix(d)
			if n == "" || n != d {
				return fmt.Errorf(T("経路の名前の末尾 %q が不正です"), d)
			}
			if domainsClash(n, r.Domain) {
				return fmt.Errorf(T("経路の名前の末尾 %s は、このネットワークのドメイン %s とぶつかります"), n, r.Domain)
			}
			for _, o := range seenDNS {
				if domainsClash(n, o) {
					return fmt.Errorf(T("経路の名前の末尾 %s は、ほかの経路の %s とぶつかります"), n, o)
				}
			}
			seenDNS = append(seenDNS, n)
		}
		for _, u := range rt.Users {
			if strings.TrimSpace(u) == "" {
				return fmt.Errorf(T("%s の経路の users に空の名前"), via.Name)
			}
		}
	}
	return nil
}

// routeUser は、メンバー u が経路 rt を使ってよいか（§22.1）：
// users があればそこに書いた端末だけ、なければ reach が空のメンバー。そのうえで、§20 で via とつながってよいこと。via 自身は使わない。
func (r *Roster) routeUser(rt *Route, u *Member) bool {
	via := r.byName(rt.Via)
	if via == nil || u == nil || u.Pubkey == via.Pubkey {
		return false
	}
	if len(rt.Users) > 0 {
		if !slices.ContainsFunc(rt.Users, func(n string) bool { return strings.EqualFold(n, u.Name) }) {
			return false
		}
	} else if len(u.Reach) > 0 {
		return false
	}
	return canTalk(u, via)
}

// AdminRouteAdd は端末 via を通す経路を足す（同じ via があれば置き換える、§22.1）。
func AdminRouteAdd(dir, via string, cidrs, dnsSuffixes, users []string) (*AdminResult, error) {
	dir, err := netDir(dir)
	if err != nil {
		return nil, err
	}
	st, err := loadState(dir)
	if err != nil {
		return nil, err
	}
	r, err := loadAdminRoster(dir)
	if err != nil {
		return nil, err
	}
	vm := r.byName(via)
	if vm == nil {
		return nil, fmt.Errorf(T("見つかりません: %s"), via)
	}
	rt := Route{Via: vm.Name}
	for _, c := range cidrs {
		if strings.TrimSpace(c) == "" {
			continue
		}
		p, err := parseRouteCIDR(c)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(rt.CIDRs, p.String()) {
			rt.CIDRs = append(rt.CIDRs, p.String())
		}
	}
	if len(rt.CIDRs) == 0 {
		return nil, errors.New(T("範囲がありません（例 100.64.0.0/10）"))
	}
	for _, d := range dnsSuffixes {
		if strings.TrimSpace(d) == "" {
			continue
		}
		n := normDNSSuffix(d)
		if n == "" {
			return nil, fmt.Errorf(T("名前の末尾 %q が不正です（例 ts.net）"), d)
		}
		if !slices.Contains(rt.DNS, n) {
			rt.DNS = append(rt.DNS, n)
		}
	}
	for _, u := range users {
		u = strings.TrimSpace(u)
		if u == "" {
			continue
		}
		um := r.byName(u)
		if um == nil {
			return nil, fmt.Errorf(T("users の端末が名簿にありません: %s"), u)
		}
		if um.Pubkey == vm.Pubkey {
			return nil, fmt.Errorf(T("%s は経路を通す端末なので users に入れられません"), um.Name)
		}
		if !canTalk(um, vm) {
			return nil, fmt.Errorf(T("%s は reach（§20）で %s とつながれないので、この経路を使えません"), um.Name, vm.Name)
		}
		if !slices.Contains(rt.Users, um.Name) {
			rt.Users = append(rt.Users, um.Name)
		}
	}
	var keep []Route
	for _, x := range r.Routes {
		if !strings.EqualFold(x.Via, vm.Name) {
			keep = append(keep, x)
		}
	}
	r.Routes = append(keep, rt)
	if err := r.validateRoutes(); err != nil {
		return nil, err
	}
	return adminPublish(st, r)
}

// AdminRouteRemove は端末 via を通す経路を外す。
func AdminRouteRemove(dir, via string) (*AdminResult, error) {
	dir, err := netDir(dir)
	if err != nil {
		return nil, err
	}
	st, err := loadState(dir)
	if err != nil {
		return nil, err
	}
	r, err := loadAdminRoster(dir)
	if err != nil {
		return nil, err
	}
	var keep []Route
	for _, x := range r.Routes {
		if !strings.EqualFold(x.Via, via) && !(r.byName(via) != nil && strings.EqualFold(x.Via, r.byName(via).Name)) {
			keep = append(keep, x)
		}
	}
	if len(keep) == len(r.Routes) {
		return nil, fmt.Errorf(T("%s を通す経路はありません"), via)
	}
	r.Routes = keep
	return adminPublish(st, r)
}

// adminRouteRun は nmesh admin route add|rm。
func adminRouteRun(dir string, args []string) (*AdminResult, error) {
	usage := T("nmesh admin route add <端末名> <cidr,...> [--dns ts.net,...] [--users 端末名,...] | route rm <端末名>")
	if len(args) == 0 {
		return nil, errors.New(usage)
	}
	switch args[0] {
	case "add":
		fs := flag.NewFlagSet("route add", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		dns := fs.String("dns", "", T("via が名前を引く末尾（カンマ区切り）"))
		users := fs.String("users", "", T("使ってよい端末（カンマ区切り。省くと reach が全員の端末）"))
		pos, err := parseFlagsAnywhere(fs, args[1:])
		if err != nil || len(pos) != 2 {
			return nil, errors.New(usage)
		}
		return AdminRouteAdd(dir, pos[0], splitReach(pos[1]), splitReach(*dns), splitReach(*users))
	case "rm", "remove":
		if len(args) != 2 {
			return nil, errors.New(usage)
		}
		return AdminRouteRemove(dir, args[1])
	}
	return nil, errors.New(usage)
}
