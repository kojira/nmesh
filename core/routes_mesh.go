package core

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// 経路（DESIGN §22）：Mesh の中で、名簿の routes から
//   - 自分が via の経路（viaTable、routeTun が受けて OS でつなぐ）と、
//   - 自分が使う側の経路（clientRoutes、WireGuard の AllowedIPs と OS の経路・名前）
// を決める。

// viaRoute は、自分が通す経路の1つ（範囲、名前の末尾、使ってよい端末のメッシュ IP）。
type viaRoute struct {
	prefixes []netip.Prefix
	dns      []string
	users    map[netip.Addr]bool
}

// viaTable は、自分が via の経路の全部。self は、このネットワークでの自分の IP（名前の問い合わせの宛先）。
type viaTable struct {
	self   netip.Addr
	routes []viaRoute
	// 出口（§25）：自分が出口のとき、このネットワークの範囲と、使ってよい端末のメッシュ IP
	mesh      netip.Prefix
	exitUsers map[netip.Addr]bool
}

// active は、自分が通すものがあるか（経路か出口）。
func (v *viaTable) active() bool { return v != nil && (len(v.routes) > 0 || len(v.exitUsers) > 0) }

// inRoute は、dst が自分の経路のどれかの範囲か。
func (v *viaTable) inRoute(dst netip.Addr) bool {
	for _, r := range v.routes {
		if slices.ContainsFunc(r.prefixes, func(p netip.Prefix) bool { return p.Contains(dst) }) {
			return true
		}
	}
	return false
}

// allowsFlow は、src から dst へ、自分が通してよいか：dst がどれかの経路の範囲で、src がその経路を使える。
// または、自分が出口で、src が出口を使え、dst が出口のつないでよい宛先（自分の経路の範囲は経路の決まりだけ、§25）。
func (v *viaTable) allowsFlow(src, dst netip.Addr) bool {
	for _, r := range v.routes {
		if r.users[src] && slices.ContainsFunc(r.prefixes, func(p netip.Prefix) bool { return p.Contains(dst) }) {
			return true
		}
	}
	return v.exitUsers[src] && exitDstAllowed(dst) && !v.mesh.Contains(dst) && !v.inRoute(dst)
}

// claims は、dst が自分の経路の範囲か（名前の問い合わせ：dns のある経路があり、dst が自分の IP の UDP 53）。
// 自分が出口なら、このネットワークの範囲の外の宛先も全部（使えない端末のものは take が捨てる）。
func (v *viaTable) claims(dst netip.Addr, udp53 bool) bool {
	if len(v.exitUsers) > 0 && v.mesh.IsValid() && !v.mesh.Contains(dst) {
		return true
	}
	for _, r := range v.routes {
		if udp53 && dst == v.self && len(r.dns) > 0 {
			return true
		}
		for _, p := range r.prefixes {
			if p.Contains(dst) {
				return true
			}
		}
	}
	return false
}

// dnsUser は、src が名前 name を、自分に引かせてよいか。
func (v *viaTable) dnsUser(src netip.Addr, name string) bool {
	for _, r := range v.routes {
		if !r.users[src] {
			continue
		}
		for _, d := range r.dns {
			if name == d || strings.HasSuffix(name, "."+d) {
				return true
			}
		}
	}
	return false
}

// anyUser は、src がどれかの経路を使えるか（使えない端末には、名前の答えも返さない）。
func (v *viaTable) anyUser(src netip.Addr) bool {
	for _, r := range v.routes {
		if r.users[src] {
			return true
		}
	}
	return false
}

// clientRoute は、この端末が使う側として入れた経路。
type clientRoute struct {
	via      string
	viaPub   string
	viaIP    netip.Addr
	prefixes []netip.Prefix
	dns      []string
}

// RouteStatus は状態に出す経路（§22.2）。
type RouteStatus struct {
	Via     string   `json:"via"`
	CIDRs   []string `json:"cidrs"`             // この端末が入れた範囲（via のときは通している範囲）
	DNS     []string `json:"dns,omitempty"`     // 入れた名前の末尾
	Role    string   `json:"role"`              // "client" か "via"
	Skipped []string `json:"skipped,omitempty"` // 入れなかった範囲と理由
}

// computeRoutes は名簿から経路を決め直す（名簿の適用、起動、ネットワークの変化、オン・オフのとき）。
func (m *Mesh) computeRoutes() {
	m.routeMu.Lock()
	defer m.routeMu.Unlock()
	m.mu.Lock()
	r, me := m.roster, m.me
	optOut := m.st.Cfg.NoRoutes
	filter := m.routeFilter
	tunMode := m.st.Cfg.Mode == "tun"
	tunName := m.tunName
	mode := m.st.Cfg.Mode
	m.mu.Unlock()

	vt := &viaTable{}
	var cands []clientRoute
	var stats []RouteStatus
	if r != nil && me != nil {
		vt.self, _ = netip.ParseAddr(me.IP)
		vt.mesh, _ = netip.ParsePrefix(r.CIDR)
		if me.Exit && exitCapable(mode) && vt.mesh.IsValid() {
			vt.exitUsers = map[netip.Addr]bool{}
			for j := range r.Members {
				if u := &r.Members[j]; exitUser(me, u) {
					if a, err := netip.ParseAddr(u.IP); err == nil {
						vt.exitUsers[a] = true
					}
				}
			}
		}
		for i := range r.Routes {
			rt := &r.Routes[i]
			via := r.byName(rt.Via)
			if via == nil {
				continue
			}
			if via.Pubkey == me.Pubkey {
				vr := viaRoute{prefixes: rt.prefixes(), dns: rt.DNS, users: map[netip.Addr]bool{}}
				for j := range r.Members {
					u := &r.Members[j]
					if r.routeUser(rt, u) {
						if a, err := netip.ParseAddr(u.IP); err == nil {
							vr.users[a] = true
						}
					}
				}
				vt.routes = append(vt.routes, vr)
				stats = append(stats, RouteStatus{Via: via.Name, CIDRs: rt.CIDRs, DNS: rt.DNS, Role: "via"})
				continue
			}
			if !r.routeUser(rt, me) {
				continue
			}
			ip, _ := netip.ParseAddr(via.IP)
			cands = append(cands, clientRoute{via: via.Name, viaPub: via.Pubkey, viaIP: ip, prefixes: rt.prefixes(), dns: rt.DNS})
		}
	}
	m.viaRoutes.Store(vt)

	var osr []osRoute
	if tunMode && len(cands) > 0 && !optOut {
		osr = osRoutesV4()
	}
	var active []clientRoute
	var src []netip.Prefix
	for _, c := range cands {
		st := RouteStatus{Via: c.via, Role: "client", CIDRs: []string{}}
		if optOut {
			for _, p := range c.prefixes {
				st.Skipped = append(st.Skipped, fmt.Sprintf(T("%s: この端末では経路を使わない設定です（nmesh networks routes on で戻す）"), p))
			}
			stats = append(stats, st)
			continue
		}
		keep := c
		keep.prefixes = nil
		for _, p := range c.prefixes {
			reason := ""
			if filter != nil {
				reason = filter(p)
			}
			if reason == "" && slices.ContainsFunc(src, func(o netip.Prefix) bool { return o.Overlaps(p) }) {
				reason = T("ほかの経路と重なります")
			}
			if reason == "" && tunMode {
				if o, clash := osRouteClash(p, osr, func(ifn string) bool { return ifn == tunName && tunName != "" }); clash {
					reason = fmt.Sprintf(T("この端末の OS に、もう %s の経路（%s）があります（Tailscale など）"), o.Prefix, o.Iface)
				}
			}
			if reason != "" {
				st.Skipped = append(st.Skipped, p.String()+": "+reason)
				continue
			}
			keep.prefixes = append(keep.prefixes, p)
			src = append(src, p)
			st.CIDRs = append(st.CIDRs, p.String())
		}
		if len(keep.prefixes) == 0 {
			keep.dns = nil // 範囲を1つも入れなかった経路は、名前も使わない（Tailscale の MagicDNS を横取りしない）
		}
		st.DNS = keep.dns
		stats = append(stats, st)
		if len(keep.prefixes) > 0 {
			active = append(active, keep)
		}
	}

	m.mu.Lock()
	changed := !sameClientRoutes(m.clientRoutes, active)
	m.clientRoutes = active
	m.routeStatus = stats
	m.routeSrc.Store(&src)
	if changed {
		for _, p := range m.peers {
			m.ipcPeerLocked(p, false)
		}
	}
	hook := m.onClientRoutes
	m.mu.Unlock()
	if changed {
		for _, s := range stats {
			if s.Role == "client" {
				if len(s.CIDRs) > 0 {
					m.logf(T("経路: %s を通して %s（名前 %s）"), s.Via, strings.Join(s.CIDRs, ","), strings.Join(s.DNS, ","))
				}
				for _, k := range s.Skipped {
					m.logf(T("経路を入れません（%s を通す）: %s"), s.Via, k)
				}
			}
		}
		if hook != nil {
			hook(active)
		}
	}
	m.computeExit()
}

func sameClientRoutes(a, b []clientRoute) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].viaPub != b[i].viaPub || a[i].viaIP != b[i].viaIP || !slices.Equal(a[i].prefixes, b[i].prefixes) || !slices.Equal(a[i].dns, b[i].dns) {
			return false
		}
	}
	return true
}

// routePrefixesLocked は、相手 pub を通す、この端末が入れた経路の範囲（WireGuard の AllowedIPs に足す）。
func (m *Mesh) routePrefixesLocked(pub string) []netip.Prefix {
	var out []netip.Prefix
	for _, c := range m.clientRoutes {
		if c.viaPub == pub {
			out = append(out, c.prefixes...)
		}
	}
	return out
}

// activeRoutePrefixes は、この端末が使う側として入れた経路の範囲。
func (m *Mesh) activeRoutePrefixes() []netip.Prefix {
	if p := m.routeSrc.Load(); p != nil {
		return *p
	}
	return nil
}

// inClientRoute は、a がこの端末の入れた経路の範囲か。
func (m *Mesh) inClientRoute(a netip.Addr) bool {
	return slices.ContainsFunc(m.activeRoutePrefixes(), func(p netip.Prefix) bool { return p.Contains(a) })
}

// routeDNSFor は、名前 name を引く via（この端末が入れた経路の dns の末尾）を返す。
func (m *Mesh) routeDNSFor(name string) (netip.Addr, bool) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.clientRoutes {
		for _, d := range c.dns {
			if name == d || strings.HasSuffix(name, "."+d) {
				return c.viaIP, true
			}
		}
	}
	return netip.Addr{}, false
}

// forwardRouteDNS は、名前の問い合わせを via へ送り、答えを返す（§22.2）。
func (m *Mesh) forwardRouteDNS(via netip.Addr, req *dns.Msg) *dns.Msg {
	m.mu.Lock()
	ex := m.dnsExchange
	m.mu.Unlock()
	fail := func() *dns.Msg {
		resp := new(dns.Msg)
		resp.SetRcode(req, dns.RcodeServerFailure)
		return resp
	}
	if ex == nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	resp, err := ex(ctx, via, req)
	if err != nil || resp == nil {
		return fail()
	}
	resp.Id = req.Id
	return resp
}

// exchangeConn は、つないだ UDP の c で、名前の問い合わせを1つ送って答えを受け取る。
func exchangeConn(ctx context.Context, c net.Conn, req *dns.Msg) (*dns.Msg, error) {
	defer c.Close()
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(4 * time.Second)
	}
	c.SetDeadline(dl)
	q := req.Copy()
	q.Id = dns.Id()
	b, err := q.Pack()
	if err != nil {
		return nil, err
	}
	if _, err := c.Write(b); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		var resp dns.Msg
		if resp.Unpack(buf[:n]) == nil && resp.Id == q.Id {
			return &resp, nil
		}
	}
}

// resolveRouteName は、経路の名前を via に引いてもらい、IPv4 のアドレスを1つ返す（userspace の SOCKS、§22.2）。
func (m *Mesh) resolveRouteName(name string) (netip.Addr, bool) {
	via, ok := m.routeDNSFor(name)
	if !ok {
		return netip.Addr{}, false
	}
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeA)
	resp := m.forwardRouteDNS(via, q)
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok {
			if ip, ok := netip.AddrFromSlice(a.A.To4()); ok && m.inClientRoute(ip) {
				return ip, true
			}
		}
	}
	return netip.Addr{}, false
}

// ---- via の名前の答え（§22.3） ----

// viaDNSAnswer は、via として、src からの問い合わせ req に答える。nil なら何も返さない（使えない端末）。
func (m *Mesh) viaDNSAnswer(src netip.Addr, req *dns.Msg) *dns.Msg {
	vt := m.viaRoutes.Load()
	if vt == nil || !vt.anyUser(src) {
		return nil
	}
	resp := new(dns.Msg)
	resp.SetReply(req)
	if len(req.Question) != 1 {
		resp.Rcode = dns.RcodeRefused
		return resp
	}
	q := req.Question[0]
	name := strings.ToLower(strings.TrimSuffix(q.Name, "."))
	if !vt.dnsUser(src, name) {
		resp.Rcode = dns.RcodeRefused
		return resp
	}
	resp.RecursionAvailable = true
	if q.Qtype != dns.TypeA {
		return resp // IPv4 だけ（AAAA などは空の答え）
	}
	m.mu.Lock()
	resolve := m.routeResolve
	m.mu.Unlock()
	if resolve == nil {
		resolve = osResolve4
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	ips, err := resolve(ctx, name)
	if err != nil {
		if de, ok := err.(*net.DNSError); ok && de.IsNotFound {
			resp.Rcode = dns.RcodeNameError
		} else {
			resp.Rcode = dns.RcodeServerFailure
		}
		return resp
	}
	for _, ip := range ips {
		if ip.Is4() {
			resp.Answer = append(resp.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: ip.AsSlice()})
		}
	}
	return resp
}

func osResolve4(ctx context.Context, name string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip4", name)
}

// ---- この端末だけ経路を使わない（§22.2） ----

// SetRoutesEnabled は、ネットワークの状態ディレクトリ dir の経路を、この端末で使うか（config.json の no_routes）。
func SetRoutesEnabled(dir string, on bool) error {
	st, err := loadState(dir)
	if err != nil {
		return err
	}
	st.Cfg.NoRoutes = !on
	return st.saveConfig()
}

// routesOptOut は、ネットワークの config.json の no_routes を読む（起動中に CLI が書き換えたとき）。
func routesOptOut(dir string) bool {
	var c struct {
		NoRoutes bool `json:"no_routes"`
	}
	loadJSON(filepath.Join(dir, "config.json"), &c)
	return c.NoRoutes
}
