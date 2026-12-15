package core

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/nbd-wtf/go-nostr"
)

// 出口（DESIGN §25）：管理者が名簿で exit を付けたメンバー（Mac・Linux）を通して、端末の IPv4 の通信を全部インターネットへ出す。
//   - 出口の端末：routeTun が、使ってよい端末（reach で出口とつながれるメンバー）からの、メッシュの外の宛先のパケットを受け、
//     自分の OS でつなぐ（§22.3 と同じ netstack。カーネルの転送・pf・NAT は使わない）。
//   - 使う側：どの出口を使うかは端末ごと（ネットワークの config.json の exit。名簿には書かない）。WireGuard の出口の相手の
//     AllowedIPs に 0.0.0.0/0 を足す。iOS（packetflow）は、どのネットワークにも入らない IPv4 をそのネットワークへ渡し、
//     名前はトンネルを通して exitResolver に聞く。userspace は SOCKS が外の宛先と名前を出口へ。tun モードでは使わない。

// exitResolver は、出口を使うときに、メッシュとその経路の外の名前を聞く先（出口を通して届く）。
var exitResolver = netip.MustParseAddr("1.1.1.1")

// exitBlocked は、出口がつながない宛先（メッシュの範囲と、ほかのネットワーク・経路は viaBlocked が断る）。
var exitBlocked = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	tunnelDNSRange,
	netip.MustParsePrefix("224.0.0.0/3"), // マルチキャストと予約、255.255.255.255
}

// exitDstAllowed は、出口が dst へつないでよいか（インターネットと、出口の LAN。ループバックなどは断る）。
func exitDstAllowed(dst netip.Addr) bool {
	if !dst.Is4() {
		return false
	}
	for _, p := range exitBlocked {
		if p.Contains(dst) {
			return false
		}
	}
	return true
}

// exitUser は、メンバー u が出口 x を使ってよいか：x が出口で、u は x 自身でなく、§20 の reach でつながれる。
func exitUser(x, u *Member) bool {
	return x != nil && u != nil && x.Exit && x.Pubkey != u.Pubkey && canTalk(u, x)
}

// exitCapable は、このモードで出口になれるか（iOS の packetflow はならない）。
func exitCapable(mode string) bool { return mode != "packetflow" }

// exitUsable は、このモードで出口を使えるか（tun は OS の既定の経路を変えないので使わない）。
func exitUsable(mode string) bool { return mode != "tun" }

// errExitTun は、tun モードの端末で出口を使おうとしたとき。
var errExitTun error = Msg("tun モードでは出口を使えません（iPhone か userspace のモードで使えます）")

// clientExit は、この端末が使っている出口。
type clientExit struct {
	name string
	pub  string
	ip   netip.Addr
}

// ExitStatus は、この端末が選んだ出口の状態（§25）。
type ExitStatus struct {
	Name      string `json:"name"`
	Active    bool   `json:"active"`            // 外への IPv4 を出口へ送っている
	Connected bool   `json:"connected"`         // 出口と直接つながっている（つながっていなければ、外へは出られない）
	Problem   string `json:"problem,omitempty"` // 使えない理由
}

// computeExit は、名簿とこの端末の設定から、使う出口を決め直す（computeRoutes から）。
func (m *Mesh) computeExit() {
	m.mu.Lock()
	r, me := m.roster, m.me
	choice := m.st.Cfg.Exit
	mode := m.st.Cfg.Mode
	var offers []string
	var next *clientExit
	var st *ExitStatus
	var mesh netip.Prefix
	if r != nil && me != nil {
		mesh, _ = netip.ParsePrefix(r.CIDR)
		for i := range r.Members {
			if x := &r.Members[i]; exitUser(x, me) {
				offers = append(offers, x.Name)
			}
		}
	}
	if choice != "" {
		st = &ExitStatus{Name: choice}
		var x *Member
		if r != nil {
			x = r.byName(choice)
		}
		switch {
		case !exitUsable(mode):
			st.Problem = errExitTun.Error()
		case r == nil || me == nil:
			st.Problem = T("名簿を待っています")
		case x == nil:
			st.Problem = T("名簿にない端末です")
		case !x.Exit:
			st.Problem = T("管理者がこの端末を出口にしていません")
		case !exitUser(x, me):
			st.Problem = T("この端末は reach（§20）で出口とつながれません")
		default:
			ip, _ := netip.ParseAddr(x.IP)
			next = &clientExit{name: x.Name, pub: x.Pubkey, ip: ip}
			st.Name, st.Active = x.Name, true
		}
	}
	old := m.clientExit
	changed := (old == nil) != (next == nil) || old != nil && next != nil && *old != *next
	m.clientExit = next
	m.exitStatus = st
	m.exitOffers = offers
	if next != nil && mesh.IsValid() {
		m.exitOn.Store(&mesh)
	} else {
		m.exitOn.Store(nil)
	}
	if changed {
		for _, p := range m.peers {
			if (old != nil && p.pub == old.pub) || (next != nil && p.pub == next.pub) {
				m.ipcPeerLocked(p, false)
			}
		}
	}
	hook := m.onExit
	m.mu.Unlock()
	if !changed {
		return
	}
	if next != nil {
		m.logf(T("出口: %s を通して外へ出ます（IPv4）"), next.name)
	} else if old != nil {
		m.logf(T("出口: %s を使うのをやめました"), old.name)
	}
	if st != nil && st.Problem != "" {
		m.logf(T("出口 %s を使えません: %s"), st.Name, st.Problem)
	}
	if hook != nil {
		hook(next != nil)
	}
}

// exitSnapshotLocked は、状態に出す出口（つながりは今の時刻で見る）。
func (m *Mesh) exitSnapshotLocked(now time.Time) *ExitStatus {
	if m.exitStatus == nil {
		return nil
	}
	s := *m.exitStatus
	if m.clientExit != nil {
		if p := m.peers[m.clientExit.pub]; p != nil {
			s.Connected = m.liveLocked(p, now)
		}
	}
	return &s
}

// exitActive は、この端末が出口を使っているか。
func (m *Mesh) exitActive() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.clientExit != nil
}

// exitDNS は、メッシュと経路の外の名前を、出口を通して exitResolver に聞く。
// IPv4 だけなので、AAAA には空の答えを返し、ほかの答えからも AAAA を除く（IPv6 で外へ出ようとさせない）。
func (m *Mesh) exitDNS(req *dns.Msg) *dns.Msg {
	if len(req.Question) == 1 && req.Question[0].Qtype == dns.TypeAAAA {
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.RecursionAvailable = true
		return resp
	}
	resp := m.forwardRouteDNS(exitResolver, req)
	strip := func(rrs []dns.RR) []dns.RR {
		var out []dns.RR
		for _, rr := range rrs {
			if _, v6 := rr.(*dns.AAAA); !v6 {
				out = append(out, rr)
			}
		}
		return out
	}
	resp.Answer, resp.Extra = strip(resp.Answer), strip(resp.Extra)
	return resp
}

// resolveExitName は、名前を出口を通して引き、IPv4 のアドレスを1つ返す（userspace の SOCKS）。
func (m *Mesh) resolveExitName(name string) (netip.Addr, bool) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeA)
	resp := m.exitDNS(q)
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok {
			if ip, ok := netip.AddrFromSlice(a.A.To4()); ok && !m.inMesh(ip) {
				return ip, true
			}
		}
	}
	return netip.Addr{}, false
}

// ---- この端末の出口の選択（ネットワークの config.json の exit） ----

// exitChoice は、ネットワークの config.json の exit を読む（起動中に CLI やアプリが書き換えたとき）。
func exitChoice(dir string) string {
	var c struct {
		Exit string `json:"exit"`
	}
	loadJSON(filepath.Join(dir, "config.json"), &c)
	return c.Exit
}

// SetExit は、この端末が使う出口を決める（name が空ならやめる）。sel はネットワーク（CLI の --net と同じ選び方）。
// mode はこの端末のモード。出口は端末に1つなので、ほかのネットワークの選択は消す。名簿で使えない出口は断る。
func SetExit(top, sel, name, mode string) error {
	list, err := ListNetworks(top)
	if err != nil {
		return err
	}
	name = strings.TrimSpace(name)
	if name == "" {
		for _, e := range list {
			if err := writeExitChoice(e.Dir, ""); err != nil {
				return err
			}
		}
		return nil
	}
	if !exitUsable(mode) {
		return errExitTun
	}
	e, err := selectExitNetwork(list, sel, name)
	if err != nil {
		return err
	}
	r, me, err := diskRoster(e.Dir)
	if err != nil {
		return err
	}
	x := r.byName(name)
	switch {
	case x == nil:
		return fmt.Errorf(T("見つかりません: %s"), name)
	case me == nil:
		return errors.New(T("この端末は名簿にありません"))
	case !x.Exit:
		return fmt.Errorf(T("%s は出口ではありません（管理者が nmesh admin exit %s on で出口にします）"), x.Name, x.Name)
	case !exitUser(x, me):
		return fmt.Errorf(T("この端末は reach（§20）で %s とつながれないので、出口に使えません"), x.Name)
	}
	for _, o := range list {
		v := ""
		if o.ID == e.ID {
			v = x.Name
		}
		if err := writeExitChoice(o.Dir, v); err != nil {
			return err
		}
	}
	return nil
}

// selectExitNetwork は、sel が空なら、出口 name のあるネットワークを選ぶ（1つだけのとき）。
func selectExitNetwork(list []NetEntry, sel, name string) (NetEntry, error) {
	if sel != "" || len(list) <= 1 {
		return selectFrom(list, sel)
	}
	var hits []NetEntry
	for _, e := range list {
		if r, _, err := diskRoster(e.Dir); err == nil {
			if x := r.byName(name); x != nil && x.Exit {
				hits = append(hits, e)
			}
		}
	}
	if len(hits) == 1 {
		return hits[0], nil
	}
	return selectFrom(list, sel)
}

func writeExitChoice(dir, name string) error {
	st, err := loadState(dir)
	if err != nil {
		return err
	}
	if st.Cfg.Exit == name {
		return nil
	}
	st.Cfg.Exit = name
	return st.saveConfig()
}

// diskRoster は、ネットワークの状態ディレクトリの、受け取った名簿（検査済み）と、その中の自分。
func diskRoster(dir string) (*Roster, *Member, error) {
	st, err := loadState(dir)
	if err != nil {
		return nil, nil, err
	}
	var ev nostr.Event
	if err := loadJSON(filepath.Join(dir, "roster-event.json"), &ev); err != nil {
		return nil, nil, errors.New(T("名簿をまだ受け取っていません"))
	}
	r, err := acceptRoster(&ev, st.Cfg.Network, st.Cfg.Admins, nil, time.Now())
	if err != nil {
		return nil, nil, err
	}
	return r, r.member(st.Pub), nil
}

// SetExit は、この端末が使う出口を決め（SetExit）、動いているネットワークに止めずに反映する。
func (n *Node) SetExit(sel, name string) error {
	n.netsMu.Lock()
	defer n.netsMu.Unlock()
	if err := SetExit(n.top, sel, name, n.cfg.Mode); err != nil {
		return err
	}
	for _, r := range n.runs() {
		r.m.reloadExit()
	}
	return nil
}

// reloadExit は、config.json の exit を読み直して、出口を決め直す。
func (m *Mesh) reloadExit() {
	c := exitChoice(m.st.Dir)
	m.mu.Lock()
	m.st.Cfg.Exit = c
	m.mu.Unlock()
	m.computeExit()
}

// exitRun は、出口を使っているネットワーク（なければ nil）。
func (n *Node) exitRun() *Mesh {
	for _, r := range n.runs() {
		if r.m.exitActive() {
			return r.m
		}
	}
	return nil
}

// exitRoute は、メッシュとその経路の外の行き先（IP か名前）を、出口を使っているネットワークへ（userspace の SOCKS、§25）。
func (n *Node) exitRoute(host string) (*Mesh, netip.Addr, error) {
	m := n.exitRun()
	if m == nil {
		return nil, netip.Addr{}, errors.New(T("出口を使っていません"))
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	ip, err := netip.ParseAddr(host)
	if err != nil {
		if n.exitDNSFor(host) == nil {
			return nil, netip.Addr{}, errors.New(T("メッシュ内の端末ではありません"))
		}
		var ok bool
		if ip, ok = m.resolveExitName(host); !ok {
			return nil, netip.Addr{}, fmt.Errorf(T("出口を通して名前を引けません: %s"), host)
		}
	}
	if !exitDstAllowed(ip) {
		return nil, netip.Addr{}, fmt.Errorf(T("出口ではつながない宛先です: %s"), ip)
	}
	return m, ip, nil
}
