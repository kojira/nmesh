package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.zx2c4.com/wireguard/tun"
)

// Node は、この端末の nmesh を、プロセスの中で起動・停止するための入口（DESIGN §21.6）。
// オンのネットワークごとに今の Mesh を1つずつ動かし、端末に1つのもの（DNS の答え役、SOCKS、status.json、
// packetflow の振り分け役）を持つ。1つのネットワークが止まっても（名簿の検査の失敗、ぶつかり）、ほかは動き続ける。
// CLI（nmesh up）も iOS の拡張も、これを使う。シグナルや ctl.sock は使う側が持つ。
type Node struct {
	top    string
	over   []byte // Start に渡された設定（各ネットワークの設定にも重ねる）
	cfg    Config // 端末の設定（mode、socks、dns、dns_install、mtu）
	logFn  func(string)
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	err    error
	ready  chan struct{} // どれか1つのネットワークで WireGuard が起動したら閉じる

	mu     sync.Mutex
	nets   map[string]*netRun
	router *Router // packetflow
	writer func([]byte)
	ended  bool

	serveMu sync.Mutex // ServeAdd・ServeRemove を1つずつ
	adminMu sync.Mutex // Admin を1つずつ
	netsMu  sync.Mutex // SetEnabled・ReloadNetworks を1つずつ

	alertMu sync.Mutex
	alert   alertState // 接続が切れたときの通知（alert.go、§26）
}

// netRun は、動かしている1つのネットワーク。
type netRun struct {
	id     string
	dir    string
	m      *Mesh
	cancel context.CancelFunc
	done   chan struct{}
	err    error
}

// lanCheck は LAN の検査に使うインターフェースの一覧（テストで差し替える）。
var lanCheck = lanPrefixes

// Start は dir（一番上の状態ディレクトリ。前の形なら、ここで1回だけ移す）のオンのネットワークを起動する。
// configJSON（空でもよい）の項目は、端末の設定と、各ネットワークの設定の上に重ねる。
// 設定や鍵が足りないときは、ここでエラーを返す。起動後のエラーは Wait で受け取る。
// logf が nil なら log パッケージへ出す。
func Start(dir string, configJSON []byte, logf func(string)) (*Node, error) {
	if topOf(dir) != "" {
		dir = topOf(dir)
	}
	if _, err := Migrate(dir); err != nil {
		return nil, err
	}
	cfg := defaultDeviceConfig()
	if err := loadJSON(filepath.Join(dir, "config.json"), &cfg); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if len(configJSON) > 0 {
		if err := json.Unmarshal(configJSON, &cfg); err != nil {
			return nil, fmt.Errorf(T("設定の JSON が不正: %w"), err)
		}
	}
	if cfg.MTU == 0 {
		cfg.MTU = 1280
	}
	switch cfg.Mode {
	case "userspace", "", "tun", "packetflow":
	default:
		return nil, fmt.Errorf(T("不明なモード: %s"), cfg.Mode)
	}
	list, err := ListNetworks(dir)
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, ErrNoNetwork
	}
	ctx, cancel := context.WithCancel(context.Background())
	n := &Node{top: dir, over: configJSON, cfg: cfg, logFn: logf, ctx: ctx, cancel: cancel, done: make(chan struct{}),
		ready: make(chan struct{}), nets: map[string]*netRun{}}
	if cfg.Mode == "packetflow" {
		n.router = NewRouter(TunnelDNSIP, n.dnsAnswer)
		n.router.SetLogger(n.logf)
		n.router.slowDNS = func(pkt []byte) bool {
			name := dnsQuestionName(pkt)
			for _, r := range n.runs() {
				if _, ok := r.m.routeDNSFor(name); ok {
					return true
				}
			}
			// 出口を通して引く名前（§25）と、外の DNS へ渡す名前（Android、§27）
			return n.exitDNSFor(name) != nil || upstreamDNSOn() && !n.meshName(name)
		}
	}
	// 先に全部を確かめる（ネットワークが1つだけなら、今までどおりここでエラーを返す）
	var starts []*Mesh
	var errs []string
	for _, e := range list {
		if !e.Enabled {
			continue
		}
		m, err := n.newNetMesh(e)
		if err != nil {
			if len(list) == 1 {
				cancel()
				return nil, err
			}
			errs = append(errs, fmt.Sprintf("%s: %v", displayName(e), err))
			continue
		}
		starts = append(starts, m)
	}
	if len(starts) == 0 && len(errs) > 0 {
		cancel()
		return nil, errors.New(strings.Join(errs, "\n"))
	}
	for _, s := range errs {
		n.logf(T("このネットワークは起動しません: %s"), s)
	}
	if cfg.DNS != "" && cfg.Mode != "packetflow" {
		if err := n.startDNS(cfg.DNS); err != nil {
			n.logf(T("DNS を起動できません: %v"), err)
		}
	}
	if (cfg.Mode == "userspace" || cfg.Mode == "") && cfg.Socks != "" {
		if err := n.startSocks(cfg.Socks); err != nil {
			cancel()
			return nil, err
		}
	}
	for _, m := range starts {
		n.run(m)
	}
	if n.alertsEnabled() {
		n.alert.sender = newAlertSender(ctx, n.logf)
		n.refreshAlertConfig(true)
	}
	go n.statusLoop()
	go func() {
		<-ctx.Done()
		n.mu.Lock()
		rs := make([]*netRun, 0, len(n.nets))
		for _, r := range n.nets {
			rs = append(rs, r)
		}
		n.mu.Unlock()
		for _, r := range rs {
			<-r.done
		}
		n.writeStatus()
		close(n.done)
	}()
	return n, nil
}

func (n *Node) logf(format string, a ...any) {
	if n.logFn != nil {
		n.logFn(fmt.Sprintf(format, a...))
		return
	}
	log.Printf(format, a...)
}

// newNetMesh は、ネットワーク e の Mesh を用意する（起動の前の検査まで）。
func (n *Node) newNetMesh(e NetEntry) (*Mesh, error) {
	st, err := loadState(e.Dir)
	if err != nil {
		return nil, err
	}
	if len(n.over) > 0 {
		if err := json.Unmarshal(n.over, &st.Cfg); err != nil {
			return nil, fmt.Errorf(T("設定の JSON が不正: %w"), err)
		}
	}
	// 端末の項目は Node のもの
	st.Cfg.Mode, st.Cfg.Socks, st.Cfg.DNS, st.Cfg.DNSInstall, st.Cfg.MTU = n.cfg.Mode, "", n.cfg.DNS, n.cfg.DNSInstall, n.cfg.MTU
	if n.cfg.Mode == "packetflow" {
		st.Cfg.DNS = ""
	}
	if n.cfg.Mode == "userspace" || n.cfg.Mode == "" {
		if err := validateForwards(st.Cfg.Forward); err != nil {
			return nil, err
		}
	}
	m := newMesh(st)
	m.inNode = true
	name := e.Name
	if name == "" {
		name = e.ID
	}
	m.logFn = func(s string) { n.logf("[%s] %s", name, s) }
	// 範囲が分かっていた（招待の cidr、作ったとき、前に名簿を受け取った）なら、LAN と予約の範囲は参加のときに確かめてある。
	// 名簿で初めて分かったときだけ、LAN と予約の範囲も確かめる（動いていたネットワークを、起動のときの LAN で止めない）
	known := st.Cfg.CIDR != ""
	m.preUp = func(r *Roster) error {
		if err := n.conflictFor(e.ID, r, !known && !m.cachedRoster); err != nil {
			return err
		}
		if !known {
			if err := recordRange(e.Dir, r.CIDR, r.Domain); err != nil {
				m.logf(T("config.json に範囲を書けません: %v"), err)
			}
		}
		return nil
	}
	m.routeFilter = func(p netip.Prefix) string { return n.routeConflict(e.ID, p) }
	m.viaDeny = func(a netip.Addr) bool { return n.otherNetworkHas(e.ID, a) }
	if err := m.check(); err != nil {
		return nil, err
	}
	return m, nil
}

// conflictFor は、ネットワーク id の名簿 r が、この端末のほかのネットワークと LAN にぶつからないか（§21.2）。
// ほかのネットワークは、先に参加したものだけと比べる（前の版の招待で範囲が分からず、名簿でぶつかったとき、
// 後から入った方だけを止める。起動の順によらず、同じ方が止まる）。
func (n *Node) conflictFor(id string, r *Roster, checkLAN bool) error {
	all, _ := ListNetworks(n.top)
	var self NetEntry
	for _, e := range all {
		if e.ID == id {
			self = e
		}
	}
	var others []NetEntry
	for _, e := range all {
		if e.ID != id && (e.joined.Before(self.joined) || e.joined.Equal(self.joined) && e.ID < id) {
			others = append(others, e)
		}
	}
	n.mu.Lock()
	for i := range others {
		if run := n.nets[others[i].ID]; run != nil {
			run.m.mu.Lock()
			if run.m.roster != nil {
				others[i].CIDR, others[i].Domain, others[i].Name = run.m.roster.CIDR, run.m.roster.Domain, run.m.roster.Name
			}
			run.m.mu.Unlock()
		}
	}
	n.mu.Unlock()
	if !checkLAN {
		return checkNetworkConflicts(r.CIDR, r.Domain, id, others)
	}
	return checkConflicts(r.CIDR, r.Domain, id, others, lanCheck(n.ownIPs()))
}

// recordRange は、名簿で分かった範囲とドメインを、ネットワークの config.json に書く（ほかの項目はそのまま）。
func recordRange(dir, cidr, domain string) error {
	p := filepath.Join(dir, "config.json")
	var raw map[string]json.RawMessage
	if err := loadJSON(p, &raw); err != nil {
		return err
	}
	raw["cidr"], _ = json.Marshal(cidr)
	raw["domain"], _ = json.Marshal(domain)
	return saveJSON(p, raw, 0600)
}

// ownIPs は、この端末の各ネットワークでの自分の IP（LAN の検査から除く、nmesh 自身が作ったもの）。
// 動いていないネットワークの IP も（オフにした直後や iOS の設定のやり直しの前は、まだインターフェースに残る）。
func (n *Node) ownIPs() []netip.Prefix {
	var out []netip.Prefix
	l, _ := ListNetworks(n.top)
	for _, e := range l {
		if e.Me != nil {
			if a, err := netip.ParseAddr(e.Me.IP); err == nil {
				out = append(out, netip.PrefixFrom(a, 32))
			}
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	for _, r := range n.nets {
		if a := r.m.selfIP.Load(); a != nil {
			out = append(out, netip.PrefixFrom(*a, 32))
		}
	}
	return out
}

// run は Mesh を動かす。終わったら（エラーで止まり、ほかに動いているものがなければ）Node も終わる。
func (n *Node) run(m *Mesh) {
	id := m.st.Cfg.Network
	ctx, cancel := context.WithCancel(n.ctx)
	r := &netRun{id: id, dir: m.st.Dir, m: m, cancel: cancel, done: make(chan struct{})}
	var mk func(m *Mesh, me *Member) (tun.Device, error)
	switch n.cfg.Mode {
	case "userspace", "":
		mk = userspaceMode(ctx)
	case "tun":
		mk = tunMode
	case "packetflow":
		mk = n.packetflowMode
	}
	n.mu.Lock()
	n.nets[id] = r
	n.mu.Unlock()
	go func() {
		select {
		case <-m.ready:
			n.mu.Lock()
			select {
			case <-n.ready:
			default:
				close(n.ready)
			}
			n.mu.Unlock()
		case <-ctx.Done():
		}
	}()
	go func() {
		err := m.Run(ctx, mk)
		if n.router != nil {
			n.router.Remove(id)
		}
		r.err = err
		close(r.done)
		if err != nil && ctx.Err() == nil {
			m.logf(T("止まりました: %v"), err)
			n.mu.Lock()
			alive := false
			for _, o := range n.nets {
				select {
				case <-o.done:
				default:
					alive = true
				}
			}
			if !alive && n.err == nil {
				n.err = err
			}
			n.mu.Unlock()
			if !alive {
				n.cancel()
			}
		}
	}()
}

// Stop は止まるまで待つ。何度呼んでもよい。
func (n *Node) Stop() {
	n.cancel()
	<-n.done
}

// Wait は止まるまで待ち、Run のエラーを返す。
func (n *Node) Wait() error {
	<-n.done
	return n.err
}

// Done は止まったら閉じる。
func (n *Node) Done() <-chan struct{} { return n.done }

// Ready は、どれか1つのネットワークで WireGuard が起動したら閉じる（名簿に自分が載るまでは閉じない）。
func (n *Node) Ready() <-chan struct{} { return n.ready }

// NodeStatus は status.json と Node.Status の形（{"networks":[…]}）。
type NodeStatus struct {
	Updated  string       `json:"updated"`
	Mode     string       `json:"mode"`
	DNSIP    string       `json:"dns_ip,omitempty"` // packetflow: トンネルの中で DNS に答えるアドレス（全部のネットワーク）
	Networks []Status     `json:"networks"`
	Mem      *MemStats    `json:"mem,omitempty"`
	Alert    *AlertStatus `json:"alert,omitempty"` // 接続が切れたときの通知（§26。URL は出さない）
}

func (n *Node) snapshot() NodeStatus {
	s := NodeStatus{Updated: time.Now().Format(time.RFC3339), Mode: n.cfg.Mode, Networks: []Status{}}
	if n.router != nil {
		s.DNSIP = TunnelDNSIP.String()
	}
	s.Alert = n.alertStatus()
	list, _ := ListNetworks(n.top)
	n.mu.Lock()
	runs := map[string]*netRun{}
	for k, v := range n.nets {
		runs[k] = v
	}
	n.mu.Unlock()
	for _, e := range list {
		r := runs[e.ID]
		if r == nil {
			s.Networks = append(s.Networks, Status{Updated: s.Updated, Network: e.ID, Name: e.Name, Domain: e.Domain, CIDR: e.CIDR,
				Me: e.Me, Mode: n.cfg.Mode, Port: uint16(e.Port), Enabled: e.Enabled, Peers: []PeerStatus{}})
			continue
		}
		st := r.m.snapshot()
		st.Enabled = e.Enabled
		select {
		case <-r.done:
			st.Running = false
			if r.err != nil {
				st.Error = r.err.Error()
			}
		default:
		}
		if st.Running && st.CIDR != "" {
			st.Warning = lanWarning(st.CIDR, n.ownIPs())
		}
		s.Networks = append(s.Networks, st)
	}
	return s
}

// lanWarning は、動いている間に LAN の方が範囲に重なったときの警告（止めない、§21.2）。
func lanWarning(cidr string, own []netip.Prefix) string {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return ""
	}
	for _, l := range lanCheck(own) {
		if p.Contains(l.Prefix.Addr()) {
			return fmt.Sprintf(T("この端末の LAN（%s、%s）が範囲 %s と重なっています。重なったアドレスへは届きません"), l.Name, l.Prefix.Masked(), cidr)
		}
	}
	return ""
}

// Status は status.json と同じ形の JSON（mem 付き）。
func (n *Node) Status() []byte {
	s := n.snapshot()
	s.Mem = readMemStats()
	b, _ := json.Marshal(s)
	return b
}

func (n *Node) writeStatus() {
	s := n.snapshot()
	if os.Getenv("NMESH_DEBUG_MEM") == "1" {
		s.Mem = readMemStats()
	}
	saveJSON(filepath.Join(n.top, "status.json"), s, 0644)
}

func (n *Node) statusLoop() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	lastWarn := map[string]string{}
	for {
		select {
		case <-n.ctx.Done():
			return
		case <-t.C:
		}
		s := n.snapshot()
		saveJSON(filepath.Join(n.top, "status.json"), s, 0644)
		if n.alertsEnabled() {
			n.checkAlerts(time.Now(), s)
		}
		for _, x := range s.Networks {
			if x.Warning != lastWarn[x.Network] && x.Warning != "" {
				n.logf(T("[%s] 警告: %s"), x.Name, x.Warning)
			}
			lastWarn[x.Network] = x.Warning
		}
	}
}

// NetworkChanged は、ネットワークが変わったことを、動いている全部のネットワークに知らせる（netchange.go）。
func (n *Node) NetworkChanged() {
	for _, r := range n.runs() {
		select {
		case r.m.netCh <- struct{}{}:
		default:
		}
	}
}

func (n *Node) runs() []*netRun {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]*netRun, 0, len(n.nets))
	for _, r := range n.nets {
		select {
		case <-r.done:
			continue
		default:
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].id < out[j].id })
	return out
}

// pick は --net（ctl.sock の net）で、動いているネットワークを選ぶ。sel が空なら、1つだけのときそれ。
func (n *Node) pick(sel string) (*netRun, error) {
	list, err := ListNetworks(n.top)
	if err != nil {
		return nil, err
	}
	e, err := selectFrom(list, sel)
	if err != nil {
		return nil, err
	}
	n.mu.Lock()
	r := n.nets[e.ID]
	n.mu.Unlock()
	if r == nil {
		return nil, fmt.Errorf(T("ネットワーク %s は動いていません（オフ、または起動できませんでした）"), displayName(e))
	}
	return r, nil
}

// Reload は、管理コマンドが書いた名簿と鍵を読み直し、メンバーへ合図を送る。net が空なら、動いている全部。
func (n *Node) Reload(ctx context.Context, net string) error {
	if net == "" {
		for _, r := range n.runs() {
			r.m.reload(ctx)
		}
		return nil
	}
	r, err := n.pick(net)
	if err != nil {
		return err
	}
	r.m.reload(ctx)
	return nil
}

// Admin は admin add|reach|remove|show（AdminRun）を、net のネットワークの状態ディレクトリで実行し、
// 名簿を変えたら読み直してメンバーへ合図を送る（ctl.sock の /admin が使う、DESIGN §20、§21.9）。
func (n *Node) Admin(ctx context.Context, net string, args []string) (*AdminResult, error) {
	n.adminMu.Lock()
	defer n.adminMu.Unlock()
	list, err := ListNetworks(n.top)
	if err != nil {
		return nil, err
	}
	e, err := selectFrom(list, net)
	if err != nil {
		return nil, err
	}
	res, err := AdminRun(e.Dir, args)
	if err == nil && args[0] != "show" {
		n.mu.Lock()
		r := n.nets[e.ID]
		n.mu.Unlock()
		if r != nil {
			r.m.reload(ctx)
		}
	}
	return res, err
}

// Ping はメッシュ内の端末へ ping する（userspace と packetflow のとき）。net が空なら、宛先から選ぶ。
func (n *Node) Ping(ctx context.Context, net, to string) (netip.Addr, time.Duration, error) {
	var m *Mesh
	var ip netip.Addr
	if net != "" {
		r, err := n.pick(net)
		if err != nil {
			return netip.Addr{}, 0, err
		}
		m = r.m
		a, ok := m.resolve(to)
		if !ok || !m.inMesh(a) {
			return netip.Addr{}, 0, errors.New(T("メッシュ内の端末ではありません"))
		}
		ip = a
	} else {
		var err error
		m, ip, err = n.route(to)
		if err != nil {
			return netip.Addr{}, 0, err
		}
	}
	select {
	case <-m.ready:
	default:
		return ip, 0, errors.New(T("まだつながっていません"))
	}
	if m.pingFn == nil {
		return ip, 0, errors.New(T("TUN モードでは OS の ping を使ってください"))
	}
	d, err := m.pingFn(ctx, ip)
	if err != nil {
		return ip, 0, fmt.Errorf(T("応答なし: %v"), err)
	}
	return ip, d, nil
}

// route は行き先（IP、端末名.ドメイン、端末名）から、ネットワークと IP を選ぶ（§21.2）。
// ドメインのない端末名が2つのネットワークにあれば、あいまいなので断る。
func (n *Node) route(host string) (*Mesh, netip.Addr, error) {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	runs := n.runs()
	if a, err := netip.ParseAddr(host); err == nil {
		for _, r := range runs {
			if r.m.inMesh(a) {
				return r.m, a, nil
			}
		}
		for _, r := range runs {
			if r.m.inClientRoute(a) { // 経路の範囲（§22.2）
				return r.m, a, nil
			}
		}
		return nil, netip.Addr{}, errors.New(T("メッシュ内の端末ではありません"))
	}
	for _, r := range runs {
		if _, ok := r.m.routeDNSFor(host); ok { // 経路の名前（§22.2）：via に引いてもらう
			if a, ok := r.m.resolveRouteName(host); ok {
				return r.m, a, nil
			}
			return nil, netip.Addr{}, errors.New(T("経路の名前を引けません"))
		}
	}
	// 端末名.ドメイン：ドメインで選ぶ
	for _, r := range runs {
		r.m.mu.Lock()
		dom := ""
		if r.m.roster != nil {
			dom = strings.ToLower(r.m.roster.Domain)
		}
		r.m.mu.Unlock()
		if dom != "" && strings.HasSuffix(host, "."+dom) {
			if a, ok := r.m.resolve(host); ok && r.m.inMesh(a) {
				return r.m, a, nil
			}
			return nil, netip.Addr{}, errors.New(T("メッシュ内の端末ではありません"))
		}
	}
	var hits []*Mesh
	var ip netip.Addr
	for _, r := range runs {
		if a, ok := r.m.resolve(host); ok && r.m.inMesh(a) {
			hits = append(hits, r.m)
			ip = a
		}
	}
	switch len(hits) {
	case 0:
		return nil, netip.Addr{}, errors.New(T("メッシュ内の端末ではありません"))
	case 1:
		return hits[0], ip, nil
	}
	return nil, netip.Addr{}, ambiguousHostError{fmt.Errorf(T("%s は %d つのネットワークにあります（端末名.ドメイン で指定してください）"), host, len(hits))}
}

// exitDNSFor は、name を出口を通して引くなら、出口を使っているネットワーク（どのドメインでも、経路の名前でもないとき、§25）。
func (n *Node) exitDNSFor(name string) *Mesh {
	m := n.exitRun()
	if m == nil || name == "" || n.meshName(name) {
		return nil
	}
	return m
}

// meshName は、name がどれかのネットワークのドメインか、経路の名前の末尾か（その場で答える名前）。
func (n *Node) meshName(name string) bool {
	for _, r := range n.runs() {
		r.m.mu.Lock()
		dom := ""
		if r.m.roster != nil {
			dom = strings.ToLower(r.m.roster.Domain)
		}
		r.m.mu.Unlock()
		if dom != "" && (name == dom || strings.HasSuffix(name, "."+dom)) {
			return true
		}
		if _, ok := r.m.routeDNSFor(name); ok {
			return true
		}
	}
	return false
}

// ---- 端末に1つの DNS（§21.3） ----

// dnsAnswer は、問い合わせの名前の末尾で、そのネットワークの名簿を引く。どのドメインでもなければ REFUSED。
func (n *Node) dnsAnswer(req *dns.Msg) *dns.Msg {
	if len(req.Question) == 1 {
		name := strings.ToLower(strings.TrimSuffix(req.Question[0].Name, "."))
		for _, r := range n.runs() {
			r.m.mu.Lock()
			dom := ""
			if r.m.roster != nil {
				dom = strings.ToLower(r.m.roster.Domain)
			}
			running := r.m.conflict == ""
			r.m.mu.Unlock()
			if running && dom != "" && (name == dom || strings.HasSuffix(name, "."+dom)) {
				return r.m.dnsAnswer(req)
			}
		}
		// 経路の名前の末尾（§22.2）：via に引いてもらう
		for _, r := range n.runs() {
			if via, ok := r.m.routeDNSFor(name); ok {
				return r.m.forwardRouteDNS(via, req)
			}
		}
		// 出口を使っているなら、ほかの名前は出口を通して引く（§25）
		if m := n.exitDNSFor(name); m != nil {
			return m.exitDNS(req)
		}
	}
	// Android：ほかの名前は外へ出るネットワークの DNS へ（§27）。出口を使っているときは、上で出口へ渡している
	if upstreamDNSOn() && n.exitRun() == nil {
		return forwardUpstream(req)
	}
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	resp.Rcode = dns.RcodeRefused
	return resp
}

func (n *Node) startDNS(addr string) error {
	h := dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) { w.WriteMsg(n.dnsAnswer(req)) })
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fmt.Errorf("DNS %s: %w", addr, err)
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		pc.Close()
		return fmt.Errorf("DNS %s: %w", addr, err)
	}
	us, ts := &dns.Server{PacketConn: pc, Handler: h}, &dns.Server{Listener: l, Handler: h}
	go us.ActivateAndServe()
	go ts.ActivateAndServe()
	go func() {
		<-n.ctx.Done()
		us.Shutdown()
		ts.Shutdown()
		pc.Close()
		l.Close()
	}()
	n.logf(T("DNS: %s（各ネットワークのドメインの名前だけに答えます）"), addr)
	return nil
}

// ---- 端末に1つの SOCKS（userspace、§21.2） ----

func (n *Node) startSocks(addr string) error {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("socks %s: %w", addr, err)
	}
	n.logf(T("SOCKS5: %s（メッシュ内の IP か名前へ接続）"), addr)
	go func() {
		<-n.ctx.Done()
		l.Close()
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go socksServe(c, n.socksPick)
		}
	}()
	return nil
}

func (n *Node) socksPick(host string) (netip.Addr, func(context.Context, netip.AddrPort) (net.Conn, error), bool) {
	m, ip, err := n.route(host)
	if err != nil {
		if errors.As(err, new(ambiguousHostError)) {
			n.logf("SOCKS: %v", err)
			return netip.Addr{}, nil, false
		}
		// 出口（§25）：メッシュとその経路の外の宛先は、出口を使っているネットワークへ
		if m, ip, err = n.exitRoute(host); err != nil {
			return netip.Addr{}, nil, false
		}
	}
	m.mu.Lock()
	dial := m.dialFn
	m.mu.Unlock()
	return ip, dial, dial != nil
}

// ---- ネットワークの一覧、オン・オフ、足す・外す（§21.6） ----

// Networks は、この端末のネットワークの一覧（動いているものは、つながっている数とぶつかりも）。
func (n *Node) Networks() []NetEntry {
	list, _ := ListNetworks(n.top)
	s := n.snapshot()
	byID := map[string]Status{}
	for _, x := range s.Networks {
		byID[x.Network] = x
	}
	for i := range list {
		x := byID[list[i].ID]
		list[i].Running = x.Running
		list[i].Conflict = x.Conflict
		for _, p := range x.Peers {
			if p.StateCode == "direct" || p.StateCode == "relayed" {
				list[i].Peers++
			}
		}
	}
	return list
}

// SetEnabled はネットワークをオン・オフする（config.json に書き、止めずに反映、§21.7）。
func (n *Node) SetEnabled(sel string, on bool) error {
	n.netsMu.Lock()
	defer n.netsMu.Unlock()
	list, err := ListNetworks(n.top)
	if err != nil {
		return err
	}
	e, err := selectFrom(list, sel)
	if err != nil {
		return err
	}
	if err := SetEnabled(e.Dir, on); err != nil {
		return err
	}
	return n.syncNetworksLocked()
}

// ReloadNetworks は状態ディレクトリを読み直し、足されたネットワークを起動し、なくなった・オフのものを止める
// （join・leave・create のあと、ctl.sock の /networks/reload）。
func (n *Node) ReloadNetworks() error {
	n.netsMu.Lock()
	defer n.netsMu.Unlock()
	return n.syncNetworksLocked()
}

func (n *Node) syncNetworksLocked() error {
	if n.ctx.Err() != nil {
		return errors.New(T("止まっています"))
	}
	list, err := ListNetworks(n.top)
	if err != nil {
		return err
	}
	want := map[string]NetEntry{}
	for _, e := range list {
		if e.Enabled {
			want[e.ID] = e
		}
	}
	n.mu.Lock()
	var stop []*netRun
	for id, r := range n.nets {
		if _, ok := want[id]; !ok {
			stop = append(stop, r)
			delete(n.nets, id)
		}
	}
	var start []NetEntry
	for id, e := range want {
		r := n.nets[id]
		if r == nil {
			start = append(start, e)
			continue
		}
		select {
		case <-r.done: // 止まっていたもの（エラー）は、もう一度起動する
			delete(n.nets, id)
			start = append(start, e)
		default:
		}
	}
	n.mu.Unlock()
	for _, r := range stop {
		r.cancel()
		<-r.done
		r.m.logf("%s", T("止めました"))
	}
	var errs []string
	for _, e := range start {
		m, err := n.newNetMesh(e)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", displayName(e), err))
			continue
		}
		n.run(m)
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "\n"))
	}
	return nil
}

// ---- packetflow モード（iOS、§21.2 の振り分け役） ----

// SetPacketWriter は、メッシュから OS へ渡すパケットの受け取り先（packetflow モード）。
// 渡すスライスは呼び出しの間だけ有効。
func (n *Node) SetPacketWriter(w func([]byte)) {
	n.mu.Lock()
	n.writer = w
	n.mu.Unlock()
	if n.router != nil {
		n.router.SetWriter(w)
	}
}

// WritePacket は OS から来たパケットをメッシュへ入れる（packetflow モード）。
func (n *Node) WritePacket(pkt []byte) error {
	if n.router == nil {
		return errors.New(T("packetflow モードではありません"))
	}
	err := n.router.Inject(pkt)
	if err == errNoRoute {
		return errors.New(T("まだ起動していません（packetflow モードで、名簿を待っている間など）"))
	}
	return err
}

func (n *Node) packetflowMode(m *Mesh, me *Member) (tun.Device, error) {
	m.mu.Lock()
	cidr, domain, id := m.roster.CIDR, m.roster.Domain, m.st.Cfg.Network
	m.mu.Unlock()
	pfx, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, err
	}
	t := NewPacketTun(m.st.Cfg.MTU)
	self, _ := netip.ParseAddr(me.IP)
	n.router.Add(id, pfx, self, t)
	m.mu.Lock()
	m.dnsIP = TunnelDNSIP.String()
	m.dnsExchange = func(ctx context.Context, via netip.Addr, req *dns.Msg) (*dns.Msg, error) {
		q := req.Copy()
		q.Id = dns.Id()
		b, err := q.Pack()
		if err != nil {
			return nil, err
		}
		body, err := t.Exchange(ctx, self, via, b)
		if err != nil {
			return nil, err
		}
		var resp dns.Msg
		if err := resp.Unpack(body); err != nil {
			return nil, err
		}
		return &resp, nil
	}
	m.onClientRoutes = func(active []clientRoute) {
		var ps []netip.Prefix
		for _, c := range active {
			ps = append(ps, c.prefixes...)
		}
		n.router.SetRoutes(id, ps)
	}
	m.onExit = func(on bool) { n.router.SetExit(id, on) }
	m.mu.Unlock()
	m.pingFn = func(ctx context.Context, dst netip.Addr) (time.Duration, error) { return t.Ping(ctx, self, dst) }
	m.logf(T("packetflow: %s（経路 %s、DNS %s で *.%s）"), me.IP, cidr, TunnelDNSIP, domain)
	return t, nil
}

// lastHost は IPv4 の範囲の、ブロードキャストの1つ前のアドレス（10.77.0.0/16 なら 10.77.255.254）。
func lastHost(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= (1<<(32-p.Bits()) - 1)
	v--
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// ---- 経路（§22） ----

// routeConflict は、ネットワーク id の経路の範囲 p を、この端末で入れない理由（なければ空）：
// この端末のどれかの nmesh のネットワークの範囲、ほかのネットワークが入れた経路、LAN、198.18/15 と重なる。
func (n *Node) routeConflict(id string, p netip.Prefix) string {
	if p.Overlaps(tunnelDNSRange) {
		return fmt.Sprintf(T("nmesh が使う予約の範囲（%s）と重なります"), tunnelDNSRange)
	}
	list, _ := ListNetworks(n.top)
	for _, e := range list {
		cidr := e.CIDR
		if run := n.runOf(e.ID); run != nil {
			run.m.mu.Lock()
			if run.m.roster != nil {
				cidr = run.m.roster.CIDR
			}
			run.m.mu.Unlock()
		}
		if op, err := netip.ParsePrefix(cidr); err == nil && op.Overlaps(p) {
			return fmt.Sprintf(T("この端末のネットワーク『%s』の範囲（%s）と重なります"), displayName(e), cidr)
		}
		if e.ID == id {
			continue
		}
		if run := n.runOf(e.ID); run != nil {
			for _, o := range run.m.activeRoutePrefixes() {
				if o.Overlaps(p) {
					return fmt.Sprintf(T("ネットワーク『%s』の経路（%s）と重なります"), displayName(e), o)
				}
			}
		}
	}
	for _, l := range lanCheck(n.ownIPs()) {
		// 1つだけのアドレス（携帯の回線の CGNAT の 100.64/10、ほかの VPN の自分の IP）は LAN ではない。
		// ほかの VPN の経路は、tun では OS の経路表で見る（osRouteClash）。
		// 携帯の回線の CGNAT（100.64/10）のアドレスは、Android では /30 などで来るが、これも LAN ではない（§27）
		if l.Prefix.Bits() == 32 || tailscaleRange.Contains(l.Prefix.Addr()) {
			continue
		}
		if p.Overlaps(l.Prefix.Masked()) {
			return fmt.Sprintf(T("この端末の LAN（%s、%s）と重なります"), l.Name, l.Prefix.Masked())
		}
	}
	return ""
}

// otherNetworkHas は、a が、ネットワーク id 以外のこの端末のネットワークの範囲か、その経路の範囲か
// （via はそこへつながない。ネットワークどうしをつながない、§21.9）。
func (n *Node) otherNetworkHas(id string, a netip.Addr) bool {
	for _, r := range n.runs() {
		if r.id == id {
			continue
		}
		if r.m.inMesh(a) || r.m.inClientRoute(a) {
			return true
		}
	}
	return false
}

func (n *Node) runOf(id string) *netRun {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.nets[id]
}

// ambiguousHostError は、端末名がいくつものネットワークにあるとき（SOCKS はログに出す）。
type ambiguousHostError struct{ error }

func (e ambiguousHostError) Unwrap() error { return e.error }
