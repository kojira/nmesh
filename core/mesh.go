package core

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	mrand "math/rand"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"github.com/nbd-wtf/go-nostr"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type peer struct {
	pub        string
	name       string
	ip         netip.Addr
	wgPub      string
	cands      []netip.AddrPort
	confirmed  map[netip.AddrPort]time.Time
	endpoint   netip.AddrPort
	punchUntil time.Time
	lastAnn    time.Time
	punchKeys  [][]byte // 直近のやりとりの会話鍵から作る（新しい順、最大4つ）
	handshake  time.Time
	rx, tx     int64
	rxAt       time.Time // rx が最後に増えたのを見た時刻
	punchRx    int
	noRoute    map[netip.AddrPort]time.Time // 「経路なし」で送れなかった住所（しばらく使わない）
}

// 自分が出した問い合わせ（使い捨て鍵）と、答えたときの折り返し待ち
type pendingReq struct {
	sk       string
	expires  time.Time
	answered map[string]bool // 答えをくれた相手
}

type pendingFin struct {
	sk      string
	peer    string
	expires time.Time
}

type Mesh struct {
	st     *State
	pool   *nostr.SimplePool
	subs   *relaySubs // リレーごとの購読（relaysub.go）
	bind   *udpBind
	stun   *stunClient
	dev    *device.Device
	tunDev tun.Device
	kr     *keyring
	guard  *relayGuard // リレーに送りすぎない（relayguard.go）

	// lastRelayReconnectQuery は、リレーにつなぎ直して問い合わせを送った時刻（relayReconnected、m.mu で守る）
	lastRelayReconnectQuery time.Time

	mu           sync.Mutex
	roster       *Roster
	rosterEv     *nostr.Event
	chainMu      sync.Mutex // admin-chain.json
	admins       []string   // 名簿の署名を受け付ける管理者（今の名簿の admins、§24）。はじめは config.json の admins
	me           *Member
	peers        map[string]*peer // nostr pubkey -> peer
	external     []netip.AddrPort
	port         uint16
	rosterCh     chan struct{}
	reqCh        chan string // 問い合わせを送る理由
	pingFn       func(context.Context, netip.Addr) (time.Duration, error)
	reqs         map[string]*pendingReq // reHash(E_r) ->
	fins         map[string]*pendingFin // reHash(E_s2) ->
	seen         map[string]time.Time   // 外側イベント ID
	resub        chan struct{}
	netCh        chan struct{}                        // ネットワークが変わったという外からの知らせ（iOS の NWPathMonitor など）
	ready        chan struct{}                        // WireGuard が起動したら閉じる
	logFn        func(string)                         // nil なら log パッケージへ
	closers      []func()                             // Run の終わりに閉じるもの（待ち受けなど）
	dnsIP        string                               // packetflow: トンネルの中で DNS に答えるアドレス
	listenMesh   func(port int) (net.Listener, error) // モードが用意する、メッシュ IP での TCP 待ち受け（serve が使う）
	serve        *serveServer
	serveList    []Serve // serveApply で変えた serve の一覧（serveListSet のときだけ使う）
	serveListSet bool
	certIssuerOn bool // 証明書の依頼を受けている（CA の鍵を持つ端末、certreq.go）
	stats        struct{ outer, req, resp, fin, poke, sent int }
	allowedIPs   atomic.Pointer[map[netip.Addr]bool] // つながってよい相手のメッシュ IP（reachTun が受信を絞る、§20）
	selfIP       atomic.Pointer[netip.Addr]          // このネットワークでの自分の IP（reachTun が出入りを絞る、§21.2）

	// 1つのプロセスで複数のネットワークを動かすとき（Node、§21.6）
	inNode       bool                                                    // DNS と SOCKS は Node が端末に1つ持つ。status.json も Node が書く
	preUp        func(r *Roster) error                                   // WireGuard を作る前のぶつかりの検査（§21.2）
	conflict     string                                                  // preUp が断った理由（状態に出す）
	cachedRoster bool                                                    // 起動のとき、手元の名簿を読めた（前に受け取ったことがある）
	dialFn       func(context.Context, netip.AddrPort) (net.Conn, error) // userspace: このネットワークの netstack でつなぐ

	// ネットワークの変化（netchange.go）
	noRouteCh    chan netip.AddrPort // WireGuard の送信が「経路なし」で失敗した宛先
	netChangedAt time.Time           // 最後につなぎ直した時刻。これより前の受信では「接続中」にしない
	routes       localRoutes

	// 経路（§22、routes_mesh.go）
	routeMu        sync.Mutex                     // computeRoutes を1つずつ
	viaRoutes      atomic.Pointer[viaTable]       // 自分が通す経路
	routeSrc       atomic.Pointer[[]netip.Prefix] // 使う側として入れた範囲（reachTun が送り元に許す）
	clientRoutes   []clientRoute                  // 使う側として入れた経路
	routeStatus    []RouteStatus
	routeFilter    func(netip.Prefix) string                                                 // 入れない理由（Node：ほかのネットワーク、LAN、予約）
	tunName        string                                                                    // tun: 自分の utun の名前（OS の経路のぶつかりの検査で除く）
	onClientRoutes func([]clientRoute)                                                       // 入れた経路が変わった（モードが OS の経路・名前を直す）
	dnsExchange    func(ctx context.Context, via netip.Addr, req *dns.Msg) (*dns.Msg, error) // via へ名前を問い合わせる
	routeResolve   func(ctx context.Context, name string) ([]netip.Addr, error)              // via: 名前を引く（テストで差し替え）
	routeDial      func(ctx context.Context, network, addr string) (net.Conn, error)         // via: OS でつなぐ（テストで差し替え）
	viaDeny        func(netip.Addr) bool                                                     // via: つながない宛先（Node：ほかのネットワーク）

	// 出口（§25、exit.go）
	clientExit *clientExit                  // この端末が使っている出口（m.mu で守る）
	exitStatus *ExitStatus                  // この端末が選んだ出口の状態
	exitOffers []string                     // この端末が使える出口の端末の名前
	exitOn     atomic.Pointer[netip.Prefix] // 出口を使っている間の、このネットワークの範囲（reachTun が、その外の送り元を受ける）
	onExit     func(bool)                   // 出口を使う・やめる（packetflow：振り分け役が外の宛先をこのネットワークへ）

	// 端末どうしの中継（§23、relay.go）
	relayPlan   atomic.Pointer[relayPlan]
	relayHellos map[netip.Addr]*relayHello // 中継役からの知らせ（m.mu で守る）
	relayOut    func([]byte)               // WireGuard へパケットを入れる（中継役が送り直す。packetflow では nil）
	relayTun    *relayTun
}

const punchMagic = "NMSHPNCH"

func (m *Mesh) logf(format string, a ...any) {
	if m.logFn != nil {
		m.logFn(fmt.Sprintf(format, a...))
		return
	}
	log.Printf(format, a...)
}

// onStop は Run の終了時に呼ぶ後片付けを登録する。
func (m *Mesh) onStop(f func()) {
	m.mu.Lock()
	m.closers = append(m.closers, f)
	m.mu.Unlock()
}

func (m *Mesh) runClosers() {
	m.mu.Lock()
	cs := m.closers
	m.closers = nil
	m.mu.Unlock()
	for i := len(cs) - 1; i >= 0; i-- {
		cs[i]()
	}
}

// wgLogger は WireGuard のログ。logFn があればそこへ、なければ従来どおり標準出力へ。
// 送れないときのエラーは送るたびに出るので、同じ種類は10秒に1回にまとめる。
func (m *Mesh) wgLogger() *device.Logger {
	var mu sync.Mutex
	last := map[string]time.Time{}
	skipped := map[string]int{}
	base := device.NewLogger(device.LogLevelError, "wg: ") // logFn がないとき（CLI）は従来どおり
	out := func(s string) {
		if m.logFn == nil {
			base.Errorf("%s", s)
			return
		}
		m.logf("wg: %s", s)
	}
	errorf := func(format string, a ...any) {
		if strings.Contains(format, "Failed to send") {
			mu.Lock()
			if time.Since(last[format]) < 10*time.Second {
				skipped[format]++
				mu.Unlock()
				return
			}
			n := skipped[format]
			last[format], skipped[format] = time.Now(), 0
			mu.Unlock()
			if n > 0 {
				out(fmt.Sprintf(format, a...) + fmt.Sprintf(T("（ほか %d 回）"), n))
				return
			}
		}
		out(fmt.Sprintf(format, a...))
	}
	return &device.Logger{Verbosef: device.DiscardLogf, Errorf: errorf}
}

func newMesh(st *State) *Mesh {
	m := &Mesh{st: st, peers: map[string]*peer{}, rosterCh: make(chan struct{}, 1), reqCh: make(chan string, 4), resub: make(chan struct{}, 1),
		netCh: make(chan struct{}, 1), ready: make(chan struct{}), noRouteCh: make(chan netip.AddrPort, 8),
		reqs: map[string]*pendingReq{}, fins: map[string]*pendingFin{}, seen: map[string]time.Time{}, kr: &keyring{dir: st.Dir},
		guard: newRelayGuard(nil), admins: slices.Clone(st.Cfg.Admins)}
	m.bind = &udpBind{}
	m.stun = newStunClient(m.bind)
	m.bind.onControl = func(b []byte, from netip.AddrPort) bool {
		if m.stun.handle(b) {
			return true
		}
		if len(b) >= len(punchMagic) && string(b[:len(punchMagic)]) == punchMagic {
			m.handlePunch(b, from)
			return true
		}
		return false
	}
	m.bind.onNoRoute = func(to netip.AddrPort) {
		select {
		case m.noRouteCh <- to:
		default:
		}
	}
	// AUTH には使い捨ての鍵を使う（端末の npub をリレーに知らせない）
	authSK := nostr.GeneratePrivateKey()
	m.pool = nostr.NewSimplePool(context.Background(), nostr.WithAuthHandler(func(ctx context.Context, ev nostr.RelayEvent) error {
		return ev.Event.Sign(authSK)
	}))
	m.subs = newRelaySubs(m.pool, func(ev *nostr.Event) error { return ev.Sign(authSK) }, m.logf)
	m.subs.onReconnect = m.relayReconnected
	return m
}

// ---- 名簿 ----

func (m *Mesh) rosterPath() string { return filepath.Join(m.st.Dir, "roster-event.json") }

func (m *Mesh) loadCachedRoster() {
	var ev nostr.Event
	if err := loadJSON(m.rosterPath(), &ev); err != nil {
		return
	}
	if r, err := acceptRoster(&ev, m.st.Cfg.Network, m.trustedAdmins(), nil, time.Now()); err == nil {
		m.cachedRoster = true
		m.followAdmins(r)
		m.applyRoster(r, &ev)
	}
}

// trustedAdmins は、名簿の署名を受け付ける管理者の今の並び（§24）。
func (m *Mesh) trustedAdmins() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.admins)
}

// offerRoster は運ばれてきた名簿を検査し、新しければ適用する。
// 署名できるのは、今の名簿の管理者のだれか（§24）。受け付けたら、次からはその名簿の管理者を信じる。
func (m *Mesh) offerRoster(ev *nostr.Event) bool {
	m.mu.Lock()
	cur := m.roster
	admins := slices.Clone(m.admins)
	m.mu.Unlock()
	r, err := acceptRoster(ev, m.st.Cfg.Network, admins, cur, time.Now())
	if err != nil {
		if !errors.Is(err, errOldRoster) {
			m.logf(T("名簿を拒否: %v"), err)
		}
		return false
	}
	if !slices.Equal(admins, r.Admins) {
		m.recordAdminChange(r, ev)
	}
	m.followAdmins(r)
	saveJSON(m.rosterPath(), ev, 0600)
	m.syncAdminRoster(r)
	m.applyRoster(r, ev)
	return true
}

// adminChainEntry は、管理者が変わった名簿の1つ（admin-chain.json、§24）。
type adminChainEntry struct {
	Version int64       `json:"version"`
	Event   nostr.Event `json:"event"`
}

const (
	adminChainKeep = 8     // admin-chain.json に残す数
	adminChainSend = 4     // 1回の答えに付ける数
	adminChainSize = 16000 // 1回の答えに付ける大きさ（JSON のバイト）。包みの上限（NIP-44 の 64KB）に収める
)

func (m *Mesh) adminChainPath() string { return filepath.Join(m.st.Dir, "admin-chain.json") }

// recordAdminChange は、管理者が変わった名簿を admin-chain.json に足す（新しいものを adminChainKeep まで）。
func (m *Mesh) recordAdminChange(r *Roster, ev *nostr.Event) {
	m.chainMu.Lock()
	defer m.chainMu.Unlock()
	var chain []adminChainEntry
	loadJSON(m.adminChainPath(), &chain)
	chain = append(chain, adminChainEntry{Version: r.Version, Event: *ev})
	if len(chain) > adminChainKeep {
		chain = chain[len(chain)-adminChainKeep:]
	}
	saveJSON(m.adminChainPath(), chain, 0600)
}

// adminChainAfter は、版 rv より新しい、管理者が変わった名簿（古い順、adminChainSend まで）。
func (m *Mesh) adminChainAfter(rv int64) []*nostr.Event {
	m.chainMu.Lock()
	defer m.chainMu.Unlock()
	var chain []adminChainEntry
	if loadJSON(m.adminChainPath(), &chain) != nil {
		return nil
	}
	var out []*nostr.Event
	size := 0
	for i := range chain {
		if chain[i].Version <= rv {
			continue
		}
		size += len(chain[i].Event.Content) + 300
		if len(out) >= adminChainSend || size > adminChainSize {
			break
		}
		out = append(out, &chain[i].Event)
	}
	return out
}

// followAdmins は、受け付けた名簿 r の管理者を、次の名簿の署名者として信じる（config.json の admins にも書く。§24）。
// 外された管理者の署名は、ここから受け付けない。
func (m *Mesh) followAdmins(r *Roster) {
	m.mu.Lock()
	same := slices.Equal(m.admins, r.Admins)
	m.admins = slices.Clone(r.Admins)
	m.mu.Unlock()
	if same {
		return
	}
	if st, err := loadState(m.st.Dir); err == nil && st.Cfg.Network == r.Network && !slices.Equal(st.Cfg.Admins, r.Admins) {
		st.Cfg.Admins = slices.Clone(r.Admins)
		if err := st.saveConfig(); err != nil {
			m.logf(T("管理者の並びを保存できません: %v"), err)
		}
	}
}

// syncAdminRoster は、この端末が名簿 r の管理者なら、管理者の名簿（admin-roster.json）を r にする
// （ほかの管理者の変更を、この端末の管理の操作の元にする）。管理者から外れたら消す（§24）。
func (m *Mesh) syncAdminRoster(r *Roster) {
	p := adminRosterPath(m.st.Dir)
	if !r.isAdmin(m.st.Pub) {
		if _, err := os.Stat(p); err == nil {
			os.Remove(p)
			m.logf(T("この端末は管理者から外れました（名簿 v%d）"), r.Version)
		}
		return
	}
	var have Roster
	had := loadJSON(p, &have) == nil
	if had && have.Version >= r.Version {
		return
	}
	if err := saveJSON(p, r, 0600); err != nil {
		m.logf(T("管理者の名簿を保存できません: %v"), err)
		return
	}
	if !had {
		m.logf(T("この端末は管理者になりました（名簿 v%d）"), r.Version)
	}
}

func (m *Mesh) applyRoster(r *Roster, ev *nostr.Event) {
	m.mu.Lock()
	m.roster = r
	m.rosterEv = ev
	m.me = r.member(m.st.Pub)
	keep := map[string]bool{}
	allowed := map[netip.Addr]bool{}
	added := false
	for _, mem := range r.Members {
		if mem.Pubkey == m.st.Pub || m.me == nil || !canTalk(m.me, &mem) {
			continue // 自分が名簿にないなら誰とも、reach が許さない相手ともつながらない（§20）
		}
		keep[mem.Pubkey] = true
		if a, err := netip.ParseAddr(mem.IP); err == nil {
			allowed[a] = true
		}
		p := m.peers[mem.Pubkey]
		if p == nil {
			p = &peer{pub: mem.Pubkey, confirmed: map[netip.AddrPort]time.Time{}}
			m.peers[mem.Pubkey] = p
			added = true
		}
		p.name = mem.Name
		newIP, _ := netip.ParseAddr(mem.IP)
		if p.ip != newIP {
			p.ip = newIP
			if p.wgPub != "" {
				m.ipcPeerLocked(p, false)
			}
		}
	}
	for pub, p := range m.peers {
		if !keep[pub] {
			m.logf(T("名簿から外れた（または reach が許さない）ので切断: %s"), p.name)
			if p.wgPub != "" && m.dev != nil {
				m.dev.IpcSet("public_key=" + p.wgPub + "\nremove=true\n")
			}
			delete(m.peers, pub)
		}
	}
	m.allowedIPs.Store(&allowed)
	if m.me != nil {
		if a, err := netip.ParseAddr(m.me.IP); err == nil {
			m.selfIP.Store(&a)
		}
	}
	me := m.me
	m.mu.Unlock()
	if me == nil {
		m.logf(T("名簿 v%d を受信。ただしこの端末は名簿にありません"), r.Version)
	} else {
		m.logf(T("名簿 v%d を適用: 自分=%s %s、メンバー %d"), r.Version, me.Name, me.IP, len(r.Members))
	}
	m.pruneServe()
	m.computeRoutes()
	select {
	case m.rosterCh <- struct{}{}:
	default:
	}
	if added && me != nil {
		// 新しくつながってよくなった相手がいる：問い合わせを（送り直し付きで）送る
		select {
		case m.reqCh <- T("名簿の変化"):
		default:
		}
	}
}

func (m *Mesh) isMember(pub string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.roster != nil && m.roster.member(pub) != nil && m.me != nil
}

// allowsLocked は、名簿のメンバー mem が自分か、自分とつながってよい相手か（§20）。
func (m *Mesh) allowsLocked(mem *Member) bool {
	return m.me != nil && mem != nil && (mem.Pubkey == m.me.Pubkey || canTalk(m.me, mem))
}

// canReach は、名簿のメンバー pub と、この端末がつながってよいか（両方の reach が許す、§20）。
func (m *Mesh) canReach(pub string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.roster == nil || m.me == nil {
		return false
	}
	return canTalk(m.me, m.roster.member(pub))
}

func (m *Mesh) isAdmin(pub string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Contains(m.admins, pub)
}

// ---- 送信 ----

func (m *Mesh) publish(ctx context.Context, env envelope, gen int) {
	s, ok := m.kr.sendSlot(gen, time.Now())
	if !ok {
		m.logf(T("送信用の鍵がありません（世代 %d）"), gen)
		return
	}
	relays, epoch := m.guard.usable(m.st.Cfg.Relays)
	if len(relays) == 0 {
		return // どのリレーも控えている（止めたときにログを出した）
	}
	if ok, logIt := m.guard.take(); !ok {
		if logIt {
			m.logf("%s", T("リレーへの送信を控えました（上限）"))
		}
		return
	}
	ev, err := wrapOuter(env, s)
	if err != nil {
		return
	}
	m.mu.Lock()
	m.seen[ev.ID] = time.Now()
	m.stats.sent++
	m.mu.Unlock()
	// リレーごとに、つなぐところも含めて relayPublishTimeout で打ち切る
	// （PublishMany の中の接続は、こちらの ctx を見ないため）
	cctx, cancel := context.WithTimeout(ctx, relayPublishTimeout)
	defer cancel()
	ok2 := 0
	var errs []string
	waiting := map[string]bool{}
	for _, u := range relays {
		waiting[u] = true
	}
	results := m.pool.PublishMany(cctx, relays, ev)
collect:
	for len(waiting) > 0 {
		select {
		case r, more := <-results:
			if !more {
				break collect
			}
			delete(waiting, r.RelayURL)
			if r.Error == nil {
				ok2++
			} else {
				errs = append(errs, r.RelayURL+": "+r.Error.Error())
				m.pauseRelay(r.RelayURL, r.Error, epoch)
				if relayConnBroken(r.Error) {
					// 応答のない接続は捨てる。次の送信と購読でつなぎ直す
					m.dropRelay(r.RelayURL)
				}
			}
		case <-cctx.Done():
			if ctx.Err() != nil {
				return // 止めるところ
			}
			for u := range waiting {
				err := cctx.Err()
				if !m.relayConnected(u) {
					err = fmt.Errorf("%w: %w", errRelayNotConnected, err) // つなぐところで時間切れ：控えない
				}
				errs = append(errs, u+": "+err.Error())
				m.pauseRelay(u, err, epoch)
				m.dropRelay(u)
			}
			break collect
		}
	}
	if ok2 == 0 && ctx.Err() == nil {
		m.logf(T("送信に失敗（%s）: %s"), env.Type, strings.Join(errs, "; "))
	}
}

// relayReconnected は、切れていたリレーに購読し直せたとき（relaySubs.onReconnect）。
// つながっていない相手がいれば問い合わせを送る（切れているあいだの問い合わせと答えは届いていないかもしれない）。
// 続けて何本もつなぎ直したときは、relayReconnectQueryGap に1回だけ。
func (m *Mesh) relayReconnected(string) {
	if m.staleCount() == 0 {
		return
	}
	now := time.Now()
	m.mu.Lock()
	if now.Sub(m.lastRelayReconnectQuery) < relayReconnectQueryGap {
		m.mu.Unlock()
		return
	}
	m.lastRelayReconnectQuery = now
	m.mu.Unlock()
	select {
	case m.reqCh <- T("リレーにつなぎ直した"):
	default:
	}
}

// relayConnected は、プールに url のつながっている接続があるか。
func (m *Mesh) relayConnected(url string) bool {
	r, ok := m.pool.Relays.Load(nostr.NormalizeURL(url))
	return ok && r != nil && r.IsConnected()
}

// pauseRelay は、リレーが控えてと言った・時間切れのとき、そのリレーへ relayPausePeriod 送らない（ログは1回）。
func (m *Mesh) pauseRelay(url string, err error, epoch int) {
	if m.guard.failed(url, err, epoch) {
		m.logf(T("リレー %s への送信を5分控えます: %v"), url, err)
	}
}

func (m *Mesh) curGen() int {
	c, ok := m.kr.current()
	if !ok {
		return -1
	}
	return c.Gen
}

func (m *Mesh) sendReq(ctx context.Context, gen int) {
	m.mu.Lock()
	rv := int64(0)
	if m.roster != nil {
		rv = m.roster.Version
	}
	m.mu.Unlock()
	sk := nostr.GeneratePrivateKey()
	pub, _ := nostr.GetPublicKey(sk)
	nonce := make([]byte, 8)
	rand.Read(nonce)
	in, err := signInner(reqBody{Type: "req", Net: m.st.Cfg.Network, E: pub, Gen: m.curGen(), RV: rv, TS: time.Now().Unix(), Nonce: hex.EncodeToString(nonce)}, m.st.Keys.NostrSK)
	if err != nil {
		return
	}
	m.mu.Lock()
	m.reqs[reHash(pub)] = &pendingReq{sk: sk, expires: time.Now().Add(msgMaxAge), answered: map[string]bool{}}
	m.mu.Unlock()
	m.publish(ctx, envelope{Type: "req", Ev: in}, gen)
}

func (m *Mesh) sendPoke(ctx context.Context) {
	m.mu.Lock()
	rv := int64(0)
	if m.roster != nil {
		rv = m.roster.Version
	}
	m.mu.Unlock()
	in, err := signInner(pokeBody{Type: "poke", Net: m.st.Cfg.Network, RV: rv, Gen: m.curGen(), TS: time.Now().Unix()}, m.st.Keys.NostrSK)
	if err != nil {
		return
	}
	// 古い世代にも送る（古い世代のまま残っているメンバーが新しい鍵を取りに来られるように）
	m.kr.mu.Lock()
	chains := append([]chainState(nil), m.kr.kf.Chains...)
	m.kr.mu.Unlock()
	for _, c := range chains {
		m.publish(ctx, envelope{Type: "poke", Ev: in}, c.Gen)
	}
}

// ---- 受信 ----

func (m *Mesh) handleOuter(ctx context.Context, ev *nostr.Event) {
	m.mu.Lock()
	if _, dup := m.seen[ev.ID]; dup {
		m.mu.Unlock()
		return
	}
	m.seen[ev.ID] = time.Now()
	m.mu.Unlock()
	if age := time.Since(ev.CreatedAt.Time()); age > msgMaxAge || age < -msgMaxAge {
		return
	}
	env, s, err := unwrapOuter(ev, m.kr.slots(time.Now()))
	if err != nil {
		return
	}
	m.mu.Lock()
	m.stats.outer++
	m.mu.Unlock()
	switch env.Type {
	case "req":
		m.handleReq(ctx, env, s)
	case "resp":
		m.handleResp(ctx, env, s)
	case "fin":
		m.handleFin(env)
	case "poke":
		m.handlePoke(ctx, env, s)
	}
}

func (m *Mesh) handleReq(ctx context.Context, env envelope, s slot) {
	var b reqBody
	from, err := openInner(env.Ev, &b, time.Now())
	if err != nil || b.Type != "req" || b.Net != m.st.Cfg.Network || len(b.E) != 64 || from == m.st.Pub {
		return
	}
	if !m.isMember(from) {
		return // 名簿にない送り主には答えない
	}
	m.mu.Lock()
	m.stats.req++
	m.mu.Unlock()
	// 答える前に少し待つ（一斉に答えないように）
	go func() {
		time.Sleep(time.Duration(mrand.Intn(1500)) * time.Millisecond)
		m.sendResp(ctx, from, b, s)
	}()
}

func (m *Mesh) sendResp(ctx context.Context, to string, req reqBody, s slot) {
	m.mu.Lock()
	var roster *nostr.Event
	if m.roster != nil && req.RV < m.roster.Version {
		roster = m.rosterEv
	}
	m.mu.Unlock()
	var chain []*nostr.Event
	if roster != nil {
		chain = m.adminChainAfter(req.RV)
	}
	if !m.isMember(to) {
		return // 待っている間に名簿から外れた
	}
	var nk *chainState
	if c, ok := m.kr.current(); ok && req.Gen < c.Gen {
		// 相手の世代が古い：今の世代の鍵を渡す（中身は相手の使い捨て鍵宛てに暗号化される）
		nk = &c
	}
	reach := m.canReach(to)
	if !reach && roster == nil && nk == nil {
		return // reach が許さない相手には、渡す名簿も鍵もなければ答えない（§20）
	}
	sk2 := nostr.GeneratePrivateKey()
	pub2, _ := nostr.GetPublicKey(sk2)
	body := respBody{Type: "resp", Net: m.st.Cfg.Network, Re: req.E, Roster: roster, Chain: chain, NetKey: nk, E2: pub2, TS: time.Now().Unix()}
	if reach {
		// 住所と WireGuard の鍵は、つながってよい相手にだけ渡す
		body.WG, body.Cands = m.st.WgPub, m.candidates()
	}
	in, err := signInner(body, m.st.Keys.NostrSK)
	if err != nil {
		return
	}
	e, ct, ck, err := sealTo(in, req.E)
	if err != nil {
		return
	}
	m.mu.Lock()
	m.fins[reHash(pub2)] = &pendingFin{sk: sk2, peer: to, expires: time.Now().Add(msgMaxAge)}
	if p := m.peers[to]; p != nil {
		p.addPunchKey(punchKeyFrom(ck))
	}
	m.mu.Unlock()
	m.publish(ctx, envelope{Type: "resp", Re: reHash(req.E), E: e, CT: ct}, s.gen)
}

func (m *Mesh) handleResp(ctx context.Context, env envelope, s slot) {
	m.mu.Lock()
	pr := m.reqs[env.Re]
	m.mu.Unlock()
	if pr == nil {
		return // 自分宛てではない
	}
	in, ck, err := unseal(env.CT, env.E, pr.sk)
	if err != nil {
		return
	}
	var b respBody
	from, err := openInner(in, &b, time.Now())
	if err != nil || b.Type != "resp" || b.Net != m.st.Cfg.Network {
		return
	}
	myE, _ := nostr.GetPublicKey(pr.sk)
	if b.Re != myE {
		return // 別の問い合わせへの答えを貼り付けたもの
	}
	m.mu.Lock()
	m.stats.resp++
	pr.answered[from] = true
	m.mu.Unlock()
	// 名簿（管理者署名）が付いていれば先に適用する。名簿に載っていない人の答えはその後で判定
	if b.Roster != nil {
		// 管理者が変わった名簿を古い順にたどってから、今の名簿（§24）
		for _, ev := range b.Chain {
			if ev != nil {
				m.offerRoster(ev)
			}
		}
		m.offerRoster(b.Roster)
	}
	if b.NetKey != nil && (m.isAdmin(from) || m.isMember(from)) {
		m.acceptNetKey(*b.NetKey, from)
	}
	if !m.canReach(from) {
		return // 名簿にない、または reach が許さない相手には、住所を返さない（§20）
	}
	m.learnPeer(from, b.WG, b.Cands, punchKeyFrom(ck))
	// 折り返し：自分の住所を、相手の折り返し用の使い捨て鍵宛てに
	fin, err := signInner(finBody{Type: "fin", Net: m.st.Cfg.Network, Re: b.E2, WG: m.st.WgPub, Cands: m.candidates(), TS: time.Now().Unix()}, m.st.Keys.NostrSK)
	if err != nil {
		return
	}
	e, ct, _, err := sealTo(fin, b.E2)
	if err != nil {
		return
	}
	go m.publish(ctx, envelope{Type: "fin", Re: reHash(b.E2), E: e, CT: ct}, s.gen)
}

func (m *Mesh) handleFin(env envelope) {
	m.mu.Lock()
	pf := m.fins[env.Re]
	if pf != nil {
		delete(m.fins, env.Re) // 1回限り
	}
	m.mu.Unlock()
	if pf == nil {
		return
	}
	in, ck, err := unseal(env.CT, env.E, pf.sk)
	if err != nil {
		return
	}
	var b finBody
	from, err := openInner(in, &b, time.Now())
	myE, _ := nostr.GetPublicKey(pf.sk)
	if err != nil || b.Type != "fin" || b.Net != m.st.Cfg.Network || from != pf.peer || b.Re != myE {
		return
	}
	m.mu.Lock()
	m.stats.fin++
	m.mu.Unlock()
	_ = ck
	// ホールパンチ鍵は resp の会話鍵（両者が知っている）を使い続ける
	m.learnPeer(from, b.WG, b.Cands, nil)
}

func (m *Mesh) handlePoke(ctx context.Context, env envelope, s slot) {
	var b pokeBody
	from, err := openInner(env.Ev, &b, time.Now())
	if err != nil || b.Type != "poke" || b.Net != m.st.Cfg.Network || !m.isAdmin(from) {
		return
	}
	m.mu.Lock()
	m.stats.poke++
	rv := int64(0)
	if m.roster != nil {
		rv = m.roster.Version
	}
	m.mu.Unlock()
	if b.RV > rv || b.Gen > m.curGen() {
		m.logf(T("名簿の更新の合図を受けました（v%d、世代 %d）"), b.RV, b.Gen)
		// 合図を受けた世代で問い合わせる（新しい鍵をまだ持っていない場合もそこで届く）
		go m.sendReq(ctx, s.gen)
	}
}

// reload は管理コマンドが書いた名簿と鍵を読み直し、メンバーへ合図を送る。
func (m *Mesh) reload(ctx context.Context) {
	// 名簿を先に適用してから鍵を読む（外した端末へ新しい鍵を渡さないため）
	var ev nostr.Event
	if loadJSON(m.rosterPath(), &ev) == nil && !m.offerRoster(&ev) {
		// 受け付けなかった名簿（管理者から外れたあとに、この端末で署名したものなど）は残さない
		m.mu.Lock()
		cur := m.rosterEv
		m.mu.Unlock()
		if cur != nil && cur.ID != ev.ID {
			saveJSON(m.rosterPath(), cur, 0600)
		}
	}
	m.kr.update(time.Now(), nil)
	no := routesOptOut(m.st.Dir)
	exit := exitChoice(m.st.Dir)
	m.mu.Lock()
	m.st.Cfg.NoRoutes = no
	m.st.Cfg.Exit = exit
	m.mu.Unlock()
	m.computeRoutes()
	m.kickResub()
	time.Sleep(500 * time.Millisecond)
	m.sendPoke(ctx)
}

func (m *Mesh) kickResub() {
	select {
	case m.resub <- struct{}{}:
	default:
	}
}

func (m *Mesh) acceptNetKey(c chainState, from string) {
	if _, err := parseKey(c.K); err != nil {
		return
	}
	// 新しい世代の鍵は、管理者から直接か、名簿のメンバー経由で届く
	added := false
	m.kr.update(time.Now(), func(kf *keyFile) error {
		added = addGen(kf, c, time.Now())
		return nil
	})
	if added {
		m.logf(T("ネットワーク鍵を世代 %d に更新しました"), c.Gen)
		m.kickResub()
		select {
		case m.reqCh <- T("鍵の更新"):
		default:
		}
	}
}

func (m *Mesh) learnPeer(pub, wg string, cs []string, punchKey []byte) {
	if k, err := hex.DecodeString(wg); err != nil || len(k) != 32 {
		return
	}
	var cands []netip.AddrPort
	for _, c := range cs {
		if ap, err := netip.ParseAddrPort(c); err == nil && len(cands) < 16 {
			cands = append(cands, netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()))
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.peers[pub]
	if p == nil {
		return
	}
	if p.wgPub != wg && p.wgPub != "" && m.dev != nil {
		m.dev.IpcSet("public_key=" + p.wgPub + "\nremove=true\n")
		p.rx, p.tx = 0, 0
	}
	first := p.wgPub != wg
	p.wgPub = wg
	if punchKey != nil {
		p.addPunchKey(punchKey)
	}
	ranked := rankCands(cands, m.localPrefixes())
	changed := !first && len(p.cands) > 0 && !sameCands(p.cands, ranked)
	p.cands = ranked
	p.lastAnn = time.Now()
	if until := time.Now().Add(20 * time.Second); until.After(p.punchUntil) {
		p.punchUntil = until // ネットワークの変化のあとの長めの期限（resetPeersLocked）は縮めない
	}
	setEP := false
	if changed {
		// 相手の住所が変わった（相手のネットワークが変わった）。前に確かめた住所は当てにならないので忘れ、
		// パンチで確かめ直す。今の送り先が新しい候補にないなら、「接続中」でも新しい候補へすぐ切り替える
		// （古い住所が実は生きていても、WireGuard は次に届いたパケットの送り元へ移るので戻れる）
		recent := time.Since(p.confirmed[p.endpoint]) < 10*time.Second
		p.confirmed = map[netip.AddrPort]time.Time{}
		p.noRoute = nil
		if slices.Contains(ranked, p.endpoint) || recent {
			// 今の送り先はまだ候補にある、またはついさっきパンチの返事が来た（NAT の対応が候補と違う場合）：そのまま
		} else if ep := m.pickEndpointLocked(p); ep.IsValid() && ep != p.endpoint {
			p.endpoint, setEP = ep, true
			m.logf(T("相手の住所が変わりました: %s → %s を試します"), p.name, ep)
		}
	} else if !p.endpoint.IsValid() {
		if ep := m.pickEndpointLocked(p); ep.IsValid() {
			p.endpoint, setEP = ep, true
		}
	}
	m.ipcPeerLocked(p, setEP || first)
	if first {
		m.logf(T("相手を登録: %s（候補 %d 件）"), p.name, len(p.cands))
	}
}

func sameCands(a, b []netip.AddrPort) bool {
	if len(a) != len(b) {
		return false
	}
	set := map[netip.AddrPort]bool{}
	for _, x := range a {
		set[x] = true
	}
	for _, x := range b {
		if !set[x] {
			return false
		}
	}
	return true
}

func (p *peer) addPunchKey(k []byte) {
	p.punchKeys = append([][]byte{k}, p.punchKeys...)
	if len(p.punchKeys) > 4 {
		p.punchKeys = p.punchKeys[:4]
	}
}

// ---- ホールパンチ ----
// 形式: magic(8) | type(1: ping, 2: pong) | 鍵ID(8) | nonce(8) | hmac(16)
// 鍵はそのやりとり限りの会話鍵から作る。鍵IDも同じ鍵から作るので、npub は載らない。

const punchLen = 8 + 1 + 8 + 8 + 16

func punchID(k []byte) []byte {
	h := sha256.Sum256(append([]byte("nmesh/punch-id"), k...))
	return h[:8]
}

func (m *Mesh) punchPacket(typ byte, k []byte, nonce []byte) []byte {
	b := make([]byte, 0, punchLen)
	b = append(b, punchMagic...)
	b = append(b, typ)
	b = append(b, punchID(k)...)
	b = append(b, nonce...)
	mac := hmac.New(sha256.New, k)
	mac.Write(b)
	return append(b, mac.Sum(nil)[:16]...)
}

func (m *Mesh) handlePunch(b []byte, from netip.AddrPort) {
	if len(b) != punchLen {
		return
	}
	id := b[9:17]
	m.mu.Lock()
	var p *peer
	var key []byte
	for _, q := range m.peers {
		for _, k := range q.punchKeys {
			if hmac.Equal(punchID(k), id) {
				p, key = q, k
			}
		}
	}
	if p == nil {
		m.mu.Unlock()
		return
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(b[:punchLen-16])
	if !hmac.Equal(mac.Sum(nil)[:16], b[punchLen-16:]) {
		m.mu.Unlock()
		return
	}
	typ := b[8]
	p.punchRx++
	// 10秒以上返事のなかった住所から返事が来たら、新しい住所と同じに扱う（選び直す）
	prev, known := p.confirmed[from]
	known = known && time.Since(prev) < 10*time.Second
	p.confirmed[from] = time.Now()
	delete(p.noRoute, from)
	nonce := append([]byte(nil), b[17:25]...)
	if !known {
		best := m.bestConfirmedLocked(p)
		if best.IsValid() && best != p.endpoint {
			p.endpoint = best
			m.ipcPeerLocked(p, true)
			m.logf(T("直接つながる住所を確認: %s → %s"), p.name, p.endpoint)
		}
	}
	var reply []byte
	if typ == 1 {
		reply = m.punchPacket(2, key, nonce)
		if time.Now().After(p.punchUntil) {
			p.punchUntil = time.Now().Add(10 * time.Second)
		}
	}
	m.mu.Unlock()
	if reply != nil {
		m.bind.SendRaw(reply, from)
	}
}

func (m *Mesh) punchLoop(ctx context.Context) {
	t := time.NewTicker(700 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		type job struct {
			pkt []byte
			to  []netip.AddrPort
		}
		var jobs []job
		m.mu.Lock()
		for _, p := range m.peers {
			if time.Now().After(p.punchUntil) || len(p.cands) == 0 || len(p.punchKeys) == 0 {
				continue
			}
			// 送れない種類（モバイル回線で IPv6 がないなど）と、「経路なし」になった住所は飛ばす
			var to []netip.AddrPort
			for _, c := range p.cands {
				if m.usableLocked(c) && !p.noRouteRecently(c) {
					to = append(to, c)
				}
			}
			nonce := make([]byte, 8)
			rand.Read(nonce)
			jobs = append(jobs, job{m.punchPacket(1, p.punchKeys[0], nonce), to})
		}
		m.mu.Unlock()
		for _, j := range jobs {
			for _, to := range j.to {
				if err := m.bind.SendRaw(j.pkt, to); err != nil && isNoRoute(err) {
					m.markNoRoute(to)
				}
			}
		}
	}
}

// gc は期限切れの使い捨て鍵を消す。
func (m *Mesh) gc() {
	now := time.Now()
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, r := range m.reqs {
		if now.After(r.expires) {
			r.sk = ""
			delete(m.reqs, k)
		}
	}
	for k, f := range m.fins {
		if now.After(f.expires) {
			f.sk = ""
			delete(m.fins, k)
		}
	}
	for k, t := range m.seen {
		if now.Sub(t) > 10*time.Minute {
			delete(m.seen, k)
		}
	}
}

// staleCount は WireGuard の応答が途絶えた相手の数。
func (m *Mesh) staleCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	now := time.Now()
	for _, p := range m.peers {
		if !m.liveLocked(p, now) {
			n++
		}
	}
	return n
}

// liveLocked は、相手と今つながっているか。ハンドシェイクが3分以内で、しかも受信が続いていること
// （persistent keepalive が25秒ごとなので、70秒届かなければ切れている）。
// つなぎ直した（netChangedAt）あとは、そのあとの受信を見るまでつながっているとはしない。
func (m *Mesh) liveLocked(p *peer, now time.Time) bool {
	return !p.handshake.IsZero() && now.Sub(p.handshake) < 3*time.Minute &&
		!p.rxAt.IsZero() && now.Sub(p.rxAt) < 70*time.Second && !p.rxAt.Before(m.netChangedAt)
}

// ipcPeerLocked は WireGuard に相手を設定する。withEndpoint のときだけ住所も設定する。
// 住所を毎回入れ直すと、WireGuard が受信で移った新しい住所を、古い住所で上書きしてしまうため。
func (m *Mesh) ipcPeerLocked(p *peer, withEndpoint bool) {
	if m.dev == nil || p.wgPub == "" || !p.ip.IsValid() {
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "public_key=%s\nreplace_allowed_ips=true\nallowed_ip=%s/32\n", p.wgPub, p.ip)
	for _, rp := range m.routePrefixesLocked(p.pub) {
		fmt.Fprintf(&b, "allowed_ip=%s\n", rp) // この相手を通す経路（§22.2）
	}
	if m.clientExit != nil && m.clientExit.pub == p.pub {
		b.WriteString("allowed_ip=0.0.0.0/0\n") // 出口（§25）：ほかの相手の /32 と経路の範囲のほうが細かいので、そちらが勝つ
	}
	if withEndpoint && p.endpoint.IsValid() {
		// 住所を変えたら、keepalive を一度止めてまた入れる。WireGuard はそのときすぐ1つ送るので、
		// 25秒待たずに新しい住所でハンドシェイクが始まる
		fmt.Fprintf(&b, "endpoint=%s\npersistent_keepalive_interval=0\n", p.endpoint)
	}
	b.WriteString("persistent_keepalive_interval=25\n")
	if err := m.dev.IpcSet(b.String()); err != nil {
		m.logf(T("wg 設定失敗 %s: %v"), p.name, err)
	}
}

func (m *Mesh) candidates() []string {
	m.mu.Lock()
	port := m.port
	ext := append([]netip.AddrPort(nil), m.external...)
	var meshPfx netip.Prefix
	if m.roster != nil {
		meshPfx, _ = netip.ParsePrefix(m.roster.CIDR)
	}
	m.mu.Unlock()
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	tsv6 := netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	var out []string
	seen := map[string]bool{}
	add := func(ap netip.AddrPort) {
		s := ap.String()
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if port == 0 {
		return nil
	}
	for _, ap := range ext {
		add(ap)
	}
	src6 := defaultSrc6()
	ifaces, _ := net.Interfaces()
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
			if ip.IsLinkLocalUnicast() || ip.IsLoopback() || cgnat.Contains(ip) || tsv6.Contains(ip) || (meshPfx.IsValid() && meshPfx.Contains(ip)) {
				continue
			}
			if ip.Is6() && (!ip.IsGlobalUnicast() || (ip.IsGlobalUnicast() && !ip.IsPrivate() && ip != src6)) {
				// IPv6 は「外へ出るときの送り元」だけを載せる。一時アドレスが多数あると、
				// 受けたアドレスと返信の送り元が食い違い、相手側のルーターに捨てられるため。
				continue
			}
			add(netip.AddrPortFrom(ip, port))
		}
	}
	return out
}

// defaultSrc6 は外向き IPv6 の送り元アドレス（パケットは送らない）。
func defaultSrc6() netip.Addr {
	c, err := net.Dial("udp6", "[2001:4860:4860::8888]:53")
	if err != nil {
		return netip.Addr{}
	}
	defer c.Close()
	ap, _ := netip.ParseAddrPort(c.LocalAddr().String())
	return ap.Addr()
}

func (m *Mesh) localPrefixes() []netip.Prefix {
	var out []netip.Prefix
	ifaces, _ := net.Interfaces()
	for _, ifc := range ifaces {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				ip, ok1 := netip.AddrFromSlice(ipn.IP)
				ones, _ := ipn.Mask.Size()
				if ok1 {
					out = append(out, netip.PrefixFrom(ip.Unmap(), ones).Masked())
				}
			}
		}
	}
	return out
}

// rankCands: 同じLAN > その他プライベート > IPv6 グローバル > パブリック IPv4
func rankCands(c []netip.AddrPort, local []netip.Prefix) []netip.AddrPort {
	rank := func(ap netip.AddrPort) int {
		a := ap.Addr()
		for _, p := range local {
			if p.Bits() > 0 && p.Contains(a) {
				return 0
			}
		}
		if a.IsPrivate() {
			return 1
		}
		if a.Is6() {
			return 2
		}
		return 3
	}
	out := append([]netip.AddrPort(nil), c...)
	sort.SliceStable(out, func(i, j int) bool { return rank(out[i]) < rank(out[j]) })
	return out
}

// bestConfirmedLocked はパンチの返事が来た住所のうち、一番よいもの。
// 一番新しい返事より10秒以上古い住所は、もう届かないとみなして選ばない
// （パンチは0.7秒ごとなので、生きている住所は揃って新しくなる）。
func (m *Mesh) bestConfirmedLocked(p *peer) netip.AddrPort {
	var newest time.Time
	for _, t := range p.confirmed {
		if t.After(newest) {
			newest = t
		}
	}
	var list []netip.AddrPort
	for ap, t := range p.confirmed {
		if time.Since(t) < 2*time.Minute && newest.Sub(t) < 10*time.Second {
			list = append(list, ap)
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].String() < list[j].String() })
	list = rankCands(list, m.localPrefixes())
	if len(list) == 0 {
		return netip.AddrPort{}
	}
	return list[0]
}

// ---- 状態 ----

func (m *Mesh) refreshStats() {
	m.mu.Lock()
	dev := m.dev
	m.mu.Unlock()
	if dev == nil {
		return
	}
	s, err := dev.IpcGet()
	if err != nil {
		return
	}
	byWg := map[string]*peer{}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, p := range m.peers {
		if p.wgPub != "" {
			byWg[p.wgPub] = p
		}
	}
	var cur *peer
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		switch k {
		case "public_key":
			cur = byWg[v]
		case "last_handshake_time_sec":
			if cur != nil {
				n, _ := strconv.ParseInt(v, 10, 64)
				if n > 0 {
					cur.handshake = time.Unix(n, 0)
				}
			}
		case "rx_bytes":
			if cur != nil {
				n, _ := strconv.ParseInt(v, 10, 64)
				if n > cur.rx {
					cur.rxAt = time.Now()
				}
				cur.rx = n
			}
		case "tx_bytes":
			if cur != nil {
				cur.tx, _ = strconv.ParseInt(v, 10, 64)
			}
		case "endpoint":
			if cur != nil {
				if ap, err := netip.ParseAddrPort(v); err == nil {
					cur.endpoint = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
				}
			}
		}
	}
}

type PeerStatus struct {
	Name      string `json:"name"`
	IP        string `json:"ip"`
	Pubkey    string `json:"pubkey"`
	State     string `json:"state"`
	StateCode string `json:"state_code"`    // 画面向け：direct / relayed / no_direct / trying / waiting（State の訳語に左右されない）
	Via       string `json:"via,omitempty"` // relayed のとき、中継役の端末の名前（§23）
	Endpoint  string `json:"endpoint,omitempty"`
	Handshake string `json:"last_handshake,omitempty"`
	PunchRx   int    `json:"punch_rx"`
	Cands     int    `json:"cands"`
	Rx        int64  `json:"rx_bytes"`
	Tx        int64  `json:"tx_bytes"`
}

// Status は status.json と、ライブラリの Status() が返す JSON。
type Status struct {
	Updated  string        `json:"updated"`
	Network  string        `json:"network"`
	Roster   int64         `json:"roster_version"`
	Me       *Member       `json:"me"`
	Mode     string        `json:"mode"`
	Port     uint16        `json:"listen_port"`
	External []string      `json:"external"`
	Peers    []PeerStatus  `json:"peers"`
	CIDR     string        `json:"cidr,omitempty"`     // 名簿のアドレス範囲（iOS の経路に使う）
	Domain   string        `json:"domain,omitempty"`   // 名前のドメイン（iOS の matchDomains に使う）
	DNSIP    string        `json:"dns_ip,omitempty"`   // packetflow: トンネル内で DNS に答えるアドレス
	Mem      *MemStats     `json:"mem,omitempty"`      // Node.Status と、NMESH_DEBUG_MEM=1 のときの status.json
	Name     string        `json:"name,omitempty"`     // ネットワーク名（名簿の name、§21）
	Enabled  bool          `json:"enabled"`            // オン・オフ（§21.7）
	Running  bool          `json:"running"`            // 動いている（WireGuard まで起動した）
	Conflict string        `json:"conflict,omitempty"` // ぶつかって動かしていない理由（§21.2）
	Warning  string        `json:"warning,omitempty"`  // 動いている間に LAN と重なった、など
	Error    string        `json:"error,omitempty"`    // 止まった理由
	Routes   []RouteStatus `json:"routes,omitempty"`   // 経路（§22）
	Exit     *ExitStatus   `json:"exit,omitempty"`     // この端末が選んだ出口（§25）
	Exits    []string      `json:"exits,omitempty"`    // この端末が使える出口の端末
}

// MemStats は Go のメモリの使い方（iOS の拡張は約 50MB までなので見えるようにする）。
type MemStats struct {
	HeapAlloc  uint64 `json:"heap_alloc"` // 使っているヒープ
	HeapSys    uint64 `json:"heap_sys"`   // ヒープ用に OS から取った分
	Sys        uint64 `json:"sys"`        // Go が OS から取った合計
	Goroutines int    `json:"goroutines"`
}

func readMemStats() *MemStats {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	return &MemStats{HeapAlloc: ms.HeapAlloc, HeapSys: ms.HeapSys, Sys: ms.Sys, Goroutines: runtime.NumGoroutine()}
}

func (m *Mesh) writeStatus() {
	if m.inNode {
		return // Node が全部のネットワークの状態を一番上に書く
	}
	s := m.snapshot()
	if os.Getenv("NMESH_DEBUG_MEM") == "1" {
		s.Mem = readMemStats()
	}
	saveJSON(filepath.Join(m.st.Dir, "status.json"), s, 0644)
}

// snapshot は今の状態（status.json と同じ形）。
func (m *Mesh) snapshot() Status {
	m.refreshStats()
	m.mu.Lock()
	s := Status{Updated: time.Now().Format(time.RFC3339), Network: m.st.Cfg.Network, Me: m.me, Mode: m.st.Cfg.Mode, Port: m.port, DNSIP: m.dnsIP,
		Enabled: true, Conflict: m.conflict}
	select {
	case <-m.ready:
		s.Running = true
	default:
	}
	if m.roster != nil {
		s.Roster = m.roster.Version
		s.CIDR = m.roster.CIDR
		s.Domain = m.roster.Domain
		s.Name = m.roster.Name
	}
	s.Routes = m.routeStatus
	s.Exit, s.Exits = m.exitSnapshotLocked(time.Now()), m.exitOffers
	for _, e := range m.external {
		s.External = append(s.External, e.String())
	}
	plan := m.relayPlan.Load()
	for _, p := range m.peers {
		ps := PeerStatus{Name: p.name, IP: p.ip.String(), Pubkey: p.pub, Rx: p.rx, Tx: p.tx, PunchRx: p.punchRx, Cands: len(p.cands)}
		now := time.Now()
		switch {
		case m.liveLocked(p, now):
			ps.State, ps.StateCode = T("接続中"), "direct"
		case plan != nil && plan.viaName[p.ip] != "":
			// 直接はつながらないが、中継役を通して届く（§23）
			ps.State, ps.StateCode, ps.Via = T("中継"), "relayed", plan.viaName[p.ip]
		case p.wgPub == "":
			ps.State, ps.StateCode = T("告知待ち"), "waiting"
		case !p.handshake.IsZero() && now.After(p.punchUntil):
			// 前はつながっていたが、今は届かない（ネットワークが変わったあとなど）
			ps.State, ps.StateCode = T("つながらない"), "no_direct"
		case len(p.confirmed) == 0 && !p.lastAnn.IsZero() && time.Now().After(p.punchUntil):
			ps.State, ps.StateCode = T("直接接続できません"), "no_direct"
		default:
			ps.State, ps.StateCode = T("接続を試行中"), "trying"
		}
		if p.endpoint.IsValid() {
			ps.Endpoint = p.endpoint.String()
		}
		if !p.handshake.IsZero() {
			ps.Handshake = p.handshake.Format(time.RFC3339)
		}
		s.Peers = append(s.Peers, ps)
	}
	m.mu.Unlock()
	sort.Slice(s.Peers, func(i, j int) bool { return s.Peers[i].Name < s.Peers[j].Name })
	return s
}

// ---- 実行 ----

func (m *Mesh) subscribe(ctx context.Context) {
	// 外側の目印は毎分変わるので、分が変わるたびに購読の条件を変える（接続はそのまま）
	m.subs.setFilter(m.subFilter(time.Now()))
	m.subs.start(ctx, m.st.Cfg.Relays)
	for {
		now := time.Now()
		next := time.Unix((minuteOf(now)+1)*60, 0).Add(time.Duration(mrand.Intn(3000)) * time.Millisecond)
		timer := time.NewTimer(time.Until(next))
	loop:
		for {
			select {
			case ev := <-m.subs.out:
				m.handleOuter(ctx, ev)
			case <-m.resub:
				break loop
			case <-timer.C:
				break loop
			case <-ctx.Done():
				timer.Stop()
				return
			}
		}
		timer.Stop()
		m.kr.update(time.Now(), nil) // 鎖を進めて古い鍵を消す
		m.subs.setFilter(m.subFilter(time.Now()))
	}
}

// subFilter は今聞くべき目印（各世代の前後1分）の購読の条件。
func (m *Mesh) subFilter(now time.Time) nostr.Filter {
	var tags []string
	for _, s := range m.kr.slots(now) {
		tags = append(tags, tagOf(s.k))
	}
	since := nostr.Timestamp(now.Unix()) - 120
	return nostr.Filter{Kinds: []int{KindAnnounce}, Tags: nostr.TagMap{"t": tags}, Since: &since}
}

// check は起動の前提（ネットワークの設定と鍵）を確かめる。
func (m *Mesh) check() error {
	cfg := m.st.Cfg
	if cfg.Network == "" || len(cfg.Admins) == 0 {
		return errors.New(T("ネットワーク未設定（nmesh join か nmesh admin create を先に）"))
	}
	if err := m.kr.update(time.Now(), nil); err != nil {
		return err
	}
	if _, ok := m.kr.current(); !ok {
		return errors.New(T("ネットワーク鍵がありません（招待文字列で join してください）"))
	}
	return nil
}

// Run は check のあと、ctx が終わるまで動く。終わるときに WireGuard・リレー・待ち受けを閉じる。
func (m *Mesh) Run(ctx context.Context, mk func(m *Mesh, me *Member) (tun.Device, error)) error {
	cfg := m.st.Cfg
	defer m.pool.Close("stop")
	defer m.closeRelays() // 購読を止め、送信の接続も閉じる
	defer m.runClosers()
	m.mu.Lock()
	m.port = uint16(cfg.ListenPort)
	m.mu.Unlock()
	m.loadCachedRoster()
	go m.subscribe(ctx)

	// 名簿に自分が載るまで、問い合わせを送って待つ
	m.logf(T("名簿を待っています（自分=%s）"), Npub(m.st.Pub))
	backoff := []time.Duration{2 * time.Second, 5 * time.Second, 15 * time.Second, 60 * time.Second}
	for i := 0; ; i++ {
		m.mu.Lock()
		me := m.me
		m.mu.Unlock()
		if me != nil {
			break
		}
		go m.sendReq(ctx, m.curGen())
		d := 5 * time.Minute
		if i < len(backoff) {
			d = backoff[i]
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-m.rosterCh:
		case <-time.After(d):
		}
	}

	m.mu.Lock()
	me := *m.me
	r0 := m.roster
	m.mu.Unlock()
	if m.preUp != nil {
		if err := m.preUp(r0); err != nil {
			// ぶつかる：このネットワークは動かさない（WireGuard も経路も作らない）。ほかのネットワークは動き続ける
			m.mu.Lock()
			m.conflict = err.Error()
			m.mu.Unlock()
			m.logf(T("このネットワークは動かしません: %v"), err)
			<-ctx.Done()
			return nil
		}
	}
	td, err := mk(m, &me)
	if err != nil {
		return err
	}
	td = &reachTun{Device: td, allowed: &m.allowedIPs, self: &m.selfIP, routes: &m.routeSrc, exit: &m.exitOn}
	if cfg.Mode != "packetflow" {
		// 自分が通す経路のパケットを、OS へ渡さずに受ける（§22.3。iOS は通す側にならない）
		rt := newRouteTun(m, td, cfg.MTU)
		m.relayOut = rt.emit // 中継役が送り直すパケットは、netstack の答えと同じ口から WireGuard へ（§23）
		td = rt
	}
	// 端末どうしの中継（§23）：WireGuard のすぐ内側。名簿に中継役がいなければ、そのまま通す
	m.relayTun = newRelayTun(m, td, cfg.Mode == "packetflow")
	td = m.relayTun
	m.tunDev = td
	m.mu.Lock()
	m.clientRoutes = nil // モードの onClientRoutes に、今の経路を必ず渡す
	m.clientExit = nil   // 出口も同じ（onExit に必ず渡す）
	m.mu.Unlock()
	m.computeRoutes() // モードが用意したもの（tun の名前、名前の問い合わせ）で決め直す
	if cfg.DNS != "" {
		dnsOK := true
		if !m.inNode { // Node のときは、待ち受けは Node が1つ持つ。ここでは OS への登録だけ（/etc/resolver/<ドメイン>、§21.3）
			if err := m.startDNS(cfg.DNS); err != nil {
				m.logf(T("DNS を起動できません: %v"), err)
				dnsOK = false
			}
		}
		if dnsOK && cfg.DNSInstall {
			host, ps, _ := net.SplitHostPort(cfg.DNS)
			port, _ := strconv.Atoi(ps)
			ifn, _ := td.Name()
			if undo, err := installResolver(m.roster.Domain, host, port, ifn); err != nil {
				m.logf(T("DNS を OS に登録できません: %v"), err)
			} else {
				m.logf(T("OS に登録: *.%s → %s"), m.roster.Domain, cfg.DNS)
				defer undo()
			}
		}
	}
	dev := device.NewDevice(td, m.bind, m.wgLogger())
	m.mu.Lock()
	m.dev = dev // Node.Status は別のスレッドから読む
	m.mu.Unlock()
	if err := m.dev.IpcSet(fmt.Sprintf("private_key=%s\nlisten_port=%d\n", m.st.Keys.WgSK, cfg.ListenPort)); err != nil {
		return fmt.Errorf(T("WireGuard 起動失敗（UDP %d が使用中？）: %w"), cfg.ListenPort, err)
	}
	if err := m.dev.Up(); err != nil {
		return err
	}
	defer m.dev.Close()
	m.mu.Lock()
	m.port = m.bind.localPort()
	for _, p := range m.peers {
		m.ipcPeerLocked(p, true)
	}
	m.mu.Unlock()
	m.logf(T("WireGuard 起動: UDP %d、メッシュIP %s"), m.bind.localPort(), me.IP)
	m.maintainCert()
	if err := m.startServe(&me); err != nil {
		// メッシュは止めない（常駐のとき、設定の誤りで再起動を繰り返さないように）
		m.logf(T("serve を起動できません: %v"), err)
	}
	if cfg.Mode != "packetflow" {
		go m.certRenewLoop(ctx)
	}
	close(m.ready)
	go m.punchLoop(ctx)
	go m.relayLoop(ctx)

	refreshExternal := func() {
		ext := m.stun.query(cfg.Stun, 3*time.Second)
		m.mu.Lock()
		old := fmt.Sprint(m.external)
		m.external = ext
		m.mu.Unlock()
		if fmt.Sprint(ext) != old {
			m.logf(T("外から見えた住所: %v"), ext)
		}
	}
	refreshExternal()
	m.mu.Lock()
	m.routes = probeRoutes()
	lastRoutes := m.routes
	m.mu.Unlock()
	lastCands := strings.Join(m.candidates(), ",")

	// 問い合わせ：起動時・ネットワーク変化・途絶・合図・鍵更新のときだけ
	// 起動・ネットワークの変化のあとは、つながらない相手がいるあいだ10分まで1分ごとに送り直す（queryschedule.go）
	var sched querySchedule
	var nextReq time.Time
	trigger := func(why string, net bool) {
		m.logf(T("問い合わせを送ります（%s）"), why)
		now := time.Now()
		if !net && sched.inNetWindow(now) {
			// ネットワークの変化のあとの送り直しの途中：その予定と期限は保つ
		} else {
			sched = newQuerySchedule(now, net)
		}
		nextReq = now
	}
	trigger(T("起動"), true)

	// checkNet は手元の住所と経路を確かめ、変わっていればつなぎ直す（netchange.go）。
	// hint（NetworkChanged の知らせ）のときは、手元が同じでも外から見えた住所を確かめる。
	lastStun := time.Now()
	checkNet := func(hint bool) {
		r := probeRoutes()
		why := ""
		if c := strings.Join(m.candidates(), ","); c != lastCands {
			why = T("手元の住所の変化")
		} else if r != lastRoutes {
			why = T("経路の変化")
		} else if hint {
			m.mu.Lock()
			old := fmt.Sprint(m.external)
			m.mu.Unlock()
			refreshExternal()
			lastStun = time.Now()
			m.mu.Lock()
			changed := fmt.Sprint(m.external) != old
			m.mu.Unlock()
			if !changed {
				return
			}
			why = T("外側の住所の変化")
		} else {
			return
		}
		m.reconnect(why)
		refreshExternal() // 開き直したソケットで
		lastStun = time.Now()
		m.mu.Lock()
		lastRoutes = m.routes
		if len(m.external) == 0 && (m.routes.v4 || m.routes.v6) {
			// 回線がまだ整っていないことがある：外側の住所は少し後でもう一度問い合わせる
			lastStun = time.Now().Add(-5*time.Minute + 10*time.Second)
		}
		m.mu.Unlock()
		lastCands = strings.Join(m.candidates(), ",")
		trigger(T("ネットワークの変化"), true)
	}

	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	lastNetCheck, lastStatus, lastCert, lastRouteCheck := time.Now(), time.Time{}, time.Now(), time.Now()
	netDeb := debouncer{wait: netDebounce}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-m.rosterCh:
			lastCert = time.Time{} // 名前や IP、CA が変わったかもしれない
		case why := <-m.reqCh:
			trigger(why, false)
		case <-m.netCh:
			// 続けて来る知らせをまとめ、落ち着いてから1回だけ確かめる
			netDeb.poke(time.Now())
		case to := <-m.noRouteCh:
			m.markNoRoute(to)
		case <-tick.C:
		}
		now := time.Now()
		if netDeb.due(now) {
			lastNetCheck = now
			checkNet(true)
		} else if !netDeb.pending() && now.Sub(lastNetCheck) >= 5*time.Second {
			lastNetCheck = now
			checkNet(false)
		}
		now = time.Now()
		if !nextReq.IsZero() && now.After(nextReq) {
			go m.sendReq(ctx, m.curGen())
			nextReq = now.Add(sched.next(now))
		}
		if now.Sub(lastStatus) >= 5*time.Second {
			lastStatus = now
			m.writeStatus()
			m.gc()
			if now.Sub(lastRouteCheck) >= 30*time.Second {
				lastRouteCheck = now
				m.computeRoutes() // OS の経路（Tailscale など）が変わったかもしれない
			}
			// 全員とつながっていれば、残りの送り直しはやめる
			if m.staleCount() == 0 {
				nextReq, sched.idle = time.Time{}, true
			} else if nextReq.IsZero() && len(m.peers) > 0 {
				// 途絶えた相手がいる：5分ごとに問い合わせる
				nextReq = now.Add(queryIdleEvery)
			}
		}
		if now.Sub(lastCert) >= time.Hour {
			lastCert = now
			m.maintainCert()
		}
		if now.Sub(lastStun) >= 5*time.Minute {
			lastStun = now
			refreshExternal()
			if c := strings.Join(m.candidates(), ","); c != lastCands {
				lastCands = c
				trigger(T("外側の住所の変化"), true)
			}
		}
	}
}
