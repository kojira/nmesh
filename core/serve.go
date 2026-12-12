package core

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// nmesh serve（DESIGN §18）：メッシュの IP で HTTPS を受け、手元の HTTP へ転送する。
// 送り元のメッシュ IP から名簿のメンバーを引き、メンバーでなければ 403。
// 転送するリクエストには、送り主を表すヘッダー（Nmesh-*）を付ける。外から来た Nmesh-* は消す。

// Serve は config.json の serve の1項目。
type Serve struct {
	Listen string `json:"listen"` // メッシュ側の待ち受け。":443" か "443"（ホストはメッシュ IP に固定）
	To     string `json:"to"`     // 転送先（例 http://127.0.0.1:8780）。スキームがなければ http://
}

// 転送先へ付けるヘッダー（§18 の約束。名前と形式を変えるときは DESIGN も変える）。
const (
	HeaderPeerPubkey = "Nmesh-Peer-Pubkey" // 送り主の端末の Nostr 公開鍵（hex、小文字64文字）
	HeaderPeerNpub   = "Nmesh-Peer-Npub"   // 同じ鍵の npub（NIP-19）
	HeaderPeerName   = "Nmesh-Peer-Name"   // 名簿の端末名（UTF-8 を、RFC 3986 の unreserved 以外すべてパーセントエンコード）
	HeaderPeerIP     = "Nmesh-Peer-Ip"     // 送り主のメッシュ IP
	HeaderNetwork    = "Nmesh-Network"     // ネットワーク ID（hex）
	headerPrefix     = "Nmesh-"
)

// servePort は listen（":443"、"443"、"<メッシュIP>:443"）からポートを取り出す。
func servePort(listen string, meIP string) (int, error) {
	s := strings.TrimSpace(listen)
	host := ""
	if strings.Contains(s, ":") {
		var ps string
		var err error
		host, ps, err = net.SplitHostPort(s)
		if err != nil {
			return 0, fmt.Errorf(T("listen が不正: %q"), listen)
		}
		s = ps
	}
	if host != "" && host != meIP {
		return 0, fmt.Errorf(T("listen %q: 待ち受けはメッシュ IP だけです（ポートだけを書く）"), listen)
	}
	p, err := strconv.Atoi(s)
	if err != nil || p <= 0 || p > 65535 {
		return 0, fmt.Errorf(T("listen のポートが不正: %q"), listen)
	}
	return p, nil
}

// escapeUnreserved は UTF-8 のバイト列を、RFC 3986 の unreserved（A-Z a-z 0-9 - . _ ~）以外すべて %XX（大文字）にする。
func escapeUnreserved(s string) string {
	const hexd = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '-' || c == '.' || c == '_' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexd[c>>4])
			b.WriteByte(hexd[c&15])
		}
	}
	return b.String()
}

func serveTarget(to string) (*url.URL, error) {
	if !strings.Contains(to, "://") {
		to = "http://" + to
	}
	u, err := url.Parse(to)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf(T("to が不正: %q（例 http://127.0.0.1:8780）"), to)
	}
	return u, nil
}

type peerKey struct{}

// serveProxy は1つの転送（待ち受け1つ）。
type serveProxy struct {
	network string
	lookup  func(netip.Addr) (Member, bool) // メッシュ IP → 今の名簿のメンバー
	rp      *httputil.ReverseProxy
	logf    func(string, ...any)
}

func newServeProxy(network string, target *url.URL, lookup func(netip.Addr) (Member, bool), logf func(string, ...any)) *serveProxy {
	s := &serveProxy{network: network, lookup: lookup, logf: logf}
	s.rp = &httputil.ReverseProxy{
		// Rewrite のとき、Forwarded と X-Forwarded-* は呼ぶ前に消えている（送り主が書いたものは使わない）
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host // 元の Host を渡す（WebSocket の Origin の検査などのため）
			pr.SetXForwarded()
			for k := range pr.Out.Header {
				if strings.HasPrefix(http.CanonicalHeaderKey(k), headerPrefix) {
					delete(pr.Out.Header, k)
				}
			}
			mem := pr.In.Context().Value(peerKey{}).(Member)
			h := pr.Out.Header
			h.Set(HeaderPeerPubkey, mem.Pubkey)
			h.Set(HeaderPeerNpub, Npub(mem.Pubkey))
			h.Set(HeaderPeerName, escapeUnreserved(mem.Name))
			h.Set(HeaderPeerIP, mem.IP)
			h.Set(HeaderNetwork, network)
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			logf(T("serve: 転送できません（%s）: %v"), target, err)
			http.Error(w, "nmesh: upstream unavailable", http.StatusBadGateway)
		},
	}
	return s
}

func remoteAddr(r *http.Request) netip.Addr {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

func (s *serveProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	mem, ok := s.lookup(remoteAddr(r))
	if !ok {
		http.Error(w, "nmesh: not a member of this network", http.StatusForbidden)
		return
	}
	s.rp.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), peerKey{}, mem)))
}

// ---- 接続の管理（名簿から外れた端末の接続を切る） ----

// trackedListener は受けた接続を覚え、名簿が変わったときに、外れた端末の接続を閉じられるようにする。
type trackedListener struct {
	net.Listener
	mu    sync.Mutex
	conns map[*trackedConn]struct{}
}

type trackedConn struct {
	net.Conn
	l      *trackedListener
	ip     netip.Addr
	pubkey string // 受けた時点のメンバー（いなければ空）
	once   sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(func() {
		c.l.mu.Lock()
		delete(c.l.conns, c)
		c.l.mu.Unlock()
	})
	return c.Conn.Close()
}

func newTrackedListener(l net.Listener) *trackedListener {
	return &trackedListener{Listener: l, conns: map[*trackedConn]struct{}{}}
}

func (l *trackedListener) accept(lookup func(netip.Addr) (Member, bool)) (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	tc := &trackedConn{Conn: c, l: l}
	if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
		tc.ip = ap.Addr().Unmap()
		if m, ok := lookup(tc.ip); ok {
			tc.pubkey = m.Pubkey
		}
	}
	l.mu.Lock()
	l.conns[tc] = struct{}{}
	l.mu.Unlock()
	return tc, nil
}

// prune は、今の名簿で同じ IP が同じメンバーでなくなった接続を閉じる。閉じた数を返す。
func (l *trackedListener) prune(lookup func(netip.Addr) (Member, bool)) int {
	l.mu.Lock()
	var drop []*trackedConn
	for c := range l.conns {
		m, ok := lookup(c.ip)
		if c.pubkey != "" && (!ok || m.Pubkey != c.pubkey) {
			drop = append(drop, c)
		}
	}
	l.mu.Unlock()
	for _, c := range drop {
		c.Close()
	}
	return len(drop)
}

type acceptFunc struct {
	*trackedListener
	lookup func(netip.Addr) (Member, bool)
}

func (a acceptFunc) Accept() (net.Conn, error) { return a.accept(a.lookup) }

// ---- 証明書 ----

// certLoader は tls-cert.pem / tls-key.pem を読み、ファイルが変わったら読み直す（自動の更新や、手で置き換えたとき）。
type certLoader struct {
	dir     string
	mu      sync.Mutex
	cert    *tls.Certificate
	modTime time.Time
}

func (c *certLoader) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	cp, kp := filepath.Join(c.dir, tlsCertFile), filepath.Join(c.dir, tlsKeyFile)
	fi, err := os.Stat(cp)
	if err != nil {
		return nil, fmt.Errorf(T("サーバー証明書がありません（%s）"), cp)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cert == nil || !fi.ModTime().Equal(c.modTime) {
		cert, err := tls.LoadX509KeyPair(cp, kp)
		if err != nil {
			if c.cert != nil {
				return c.cert, nil // 入れ替えの途中など：前のものを使う
			}
			return nil, err
		}
		c.cert, c.modTime = &cert, fi.ModTime()
	}
	return c.cert, nil
}

// serveTLSConfig は serve の TLS。HTTP/1.1 だけ（WebSocket の Upgrade をそのまま転送するため）。
func serveTLSConfig(cl *certLoader) *tls.Config {
	return &tls.Config{GetCertificate: cl.get, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
}

// ---- Mesh から使う ----

// serveServer は動いている転送（ポートごと）。serve の追加・削除は、メッシュを止めずにここで反映する。
type serveServer struct {
	mu      sync.Mutex
	meIP    string
	tlsCfg  *tls.Config
	running map[int]*serveRunning
}

// serveRunning は1つの待ち受け。
type serveRunning struct {
	to string
	tl *trackedListener
	hs *http.Server
}

// stop は待ち受けと、開いている接続（WebSocket などの乗っ取られた接続も）を閉じる。
func (r *serveRunning) stop() {
	r.hs.Close()
	r.tl.Close()
	r.tl.mu.Lock()
	cs := make([]*trackedConn, 0, len(r.tl.conns))
	for c := range r.tl.conns {
		cs = append(cs, c)
	}
	r.tl.mu.Unlock()
	for _, c := range cs {
		c.Close()
	}
}

func (m *Mesh) memberByIP(ip netip.Addr) (Member, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.roster == nil || !ip.IsValid() {
		return Member{}, false
	}
	s := ip.String()
	for _, mem := range m.roster.Members {
		if mem.IP == s {
			// reach（§20）が許さない端末は、メンバーでないのと同じに扱う
			return mem, m.allowsLocked(&mem)
		}
	}
	return Member{}, false
}

// startServe は serve の待ち受けを用意し、config.json の serve を始める。
// m.listenMesh（モードが用意した、メッシュ IP での TCP 待ち受け）を使う。
func (m *Mesh) startServe(me *Member) error {
	n := len(m.serveConfig())
	if m.listenMesh == nil {
		if n == 0 {
			return nil
		}
		return fmt.Errorf(T("serve は %s モードでは使えません（tun か userspace）"), m.st.Cfg.Mode)
	}
	if n > 0 {
		if _, err := os.Stat(filepath.Join(m.st.Dir, tlsCertFile)); err != nil {
			m.logf(T("serve: サーバー証明書がまだありません（%s）。管理者の端末に頼みます（名簿に CA がなければ、管理者が ca init する）"), filepath.Join(m.st.Dir, tlsCertFile))
		}
	}
	srv := &serveServer{meIP: me.IP, tlsCfg: serveTLSConfig(&certLoader{dir: m.st.Dir}), running: map[int]*serveRunning{}}
	m.mu.Lock()
	m.serve = srv
	m.mu.Unlock()
	m.onStop(func() {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		for _, r := range srv.running {
			r.stop()
		}
		srv.running = nil // 止めたあとは、追加しても始めない
	})
	return m.syncServe()
}

// serveApply は serve の一覧を差し替え、動いているメッシュにすぐ反映する（再起動はいらない）。
// まだ起動の途中なら、起動したときに反映する。
func (m *Mesh) serveApply(list []Serve) error {
	m.mu.Lock()
	m.serveList, m.serveListSet = append([]Serve(nil), list...), true
	srv := m.serve
	m.mu.Unlock()
	if srv == nil {
		if m.st.Cfg.Mode == "packetflow" && len(list) > 0 {
			return fmt.Errorf(T("serve は %s モードでは使えません（tun か userspace）"), m.st.Cfg.Mode)
		}
		return nil
	}
	return m.syncServe()
}

// serveConfig は今の serve の一覧（serveApply のあとはそれ、前は起動したときの config.json）。
// m.st.Cfg は書き換えない（Run が錠なしで写すため）。
func (m *Mesh) serveConfig() []Serve {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.serveListSet {
		return append([]Serve{}, m.serveList...)
	}
	return append([]Serve{}, m.st.Cfg.Serve...)
}

// syncServe は、動いている待ち受けを serveConfig に合わせる。
// 変わらない項目はそのまま（開いている接続も切らない）。消えた項目と、転送先が変わった項目は閉じる。
func (m *Mesh) syncServe() error {
	m.mu.Lock()
	srv := m.serve
	m.mu.Unlock()
	if srv == nil {
		return nil
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	// 一覧は srv.mu の中で読む（続けて来た変更のうち、最後のものが残るように）
	list := m.serveConfig()
	if srv.running == nil {
		return nil // 止まったあと
	}
	var errs []error
	want := map[int]Serve{}
	for _, e := range list {
		port, err := servePort(e.Listen, srv.meIP)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, err := serveTarget(e.To); err != nil {
			errs = append(errs, err)
			continue
		}
		if _, dup := want[port]; dup {
			errs = append(errs, fmt.Errorf(T("serve: ポート %d が2回あります"), port))
			continue
		}
		want[port] = e
	}
	for port, r := range srv.running {
		if e, ok := want[port]; !ok || e.To != r.to {
			r.stop()
			delete(srv.running, port)
			m.logf(T("serve: https://%s:%d を止めました"), srv.meIP, port)
		}
	}
	for port, e := range want {
		if _, ok := srv.running[port]; ok {
			continue
		}
		target, _ := serveTarget(e.To)
		l, err := m.listenMesh(port)
		if err != nil {
			errs = append(errs, fmt.Errorf("serve %s:%d: %w", srv.meIP, port, err))
			continue
		}
		tl := newTrackedListener(l)
		hs := &http.Server{
			Handler:           newServeProxy(m.st.Cfg.Network, target, m.memberByIP, m.logf),
			TLSConfig:         srv.tlsCfg,
			ReadHeaderTimeout: 30 * time.Second,
			// HTTP/2 は出さない（WebSocket が h2 の extended CONNECT で来ると、ReverseProxy では転送できないため）
			TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		}
		go hs.Serve(tls.NewListener(acceptFunc{tl, m.memberByIP}, srv.tlsCfg))
		srv.running[port] = &serveRunning{to: e.To, tl: tl, hs: hs}
		m.logf(T("serve: https://%s:%d → %s（名簿のメンバーだけ）"), srv.meIP, port, target)
	}
	return errors.Join(errs...)
}

// pruneServe は、名簿から外れた端末の serve の接続を閉じる（applyRoster のあと）。
func (m *Mesh) pruneServe() {
	m.mu.Lock()
	srv := m.serve
	m.mu.Unlock()
	if srv == nil {
		return
	}
	srv.mu.Lock()
	var ls []*trackedListener
	for _, r := range srv.running {
		ls = append(ls, r.tl)
	}
	srv.mu.Unlock()
	n := 0
	for _, l := range ls {
		n += l.prune(m.memberByIP)
	}
	if n > 0 {
		m.logf(T("serve: 名簿から外れた端末の接続を %d 本閉じました"), n)
	}
}

// maintainCert は、CA の鍵を持つ管理者の端末で、自分のサーバー証明書を出す・出し直し、メンバーからの依頼を受け始める。
func (m *Mesh) maintainCert() {
	m.startCertIssuer()
	m.mu.Lock()
	r, me := m.roster, m.me
	m.mu.Unlock()
	if r == nil || me == nil {
		return
	}
	mem := *me
	issued, err := ensureSelfCert(m.st.Dir, r, &mem, time.Now())
	if err != nil {
		m.logf(T("サーバー証明書を出せません: %v"), err)
	} else if issued {
		m.logf(T("サーバー証明書を出しました: %s（%s、90日）"), memberFQDN(r, &mem), mem.IP)
	}
}

// ---- 起動中の nmesh への serve add|rm|list（ctl.sock から。DESIGN §18.3） ----

// ServeAdd は net のネットワークの config.json の serve に足して保存し（ServeAdd と同じ検査）、すぐ待ち受けを始める。
// 始められなければ（ポートが使用中など）、config.json を元に戻してエラーを返す。
func (n *Node) ServeAdd(net, listen, to string) error {
	n.serveMu.Lock()
	defer n.serveMu.Unlock()
	r, err := n.pick(net)
	if err != nil {
		return err
	}
	m := r.m
	prev, err := ServeList(m.st.Dir)
	if err != nil {
		return err
	}
	if err := ServeAdd(m.st.Dir, listen, to); err != nil {
		return err
	}
	if err := serveReload(m); err != nil {
		if !m.serveRunning(listen, to) {
			serveRestore(m, prev)
			return err
		}
		m.logf("serve: %v", err)
	}
	return nil
}

// ServeRemove は net のネットワークの config.json の serve から消して保存し、すぐ待ち受けを閉じる。
func (n *Node) ServeRemove(net, listen string) error {
	n.serveMu.Lock()
	defer n.serveMu.Unlock()
	r, err := n.pick(net)
	if err != nil {
		return err
	}
	if err := ServeRemove(r.m.st.Dir, listen); err != nil {
		return err
	}
	if err := serveReload(r.m); err != nil {
		r.m.logf("serve: %v", err) // 消した項目は閉じている。残りの項目の誤り
	}
	return nil
}

// ServeList は、起動中の nmesh の net のネットワークの serve の一覧。
func (n *Node) ServeList(net string) ([]Serve, error) {
	r, err := n.pick(net)
	if err != nil {
		return nil, err
	}
	return r.m.serveConfig(), nil
}

// serveReload は config.json の serve を読み、動いているメッシュへ反映する。
func serveReload(m *Mesh) error {
	l, err := ServeList(m.st.Dir)
	if err != nil {
		return err
	}
	return m.serveApply(l)
}

// serveRestore は、反映できなかった変更の前の serve へ戻す。
func serveRestore(m *Mesh, prev []Serve) {
	st, err := loadState(m.st.Dir)
	if err == nil {
		st.Cfg.Serve = prev
		err = st.saveConfig()
	}
	if err != nil {
		m.logf(T("serve: config.json を元に戻せません: %v"), err)
	}
	m.serveApply(prev)
}

// serveRunning は、listen で to への転送が動いているか。
func (m *Mesh) serveRunning(listen, to string) bool {
	m.mu.Lock()
	srv := m.serve
	m.mu.Unlock()
	if srv == nil {
		return false
	}
	srv.mu.Lock()
	defer srv.mu.Unlock()
	port, err := servePort(listen, srv.meIP)
	if err != nil {
		return false
	}
	r, ok := srv.running[port]
	return ok && r.to == to
}

// ---- CLI の serve add|rm|list ----

// ServeAdd は config.json の serve に足す（同じ listen があれば置き換える）。起動中の nmesh には反映しない（Node.ServeAdd を使う）。
func ServeAdd(dir, listen, to string) error {
	dir, err := netDir(dir)
	if err != nil {
		return err
	}
	st, err := loadState(dir)
	if err != nil {
		return err
	}
	if _, err := servePort(listen, ""); err != nil {
		return err
	}
	if _, err := serveTarget(to); err != nil {
		return err
	}
	e := Serve{Listen: listen, To: to}
	for i := range st.Cfg.Serve {
		if st.Cfg.Serve[i].Listen == listen {
			st.Cfg.Serve[i] = e
			return st.saveConfig()
		}
	}
	st.Cfg.Serve = append(st.Cfg.Serve, e)
	return st.saveConfig()
}

// ServeRemove は listen の項目を消す。
func ServeRemove(dir, listen string) error {
	dir, err := netDir(dir)
	if err != nil {
		return err
	}
	st, err := loadState(dir)
	if err != nil {
		return err
	}
	var keep []Serve
	for _, e := range st.Cfg.Serve {
		if e.Listen != listen {
			keep = append(keep, e)
		}
	}
	if len(keep) == len(st.Cfg.Serve) {
		return fmt.Errorf(T("見つかりません: %s"), listen)
	}
	st.Cfg.Serve = keep
	return st.saveConfig()
}

// ServeList は config.json の serve。
func ServeList(dir string) ([]Serve, error) {
	dir, err := netDir(dir)
	if err != nil {
		return nil, err
	}
	st, err := loadState(dir)
	if err != nil {
		return nil, err
	}
	return st.Cfg.Serve, nil
}

// ServeCommand は CLI の serve add|rm|list。
func ServeCommand(dir string, args []string) error {
	if len(args) == 0 {
		args = []string{"list"}
	}
	switch args[0] {
	case "add":
		if len(args) != 3 {
			return errors.New("nmesh serve add <:443> <http://127.0.0.1:8780>")
		}
		if err := ServeAdd(dir, args[1], args[2]); err != nil {
			return err
		}
		fmt.Println(T("保存しました。起動中の nmesh を再起動すると反映されます（常駐なら sudo nmesh service restart）。"))
		return nil
	case "rm", "remove":
		if len(args) != 2 {
			return errors.New("nmesh serve rm <:443>")
		}
		if err := ServeRemove(dir, args[1]); err != nil {
			return err
		}
		fmt.Println(T("消しました。起動中の nmesh を再起動すると反映されます。"))
		return nil
	case "list":
		l, err := ServeList(dir)
		if err != nil {
			return err
		}
		if len(l) == 0 {
			fmt.Println(T("（serve の設定はありません）"))
		}
		for _, e := range l {
			fmt.Printf("%-8s → %s\n", e.Listen, e.To)
		}
		return nil
	}
	return fmt.Errorf(T("不明: serve %s（add|rm|list）"), args[0])
}
