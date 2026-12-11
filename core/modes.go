package core

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// ---- ユーザー空間モード：root も TUN も不要 ----

func userspaceMode(ctx context.Context) func(m *Mesh, me *Member) (tun.Device, error) {
	return func(m *Mesh, me *Member) (tun.Device, error) {
		ip, err := netip.ParseAddr(me.IP)
		if err != nil {
			return nil, err
		}
		td, tnet, err := netstack.CreateNetTUN([]netip.Addr{ip}, nil, m.st.Cfg.MTU)
		if err != nil {
			return nil, err
		}
		// メッシュから受ける：指定ポートを手元へ転送
		for _, e := range m.st.Cfg.Expose {
			l, err := tnet.ListenTCP(&net.TCPAddr{IP: ip.AsSlice(), Port: e.Port})
			if err != nil {
				return nil, fmt.Errorf("expose %d: %w", e.Port, err)
			}
			m.logf(T("公開: メッシュ %s:%d → %s"), ip, e.Port, e.To)
			m.onStop(func() { l.Close() })
			go func(l net.Listener, to string) {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					go func() {
						defer c.Close()
						d, err := net.DialTimeout("tcp", to, 5*time.Second)
						if err != nil {
							return
						}
						defer d.Close()
						pipe(c, d)
					}()
				}
			}(l, e.To)
		}
		// ping に応答させるため ICMP エコーは netstack が処理する
		dialMesh := func(ctx context.Context, addr netip.AddrPort) (net.Conn, error) {
			return tnet.DialContextTCPAddrPort(ctx, addr)
		}
		m.mu.Lock()
		m.dnsExchange = func(ctx context.Context, via netip.Addr, req *dns.Msg) (*dns.Msg, error) {
			c, err := tnet.DialUDPAddrPort(netip.AddrPortFrom(ip, 0), netip.AddrPortFrom(via, 53))
			if err != nil {
				return nil, err
			}
			return exchangeConn(ctx, c, req)
		}
		m.dialFn = dialMesh // Node の SOCKS（端末に1つ）が、このネットワークへつなぐときに使う
		m.mu.Unlock()
		// メッシュへ出る：手元のポートからの転送
		if err := m.startForwards(dialMesh); err != nil {
			return nil, err
		}
		// メッシュへ出る：SOCKS5
		if m.st.Cfg.Socks != "" {
			l, err := net.Listen("tcp", m.st.Cfg.Socks)
			if err != nil {
				return nil, fmt.Errorf("socks %s: %w", m.st.Cfg.Socks, err)
			}
			m.logf(T("SOCKS5: %s（メッシュ内の IP か名前へ接続）"), m.st.Cfg.Socks)
			go func() {
				<-ctx.Done()
				l.Close()
			}()
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					go socksServe(c, func(host string) (netip.Addr, func(context.Context, netip.AddrPort) (net.Conn, error), bool) {
						ip, ok := m.resolve(host)
						if !ok {
							ip, ok = m.resolveRouteName(host)
						}
						return ip, dialMesh, ok && (m.inMesh(ip) || m.inClientRoute(ip))
					})
				}
			}()
		}
		m.pingFn = func(ctx context.Context, dst netip.Addr) (time.Duration, error) {
			return netstackPing(ctx, tnet, ip, dst)
		}
		m.listenMesh = func(port int) (net.Listener, error) {
			return tnet.ListenTCPAddrPort(netip.AddrPortFrom(ip, uint16(port)))
		}
		return td, nil
	}
}

func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); closeWrite(a); done <- struct{}{} }()
	go func() { io.Copy(b, a); closeWrite(b); done <- struct{}{} }()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
}

// resolve はメッシュ内の名前を IP にする（名前.ドメイン か 名前）。
func (m *Mesh) resolve(host string) (netip.Addr, bool) {
	if a, err := netip.ParseAddr(host); err == nil {
		return a, true
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.roster == nil {
		return netip.Addr{}, false
	}
	if mem := m.roster.byName(host); mem != nil {
		a, err := netip.ParseAddr(mem.IP)
		return a, err == nil
	}
	return netip.Addr{}, false
}

func (m *Mesh) inMesh(a netip.Addr) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.roster == nil {
		return false
	}
	p, err := netip.ParsePrefix(m.roster.CIDR)
	return err == nil && p.Contains(a)
}

// socksPick は行き先（名前か IP）から、メッシュの IP と、そこへつなぐ関数を選ぶ。選べなければ false。
type socksPick func(host string) (netip.Addr, func(context.Context, netip.AddrPort) (net.Conn, error), bool)

// socksServe は最小限の SOCKS5（認証なし・CONNECT のみ）。行き先はメッシュ内だけ（pick が選ぶ）。
func socksServe(c net.Conn, pick socksPick) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(15 * time.Second))
	buf := make([]byte, 262)
	if _, err := io.ReadFull(c, buf[:2]); err != nil || buf[0] != 5 {
		return
	}
	if _, err := io.ReadFull(c, buf[:buf[1]]); err != nil {
		return
	}
	c.Write([]byte{5, 0})
	if _, err := io.ReadFull(c, buf[:4]); err != nil || buf[1] != 1 {
		c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch buf[3] {
	case 1:
		io.ReadFull(c, buf[:4])
		host = netip.AddrFrom4([4]byte(buf[:4])).String()
	case 3:
		io.ReadFull(c, buf[:1])
		n := int(buf[0])
		io.ReadFull(c, buf[:n])
		host = string(buf[:n])
	case 4:
		io.ReadFull(c, buf[:16])
		host = netip.AddrFrom16([16]byte(buf[:16])).String()
	default:
		return
	}
	io.ReadFull(c, buf[:2])
	port := binary.BigEndian.Uint16(buf[:2])
	ip, dial, ok := pick(host)
	if !ok {
		c.Write([]byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0}) // ルールで拒否
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	d, err := dial(ctx, netip.AddrPortFrom(ip, port))
	cancel()
	if err != nil {
		c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer d.Close()
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	c.SetDeadline(time.Time{})
	pipe(c, d)
}

// ---- TUN モード：OS にインターフェースを作る（root が必要） ----

func tunMode(m *Mesh, me *Member) (tun.Device, error) {
	name := m.st.Cfg.TunName
	if runtime.GOOS == "darwin" {
		name = "utun"
	}
	td, err := tun.CreateTUN(name, m.st.Cfg.MTU)
	if err != nil {
		return nil, fmt.Errorf(T("TUN 作成失敗（root が必要）: %w"), err)
	}
	real, _ := td.Name()
	m.mu.Lock()
	cidr := m.roster.CIDR
	m.mu.Unlock()
	pfx := netip.MustParsePrefix(cidr)
	var cmds [][]string
	switch runtime.GOOS {
	case "linux":
		cmds = [][]string{
			{"ip", "addr", "add", me.IP + "/" + strconv.Itoa(pfx.Bits()), "dev", real},
			{"ip", "link", "set", real, "up"},
		}
	case "darwin":
		cmds = [][]string{
			{"ifconfig", real, "inet", me.IP, me.IP, "netmask", "255.255.255.255", "up"},
			{"route", "-q", "-n", "add", "-net", cidr, "-interface", real},
		}
	default:
		return nil, fmt.Errorf(T("%s は未対応"), runtime.GOOS)
	}
	for _, c := range cmds {
		if out, err := exec.Command(c[0], c[1:]...).CombinedOutput(); err != nil {
			td.Close()
			return nil, fmt.Errorf("%s: %v %s", strings.Join(c, " "), err, out)
		}
	}
	m.logf(T("TUN %s: %s（経路 %s）"), real, me.IP, cidr)
	if len(m.st.Cfg.Forward) > 0 {
		m.logf("%s", T("tun モードでは forward は不要なので使いません（メッシュの IP や名前へ直接つないでください）"))
	}
	m.pingFn = nil
	m.mu.Lock()
	m.tunName = real
	m.dnsExchange = func(ctx context.Context, via netip.Addr, req *dns.Msg) (*dns.Msg, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "udp", netip.AddrPortFrom(via, 53).String())
		if err != nil {
			return nil, err
		}
		return exchangeConn(ctx, c, req)
	}
	m.mu.Unlock()
	// tunRouteInstaller は onStop（m.mu を取る）を呼ぶので、m.mu の外で作る
	installer := tunRouteInstaller(m, real)
	m.mu.Lock()
	m.onClientRoutes = installer
	m.mu.Unlock()
	// serve は OS のメッシュ IP だけで待ち受ける（ほかのインターフェースには出さない）
	m.listenMesh = func(port int) (net.Listener, error) {
		return net.Listen("tcp", net.JoinHostPort(me.IP, strconv.Itoa(port)))
	}
	return td, nil
}

// tunRouteInstaller は、使う側の経路（§22.2）を OS に入れる関数を返す：範囲は utun へ、名前の末尾は /etc/resolver へ。
// 呼ばれるたびに、前に入れたものとの差だけを直す。Mesh が止まるときに全部を戻す。
func tunRouteInstaller(m *Mesh, iface string) func([]clientRoute) {
	var mu sync.Mutex
	installed := map[netip.Prefix]bool{}
	resolvers := map[string]func(){}
	run := func(c ...string) error {
		out, err := exec.Command(c[0], c[1:]...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s: %v %s", strings.Join(c, " "), err, strings.TrimSpace(string(out)))
		}
		return nil
	}
	routeCmd := func(add bool, p netip.Prefix) []string {
		switch runtime.GOOS {
		case "darwin":
			op := "delete"
			if add {
				op = "add"
			}
			return []string{"route", "-q", "-n", op, "-net", p.String(), "-interface", iface}
		default:
			op := "del"
			if add {
				op = "add"
			}
			return []string{"ip", "route", op, p.String(), "dev", iface}
		}
	}
	stopping := false
	apply := func(active []clientRoute) {
		mu.Lock()
		defer mu.Unlock()
		wantP := map[netip.Prefix]bool{}
		wantD := map[string]bool{}
		for _, c := range active {
			for _, p := range c.prefixes {
				wantP[p] = true
			}
			for _, d := range c.dns {
				wantD[d] = true
			}
		}
		for p := range installed {
			if !wantP[p] {
				if err := run(routeCmd(false, p)...); err != nil && !stopping {
					m.logf(T("経路を外せません: %v"), err)
				}
				delete(installed, p)
			}
		}
		for p := range wantP {
			if !installed[p] {
				if err := run(routeCmd(true, p)...); err != nil {
					m.logf(T("経路を入れられません: %v"), err)
					continue
				}
				installed[p] = true
				m.logf(T("OS の経路: %s → %s"), p, iface)
			}
		}
		for d, undo := range resolvers {
			if !wantD[d] {
				undo()
				delete(resolvers, d)
			}
		}
		cfg := m.st.Cfg
		for d := range wantD {
			if resolvers[d] != nil {
				continue
			}
			if cfg.DNS == "" || !cfg.DNSInstall || runtime.GOOS != "darwin" {
				m.logf(T("経路の名前 *.%s は OS に登録しません（dns と dns_install が要ります。macOS だけ）"), d)
				resolvers[d] = func() {}
				continue
			}
			host, ps, _ := net.SplitHostPort(cfg.DNS)
			port, _ := strconv.Atoi(ps)
			undo, err := installResolver(d, host, port, iface)
			if err != nil {
				m.logf(T("経路の名前を OS に登録できません: %v"), err)
				resolvers[d] = func() {}
				continue
			}
			resolvers[d] = undo
			m.logf(T("OS に登録: *.%s → %s（経路）"), d, cfg.DNS)
		}
	}
	m.onStop(func() {
		mu.Lock()
		stopping = true // utun を閉じると経路も消えるので、外せなくても知らせない
		mu.Unlock()
		apply(nil)
	})
	return apply
}
