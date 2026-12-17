package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/kojira/nmesh/core"
)

const usageJA = `nmesh — Nostr で見つけ合う WireGuard メッシュ VPN

使い方: nmesh [--dir 状態ディレクトリ] [--net ネットワーク] <コマンド>

--net は名前、ドメイン、ID（先頭の一部でよい）。環境変数 NMESH_NET でもよい。
ネットワークが1つだけなら省いてよい。2つ以上で、ネットワークが要るコマンド（admin、serve、forward、ca、leave）に
省くと、一覧を出してエラーにする。ping は宛先（端末名.ドメイン か IP）から選ぶ。

  init                         この端末の鍵を作る（公開鍵を表示）
  id [--new]                   この端末の公開鍵を表示（ネットワークごと）。--new は次の参加のための新しい鍵を作る
  join <招待文字列>              admin add が出した招待で参加する
  up [--mode userspace|tun]    起動（userspace は root 不要、tun は root 必要）
  status                       接続状態（全部のネットワーク。--net で1つに絞る）
  ping <端末名[.ドメイン]|IP>     メッシュ内へ ping（userspace のとき）
  forward add <127.0.0.1:ポート> <端末名|メッシュIP>:<ポート>
                               手元のポートからメッシュ内へ転送する（userspace、再起動で反映）
  forward rm <127.0.0.1:ポート> / forward list
  networks                     ネットワークの一覧
  networks on|off <ネットワーク>  オン・オフ（起動中なら止めずに反映）
  networks routes on|off <ネットワーク>
                               この端末で、そのネットワークの経路（§22、admin route）を使うか
  exit use <端末名> / exit off  この端末の IPv4 の通信を、その出口の端末を通してインターネットへ出す・やめる
                               （§25、userspace の SOCKS。tun モードでは使えない）
  alert set <https://…> / alert off / alert test
                               VPN の接続が切れたら webhook（Discord・Slack）に知らせる・やめる・試しに送る
                               （§26。Mac・Linux の常駐。この端末の config.json の alert_webhook に書く。
                                ファイルを直接書き換えてもよい：再起動なしで5秒ほどで反映。iOS は送らない）
  leave                        そのネットワークを抜ける（そのネットワークの鍵も消す）
  admin create <端末名> [--name ネットワーク名] [--cidr 範囲] [--domain mesh]
                               新しいネットワークを、新しい鍵で作り、自分を管理者・メンバーにする
                               （--cidr を省くと 10.64〜10.191 の /16 から、ほかと重ならないものを乱数で）
  admin add <npub|hex> <端末名> [--reach 端末名,…] [--admin]
                               名簿に追加し、招待文字列を表示（鍵を新しい世代に）。
                               --reach でその端末が話せる相手を絞る（省くと全員）。--admin で管理者としても招待
  admin reach <端末名> <端末名,…|all>
                               その端末が話せる相手を変える
  admin relay <端末名> on|off   その端末（Mac・Linux）に、直接つながらない2台のあいだを中継させる（既定はオフ、§23）
  admin exit <端末名> on|off    その端末（Mac・Linux）を出口にする（§25。reach でつながれるメンバーが使える）
  admin remove <端末名>         名簿から外す（鍵を新しい世代に）
  admin promote <端末名>        その端末を同じ立場の管理者にする（§24。CA の鍵は渡さない）
  admin demote <端末名>         管理者からふつうのメンバーに戻す（最後の管理者は戻せない）
  admin show                   名簿を表示
  admin route add <端末名> <cidr,…> [--dns ts.net,…] [--users 端末名,…]
                               その端末を通して外のネットワーク（tailnet、LAN）へ届く経路を足す（§22）
  admin route rm <端末名>       その端末を通す経路を外す
                               （add・reach・relay・exit・remove・show・route は、起動中の nmesh があれば ctl.sock で。
                                常駐なら admin のユーザーは sudo 不要）
  admin cert <端末名> [--out ディレクトリ]
                               その端末のサーバー証明書と鍵を書き出す（手で写す）
  ca init                      メッシュの認証局を作り、名簿に載せる（管理者）
  ca show                      名簿の CA を表示
  ca export [--format pem|mobileconfig] [--out ファイル]
                               CA の証明書、または iOS の構成プロファイルを書き出す
  serve add <:443> <http://127.0.0.1:8780>
                               メッシュ IP で HTTPS を受け、手元へ転送する
                               （起動中の nmesh があれば ctl.sock ですぐ反映。常駐なら admin のユーザーは sudo 不要）
  serve rm <:443> / serve list
  service install [--import 状態ディレクトリ] [--label nmesh] [--bin /usr/local/bin/nmesh] [--print]
                               macOS で常駐させる（root。tun モード、DNS を OS に登録）
  service uninstall [--purge]  常駐をやめる（root。--purge で鍵も消す）
  service status|restart       常駐の状態 / 再起動（restart は root）
  service update [--no-wait] <新しい実行ファイル>
                               常駐を署名した新しい版に入れ替える（sudo 不要。だめなら前の版に戻す、§18.5）
  service update-key init|show 入れ替えの署名の鍵を作る / 公開鍵を出す（管理者ユーザーで、sudo なし）
  service trust-update-key <公開鍵>
                               その公開鍵を入れ替えの署名に信じる（root、1回だけ）
  service update-status        最後の入れ替えの結果
  version                      版を表示
  help                         この説明

--dir を省くと: root は /Library/Application Support/nmesh（Linux は /var/lib/nmesh）、
それ以外は ~/.nmesh。ただし status・ping・serve・admin・networks・exit・alert は、~/.nmesh がなく常駐の nmesh があれば、そちらを見る。

言語は、NMESH_LANG、LC_ALL、LC_MESSAGES、LANG が "ja" で始まれば日本語、ほかは英語
（どれもなければ config.json の "lang"。常駐など）。
`

// usage は help の説明（今の言語で）。
func usage() string {
	if core.Lang() == "ja" {
		return usageJA
	}
	return usageEN
}

const usageEN = `nmesh — a WireGuard mesh VPN whose devices find each other over Nostr

Usage: nmesh [--dir state-dir] [--net network] <command>

--net is a name, domain, or ID (a prefix is enough). The NMESH_NET environment variable works too.
With only one network it can be omitted. With two or more, commands that need a network (admin, serve, forward, ca, leave)
print the list and fail if it is omitted. ping picks the network from the destination (device.domain or IP).

  init                         create this device's keys (prints the public key)
  id [--new]                   print this device's public key (per network). --new creates a new key for the next join
  join <invite>                join with an invite printed by admin add
  up [--mode userspace|tun]    start (userspace needs no root; tun needs root)
  status                       connection status (all networks; narrow to one with --net)
  ping <device[.domain]|IP>    ping into the mesh (in userspace mode)
  forward add <127.0.0.1:port> <device|mesh IP>:<port>
                               forward a local port into the mesh (userspace; applied on restart)
  forward rm <127.0.0.1:port> / forward list
  networks                     list the networks
  networks on|off <network>    turn on/off (applied without stopping if running)
  networks routes on|off <network>
                               whether this device uses that network's routes (§22, admin route)
  exit use <device> / exit off send this device's IPv4 traffic to the internet through that exit device, or stop
                               (§25, userspace SOCKS; not in tun mode)
  alert set <https://…> / alert off / alert test
                               post to a webhook (Discord, Slack) when the VPN connection drops / stop / send a test
                               (§26; Mac and Linux daemons. Stored as alert_webhook in this device's config.json,
                                which you can also edit directly: picked up within about 5 s, no restart. Not on iOS)
  leave                        leave that network (also deletes this device's key for it)
  admin create <device> [--name network-name] [--cidr range] [--domain mesh]
                               create a new network with new keys, and make yourself admin and member
                               (without --cidr, a random /16 within 10.64–10.191 that overlaps nothing else)
  admin add <npub|hex> <device> [--reach device,…] [--admin]
                               add to the member list and print an invite (rotates the key to a new generation).
                               --reach limits whom that device can talk to (omit for everyone). --admin also makes it an admin
  admin reach <device> <device,…|all>
                               change whom that device can talk to
  admin relay <device> on|off  let that device (Mac or Linux) relay between two devices that can't connect directly
                               (off by default, §23)
  admin exit <device> on|off   make that device (Mac or Linux) an exit node (§25; members that reach allows can use it)
  admin remove <device>        remove from the member list (rotates the key to a new generation)
  admin promote <device>       make that device an admin with the same rights (§24; the CA key is not shared)
  admin demote <device>        make an admin a plain member again (the last admin can't be demoted)
  admin show                   show the member list
  admin route add <device> <cidr,…> [--dns ts.net,…] [--users device,…]
                               add a route to an outside network (tailnet, LAN) through that device (§22)
  admin route rm <device>      remove the route through that device
                               (add, reach, relay, exit, remove, show, and route go through ctl.sock if nmesh is running.
                                For the service, admin users need no sudo)
  admin cert <device> [--out directory]
                               write that device's server certificate and key (copy them by hand)
  ca init                      create the mesh's certificate authority and put it on the member list (admin)
  ca show                      show the CA on the member list
  ca export [--format pem|mobileconfig] [--out file]
                               write the CA certificate, or an iOS configuration profile
  serve add <:443> <http://127.0.0.1:8780>
                               accept HTTPS on the mesh IP and forward it locally
                               (applied at once through ctl.sock if nmesh is running. For the service, admin users need no sudo)
  serve rm <:443> / serve list
  service install [--import state-dir] [--label nmesh] [--bin /usr/local/bin/nmesh] [--print]
                               run as a service on macOS (root; tun mode, registers DNS with the OS)
  service uninstall [--purge]  stop running as a service (root; --purge also deletes the keys)
  service status|restart       service status / restart (restart needs root)
  service update [--no-wait] <new executable>
                               swap the service to a new signed version (no sudo; rolls back if it fails, §18.5)
  service update-key init|show create the update signing key / print its public key (as an admin user, without sudo)
  service trust-update-key <public key>
                               trust that public key for signing updates (root, once)
  service update-status        result of the last update
  version                      print the version
  help                         this help

Without --dir: /Library/Application Support/nmesh for root (/var/lib/nmesh on Linux),
~/.nmesh otherwise. But status, ping, serve, admin, networks, exit, and alert use the service's directory when ~/.nmesh does not exist and the nmesh service does.

The language is Japanese if NMESH_LANG, LC_ALL, LC_MESSAGES, or LANG starts with "ja", otherwise English
("lang" in config.json when none is set, e.g. for the service).
`

func defaultDir() string {
	if d := os.Getenv("NMESH_DIR"); d != "" {
		return d
	}
	if os.Geteuid() == 0 {
		if runtime.GOOS == "darwin" {
			return systemStateDir
		}
		return "/var/lib/nmesh"
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".nmesh")
}

// daemonDir は、--dir を省いた普通のユーザーの status / ping / serve が、常駐の nmesh（root）を見つけるためのもの。
// 手元の状態ディレクトリ（既定 ~/.nmesh）に鍵がなく、常駐の状態ディレクトリに status.json か ctl.sock があれば、そちらを使う。
// admin は add|reach|remove|show を ctl.sock で常駐へ頼む（admin_ctl.go）。create と cert は sudo のまま。
func daemonDir(dir, cmd string) string {
	if os.Geteuid() == 0 || (cmd != "status" && cmd != "ping" && cmd != "serve" && cmd != "admin" && cmd != "networks" && cmd != "exit" && cmd != "alert") {
		return dir
	}
	for _, f := range []string{"keys.json", "networks"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			return dir
		}
	}
	sys := systemStateDir
	if runtime.GOOS != "darwin" {
		sys = "/var/lib/nmesh"
	}
	for _, f := range []string{"status.json", "ctl.sock"} {
		if _, err := os.Stat(filepath.Join(sys, f)); err == nil {
			return sys
		}
	}
	return dir
}

func main() {
	log.SetFlags(log.Ltime)
	gf := flag.NewFlagSet("nmesh", flag.ExitOnError)
	dir := gf.String("dir", defaultDir(), core.T("状態ディレクトリ"))
	netSel := gf.String("net", os.Getenv("NMESH_NET"), core.T("ネットワーク（名前、ドメイン、ID の先頭）"))
	gf.Usage = func() { fmt.Fprint(os.Stderr, usage()) }
	gf.Parse(os.Args[1:])
	args := gf.Args()
	if len(args) == 0 {
		gf.Usage()
		os.Exit(2)
	}
	explicit := os.Getenv("NMESH_DIR") != ""
	gf.Visit(func(f *flag.Flag) { explicit = explicit || f.Name == "dir" })
	if !explicit {
		*dir = daemonDir(*dir, args[0])
	}
	core.ApplyLang(*dir)
	if err := run(*dir, *netSel, args); err != nil {
		fmt.Fprintln(os.Stderr, core.T("エラー:"), err)
		os.Exit(1)
	}
}

func run(dir, netSel string, args []string) error {
	if args[0] == "up" && os.Geteuid() == 0 {
		upWatch = startUpdateWatch(dir, upExit)
	}
	// 前の形の状態ディレクトリは、どのコマンドでも最初に1回だけ移す（DESIGN §21.6）。常駐の状態は root でないと書けない
	if args[0] != "service" && args[0] != "version" && args[0] != "help" && (os.Geteuid() == 0 || dir != systemStateDir) {
		if _, err := core.Migrate(dir); err != nil && !os.IsPermission(err) {
			return err
		}
	}
	// netDir は、ネットワークが要るコマンドの、そのネットワークの状態ディレクトリ
	netDir := func() (string, error) {
		e, err := core.SelectNetwork(dir, netSel)
		if err != nil {
			return "", err
		}
		return e.Dir, nil
	}
	switch args[0] {
	case "init", "join":
		if err := core.Command(dir, args); err != nil {
			return err
		}
		if args[0] == "join" {
			notifyNetworks(dir)
		}
		return nil
	case "id":
		if len(args) == 2 && args[1] == "--new" {
			npub, err := core.NewPendingKey(dir)
			if err != nil {
				return err
			}
			fmt.Println(npub)
			return nil
		}
		if netSel != "" {
			d, err := netDir()
			if err != nil {
				return err
			}
			return core.Command(d, args)
		}
		ids, err := core.IDs(dir)
		if err != nil {
			return err
		}
		if len(ids) == 1 {
			fmt.Println(strings.Fields(ids[0])[0])
			return nil
		}
		for _, s := range ids {
			fmt.Println(s)
		}
		return nil
	case "status":
		return statusCmd(dir, netSel)
	case "networks":
		return networksCmd(dir, args[1:])
	case "exit":
		return exitCmd(dir, netSel, args[1:])
	case "alert":
		return alertCmd(dir, args[1:])
	case "leave":
		d, err := netDir()
		if err != nil {
			return err
		}
		if err := core.LeaveNetwork(d); err != nil {
			return err
		}
		fmt.Printf(core.T("抜けました（%s を消しました）\n"), d)
		notifyNetworks(dir)
		return nil
	case "admin":
		if len(args) > 1 && args[1] == "create" {
			if err := core.Admin(dir, args[1:]); err != nil {
				return err
			}
			notifyNetworks(dir)
			return nil
		}
		return adminCmd(dir, netSel, args[1:])
	case "ca":
		d, err := netDir()
		if err != nil {
			return err
		}
		if err := core.CACommand(d, args[1:]); err != nil {
			return err
		}
		if len(args) > 1 && args[1] == "init" {
			notifyDaemon(dir, netSel, "ca")
		}
		return nil
	case "serve":
		return serveCmd(dir, netSel, args[1:])
	case "service":
		return serviceCmd(args[1:])
	case "help", "-h", "--help":
		fmt.Print(usage())
		return nil
	case "version":
		fmt.Println(versionString())
		return nil
	case "up":
		fs := flag.NewFlagSet("up", flag.ExitOnError)
		mode := fs.String("mode", "", "userspace | tun")
		fs.Parse(args[1:])
		var over []byte
		if *mode != "" {
			over, _ = json.Marshal(map[string]string{"mode": *mode})
		}
		return up(dir, over)
	case "ping":
		if len(args) != 2 {
			return errors.New(core.T("nmesh ping <端末名|IP>"))
		}
		c := ctlClient(dir, 30*time.Second)
		q := url.Values{"to": {args[1]}}
		if netSel != "" {
			q.Set("net", netSel)
		}
		for i := 0; i < 4; i++ {
			r, err := c.Get("http://nmesh/ping?" + q.Encode())
			if err != nil {
				return fmt.Errorf(core.T("デーモンに接続できません: %w"), err)
			}
			var out struct{ IP, RTT, Err string }
			json.NewDecoder(r.Body).Decode(&out)
			r.Body.Close()
			if out.Err != "" {
				fmt.Printf("%s: %s\n", args[1], out.Err)
			} else {
				fmt.Printf("%s (%s): %s\n", args[1], out.IP, out.RTT)
			}
			time.Sleep(time.Second)
		}
		return nil
	case "forward":
		d, err := netDir()
		if err != nil {
			return err
		}
		return core.ForwardCommand(d, args[1:])
	}
	fmt.Fprint(os.Stderr, usage())
	return fmt.Errorf(core.T("不明なコマンド: %s"), args[0])
}

func ctlClient(dir string, timeout time.Duration) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return net.Dial("unix", filepath.Join(dir, "ctl.sock"))
	}}, Timeout: timeout}
}

// notifyDaemon は起動中のデーモンに知らせる（デーモンがほかのメンバーへ合図を送る）。
func notifyDaemon(dir, netSel, sub string) {
	if resp, err := ctlClient(dir, 20*time.Second).Post("http://nmesh/reload?net="+url.QueryEscape(netSel), "", nil); err == nil {
		resp.Body.Close()
		fmt.Println(core.T("起動中のデーモンに反映し、メンバーへ更新の合図を送りました。"))
	} else if sub != "create" {
		fmt.Println(core.T("デーモンが起動していません。nmesh up すると、メンバーへ更新が届きます。"))
	}
}

// upNode と upWatch は、入れ替えのあとの見張り（§18.5）のため。見張りは run の最初（core.Migrate と core.Start より前）に
// 始めるので、起動の途中で止まっても（デッドロックしても）、期限で前の版に戻す。
var (
	upNode  atomic.Pointer[core.Node]
	upWatch *updateWatch
)

// upExit は core を（10秒まで待って）片付けてから終える。見張りが戻したときと、入れ替えたとき。
func upExit(code int) {
	if n := upNode.Load(); n != nil {
		done := make(chan struct{})
		go func() { n.Stop(); close(done) }()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
		}
	}
	os.Exit(code)
}

// up は core を起動し、シグナルで止める。ctl.sock（ping・reload）は CLI の側で持つ。
func up(dir string, over []byte) error {
	n, err := core.Start(dir, over, nil)
	if err != nil {
		return err
	}
	upNode.Store(n)
	watch := upWatch
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	sock := filepath.Join(dir, "ctl.sock")
	os.Remove(sock)
	l, err := net.Listen("unix", sock)
	if err != nil {
		n.Stop()
		return err
	}
	shareSocket(sock)
	defer os.Remove(sock)
	defer l.Close()
	mux := http.NewServeMux()
	handleCore(mux, n)
	handleServe(mux, n)
	handleAdmin(mux, n)
	handleAlert(mux, n)
	handleUpdate(mux, dir, func() []string {
		var ids []string
		for _, e := range n.Networks() {
			if e.Enabled && e.Running {
				ids = append(ids, e.ID)
			}
		}
		return ids
	}, func() { upExit(0) })
	go http.Serve(l, mux)
	if watch != nil {
		go watch.probe(dir)
	}
	select {
	case <-ctx.Done():
		// SIGTERM（launchd の停止）でも、core が経路（utun を閉じる）と /etc/resolver を片付けてから戻る
		n.Stop()
		if err := n.Wait(); err != nil && !errors.Is(err, context.Canceled) {
			return err
		}
		return nil
	case <-n.Done():
		return n.Wait()
	}
}

// shareSocket は ctl.sock の権限。root で動くとき（常駐）は root:admin の 0660 にして、
// macOS の管理者ユーザーが sudo なしで status・ping を使えるようにする。それ以外は本人だけ（0600）。
func shareSocket(sock string) {
	if os.Geteuid() == 0 {
		if gid, ok := adminGID(); ok {
			os.Chown(sock, 0, gid)
			os.Chmod(sock, 0660)
			return
		}
	}
	os.Chmod(sock, 0600)
}
