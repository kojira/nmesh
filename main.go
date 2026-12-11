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

const usage = `nmesh — Nostr で見つけ合う WireGuard メッシュ VPN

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
  leave                        そのネットワークを抜ける（そのネットワークの鍵も消す）
  admin create <端末名> [--name ネットワーク名] [--cidr 範囲] [--domain mesh]
                               新しいネットワークを、新しい鍵で作り、自分を管理者・メンバーにする
                               （--cidr を省くと 10.64〜10.191 の /16 から、ほかと重ならないものを乱数で）
  admin add <npub|hex> <端末名> [--reach 端末名,…]
                               名簿に追加し、招待文字列を表示（鍵を新しい世代に）。
                               --reach でその端末が話せる相手を絞る（省くと全員）
  admin reach <端末名> <端末名,…|all>
                               その端末が話せる相手を変える
  admin remove <端末名>         名簿から外す（鍵を新しい世代に）
  admin show                   名簿を表示
  admin route add <端末名> <cidr,…> [--dns ts.net,…] [--users 端末名,…]
                               その端末を通して外のネットワーク（tailnet、LAN）へ届く経路を足す（§22）
  admin route rm <端末名>       その端末を通す経路を外す
                               （add・reach・remove・show・route は、起動中の nmesh があれば ctl.sock で。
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
それ以外は ~/.nmesh。ただし status・ping・serve・admin・networks は、~/.nmesh がなく常駐の nmesh があれば、そちらを見る。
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
	if os.Geteuid() == 0 || (cmd != "status" && cmd != "ping" && cmd != "serve" && cmd != "admin" && cmd != "networks") {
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
	dir := gf.String("dir", defaultDir(), "状態ディレクトリ")
	netSel := gf.String("net", os.Getenv("NMESH_NET"), "ネットワーク（名前、ドメイン、ID の先頭）")
	gf.Usage = func() { fmt.Fprint(os.Stderr, usage) }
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
	if err := run(*dir, *netSel, args); err != nil {
		fmt.Fprintln(os.Stderr, "エラー:", err)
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
	case "leave":
		d, err := netDir()
		if err != nil {
			return err
		}
		if err := core.LeaveNetwork(d); err != nil {
			return err
		}
		fmt.Printf("抜けました（%s を消しました）\n", d)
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
		fmt.Print(usage)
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
			return errors.New("nmesh ping <端末名|IP>")
		}
		c := ctlClient(dir, 30*time.Second)
		q := url.Values{"to": {args[1]}}
		if netSel != "" {
			q.Set("net", netSel)
		}
		for i := 0; i < 4; i++ {
			r, err := c.Get("http://nmesh/ping?" + q.Encode())
			if err != nil {
				return fmt.Errorf("デーモンに接続できません: %w", err)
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
	fmt.Fprint(os.Stderr, usage)
	return fmt.Errorf("不明なコマンド: %s", args[0])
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
		fmt.Println("起動中のデーモンに反映し、メンバーへ更新の合図を送りました。")
	} else if sub != "create" {
		fmt.Println("デーモンが起動していません。nmesh up すると、メンバーへ更新が届きます。")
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
