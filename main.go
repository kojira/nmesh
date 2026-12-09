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
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/kojira/nmesh/core"
)

const usage = `nmesh — Nostr で見つけ合う WireGuard メッシュ VPN

使い方: nmesh [--dir 状態ディレクトリ] <コマンド>

  init                         この端末の鍵を作る（公開鍵を表示）
  id                           この端末の公開鍵を表示
  admin create <端末名> [--cidr 10.77.0.0/16] [--domain mesh]
                               新しいネットワークを作り、自分を管理者・メンバーにする
  admin add <npub|hex> <端末名> [--reach 端末名,…]
                               名簿に追加し、招待文字列を表示（鍵を新しい世代に）。
                               --reach でその端末が話せる相手を絞る（省くと全員）
  admin reach <端末名> <端末名,…|all>
                               その端末が話せる相手を変える
  admin remove <端末名>         名簿から外す（鍵を新しい世代に）
  admin show                   名簿を表示
                               （add・reach・remove・show は、起動中の nmesh があれば ctl.sock で。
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

--dir を省くと: root は /Library/Application Support/nmesh（Linux は /var/lib/nmesh）、
それ以外は ~/.nmesh。ただし status・ping・serve は、~/.nmesh がなく常駐の nmesh があれば、そちらを見る。
  join <招待文字列>              admin add が出した招待で参加する
  up [--mode userspace|tun]    起動（userspace は root 不要、tun は root 必要）
  status                       接続状態
  ping <端末名|IP>              メッシュ内へ ping（userspace のとき）
  forward add <127.0.0.1:ポート> <端末名|メッシュIP>:<ポート>
                               手元のポートからメッシュ内へ転送する（userspace、再起動で反映）
  forward rm <127.0.0.1:ポート> / forward list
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
	if os.Geteuid() == 0 || (cmd != "status" && cmd != "ping" && cmd != "serve" && cmd != "admin") {
		return dir
	}
	if _, err := os.Stat(filepath.Join(dir, "keys.json")); err == nil {
		return dir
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
	if err := run(*dir, args); err != nil {
		fmt.Fprintln(os.Stderr, "エラー:", err)
		os.Exit(1)
	}
}

func run(dir string, args []string) error {
	switch args[0] {
	case "init", "id", "join", "status":
		return core.Command(dir, args)
	case "admin":
		return adminCmd(dir, args[1:])
	case "ca":
		if err := core.CACommand(dir, args[1:]); err != nil {
			return err
		}
		if len(args) > 1 && args[1] == "init" {
			notifyDaemon(dir, "ca")
		}
		return nil
	case "serve":
		return serveCmd(dir, args[1:])
	case "service":
		return serviceCmd(args[1:])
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
		for i := 0; i < 4; i++ {
			r, err := c.Get("http://nmesh/ping?to=" + args[1])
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
		return core.ForwardCommand(dir, args[1:])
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
func notifyDaemon(dir, sub string) {
	if resp, err := ctlClient(dir, 20*time.Second).Post("http://nmesh/reload", "", nil); err == nil {
		resp.Body.Close()
		fmt.Println("起動中のデーモンに反映し、メンバーへ更新の合図を送りました。")
	} else if sub != "create" {
		fmt.Println("デーモンが起動していません。nmesh up すると、メンバーへ更新が届きます。")
	}
}

// up は core を起動し、シグナルで止める。ctl.sock（ping・reload）は CLI の側で持つ。
func up(dir string, over []byte) error {
	n, err := core.Start(dir, over, nil)
	if err != nil {
		return err
	}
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
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		out := map[string]string{}
		c, cc := context.WithTimeout(r.Context(), 3*time.Second)
		ip, d, err := n.Ping(c, r.URL.Query().Get("to"))
		cc()
		if ip.IsValid() {
			out["IP"] = ip.String()
		}
		if err != nil {
			delete(out, "IP")
			out["Err"] = err.Error()
		} else {
			out["RTT"] = d.Round(100 * time.Microsecond).String()
		}
		json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("/reload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST", 405)
			return
		}
		n.Reload(r.Context())
		w.Write([]byte("ok"))
	})
	handleServe(mux, n)
	handleAdmin(mux, n)
	go http.Serve(l, mux)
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
