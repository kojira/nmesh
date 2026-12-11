package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/kojira/nmesh/core"
)

// nmesh service install|uninstall|status|restart（macOS の LaunchDaemon、DESIGN §18）。
// install / uninstall / restart は root が必要。テストでは launchctl を呼ばない（plist を作る部分だけを試す）。

const (
	defaultLabel     = "nmesh"
	systemStateDir   = "/Library/Application Support/nmesh"
	systemBinPath    = "/usr/local/bin/nmesh"
	launchDaemonsDir = "/Library/LaunchDaemons"
	daemonLogPath    = "/Library/Logs/nmesh.log"
	defaultDNSAddr   = "127.0.0.1:53053"
	adminGroup       = "admin" // ctl.sock と状態ディレクトリに入れるグループ（macOS の管理者ユーザー）
)

var labelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// daemonSpec は LaunchDaemon の中身。
type daemonSpec struct {
	Label string
	Bin   string // 実行ファイル
	Dir   string // 状態ディレクトリ
	Log   string // 標準出力・標準エラーの書き先
}

func xmlText(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}

// launchdPlist は /Library/LaunchDaemons/<label>.plist の中身を作る（純粋な関数）。
// root で `nmesh --dir <Dir> up --mode tun` を起動し、落ちたら起こし直す（KeepAlive、10秒あけて）。
func launchdPlist(s daemonSpec) string {
	args := []string{s.Bin, "--dir", s.Dir, "up", "--mode", "tun"}
	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>` + xmlText(s.Label) + `</string>
	<key>ProgramArguments</key>
	<array>
`)
	for _, a := range args {
		b.WriteString("\t\t<string>" + xmlText(a) + "</string>\n")
	}
	b.WriteString(`	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>10</integer>
	<key>ExitTimeOut</key>
	<integer>20</integer>
	<key>StandardOutPath</key>
	<string>` + xmlText(s.Log) + `</string>
	<key>StandardErrorPath</key>
	<string>` + xmlText(s.Log) + `</string>
</dict>
</plist>
`)
	return b.String()
}

func plistPath(label string) string { return filepath.Join(launchDaemonsDir, label+".plist") }

// importFiles は --import で写すファイル（鍵、ネットワーク鍵、設定、名簿、CA、サーバー証明書）。
// ctl.sock、lock、status.json は写さない。
var importFiles = []string{"keys.json", "netkeys.json", "config.json", "roster-event.json", "admin-roster.json",
	"ca-key.pem", "ca.pem", "tls-cert.pem", "tls-key.pem"}

// importState は src の状態を dst へ写す。dst に鍵があれば、上書きしない（エラー）。
// src は前の形（一番上に keys.json）でも、新しい形（networks/<ID>/、§21.6）でもよい。写したあと、使う側が core.Migrate する。
// 戻り値は写したファイル（dst からの相対パス）。
func importState(src, dst string) ([]string, error) {
	_, errOld := os.Stat(filepath.Join(src, "keys.json"))
	_, errNew := os.Stat(filepath.Join(src, "networks"))
	if errOld != nil && errNew != nil {
		return nil, fmt.Errorf(core.T("%s に keys.json も networks/ もありません"), src)
	}
	for _, f := range []string{"keys.json", "networks"} {
		if _, err := os.Stat(filepath.Join(dst, f)); err == nil {
			return nil, fmt.Errorf(core.T("%s には既に鍵があります（先に nmesh service uninstall --purge するか、--import を付けずに）"), dst)
		}
	}
	var rels []string
	if errOld == nil {
		rels = importFiles
	} else {
		rels = []string{"config.json"}
		for _, sub := range []string{"networks", "pending"} {
			ents, _ := os.ReadDir(filepath.Join(src, sub))
			for _, e := range ents {
				if !e.IsDir() {
					continue
				}
				for _, f := range importFiles {
					rels = append(rels, filepath.Join(sub, e.Name(), f))
				}
			}
		}
	}
	var done []string
	for _, f := range rels {
		b, err := os.ReadFile(filepath.Join(src, f))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return done, err
		}
		mode := os.FileMode(0600)
		if base := filepath.Base(f); base == "ca.pem" || base == "tls-cert.pem" {
			mode = 0644
		}
		p := filepath.Join(dst, f)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			return done, err
		}
		if err := os.WriteFile(p+".tmp", b, mode); err != nil {
			return done, err
		}
		if err := os.Rename(p+".tmp", p); err != nil {
			return done, err
		}
		os.Chmod(p, mode)
		done = append(done, f)
	}
	return done, nil
}

// daemonConfig は config.json を常駐用に直す：mode tun、DNS を OS に登録、SOCKS なし。
// 知らない項目は残す（JSON のまま書き換える）。DNS の待ち受けが空なら既定の 127.0.0.1:53053。
func daemonConfig(b []byte) ([]byte, error) {
	cfg := map[string]any{}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf(core.T("config.json が不正: %w"), err)
	}
	cfg["mode"] = "tun"
	cfg["dns_install"] = true
	cfg["socks"] = ""
	if s, _ := cfg["dns"].(string); s == "" {
		cfg["dns"] = defaultDNSAddr
	}
	return json.MarshalIndent(cfg, "", "  ")
}

// ctlSocketAlive は dir の ctl.sock の向こうで nmesh が動いているか。
func ctlSocketAlive(dir string) bool {
	c, err := net.DialTimeout("unix", filepath.Join(dir, "ctl.sock"), time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func adminGID() (int, bool) {
	g, err := user.LookupGroup(adminGroup)
	if err != nil {
		return 0, false
	}
	gid, err := strconv.Atoi(g.Gid)
	return gid, err == nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	os.Chmod(tmp, mode)
	return os.Rename(tmp, dst)
}

func launchctl(args ...string) error {
	out, err := exec.Command("launchctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("launchctl %s: %v %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func needRoot(what string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf(core.T("%s には root が必要です（sudo nmesh service %s）"), what, what)
	}
	return nil
}

func serviceCmd(args []string) error {
	if len(args) == 0 {
		return errors.New("nmesh service install|uninstall|status|restart|update|update-key|trust-update-key|update-status")
	}
	if runtime.GOOS != "darwin" {
		return errors.New(core.T("nmesh service は macOS だけです（Linux は systemd のユニットを手で書いてください。DESIGN §18）"))
	}
	switch args[0] {
	case "update-key":
		return updateKeyCmd(args[1:])
	case "trust-update-key":
		if len(args) != 2 {
			return errors.New(core.T("sudo nmesh service trust-update-key <公開鍵（hex）>"))
		}
		return trustUpdateKeyCmd(systemStateDir, args[1])
	case "update-status":
		return updateStatusCmd(systemStateDir)
	}
	fs := flag.NewFlagSet("service "+args[0], flag.ExitOnError)
	label := fs.String("label", defaultLabel, core.T("launchd のラベル（plist の名前にもなる）"))
	var imp, bin *string
	var purge, printOnly, noWait *bool
	var updateKey *string
	switch args[0] {
	case "update":
		noWait = fs.Bool("no-wait", false, core.T("入れ替えを頼むだけ（確かめを待たない）"))
	case "install":
		updateKey = fs.String("update-key", "", core.T("この公開鍵（nmesh service update-key init が出したもの）を、入れ替えの署名に信じる"))
		imp = fs.String("import", "", core.T("この状態ディレクトリ（鍵・ネットワーク鍵・設定・名簿・CA）を写して使う"))
		bin = fs.String("bin", systemBinPath, core.T("実行ファイルを置く場所（今の実行ファイルを写す。同じなら写さない）"))
		printOnly = fs.Bool("print", false, core.T("plist を表示するだけ（何も変えない）"))
	case "uninstall":
		purge = fs.Bool("purge", false, fmt.Sprintf(core.T("状態ディレクトリ（鍵を含む）と、%s も消す"), systemBinPath))
	}
	fs.Parse(args[1:])
	if !labelRE.MatchString(*label) {
		return fmt.Errorf(core.T("ラベルが不正: %q"), *label)
	}
	switch args[0] {
	case "install":
		spec := daemonSpec{Label: *label, Bin: *bin, Dir: systemStateDir, Log: daemonLogPath}
		if *printOnly {
			fmt.Print(launchdPlist(spec))
			return nil
		}
		if *updateKey != "" {
			if _, err := parseUpdatePublicKey(*updateKey); err != nil {
				return err
			}
		}
		if err := serviceInstall(spec, *imp); err != nil {
			return err
		}
		if *updateKey != "" {
			return trustUpdateKeyCmd(spec.Dir, *updateKey)
		}
		return nil
	case "update":
		if fs.NArg() != 1 {
			return errors.New(core.T("nmesh service update [--no-wait] <新しい実行ファイル>"))
		}
		return serviceUpdateCmd(fs.Arg(0), !*noWait)
	case "uninstall":
		return serviceUninstall(*label, *purge)
	case "restart":
		if err := needRoot("restart"); err != nil {
			return err
		}
		if err := launchctl("kickstart", "-k", "system/"+*label); err != nil {
			return err
		}
		fmt.Println(core.T("再起動しました。"))
		return nil
	case "status":
		return serviceStatus(*label)
	}
	return fmt.Errorf(core.T("不明: service %s"), args[0])
}

func serviceInstall(spec daemonSpec, imp string) error {
	if err := needRoot("install"); err != nil {
		return err
	}
	dir := spec.Dir
	if imp != "" {
		if abs, err := filepath.Abs(imp); err == nil {
			imp = abs
		}
		if ctlSocketAlive(imp) {
			return fmt.Errorf(core.T("%s の nmesh が動いています。同じ鍵で2つ動かすとぶつかるので、先に止めてください"), imp)
		}
	}
	// 1. 実行ファイル
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if s, err := filepath.EvalSymlinks(self); err == nil {
		self = s
	}
	if self != spec.Bin {
		if err := os.MkdirAll(filepath.Dir(spec.Bin), 0755); err != nil {
			return err
		}
		if err := copyFile(self, spec.Bin, 0755); err != nil {
			return fmt.Errorf(core.T("実行ファイルを %s に置けません: %w"), spec.Bin, err)
		}
		os.Chown(spec.Bin, 0, 0)
		fmt.Printf(core.T("実行ファイル: %s\n"), spec.Bin)
	}
	// 2. 状態ディレクトリ：root のもの。管理者グループは中へ入れるだけ（0710）。鍵は 0600 で root だけ
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	gid, ok := adminGID()
	if !ok {
		gid = 0
	}
	os.Chown(dir, 0, gid)
	os.Chmod(dir, 0710)
	if imp != "" {
		files, err := importState(imp, dir)
		if err != nil {
			return err
		}
		filepath.Walk(dir, func(p string, _ os.FileInfo, err error) error {
			if err == nil && p != dir {
				os.Chown(p, 0, 0)
			}
			return nil
		})
		fmt.Printf(core.T("写しました（%s → %s）: %s\n"), imp, dir, strings.Join(files, ", "))
	}
	// 前の形なら、新しい形へ移す（§21.6。鍵、IP、ポートは同じ）
	if _, err := core.Migrate(dir); err != nil {
		return err
	}
	if l, _ := core.ListNetworks(dir); len(l) == 0 {
		if _, err := core.ID(dir); err != nil {
			npub, err := core.Init(dir)
			if err != nil {
				return err
			}
			fmt.Printf(core.T("鍵を作りました: %s\n"), npub)
		}
	}
	// 3. 設定：tun、DNS を OS に登録、SOCKS なし
	cp := filepath.Join(dir, "config.json")
	b, err := os.ReadFile(cp)
	if err != nil {
		return err
	}
	nb, err := daemonConfig(b)
	if err != nil {
		return err
	}
	if err := os.WriteFile(cp+".tmp", nb, 0600); err != nil {
		return err
	}
	if err := os.Rename(cp+".tmp", cp); err != nil {
		return err
	}
	if l, err := core.ListNetworks(dir); err != nil || len(l) == 0 {
		return errors.New(core.T("まだネットワークに参加していません。sudo nmesh join <招待文字列>（または sudo nmesh admin create <名前>）のあと、もう一度 sudo nmesh service install を実行してください"))
	}
	// 4. plist と launchd
	pp := plistPath(spec.Label)
	if err := os.WriteFile(pp, []byte(launchdPlist(spec)), 0644); err != nil {
		return err
	}
	os.Chown(pp, 0, 0)
	os.Chmod(pp, 0644)
	launchctl("bootout", "system/"+spec.Label) // 前の版が動いていれば止める（なければエラーになるので無視）
	launchctl("enable", "system/"+spec.Label)
	if err := launchctl("bootstrap", "system", pp); err != nil {
		return err
	}
	fmt.Printf(core.T("常駐させました: %s（ログ %s）\n状態: nmesh status（管理者ユーザーなら sudo なしで読めます）\n"), pp, spec.Log)
	return nil
}

func serviceUninstall(label string, purge bool) error {
	if err := needRoot("uninstall"); err != nil {
		return err
	}
	dir := systemStateDir
	// 止めると nmesh が /etc/resolver のファイルと経路を片付ける。落ちていた場合に備えて、resolver も見る
	if err := launchctl("bootout", "system/"+label); err != nil {
		fmt.Println(core.T("（動いていませんでした）"))
	}
	pp := plistPath(label)
	if err := os.Remove(pp); err == nil {
		fmt.Printf(core.T("消しました: %s\n"), pp)
	}
	if l, err := core.ListNetworks(dir); err == nil {
		for _, e := range l {
			removeResolver(e.Domain)
		}
	}
	if purge {
		if err := os.RemoveAll(dir); err != nil {
			return err
		}
		fmt.Printf(core.T("消しました: %s\n"), dir)
		if b, err := os.Stat(systemBinPath); err == nil && b.Mode().IsRegular() {
			os.Remove(systemBinPath)
			fmt.Printf(core.T("消しました: %s\n"), systemBinPath)
		}
	} else {
		fmt.Printf(core.T("状態（鍵など）は残しました: %s（消すなら --purge）\n"), dir)
	}
	return nil
}

// removeResolver は nmesh が書いた /etc/resolver/<domain> だけを消す。
func removeResolver(domain string) {
	if domain == "" || strings.ContainsAny(domain, "/\\") {
		return
	}
	p := filepath.Join("/etc/resolver", domain)
	if b, err := os.ReadFile(p); err == nil && strings.Contains(string(b), "# nmesh") {
		if os.Remove(p) == nil {
			fmt.Printf(core.T("消しました: %s\n"), p)
		}
	}
}

func serviceStatus(label string) error {
	pp := plistPath(label)
	if _, err := os.Stat(pp); err != nil {
		fmt.Printf(core.T("常駐していません（%s がありません）\n"), pp)
		return nil
	}
	fmt.Printf("plist: %s\n", pp)
	out, err := exec.Command("launchctl", "print", "system/"+label).CombinedOutput()
	if err != nil {
		fmt.Println(core.T("launchd: 読み込まれていません"))
	} else {
		for _, l := range strings.Split(string(out), "\n") {
			t := strings.TrimSpace(l)
			if strings.HasPrefix(t, "state =") || strings.HasPrefix(t, "pid =") || strings.HasPrefix(t, "last exit code =") || strings.HasPrefix(t, "runs =") {
				fmt.Println("launchd:", t)
			}
		}
	}
	fmt.Println()
	return core.Command(systemStateDir, []string{"status"})
}
