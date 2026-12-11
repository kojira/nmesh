package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/kojira/nmesh/core"
)

// 自分で入れ替える（DESIGN §18.5）：ctl.sock の POST /service/update、CLI の nmesh service update|update-key|update-status、
// 起動したときの見張り（updateWatch）。

// updateCtlResponse は /service/update の応答。
type updateCtlResponse struct {
	Version     string `json:"version,omitempty"`
	PrevVersion string `json:"prev_version,omitempty"`
	Error       string `json:"error,omitempty"`
}

// runVersion は `<path> version` を時間切れつきで動かし、1行目を返す。
func runVersion(path string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(strings.SplitN(string(out), "\n", 2)[0]), nil
}

func selfBin() (string, error) {
	self, err := os.Executable()
	if err != nil {
		return "", err
	}
	if s, err := filepath.EvalSymlinks(self); err == nil {
		self = s
	}
	return self, nil
}

// handleUpdate は POST /service/update。入れ替えたら、応答を返してから exit を呼ぶ（launchd が新しい版で起こし直す）。
func handleUpdate(mux *http.ServeMux, dir string, running func() []string, exit func()) {
	var mu sync.Mutex
	mux.HandleFunc("/service/update", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fail := func(err error) {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(updateCtlResponse{Error: err.Error()})
		}
		if r.Method != http.MethodPost {
			fail(errors.New("POST"))
			return
		}
		if os.Geteuid() != 0 {
			fail(errors.New(core.T("入れ替えは常駐（root）の nmesh だけです")))
			return
		}
		var req updateRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
			fail(fmt.Errorf(core.T("本文が不正: %w"), err))
			return
		}
		if !mu.TryLock() {
			fail(errors.New(core.T("ほかの入れ替えの途中です")))
			return
		}
		bin, err := selfBin()
		if err != nil {
			mu.Unlock()
			fail(err)
			return
		}
		u := &updater{Paths: updatePathsFor(dir, bin), CheckFormat: checkMachO, RunVersion: runVersion, Now: time.Now}
		m, err := u.apply(req, versionString(), running())
		if err != nil {
			mu.Unlock()
			log.Printf(core.T("更新を受け付けませんでした: %v"), err)
			fail(err)
			return
		}
		log.Printf(core.T("更新: %s → %s（%s）。終えて、launchd に新しい版で起こし直してもらいます"), m.PrevVersion, m.Version, bin)
		json.NewEncoder(w).Encode(updateCtlResponse{Version: m.Version, PrevVersion: m.PrevVersion})
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		go func() {
			time.Sleep(300 * time.Millisecond) // 応答が届くように
			exit()
		}() // mu はそのまま（このプロセスでは、もう入れ替えない）
	})
}

// updateWatch は、入れ替えたあとの起動を見張る。core.Start の前に呼ぶ。印がなければ何もしない。
// 見張りは別のゴルーチンのタイマーで、メインや core が止まって（デッドロックして）いても期限で戻す。
type updateWatch struct {
	p       updatePaths
	m       updateMarker
	mu      sync.Mutex
	settled bool
	exit    func(code int)
	now     func() time.Time
}

// startUpdateWatch は印を読み、回数を数え、すぐ戻すか見張りを始める。戻したときは exit を呼ぶ（戻らない）。
func startUpdateWatch(dir string, exit func(int)) *updateWatch {
	bin, err := selfBin()
	if err != nil {
		return nil
	}
	p := updatePathsFor(dir, bin)
	m, d, err := beginStartup(p, time.Now())
	if err != nil {
		log.Printf(core.T("更新: %v"), err)
	}
	if m == nil {
		return nil
	}
	w := &updateWatch{p: p, m: *m, exit: exit, now: time.Now}
	if d.Rollback {
		w.rollback(d.Reason)
		return nil
	}
	log.Printf(core.T("更新: 新しい版 %s を確かめています（%d 回目の起動、%s まで）"), m.Version, m.Attempts, d.Wait.Round(time.Second))
	go func() {
		time.Sleep(d.Wait)
		w.rollback(fmt.Sprintf(core.T("新しい版（%s）が、%s のうちに健康になりませんでした"), m.Version, d.Wait.Round(time.Second)))
	}()
	return w
}

func (w *updateWatch) rollback(reason string) {
	w.mu.Lock()
	if w.settled {
		w.mu.Unlock()
		return
	}
	w.settled = true
	log.Printf(core.T("更新を戻します: %s"), reason)
	if err := rollbackUpdate(w.p, w.m, reason, w.now()); err != nil {
		log.Printf(core.T("戻せません: %v"), err)
	} else {
		log.Printf(core.T("前の版（%s）に戻しました。終えて、launchd に起こし直してもらいます"), w.m.PrevVersion)
	}
	w.exit(1) // mu は離さない（確定させない）
}

// healthy は、健康になったら確定する。何度呼んでもよい。
func (w *updateWatch) healthy() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.settled {
		return
	}
	w.settled = true
	if err := commitUpdate(w.p, w.m, w.now()); err != nil {
		log.Printf(core.T("更新を確定できません: %v"), err)
		return
	}
	log.Printf(core.T("更新を確定しました: %s"), w.m.Version)
}

// probe は ctl.sock で /networks を聞き、健康になるまで繰り返す（ctl.sock と core の両方が答えることを確かめる）。
func (w *updateWatch) probe(dir string) {
	c := ctlClient(dir, 5*time.Second)
	for {
		time.Sleep(2 * time.Second)
		resp, err := c.Get("http://nmesh/networks")
		if err != nil {
			continue
		}
		var out networksResponse
		err = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		if err != nil {
			continue
		}
		var now []healthNet
		for _, e := range out.Networks {
			now = append(now, healthNet{ID: e.ID, Enabled: e.Enabled, Running: e.Running})
		}
		if healthyNetworks(w.m.Running, now) {
			w.healthy()
			return
		}
	}
}

// ---- CLI ----

func updateKeyPath() (string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, ".config", "nmesh", "update-key"), nil
}

func updateKeyCmd(args []string) error {
	p, err := updateKeyPath()
	if err != nil {
		return err
	}
	if len(args) == 0 || (args[0] != "init" && args[0] != "show") {
		return errors.New("nmesh service update-key init|show")
	}
	if os.Geteuid() == 0 {
		return errors.New(core.T("update-key は sudo なしで（管理者ユーザーとして）実行してください"))
	}
	var pubHex string
	if args[0] == "show" {
		priv, err := loadUpdateKey(p)
		if err != nil {
			return err
		}
		pubHex = hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	} else {
		pub, created, err := createUpdateKey(p)
		if err != nil {
			return err
		}
		pubHex = hex.EncodeToString(pub)
		if created {
			fmt.Fprintf(os.Stderr, core.T("鍵を作りました: %s\n"), p)
		} else {
			fmt.Fprintf(os.Stderr, core.T("鍵はもうあります: %s\n"), p)
		}
		fmt.Fprintf(os.Stderr, core.T("常駐に信じてもらう（root で一度だけ）: sudo nmesh service trust-update-key %s\n"), pubHex)
	}
	pub, _ := parseUpdatePublicKey(pubHex)
	fmt.Fprintf(os.Stderr, core.T("指紋: %s\n"), updateKeyFingerprint(pub))
	fmt.Println(pubHex)
	return nil
}

func trustUpdateKeyCmd(dir, pubHex string) error {
	if err := needRoot("trust-update-key"); err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	p := updatePathsFor(dir, systemBinPath).Keys
	pub, err := addTrustedKey(p, pubHex)
	if err != nil {
		return err
	}
	os.Chown(p, 0, 0)
	fmt.Printf(core.T("信じる更新の鍵に入れました: %s（指紋 %s）\n"), p, updateKeyFingerprint(pub))
	return nil
}

// serviceUpdateCmd は nmesh service update <新しい実行ファイル>（sudo なし）。
func serviceUpdateCmd(path string, wait bool) error {
	if os.Geteuid() == 0 {
		return errors.New(core.T("update は sudo なしで（管理者ユーザーとして）実行してください（鍵は ~/.config/nmesh/update-key）"))
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	kp, err := updateKeyPath()
	if err != nil {
		return err
	}
	priv, err := loadUpdateKey(kp)
	if err != nil {
		return fmt.Errorf(core.T("更新の鍵を読めません（nmesh service update-key init）: %w"), err)
	}
	if err := checkMachO(abs); err != nil {
		return fmt.Errorf("%s: %w", abs, err)
	}
	ver, err := runVersion(abs)
	if err != nil || ver == "" {
		return fmt.Errorf(core.T("%s version が動きません: %v"), abs, err)
	}
	sum, err := hashFile(abs)
	if err != nil {
		return err
	}
	req := updateRequest{Path: abs, Version: ver, Sig: hex.EncodeToString(signUpdate(priv, sum, ver))}
	b, _ := json.Marshal(req)
	resp, err := ctlClient(systemStateDir, 60*time.Second).Post("http://nmesh/service/update", "application/json", strings.NewReader(string(b)))
	if err != nil {
		return fmt.Errorf(core.T("常駐の nmesh につながりません: %w"), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return errors.New(core.T("常駐の nmesh が古く、入れ替えの口がありません（一度だけ sudo で入れ替えてください）"))
	}
	var out updateCtlResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return err
	}
	if out.Error != "" {
		return errors.New(out.Error)
	}
	fmt.Printf(core.T("入れ替えました: %s → %s。起こし直して確かめています…\n"), out.PrevVersion, out.Version)
	if !wait {
		return nil
	}
	p := updatePathsFor(systemStateDir, systemBinPath)
	end := time.Now().Add(updateDeadline + 40*time.Second)
	for time.Now().Before(end) {
		time.Sleep(2 * time.Second)
		if _, err := os.Stat(p.Marker); err == nil {
			continue
		}
		var r updateResult
		if readJSONFile(p.Result, &r) == nil && r.Version == out.Version && !r.Time.Before(time.Now().Add(-5*time.Minute)) {
			printUpdateResult(r)
			if r.State != "ok" {
				return errors.New(core.T("更新は戻されました"))
			}
			return nil
		}
	}
	return errors.New(core.T("確かめが終わりません（nmesh service update-status）"))
}

func printUpdateResult(r updateResult) {
	switch r.State {
	case "ok":
		fmt.Printf(core.T("更新できました: %s（前は %s、%s）\n"), r.Version, r.PrevVersion, r.Time.Local().Format(time.DateTime))
	case "rolled_back":
		fmt.Printf(core.T("戻しました: %s → %s（%s）\n理由: %s\n"), r.Version, r.PrevVersion, r.Time.Local().Format(time.DateTime), r.Reason)
	default:
		fmt.Printf(core.T("失敗: %s（%s）\n理由: %s\n"), r.Version, r.Time.Local().Format(time.DateTime), r.Reason)
	}
}

func updateStatusCmd(dir string) error {
	p := updatePathsFor(dir, systemBinPath)
	var m updateMarker
	if readJSONFile(p.Marker, &m) == nil {
		fmt.Printf(core.T("確かめています: %s（前は %s、%d 回目の起動、期限 %s）\n"), m.Version, m.PrevVersion, m.Attempts, m.Deadline.Local().Format(time.DateTime))
	}
	var r updateResult
	if err := readJSONFile(p.Result, &r); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			fmt.Println(core.T("まだ更新していません。"))
			return nil
		}
		return err
	}
	printUpdateResult(r)
	return nil
}
