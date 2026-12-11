package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"debug/macho"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/kojira/nmesh/core"
)

// 常駐（root）の nmesh を、sudo なしで新しい版に入れ替える（DESIGN §18.5）。
// 信頼：この Mac の管理者ユーザーが持つ ed25519 の鍵（~/.config/nmesh/update-key）で署名し、
// デーモンは状態ディレクトリの update-keys（root のもの）に載った公開鍵だけを信じる。
// 入れ替えたあと、決めた時間までに健康にならないか、起動の途中で落ち続けたら、前の版（nmesh.prev）へ戻す。

const (
	updateDeadline    = 90 * time.Second // 入れ替えから、健康になるまでの期限（marker の deadline）
	updateHealthLimit = 60 * time.Second // 起動してから、健康になるまで待つ長さ
	updateMaxSize     = 512 << 20        // 受け取る実行ファイルの大きさの上限
	updateSigContext  = "nmesh-update-v1\x00"
)

// updatePaths は、入れ替えに使うファイル。テストでは一時ディレクトリの中を指す。
type updatePaths struct {
	Bin      string // 動かしている実行ファイル（/usr/local/bin/nmesh）
	Prev     string // 1つ前の版（Bin + ".prev"）
	Failed   string // 戻したときの、うまく動かなかった版（Bin + ".failed"）
	StageDir string // root だけが入れる置き場（状態ディレクトリ/update、0700）
	Marker   string // 入れ替えの途中の印（update-pending.json）
	Result   string // 最後の結果（update-result.json）
	Keys     string // 信じる公開鍵（update-keys、1行に1つ、hex）
}

func updatePathsFor(dir, bin string) updatePaths {
	return updatePaths{Bin: bin, Prev: bin + ".prev", Failed: bin + ".failed", StageDir: filepath.Join(dir, "update"),
		Marker: filepath.Join(dir, "update-pending.json"), Result: filepath.Join(dir, "update-result.json"),
		Keys: filepath.Join(dir, "update-keys")}
}

// updateMarker は入れ替えの途中の印。起動のたびに Attempts を1つ増やす。
type updateMarker struct {
	Version     string    `json:"version"`      // 新しい版
	PrevVersion string    `json:"prev_version"` // 前の版
	Swapped     time.Time `json:"swapped"`
	Deadline    time.Time `json:"deadline"`
	Attempts    int       `json:"attempts"`          // 新しい版が起動した回数
	Running     []string  `json:"running,omitempty"` // 入れ替えの前に動いていたネットワーク（健康の判定に使う）
}

// updateResult は最後の入れ替えの結果（update-status で出す）。
type updateResult struct {
	Time        time.Time `json:"time"`
	State       string    `json:"state"` // ok | rolled_back | failed
	Version     string    `json:"version"`
	PrevVersion string    `json:"prev_version"`
	Reason      string    `json:"reason,omitempty"`
}

// ---- 署名 ----

// updateMessage は署名する中身：文脈の文字列、sha256(実行ファイル)、版の文字列。
func updateMessage(sum [32]byte, version string) []byte {
	b := append([]byte(updateSigContext), sum[:]...)
	return append(b, version...)
}

func signUpdate(priv ed25519.PrivateKey, sum [32]byte, version string) []byte {
	return ed25519.Sign(priv, updateMessage(sum, version))
}

// verifyUpdate は、信じる鍵のどれかで署名されているか。
func verifyUpdate(keys []ed25519.PublicKey, sum [32]byte, version string, sig []byte) error {
	if len(keys) == 0 {
		return errors.New(core.T("信じる更新の鍵がありません（root で一度だけ: sudo nmesh service trust-update-key <公開鍵>）"))
	}
	msg := updateMessage(sum, version)
	for _, k := range keys {
		if ed25519.Verify(k, msg, sig) {
			return nil
		}
	}
	return errors.New(core.T("署名が正しくありません（信じる鍵で署名されていない）"))
}

func parseUpdatePublicKey(s string) (ed25519.PublicKey, error) {
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf(core.T("公開鍵が不正です（hex で %d バイト）"), ed25519.PublicKeySize)
	}
	return ed25519.PublicKey(b), nil
}

// updateKeyFingerprint は公開鍵の短い指紋（sha256 の先頭 8 バイト、hex）。
func updateKeyFingerprint(pub ed25519.PublicKey) string {
	s := sha256.Sum256(pub)
	return hex.EncodeToString(s[:8])
}

// readTrustedKeys は update-keys を読む。空行と # の行は飛ばす。
func readTrustedKeys(path string) ([]ed25519.PublicKey, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var keys []ed25519.PublicKey
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, err := parseUpdatePublicKey(strings.Fields(l)[0])
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		keys = append(keys, k)
	}
	return keys, nil
}

// addTrustedKey は update-keys に公開鍵を足す（同じものがあれば何もしない）。0644 で書く。
func addTrustedKey(path, pubHex string) (ed25519.PublicKey, error) {
	pub, err := parseUpdatePublicKey(pubHex)
	if err != nil {
		return nil, err
	}
	keys, err := readTrustedKeys(path)
	if err != nil {
		return nil, err
	}
	for _, k := range keys {
		if k.Equal(pub) {
			return pub, nil
		}
	}
	old, _ := os.ReadFile(path)
	if len(old) > 0 && !bytes.HasSuffix(old, []byte("\n")) {
		old = append(old, '\n')
	}
	line := hex.EncodeToString(pub) + "\n"
	if err := writeFileAtomic(path, append(old, line...), 0644); err != nil {
		return nil, err
	}
	return pub, nil
}

// createUpdateKey は秘密鍵（seed の hex）を path に 0600 で作る。あれば作らずに読む（created は false）。
func createUpdateKey(path string) (pub ed25519.PublicKey, created bool, err error) {
	if priv, err := loadUpdateKey(path); err == nil {
		return priv.Public().(ed25519.PublicKey), false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, false, err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, false, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, false, err
	}
	if _, err := f.WriteString(hex.EncodeToString(priv.Seed()) + "\n"); err != nil {
		f.Close()
		return nil, false, err
	}
	return pub, true, f.Close()
}

// loadUpdateKey は秘密鍵を読む。ほかのユーザーが読める権限なら使わない。
func loadUpdateKey(path string) (ed25519.PrivateKey, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf(core.T("%s の権限が広すぎます（chmod 600 %s）"), path, path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	seed, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf(core.T("%s が不正です"), path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func hashFile(path string) ([32]byte, error) {
	var sum [32]byte
	f, err := os.Open(path)
	if err != nil {
		return sum, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return sum, err
	}
	copy(sum[:], h.Sum(nil))
	return sum, nil
}

// checkMachO は path が、この CPU の Mach-O の実行ファイルか（fat なら、この CPU の分があるか）。
func checkMachO(path string) error {
	want := map[string]macho.Cpu{"arm64": macho.CpuArm64, "amd64": macho.CpuAmd64}[runtime.GOARCH]
	if f, err := macho.Open(path); err == nil {
		defer f.Close()
		if f.Type != macho.TypeExec {
			return errors.New(core.T("Mach-O の実行ファイルではありません"))
		}
		if f.Cpu != want {
			return fmt.Errorf(core.T("CPU が違います（%v、この Mac は %v）"), f.Cpu, want)
		}
		return nil
	}
	ff, err := macho.OpenFat(path)
	if err != nil {
		return errors.New(core.T("Mach-O ではありません"))
	}
	defer ff.Close()
	for _, a := range ff.Arches {
		if a.Cpu == want && a.Type == macho.TypeExec {
			return nil
		}
	}
	return fmt.Errorf(core.T("この CPU（%v）の分がありません"), want)
}

// ---- 受け取り、確かめ、入れ替える（デーモン、root） ----

// updateRequest は POST /service/update の本文。
type updateRequest struct {
	Path    string `json:"path"`
	Sig     string `json:"sig"` // hex
	Version string `json:"version"`
}

// updater は入れ替えの手順。CheckFormat と RunVersion はテストで差し替える。
type updater struct {
	Paths       updatePaths
	CheckFormat func(path string) error           // 既定は checkMachO
	RunVersion  func(path string) (string, error) // 既定は `<path> version`（時間切れあり）
	Now         func() time.Time
	afterStage  func() // テスト用：写したあと（確かめる前）に呼ぶ
}

// stageCopy は src を root だけの置き場へ写す（O_EXCL、0700）。確かめるのは、この写しのほう（TOCTOU を避ける）。
func stageCopy(src, stageDir string) (string, error) {
	if err := os.MkdirAll(stageDir, 0700); err != nil {
		return "", err
	}
	os.Chmod(stageDir, 0700)
	if fi, err := os.Stat(src); err != nil {
		return "", fmt.Errorf(core.T("読めません: %w"), err)
	} else if !fi.Mode().IsRegular() {
		return "", errors.New(core.T("普通のファイルではありません")) // デバイスなどは開かない
	}
	// O_NONBLOCK：FIFO などで止まらないように（普通のファイルでなければ、すぐ断る）
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", fmt.Errorf(core.T("読めません: %w"), err)
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() {
		return "", errors.New(core.T("普通のファイルではありません"))
	}
	if fi.Size() > updateMaxSize {
		return "", errors.New(core.T("大きすぎます"))
	}
	dst := filepath.Join(stageDir, "nmesh.staged")
	os.Remove(dst)
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		return "", err
	}
	n, err := io.Copy(out, io.LimitReader(in, updateMaxSize+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil && n > updateMaxSize {
		err = errors.New(core.T("大きすぎます"))
	}
	if err != nil {
		os.Remove(dst)
		return "", err
	}
	return dst, nil
}

// apply は req の実行ファイルを確かめて入れ替え、印を書く。running は今動いているネットワーク。
// 戻ったあと、呼んだ側がプロセスを終える（launchd が新しい版で起こし直す）。
func (u *updater) apply(req updateRequest, prevVersion string, running []string) (updateMarker, error) {
	p := u.Paths
	if _, err := os.Stat(p.Marker); err == nil {
		return updateMarker{}, errors.New(core.T("前の入れ替えの確認がまだ終わっていません（nmesh service update-status）"))
	}
	if req.Path == "" || !filepath.IsAbs(req.Path) {
		return updateMarker{}, errors.New(core.T("実行ファイルのパスは絶対パスで"))
	}
	if req.Version == "" || len(req.Version) > 200 || strings.ContainsAny(req.Version, "\n\r") {
		return updateMarker{}, errors.New(core.T("版の文字列が不正です"))
	}
	sig, err := hex.DecodeString(req.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return updateMarker{}, errors.New(core.T("署名が不正です"))
	}
	keys, err := readTrustedKeys(p.Keys)
	if err != nil {
		return updateMarker{}, err
	}
	if len(keys) == 0 {
		return updateMarker{}, verifyUpdate(nil, [32]byte{}, "", nil)
	}
	staged, err := stageCopy(req.Path, p.StageDir)
	if err != nil {
		return updateMarker{}, err
	}
	ok := false
	defer func() {
		if !ok {
			os.Remove(staged)
		}
	}()
	if u.afterStage != nil {
		u.afterStage()
	}
	sum, err := hashFile(staged)
	if err != nil {
		return updateMarker{}, err
	}
	if err := verifyUpdate(keys, sum, req.Version, sig); err != nil {
		return updateMarker{}, err
	}
	if err := u.CheckFormat(staged); err != nil {
		return updateMarker{}, err
	}
	v, err := u.RunVersion(staged)
	if err != nil {
		return updateMarker{}, fmt.Errorf(core.T("新しい版の `version` が動きません: %w"), err)
	}
	if v != req.Version {
		return updateMarker{}, fmt.Errorf(core.T("版が署名と違います（署名 %q、実行ファイル %q）"), req.Version, v)
	}
	if err := os.Chmod(staged, 0755); err != nil {
		return updateMarker{}, err
	}
	// 今の版を .prev に残す（ハードリンク。Bin は消えない）
	tmp := p.Prev + ".tmp"
	os.Remove(tmp)
	if err := os.Link(p.Bin, tmp); err != nil {
		if err := copyFile(p.Bin, tmp, 0755); err != nil {
			return updateMarker{}, fmt.Errorf(core.T("今の版を残せません: %w"), err)
		}
	}
	if err := os.Rename(tmp, p.Prev); err != nil {
		return updateMarker{}, err
	}
	now := u.Now()
	m := updateMarker{Version: req.Version, PrevVersion: prevVersion, Swapped: now, Deadline: now.Add(updateDeadline), Running: running}
	// 印を先に書く（入れ替えたあとで落ちても、次の起動で見張る）
	if err := writeJSONAtomic(p.Marker, m); err != nil {
		return updateMarker{}, err
	}
	err = os.Rename(staged, p.Bin)
	if errors.Is(err, syscall.EXDEV) { // 置き場と Bin が別のボリューム：Bin の隣へ写してから rename
		err = copyFile(staged, p.Bin, 0755)
	}
	if err != nil {
		os.Remove(p.Marker)
		return updateMarker{}, fmt.Errorf(core.T("入れ替えられません: %w"), err)
	}
	ok = true
	return m, nil
}

func writeJSONAtomic(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, append(b, '\n'), 0644)
}

func writeFileAtomic(p string, b []byte, mode os.FileMode) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	os.Chmod(tmp, mode)
	return os.Rename(tmp, p)
}

func readJSONFile(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// ---- 起動したときの見張りと、戻すこと ----

// startupDecision は、印があるときに起動した nmesh がすること。
type startupDecision struct {
	Rollback bool
	Reason   string
	Wait     time.Duration // 健康になるまで待つ長さ（Rollback でないとき）
}

// decideStartup は、Attempts（この起動を数えたあと）と期限から決める（純粋な関数）。
//   - 2回目以上の起動：新しい版が、健康になる前に落ちた（launchd が起こし直した）→ すぐ戻す
//   - 期限を過ぎた → すぐ戻す
//   - それ以外：min(60秒, 期限までの残り) だけ待つ
func decideStartup(m updateMarker, now time.Time) startupDecision {
	if m.Attempts >= 2 {
		return startupDecision{Rollback: true, Reason: fmt.Sprintf(core.T("新しい版（%s）が、健康になる前に止まりました（%d 回目の起動）"), m.Version, m.Attempts)}
	}
	left := m.Deadline.Sub(now)
	if left <= 0 {
		return startupDecision{Rollback: true, Reason: fmt.Sprintf(core.T("新しい版（%s）が、期限までに健康になりませんでした"), m.Version)}
	}
	return startupDecision{Wait: min(updateHealthLimit, left)}
}

// beginStartup は印を読み、起動の回数を1つ増やして書き戻し、することを決める。印がなければ nil。
// 印が壊れていれば消す（戻さない）。
func beginStartup(p updatePaths, now time.Time) (*updateMarker, startupDecision, error) {
	var m updateMarker
	if err := readJSONFile(p.Marker, &m); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, startupDecision{}, nil
		}
		os.Remove(p.Marker)
		return nil, startupDecision{}, fmt.Errorf(core.T("入れ替えの印が壊れていたので消しました: %w"), err)
	}
	m.Attempts++
	if err := writeJSONAtomic(p.Marker, m); err != nil {
		return &m, startupDecision{Rollback: true, Reason: fmt.Sprintf(core.T("入れ替えの印を書けません: %v"), err)}, nil
	}
	return &m, decideStartup(m, now), nil
}

// commitUpdate は、健康になった新しい版を確定する（.prev は手で戻すときのために残す）。
func commitUpdate(p updatePaths, m updateMarker, now time.Time) error {
	if err := writeJSONAtomic(p.Result, updateResult{Time: now, State: "ok", Version: m.Version, PrevVersion: m.PrevVersion}); err != nil {
		return err
	}
	return os.Remove(p.Marker)
}

// rollbackUpdate は .prev を Bin へ戻す（rename で一度に）。うまく動かなかった版は .failed に残す。
// .prev がなければ戻せない（結果は failed、印は消す）。
func rollbackUpdate(p updatePaths, m updateMarker, reason string, now time.Time) error {
	if _, err := os.Stat(p.Prev); err != nil {
		writeJSONAtomic(p.Result, updateResult{Time: now, State: "failed", Version: m.Version, PrevVersion: m.PrevVersion,
			Reason: reason + fmt.Sprintf(core.T("（前の版 %s がないので戻せません）"), p.Prev)})
		os.Remove(p.Marker)
		return fmt.Errorf(core.T("前の版がありません: %w"), err)
	}
	os.Remove(p.Failed)
	os.Link(p.Bin, p.Failed)
	if err := os.Rename(p.Prev, p.Bin); err != nil {
		return err
	}
	writeJSONAtomic(p.Result, updateResult{Time: now, State: "rolled_back", Version: m.Version, PrevVersion: m.PrevVersion, Reason: reason})
	return os.Remove(p.Marker)
}

// healthyNetworks は、入れ替えの前に動いていて、今もオンのネットワークが、全部動いているか。
// running が空（前に何も動いていなかった）なら、ctl.sock が答えたことだけで健康とする。
type healthNet struct {
	ID      string
	Enabled bool
	Running bool
}

func healthyNetworks(before []string, now []healthNet) bool {
	cur := map[string]healthNet{}
	for _, n := range now {
		cur[n.ID] = n
	}
	for _, id := range before {
		n, ok := cur[id]
		if !ok || !n.Enabled {
			continue // 抜けた・オフにしたものは見ない
		}
		if !n.Running {
			return false
		}
	}
	return true
}
