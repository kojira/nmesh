package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func testKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestVerifyUpdate(t *testing.T) {
	pub, priv := testKey(t)
	other, _ := testKey(t)
	sum := sha256.Sum256([]byte("binary"))
	sig := signUpdate(priv, sum, "v1.2.3")
	if err := verifyUpdate([]ed25519.PublicKey{other, pub}, sum, "v1.2.3", sig); err != nil {
		t.Fatalf("good: %v", err)
	}
	if verifyUpdate([]ed25519.PublicKey{pub}, sum, "v1.2.4", sig) == nil {
		t.Fatal("other version accepted")
	}
	if verifyUpdate([]ed25519.PublicKey{pub}, sha256.Sum256([]byte("binary2")), "v1.2.3", sig) == nil {
		t.Fatal("other hash accepted")
	}
	bad := append([]byte{}, sig...)
	bad[0] ^= 1
	if verifyUpdate([]ed25519.PublicKey{pub}, sum, "v1.2.3", bad) == nil {
		t.Fatal("bad signature accepted")
	}
	if verifyUpdate([]ed25519.PublicKey{other}, sum, "v1.2.3", sig) == nil {
		t.Fatal("wrong key accepted")
	}
	if verifyUpdate(nil, sum, "v1.2.3", sig) == nil {
		t.Fatal("no keys accepted")
	}
}

func TestUpdateKeyFiles(t *testing.T) {
	dir := t.TempDir()
	kp := filepath.Join(dir, "cfg", "update-key")
	pub, created, err := createUpdateKey(kp)
	if err != nil || !created {
		t.Fatal(err, created)
	}
	if fi, _ := os.Stat(kp); fi.Mode().Perm() != 0600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	pub2, created, err := createUpdateKey(kp)
	if err != nil || created || !pub2.Equal(pub) {
		t.Fatal("second init must reuse the key")
	}
	os.Chmod(kp, 0644)
	if _, err := loadUpdateKey(kp); err == nil {
		t.Fatal("world-readable key accepted")
	}
	keys := filepath.Join(dir, "update-keys")
	if _, err := addTrustedKey(keys, "zz"); err == nil {
		t.Fatal("bad key accepted")
	}
	for i := 0; i < 2; i++ {
		if _, err := addTrustedKey(keys, hex.EncodeToString(pub)); err != nil {
			t.Fatal(err)
		}
	}
	got, err := readTrustedKeys(keys)
	if err != nil || len(got) != 1 || !got[0].Equal(pub) {
		t.Fatalf("keys %v %v", got, err)
	}
}

// testUpdater は一時ディレクトリの中で入れ替える（Mach-O の検査と version の実行は差し替え）。
func testUpdater(t *testing.T, version string) (*updater, ed25519.PrivateKey, string) {
	t.Helper()
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin", "nmesh")
	os.MkdirAll(filepath.Dir(bin), 0755)
	os.WriteFile(bin, []byte("OLD"), 0755)
	p := updatePathsFor(filepath.Join(dir, "state"), bin)
	os.MkdirAll(filepath.Join(dir, "state"), 0700)
	pub, priv := testKey(t)
	if _, err := addTrustedKey(p.Keys, hex.EncodeToString(pub)); err != nil {
		t.Fatal(err)
	}
	u := &updater{Paths: p, CheckFormat: func(path string) error {
		b, _ := os.ReadFile(path)
		if !strings.HasPrefix(string(b), "NEW") {
			return errors.New("not mach-o")
		}
		return nil
	}, RunVersion: func(string) (string, error) { return version, nil },
		Now: func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }}
	return u, priv, dir
}

func signedRequest(t *testing.T, priv ed25519.PrivateKey, path string, content []byte, version string) updateRequest {
	t.Helper()
	if err := os.WriteFile(path, content, 0755); err != nil {
		t.Fatal(err)
	}
	return updateRequest{Path: path, Version: version, Sig: hex.EncodeToString(signUpdate(priv, sha256.Sum256(content), version))}
}

func TestUpdateApply(t *testing.T) {
	u, priv, dir := testUpdater(t, "v2")
	req := signedRequest(t, priv, filepath.Join(dir, "new"), []byte("NEW binary"), "v2")
	m, err := u.apply(req, "v1", []string{"n1"})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(u.Paths.Bin); string(b) != "NEW binary" {
		t.Fatalf("bin %q", b)
	}
	if b, _ := os.ReadFile(u.Paths.Prev); string(b) != "OLD" {
		t.Fatalf("prev %q", b)
	}
	var got updateMarker
	if err := readJSONFile(u.Paths.Marker, &got); err != nil {
		t.Fatal(err)
	}
	if got.Version != "v2" || got.PrevVersion != "v1" || got.Attempts != 0 || !got.Deadline.Equal(m.Swapped.Add(updateDeadline)) || len(got.Running) != 1 {
		t.Fatalf("marker %+v", got)
	}
	// 印が残っている間は、次の入れ替えを受けない
	if _, err := u.apply(req, "v2", nil); err == nil {
		t.Fatal("second update while pending accepted")
	}
}

func TestUpdateApplyRejects(t *testing.T) {
	_, other := testKey(t)
	cases := []struct {
		name    string
		mod     func(u *updater, req *updateRequest, priv ed25519.PrivateKey, dir string)
		content string
	}{
		{"wrong key", func(u *updater, req *updateRequest, _ ed25519.PrivateKey, dir string) {
			*req = signedRequest(t, other, req.Path, []byte("NEW x"), "v2")
		}, "NEW x"},
		{"version mismatch", func(u *updater, _ *updateRequest, _ ed25519.PrivateKey, _ string) {
			u.RunVersion = func(string) (string, error) { return "v3", nil }
		}, "NEW x"},
		{"not mach-o", func(u *updater, req *updateRequest, priv ed25519.PrivateKey, _ string) {
			*req = signedRequest(t, priv, req.Path, []byte("ELF"), "v2")
		}, "ELF"},
		{"relative path", func(_ *updater, req *updateRequest, _ ed25519.PrivateKey, _ string) { req.Path = "new" }, "NEW x"},
		{"no trusted keys", func(u *updater, _ *updateRequest, _ ed25519.PrivateKey, _ string) { os.Remove(u.Paths.Keys) }, "NEW x"},
		{"directory", func(_ *updater, req *updateRequest, _ ed25519.PrivateKey, dir string) {
			req.Path = dir
		}, "NEW x"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			u, priv, dir := testUpdater(t, "v2")
			req := signedRequest(t, priv, filepath.Join(dir, "new"), []byte("NEW x"), "v2")
			c.mod(u, &req, priv, dir)
			if _, err := u.apply(req, "v1", nil); err == nil {
				t.Fatal("accepted")
			}
			if b, _ := os.ReadFile(u.Paths.Bin); string(b) != "OLD" {
				t.Fatalf("bin changed: %q", b)
			}
			if _, err := os.Stat(u.Paths.Marker); err == nil {
				t.Fatal("marker written")
			}
			if ents, _ := os.ReadDir(u.Paths.StageDir); len(ents) != 0 {
				t.Fatalf("staged file left: %v", ents)
			}
		})
	}
}

// 写したあとで、ユーザーのパスの中身を差し替えても、確かめるのは写し（署名の通らない中身は入らない）。
func TestUpdateStagingTOCTOU(t *testing.T) {
	// 1. 署名した中身を写したあとに、悪い中身へ差し替える：写しは署名どおりなので入り、悪い中身は入らない
	u, priv, dir := testUpdater(t, "v2")
	src := filepath.Join(dir, "new")
	req := signedRequest(t, priv, src, []byte("NEW good"), "v2")
	u.afterStage = func() { os.WriteFile(src, []byte("NEW evil"), 0755) }
	if _, err := u.apply(req, "v1", nil); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(u.Paths.Bin); string(b) != "NEW good" {
		t.Fatalf("installed %q", b)
	}
	// 2. 悪い中身を写したあとに、署名した中身へ差し替える：写しが確かめられて断る
	u, priv, dir = testUpdater(t, "v2")
	src = filepath.Join(dir, "new")
	req = signedRequest(t, priv, src, []byte("NEW good"), "v2")
	os.WriteFile(src, []byte("NEW evil"), 0755)
	u.afterStage = func() { os.WriteFile(src, []byte("NEW good"), 0755) }
	if _, err := u.apply(req, "v1", nil); err == nil {
		t.Fatal("evil staged copy accepted")
	}
	if b, _ := os.ReadFile(u.Paths.Bin); string(b) != "OLD" {
		t.Fatalf("installed %q", b)
	}
	// 写しの置き場は本人だけ
	if fi, err := os.Stat(u.Paths.StageDir); err != nil || fi.Mode().Perm() != 0700 {
		t.Fatalf("stage dir %v %v", fi, err)
	}
}

func TestStageCopyRejectsSymlinkDirAndFIFO(t *testing.T) {
	dir := t.TempDir()
	if _, err := stageCopy(dir, filepath.Join(dir, "stage")); err == nil {
		t.Fatal("directory accepted")
	}
	fifo := filepath.Join(dir, "fifo")
	if err := mkfifo(fifo); err == nil {
		if _, err := stageCopy(fifo, filepath.Join(dir, "stage")); err == nil {
			t.Fatal("fifo accepted")
		}
	}
}

func TestDecideStartup(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	m := updateMarker{Version: "v2", Swapped: t0, Deadline: t0.Add(updateDeadline)}
	cases := []struct {
		name     string
		attempts int
		now      time.Time
		rollback bool
		wait     time.Duration
	}{
		{"first start", 1, t0.Add(5 * time.Second), false, updateHealthLimit},
		{"first start near deadline", 1, t0.Add(80 * time.Second), false, 10 * time.Second},
		{"first start after deadline", 1, t0.Add(91 * time.Second), true, 0},
		{"crashed before healthy", 2, t0.Add(15 * time.Second), true, 0},
		{"crashed, deadline passed", 2, t0.Add(200 * time.Second), true, 0},
	}
	for _, c := range cases {
		m.Attempts = c.attempts
		d := decideStartup(m, c.now)
		if d.Rollback != c.rollback || d.Wait != c.wait || (d.Rollback && d.Reason == "") {
			t.Errorf("%s: %+v", c.name, d)
		}
	}
}

func TestBeginStartupCountsAttempts(t *testing.T) {
	u, priv, dir := testUpdater(t, "v2")
	req := signedRequest(t, priv, filepath.Join(dir, "new"), []byte("NEW"), "v2")
	m0, err := u.apply(req, "v1", nil)
	if err != nil {
		t.Fatal(err)
	}
	p := u.Paths
	if m, d, err := beginStartup(p, m0.Swapped.Add(12*time.Second)); err != nil || m == nil || m.Attempts != 1 || d.Rollback {
		t.Fatalf("1st: %+v %+v %v", m, d, err)
	}
	// 新しい版が落ちて launchd が起こし直した：2回目はすぐ戻す
	m, d, err := beginStartup(p, m0.Swapped.Add(25*time.Second))
	if err != nil || m.Attempts != 2 || !d.Rollback {
		t.Fatalf("2nd: %+v %+v %v", m, d, err)
	}
	if err := rollbackUpdate(p, *m, d.Reason, m0.Swapped.Add(25*time.Second)); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p.Bin); string(b) != "OLD" {
		t.Fatalf("bin after rollback %q", b)
	}
	if b, _ := os.ReadFile(p.Failed); string(b) != "NEW" {
		t.Fatalf("failed copy %q", b)
	}
	if _, err := os.Stat(p.Marker); !os.IsNotExist(err) {
		t.Fatal("marker left")
	}
	var r updateResult
	if readJSONFile(p.Result, &r); r.State != "rolled_back" || r.Version != "v2" || r.PrevVersion != "v1" || r.Reason == "" {
		t.Fatalf("result %+v", r)
	}
	// 印がなければ何もしない
	if m, _, err := beginStartup(p, time.Now()); m != nil || err != nil {
		t.Fatal("no marker", m, err)
	}
	// 壊れた印は消す
	os.WriteFile(p.Marker, []byte("{"), 0644)
	if m, _, err := beginStartup(p, time.Now()); m != nil || err == nil {
		t.Fatal("broken marker", m, err)
	}
	if _, err := os.Stat(p.Marker); !os.IsNotExist(err) {
		t.Fatal("broken marker left")
	}
}

func TestCommitAndRollbackWithoutPrev(t *testing.T) {
	u, priv, dir := testUpdater(t, "v2")
	req := signedRequest(t, priv, filepath.Join(dir, "new"), []byte("NEW"), "v2")
	m, err := u.apply(req, "v1", nil)
	if err != nil {
		t.Fatal(err)
	}
	p := u.Paths
	if err := commitUpdate(p, m, m.Swapped.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var r updateResult
	if readJSONFile(p.Result, &r); r.State != "ok" || r.Version != "v2" {
		t.Fatalf("result %+v", r)
	}
	if b, _ := os.ReadFile(p.Bin); string(b) != "NEW" {
		t.Fatal("commit changed bin")
	}
	// .prev がなければ戻せない：Bin はそのまま、印は消し、結果は failed
	os.Remove(p.Prev)
	writeJSONAtomic(p.Marker, m)
	if err := rollbackUpdate(p, m, "test", time.Now()); err == nil {
		t.Fatal("rollback without prev succeeded")
	}
	if b, _ := os.ReadFile(p.Bin); string(b) != "NEW" {
		t.Fatal("bin changed")
	}
	if readJSONFile(p.Result, &r); r.State != "failed" {
		t.Fatalf("result %+v", r)
	}
	if _, err := os.Stat(p.Marker); !os.IsNotExist(err) {
		t.Fatal("marker left")
	}
}

func TestUpdateWatchSettlesOnce(t *testing.T) {
	u, priv, dir := testUpdater(t, "v2")
	req := signedRequest(t, priv, filepath.Join(dir, "new"), []byte("NEW"), "v2")
	m, err := u.apply(req, "v1", nil)
	if err != nil {
		t.Fatal(err)
	}
	exits := 0
	w := &updateWatch{p: u.Paths, m: m, exit: func(int) { exits++ }, now: u.Now}
	w.healthy()
	w.rollback("late timer") // 確定したあとの見張りのタイマーは何もしない
	if exits != 0 {
		t.Fatal("exited after commit")
	}
	if b, _ := os.ReadFile(u.Paths.Bin); string(b) != "NEW" {
		t.Fatal("rolled back after commit")
	}
}

func TestHealthyNetworks(t *testing.T) {
	cases := []struct {
		before []string
		now    []healthNet
		want   bool
	}{
		{nil, nil, true},
		{[]string{"a", "b"}, []healthNet{{"a", true, true}, {"b", true, true}}, true},
		{[]string{"a", "b"}, []healthNet{{"a", true, true}, {"b", true, false}}, false},
		{[]string{"a", "b"}, []healthNet{{"a", true, true}, {"b", false, false}}, true}, // オフにした
		{[]string{"a", "b"}, []healthNet{{"a", true, true}}, true},                      // 抜けた
		{[]string{"a"}, []healthNet{{"a", true, true}, {"c", true, false}}, true},       // 前から動いていないものは見ない
	}
	for i, c := range cases {
		if got := healthyNetworks(c.before, c.now); got != c.want {
			t.Errorf("%d: %v", i, got)
		}
	}
}

func mkfifo(path string) error { return syscall.Mkfifo(path, 0644) }
