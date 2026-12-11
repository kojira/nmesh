package core

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// i18nSourceFiles は、T と Msg を使う Go のファイル（テストを除く）。リポジトリの一番上、core、mobile。
func i18nSourceFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	for _, pat := range []string{"../*.go", "*.go", "../mobile/*.go"} {
		m, err := filepath.Glob(pat)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range m {
			if !strings.HasSuffix(f, "_test.go") && !strings.HasPrefix(filepath.Base(f), "i18n") {
				files = append(files, f)
			}
		}
	}
	if _, err := os.Stat("i18n_en.go"); err != nil {
		t.Skip("ソースがない（シミュレータの中で動かしたテストなど）")
	}
	if len(files) < 20 {
		t.Fatalf("Go のファイルが少なすぎる: %d", len(files))
	}
	return files
}

var (
	tCallRE = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(?:core\.)?(?:T|Msg)\(("(?:[^"\\\n]|\\.)*"|` + "`[^`]*`" + `)\)`)
	// goTokenRE は、コメントと文字列（ルーン）を順に拾う。コメントの中の日本語は数えない
	goTokenRE  = regexp.MustCompile(`//[^\n]*|(?s:/\*.*?\*/)|"(?:[^"\\\n]|\\.)*"|` + "`[^`]*`" + `|'(?:[^'\\\n]|\\.)*'`)
	japaneseRE = regexp.MustCompile(`[\p{Hiragana}\p{Katakana}\p{Han}、。「」『』（）：！？～〜※]`)
	verbRE     = regexp.MustCompile(`%(?:\[\d+\])?[-+# 0]*\d*(?:\.\d+)?[a-zA-Z%]`)
)

// TestCatalogComplete：コードの T("…") と Msg("…") の文言は、全部 enMessages に英語がある。表に使っていない文言はない。
// 英語は日本語の % の指定（%s %d %w …）を同じ数だけ持ち、日本語の文字を含まない。
func TestCatalogComplete(t *testing.T) {
	used := map[string]bool{}
	for _, f := range i18nSourceFiles(t) {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range tCallRE.FindAllStringSubmatch(string(b), -1) {
			s, err := strconv.Unquote(m[1])
			if err != nil {
				t.Fatalf("%s: %s: %v", f, m[1], err)
			}
			used[s] = true
			if _, ok := enMessages[s]; !ok {
				t.Errorf("%s: 英語がない: %q", f, s)
			}
		}
	}
	if len(used) < 300 {
		t.Fatalf("T の文言が少なすぎる（正規表現の誤り？）: %d", len(used))
	}
	for ja, en := range enMessages {
		if !used[ja] {
			t.Errorf("使っていない文言: %q", ja)
		}
		if japaneseRE.MatchString(en) {
			t.Errorf("英語に日本語の文字: %q → %q", ja, en)
		}
		if a, b := verbs(ja), verbs(en); a != b {
			t.Errorf("%% の指定が違う: %q（%s）→ %q（%s）", ja, a, en, b)
		}
	}
}

func verbs(s string) string {
	var v []string
	for _, x := range verbRE.FindAllString(s, -1) {
		v = append(v, regexp.MustCompile(`\[\d+\]`).ReplaceAllString(x, ""))
	}
	// 英語は語順が変わることがある（%[2]q のような番号つき）ので、数と種類だけ比べる
	sortStrings(v)
	return strings.Join(v, " ")
}

func sortStrings(v []string) {
	for i := 1; i < len(v); i++ {
		for j := i; j > 0 && v[j] < v[j-1]; j-- {
			v[j], v[j-1] = v[j-1], v[j]
		}
	}
}

// TestNoBareJapanese：コードの日本語の文字列は、T か Msg で包む（コメントと、help の日本語の説明 usageJA を除く）。
func TestNoBareJapanese(t *testing.T) {
	for _, f := range i18nSourceFiles(t) {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		for _, loc := range goTokenRE.FindAllStringIndex(src, -1) {
			lit := src[loc[0]:loc[1]]
			if strings.HasPrefix(lit, "/") || !japaneseRE.MatchString(lit) {
				continue
			}
			before := src[:loc[0]]
			line := before[strings.LastIndex(before, "\n")+1:]
			if strings.HasSuffix(line, "T(") || strings.HasSuffix(line, "Msg(") || strings.Contains(line, "const usageJA") {
				continue
			}
			t.Errorf("%s:%d: T で包んでいない日本語: %.60s", f, strings.Count(before, "\n")+1, lit)
		}
	}
}

func TestLangSelection(t *testing.T) {
	defer SetLang("ja")
	for _, env := range []string{"NMESH_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		t.Setenv(env, "")
	}
	if DetectLang("") != "en" || DetectLang("ja") != "ja" || DetectLang("en") != "en" {
		t.Fatal("環境変数がないときは config の lang、なければ英語")
	}
	t.Setenv("LANG", "ja_JP.UTF-8")
	if DetectLang("en") != "ja" {
		t.Fatal("LANG が config より先")
	}
	t.Setenv("LC_ALL", "C")
	if DetectLang("") != "en" {
		t.Fatal("LC_ALL が LANG より先")
	}
	t.Setenv("NMESH_LANG", "ja")
	if DetectLang("") != "ja" {
		t.Fatal("NMESH_LANG が一番先")
	}

	// config.json の lang（launchd の常駐には LANG がない）
	for _, env := range []string{"NMESH_LANG", "LC_ALL", "LC_MESSAGES", "LANG"} {
		t.Setenv(env, "")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"mode":"tun","lang":"ja"}`), 0600)
	ApplyLang(dir)
	if Lang() != "ja" {
		t.Fatal("config.json の lang")
	}
	ApplyLang(t.TempDir())
	if Lang() != "en" {
		t.Fatal("既定は英語")
	}
}

// 同じ呼び出しが、言語で文言を変える（パッケージの変数のエラーも、出すときの言語で）。
func TestMessagesInBothLanguages(t *testing.T) {
	defer SetLang("ja")
	SetLang("en")
	if _, err := decodePub("x"); err == nil || err.Error() != "Invalid public key: x" {
		t.Fatalf("英語: %v", err)
	}
	if ErrNoNetwork.Error() != "No network set up (run nmesh join or nmesh admin create first)" {
		t.Fatal(ErrNoNetwork)
	}
	if PeerStateText("接続中") != "Connected" || PeerStateText("Connected") != "Connected" {
		t.Fatal("相手の状態の英語")
	}
	SetLang("ja")
	if _, err := decodePub("x"); err == nil || err.Error() != "公開鍵の形式が不正: x" {
		t.Fatalf("日本語: %v", err)
	}
	if ErrNoNetwork.Error() != "ネットワーク未設定（nmesh join か nmesh admin create を先に）" {
		t.Fatal(ErrNoNetwork)
	}
	if PeerStateText("Trying to connect") != "接続を試行中" {
		t.Fatal("相手の状態の日本語")
	}
	if !errors.Is(ErrNoNetwork, ErrNoNetwork) {
		t.Fatal("同じエラー")
	}
}
