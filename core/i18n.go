package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
)

// メッセージの言語（日本語と英語）。文言は日本語で書き、T で包む。英語は i18n_en.go の表（キーは日本語の文言そのもの）。
// 言語は NMESH_LANG、LC_ALL、LC_MESSAGES、LANG、config.json の lang の順に、空でない最初のもので決める。
// "ja" で始まれば日本語、ほかは英語。launchd の常駐には LANG がないので、既定は英語（config.json の lang か NMESH_LANG で変えられる）。

var japanese atomic.Bool

func init() { japanese.Store(DetectLang("") == "ja") }

// T は日本語の文言 ja を、今の言語の文言にする。表にない文言はそのまま（i18n_test.go が表の漏れを見つける）。
func T(ja string) string {
	if japanese.Load() {
		return ja
	}
	if s, ok := enMessages[ja]; ok {
		return s
	}
	return ja
}

// Msg は、表示するときに訳すエラー（パッケージの変数のエラー用。言語を決める前に作られるため）。
type Msg string

func (m Msg) Error() string { return T(string(m)) }

// Lang は今の言語（"ja" か "en"）。
func Lang() string {
	if japanese.Load() {
		return "ja"
	}
	return "en"
}

// SetLang は言語を決める。"ja" で始まれば日本語、ほかは英語。
func SetLang(lang string) { japanese.Store(isJapanese(lang)) }

func isJapanese(lang string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(lang)), "ja")
}

// DetectLang は "ja" か "en"。NMESH_LANG、LC_ALL、LC_MESSAGES、LANG、cfg（config.json の lang）の順に、空でない最初のもの。
func DetectLang(cfg string) string {
	for _, v := range []string{os.Getenv("NMESH_LANG"), os.Getenv("LC_ALL"), os.Getenv("LC_MESSAGES"), os.Getenv("LANG"), cfg} {
		if v == "" {
			continue
		}
		if isJapanese(v) {
			return "ja"
		}
		return "en"
	}
	return "en"
}

// ApplyLang は、状態ディレクトリ dir の config.json の lang（読めれば）と環境変数から言語を決める。
func ApplyLang(dir string) {
	var c struct {
		Lang string `json:"lang"`
	}
	if b, err := os.ReadFile(filepath.Join(dir, "config.json")); err == nil {
		json.Unmarshal(b, &c)
	}
	SetLang(DetectLang(c.Lang))
}

// peerStates は status.json の相手の状態（State）の文言。CLI は、デーモンの言語で書かれた State を自分の言語で出す。
var peerStates = []string{"告知待ち", "接続中", "つながらない", "直接接続できません", "接続を試行中", "中継"}

// PeerStateText は、デーモンが書いた相手の状態 s（日本語か英語）を、今の言語にする。知らない文言はそのまま。
func PeerStateText(s string) string {
	for _, ja := range peerStates {
		if s == ja || s == enMessages[ja] {
			return T(ja)
		}
	}
	return s
}
