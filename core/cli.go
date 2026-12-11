package core

import (
	"errors"
	"fmt"
	"strings"

	"github.com/nbd-wtf/go-nostr/nip19"
)

// CLI の、デーモンを使わないコマンド（鍵・名簿・状態ファイルを読み書きするだけ）。
func decodePub(s string) (string, error) {
	if strings.HasPrefix(s, "npub1") {
		_, v, err := nip19.Decode(s)
		if err != nil {
			return "", err
		}
		return v.(string), nil
	}
	if len(s) == 64 {
		return strings.ToLower(s), nil
	}
	return "", fmt.Errorf(T("公開鍵の形式が不正: %s"), s)
}

// Npub は hex の公開鍵を npub にする。
func Npub(hex string) string { s, _ := nip19.EncodePublicKey(hex); return s }

// ErrUnknownCommand は Command が扱わないコマンド。
var ErrUnknownCommand = error(Msg("不明なコマンド"))

// Command は init / id / join を実行する（デーモンを使わないもの）。
func Command(dir string, args []string) error {
	switch args[0] {
	case "init":
		npub, err := Init(dir)
		if err != nil {
			return err
		}
		fmt.Printf(T("鍵を作りました: %s\n公開鍵: %s\n"), dir, npub)
		return nil
	case "id":
		npub, err := ID(dir)
		if err != nil {
			return err
		}
		fmt.Println(npub)
		return nil
	case "join":
		if len(args) != 2 {
			return errors.New(T("nmesh join <招待文字列>"))
		}
		if err := Join(dir, args[1]); err != nil {
			return err
		}
		fmt.Println(T("参加の設定をしました。nmesh up で起動してください。"))
		return nil
	}
	return ErrUnknownCommand
}
