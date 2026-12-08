package core

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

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
	return "", fmt.Errorf("公開鍵の形式が不正: %s", s)
}

// Npub は hex の公開鍵を npub にする。
func Npub(hex string) string { s, _ := nip19.EncodePublicKey(hex); return s }

// Init は dir に鍵と config.json を作り、この端末の npub を返す（nmesh init）。
func Init(dir string) (string, error) {
	st, err := initState(dir)
	if err != nil {
		return "", err
	}
	return Npub(st.Pub), nil
}

// ID は dir の鍵の npub（nmesh id）。
func ID(dir string) (string, error) {
	st, err := loadState(dir)
	if err != nil {
		return "", err
	}
	return Npub(st.Pub), nil
}

// Join は admin add が出した招待文字列で、ネットワークの設定と鍵を dir に保存する（nmesh join）。
func Join(dir, inviteStr string) error {
	st, err := loadState(dir)
	if err != nil {
		return err
	}
	iv, err := parseInvite(inviteStr)
	if err != nil {
		return err
	}
	if iv.For != "" && iv.For != st.Pub {
		return errors.New("この招待は別の端末向けです")
	}
	if iv.V == 2 {
		// 名簿が届くまで、だれの名簿も信じない。最初の名簿も持ち主の一覧で確かめる（§19.3）
		st.Cfg.Network, st.Cfg.Admins, st.Cfg.Owner = iv.Net, nil, iv.Owner
	} else {
		st.Cfg.Network, st.Cfg.Admins, st.Cfg.Owner = iv.Net, []string{iv.Admin}, ""
	}
	if len(iv.Relays) > 0 {
		st.Cfg.Relays = iv.Relays
	}
	kr := &keyring{dir: dir}
	if err := kr.update(time.Now(), func(kf *keyFile) error {
		if !addGen(kf, chainState{Gen: iv.Gen, T: iv.T, K: iv.K}, time.Now()) {
			return errors.New("この招待より新しい鍵を既に持っています")
		}
		return nil
	}); err != nil {
		return err
	}
	return st.saveConfig()
}

// ErrUnknownCommand は Command が扱わないコマンド。
var ErrUnknownCommand = errors.New("不明なコマンド")

// Command は init / id / join / status を実行する（デーモンを使わないもの）。
func Command(dir string, args []string) error {
	switch args[0] {
	case "init":
		npub, err := Init(dir)
		if err != nil {
			return err
		}
		fmt.Printf("鍵を作りました: %s\n公開鍵: %s\n", dir, npub)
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
			return errors.New("nmesh join <招待文字列>")
		}
		if err := Join(dir, args[1]); err != nil {
			return err
		}
		fmt.Println("参加の設定をしました。nmesh up で起動してください。")
		return nil
	case "status":
		var s Status
		if err := loadJSON(filepath.Join(dir, "status.json"), &s); err != nil {
			return fmt.Errorf("状態がありません（起動していない？）: %w", err)
		}
		t, _ := time.Parse(time.RFC3339, s.Updated)
		if time.Since(t) > 30*time.Second {
			fmt.Printf("※ 最終更新 %s（デーモンが止まっている可能性）\n", s.Updated)
		}
		me := "-"
		if s.Me != nil {
			me = s.Me.Name + " " + s.Me.IP
		}
		fmt.Printf("ネットワーク %s（名簿 v%d）  自分: %s  モード: %s  UDP %d\n外から見えた住所: %s\n\n", s.Network, s.Roster, me, s.Mode, s.Port, strings.Join(s.External, ", "))
		for _, p := range s.Peers {
			fmt.Printf("%-16s %-12s %-18s %-30s rx %d / tx %d\n", p.Name, p.IP, p.State, p.Endpoint, p.Rx, p.Tx)
		}
		return nil
	}
	return ErrUnknownCommand
}
