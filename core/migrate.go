package core

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
)

// 前の形（一番上に keys.json がある1つのネットワーク）の状態ディレクトリを、§21.6 の形に1回だけ移す。
// 鍵はそのまま移すので、ほかの端末からは何も変わらない（同じ npub、WireGuard の鍵、IP、ポート）。
// 途中で止まっても、次に続きからやり直せる順にする：ファイルを1つずつ rename し、最後に一番上の config.json を書き換える。

// netFiles は、ネットワークごとのファイル（移す対象）。keys.json は最後に移す（移り方の目印なので）。
var netFiles = []string{"netkeys.json", "roster-event.json", "admin-roster.json", caCertFile, caKeyFile, tlsCertFile, tlsKeyFile}

// Migrate は、必要なら dir を新しい形へ移す。移したら true。どのコマンドの前でも、起動のときでも呼んでよい。
func Migrate(dir string) (bool, error) {
	if !needsMigrate(dir) {
		return false, nil
	}
	moved := false
	err := withFileLock(dir, func() error {
		if !needsMigrate(dir) {
			return nil
		}
		moved = true
		return migrateLocked(dir)
	})
	if err == nil && moved {
		log.Printf(T("状態ディレクトリを新しい形（networks/<ID>/）へ移しました: %s"), dir)
	}
	return moved, err
}

// needsMigrate は、一番上に keys.json があるか（networks/ があっても、途中で止まった続きをする）。
// ネットワークの状態ディレクトリ（networks/<ID>/、ここにも keys.json がある）は移さない。
func needsMigrate(dir string) bool {
	if topOf(dir) != "" {
		return false
	}
	_, err := os.Stat(filepath.Join(dir, "keys.json"))
	return err == nil
}

func migrateLocked(dir string) error {
	cp := filepath.Join(dir, "config.json")
	var raw map[string]json.RawMessage
	if err := loadJSON(cp, &raw); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf(T("config.json を読めません: %w"), err)
	}
	if raw == nil {
		raw = map[string]json.RawMessage{}
	}
	var network string
	if b, ok := raw["network"]; ok {
		json.Unmarshal(b, &network)
	}
	if network == "" {
		// 参加していない（鍵だけ）：keys.json を pending/ へ
		var k Keys
		if err := loadJSON(filepath.Join(dir, "keys.json"), &k); err != nil {
			return err
		}
		pd, err := pendingKeyDir(dir, k)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(pd, 0700); err != nil {
			return err
		}
		if err := os.Rename(filepath.Join(dir, "keys.json"), filepath.Join(pd, "keys.json")); err != nil {
			return err
		}
		return finishTopConfig(dir, raw)
	}
	if !validNetworkID(network) {
		return fmt.Errorf(T("config.json の network が不正: %q"), network)
	}
	nd := filepath.Join(dir, networksDir, network)
	if err := os.MkdirAll(nd, 0700); err != nil {
		return err
	}
	// ネットワークの config.json（端末の項目を除く）。既にあれば（途中で止まった続き）そのまま
	ncp := filepath.Join(nd, "config.json")
	if _, err := os.Stat(ncp); os.IsNotExist(err) {
		nc := map[string]json.RawMessage{}
		for k, v := range raw {
			nc[k] = v
		}
		for _, k := range deviceFields {
			delete(nc, k)
		}
		if err := saveJSON(ncp, nc, 0600); err != nil {
			return err
		}
	}
	for _, f := range netFiles {
		if err := renameIfExists(filepath.Join(dir, f), filepath.Join(nd, f)); err != nil {
			return err
		}
	}
	if err := renameIfExists(filepath.Join(dir, "keys.json"), filepath.Join(nd, "keys.json")); err != nil {
		return err
	}
	return finishTopConfig(dir, raw)
}

// finishTopConfig は一番上の config.json を、端末の項目だけにする。status.json は消す。
func finishTopConfig(dir string, raw map[string]json.RawMessage) error {
	top := map[string]json.RawMessage{}
	for _, k := range deviceFields {
		if v, ok := raw[k]; ok {
			top[k] = v
		}
	}
	if err := saveJSON(filepath.Join(dir, "config.json"), top, 0600); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, "status.json")); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func renameIfExists(from, to string) error {
	if err := os.Rename(from, to); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
