package core

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
	"github.com/nbd-wtf/go-nostr/nip49"
)

// ---- 本人の鍵の取り込みと、アプリの中での操作（DESIGN.md §19.2・§19.4、§19.5 の 6）----
//
// nmesh は本人の鍵を作らない・書き出さない。持っている nsec か ncryptsec（NIP-49）を取り込むだけ。
// 鍵を持つのは iOS のアプリ（Keychain、Face ID）。ここは、アプリが Face ID のあとに渡す hex の秘密鍵で、
// その 1 回の操作をするだけ。鍵はエラーにもログにも出さない。

// ParseOwnerSecret は nsec・ncryptsec（passphrase で解く）・hex の秘密鍵を読み、hex の秘密鍵を返す。
func ParseOwnerSecret(secret, passphrase string) (string, error) {
	s := strings.TrimSpace(secret)
	var sk string
	switch {
	case strings.HasPrefix(s, "ncryptsec1"):
		if passphrase == "" {
			return "", errors.New("ncryptsec にはパスフレーズが要ります")
		}
		v, err := nip49.Decrypt(s, passphrase)
		if err != nil {
			return "", errors.New("ncryptsec を解けません（パスフレーズがちがうか、形式が不正です）")
		}
		sk = v
	case strings.HasPrefix(s, "nsec1"):
		_, v, err := nip19.Decode(s)
		if err != nil {
			return "", errors.New("nsec の形式が不正です")
		}
		sk, _ = v.(string)
	default:
		sk = strings.ToLower(s)
	}
	if len(sk) != 64 {
		return "", errors.New("nsec の形式が不正です")
	}
	if _, err := nostr.GetPublicKey(sk); err != nil {
		return "", errors.New("nsec の形式が不正です")
	}
	return sk, nil
}

// OwnerPubkey は hex の秘密鍵の hex の公開鍵。
func OwnerPubkey(sk string) (string, error) {
	if len(sk) != 64 {
		return "", errors.New("秘密鍵の形式が不正です")
	}
	pub, err := nostr.GetPublicKey(sk)
	if err != nil {
		return "", errors.New("秘密鍵の形式が不正です")
	}
	return pub, nil
}

// OwnerSignEvent は hex の秘密鍵 sk で eventJSON に署名し、署名したイベントの JSON を返す（アプリが Face ID のあとに）。
func OwnerSignEvent(sk, eventJSON string) (string, error) {
	if _, err := OwnerPubkey(sk); err != nil {
		return "", err
	}
	return localOwnerKey{sk: sk}.SignEvent(eventJSON)
}

// OwnerEncrypt は sk で peer 宛てに暗号化する（scheme は nip04 か nip44）。
func OwnerEncrypt(sk, scheme, peer, plaintext string) (string, error) {
	if _, err := OwnerPubkey(sk); err != nil {
		return "", err
	}
	return localOwnerKey{sk: sk}.Encrypt(scheme, peer, plaintext)
}

// OwnerDecrypt は sk で peer からの暗号文を復号する（scheme は nip04 か nip44）。
func OwnerDecrypt(sk, scheme, peer, ciphertext string) (string, error) {
	if _, err := OwnerPubkey(sk); err != nil {
		return "", err
	}
	return localOwnerKey{sk: sk}.Decrypt(scheme, peer, ciphertext)
}

// ---- つないだ頼む側（アプリの「つなぎ先」の画面）----

// SignerClient はつないだ頼む側（signer.json の clients）。
type SignerClient struct {
	Client     string   `json:"client"`
	Device     string   `json:"device"`
	DeviceName string   `json:"device_name,omitempty"`
	Kind       string   `json:"kind"`
	Perms      []string `json:"perms"`
	Added      int64    `json:"added"`
	Origin     string   `json:"origin,omitempty"`
	Policy     string   `json:"policy"`
	LastUsed   int64    `json:"last_used,omitempty"`
	Count      int64    `json:"count"`
}

// SignerClients はつないだ頼む側の一覧。端末の名前は手元の名簿から引く（なければ空）。
func SignerClients(dir string) ([]SignerClient, error) {
	var sf signerFile
	if err := loadJSON(signerPath(dir), &sf); err != nil {
		return []SignerClient{}, nil // まだ署名役を使っていない
	}
	var r *Roster
	if st, err := loadState(dir); err == nil {
		r, _ = loadAcceptedRoster(st)
	}
	out := []SignerClient{}
	for _, c := range sf.Clients {
		sc := SignerClient{Client: c.Client, Device: c.Device, Kind: c.Kind, Perms: c.Perms, Added: c.Added, Origin: c.Origin, Policy: c.Policy, LastUsed: c.LastUsed, Count: c.Count}
		if sc.Policy == "" {
			sc.Policy = SignerPolicyAsk
		}
		if r != nil {
			if m := r.member(c.Device); m != nil {
				sc.DeviceName = m.Name
			}
		}
		out = append(out, sc)
	}
	return out, nil
}

// SignerRevoke は頼む側 client を外す。起動中の署名役は依頼のたびに signer.json を読むので、次の依頼から断る。
func SignerRevoke(dir, client string) error {
	_, err := updateSignerFile(dir, time.Now(), func(sf *signerFile) error {
		n := len(sf.Clients)
		sf.Clients = slices.DeleteFunc(sf.Clients, func(x signerClientRec) bool { return x.Client == client })
		if len(sf.Clients) == n {
			return errors.New("その頼む側はつながっていません")
		}
		return nil
	})
	return err
}

// ---- 管理者の端末の一覧（21780）の承認の画面に出す差（§19.4）----

// AdminSetDiff は、頼まれた一覧と今の一覧の差。
type AdminSetDiff struct {
	Network string          `json:"network"`
	Epoch   int64           `json:"epoch"`
	Exp     int64           `json:"exp"`
	Added   []AdminSetEntry `json:"added"`
	Removed []AdminSetEntry `json:"removed"`
	Renew   bool            `json:"renew"`              // 同じ epoch・同じ端末（期限の更新）
	PrevExp int64           `json:"prev_exp,omitempty"` // 更新の前の期限
	NoPrev  bool            `json:"no_prev,omitempty"`  // 手元に今の一覧がない（全部を「足す」として出す）
}

func adminSetDiff(content string, cur *AdminSet) *AdminSetDiff {
	var set AdminSet
	if json.Unmarshal([]byte(content), &set) != nil {
		return nil
	}
	d := &AdminSetDiff{Network: set.Net, Epoch: set.Epoch, Exp: set.Exp, Added: []AdminSetEntry{}, Removed: []AdminSetEntry{}}
	if cur == nil {
		d.NoPrev = true
		d.Added = append(d.Added, set.Admins...)
		return d
	}
	has := func(list []AdminSetEntry, pub string) bool {
		return slices.ContainsFunc(list, func(e AdminSetEntry) bool { return e.Pubkey == pub })
	}
	for _, a := range set.Admins {
		if !has(cur.Admins, a.Pubkey) {
			d.Added = append(d.Added, a)
		}
	}
	for _, a := range cur.Admins {
		if !has(set.Admins, a.Pubkey) {
			d.Removed = append(d.Removed, a)
		}
	}
	if set.Epoch == cur.Epoch && len(d.Added) == 0 && len(d.Removed) == 0 {
		d.Renew, d.PrevExp = true, cur.Exp
	}
	return d
}
