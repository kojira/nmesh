package core

import (
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip19"
	"github.com/nbd-wtf/go-nostr/nip49"
)

// ---- 本人の鍵の取り込みと、アプリの中での操作（DESIGN.md §19）----
//
// nmesh は本人の鍵を作らない・書き出さない。持っている nsec か ncryptsec（NIP-49）を取り込むだけ。
// 鍵を持つのは iOS のアプリと拡張（共有の Keychain）。ここは、渡された hex の秘密鍵で、その 1 回の操作をするだけ。
// 鍵はエラーにもログにも出さない。

// ParseOwnerSecret は nsec・ncryptsec（passphrase で解く）・hex の秘密鍵を読み、hex の秘密鍵を返す。
func ParseOwnerSecret(secret, passphrase string) (string, error) {
	s := strings.TrimSpace(secret)
	var sk string
	switch {
	case strings.HasPrefix(s, "ncryptsec1"):
		if passphrase == "" {
			return "", errors.New(T("ncryptsec にはパスフレーズが要ります"))
		}
		v, err := nip49.Decrypt(s, passphrase)
		if err != nil {
			return "", errors.New(T("ncryptsec を解けません（パスフレーズがちがうか、形式が不正です）"))
		}
		sk = v
	case strings.HasPrefix(s, "nsec1"):
		_, v, err := nip19.Decode(s)
		if err != nil {
			return "", errors.New(T("nsec の形式が不正です"))
		}
		sk, _ = v.(string)
	default:
		sk = strings.ToLower(s)
	}
	if len(sk) != 64 {
		return "", errors.New(T("nsec の形式が不正です"))
	}
	if _, err := nostr.GetPublicKey(sk); err != nil {
		return "", errors.New(T("nsec の形式が不正です"))
	}
	return sk, nil
}

// OwnerPubkey は hex の秘密鍵の hex の公開鍵。
func OwnerPubkey(sk string) (string, error) {
	if len(sk) != 64 {
		return "", errors.New(T("秘密鍵の形式が不正です"))
	}
	pub, err := nostr.GetPublicKey(sk)
	if err != nil {
		return "", errors.New(T("秘密鍵の形式が不正です"))
	}
	return pub, nil
}

// OwnerSignEvent は hex の秘密鍵 sk で eventJSON に署名し、署名したイベントの JSON を返す。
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
	Owner    string   `json:"owner"` // 結ばれた本人の公開鍵（hex）
	Client   string   `json:"client"`
	Device   string   `json:"device"` // いつも "local"（この iPhone の中）
	Kind     string   `json:"kind"`
	Perms    []string `json:"perms"`
	Added    int64    `json:"added"`
	Origin   string   `json:"origin,omitempty"`
	Policy   string   `json:"policy"`
	LastUsed int64    `json:"last_used,omitempty"`
	Count    int64    `json:"count"`
}

// SignerClients はつないだ頼む側の一覧。
func SignerClients(dir string) ([]SignerClient, error) {
	var sf signerFile
	if err := loadJSON(signerPath(dir), &sf); err != nil {
		return []SignerClient{}, nil // まだNIP-46 署名を使っていない
	}
	out := []SignerClient{}
	for _, c := range sf.Clients {
		if c.Owner == "" {
			continue // 前の版の記録で、まだどの本人の鍵にも結んでいない（SignerAdoptLegacy の前）
		}
		sc := SignerClient{Owner: c.Owner, Client: c.Client, Device: c.Device, Kind: c.Kind, Perms: c.Perms, Added: c.Added, Origin: c.Origin, Policy: c.Policy, LastUsed: c.LastUsed, Count: c.Count}
		if sc.Policy == "" {
			sc.Policy = SignerPolicyAsk
		}
		out = append(out, sc)
	}
	return out, nil
}

// SignerRevoke は、本人の鍵 owner に結ばれた頼む側 client を外す。起動中のNIP-46 署名は依頼のたびに signer.json を読むので、
// 次の依頼から断る。
func SignerRevoke(dir, owner, client string) error {
	_, err := updateSignerFile(dir, time.Now(), func(sf *signerFile) error {
		n := len(sf.Clients)
		sf.Clients = slices.DeleteFunc(sf.Clients, func(x signerClientRec) bool { return x.Owner == owner && x.Client == client })
		if len(sf.Clients) == n {
			return errors.New(T("その頼む側はつながっていません"))
		}
		return nil
	})
	return err
}
