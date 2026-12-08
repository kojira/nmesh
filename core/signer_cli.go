package core

import (
	"errors"
	"flag"
	"fmt"
	"net/url"
	"time"

	"github.com/nbd-wtf/go-nostr"
)

// SignerBunker は、この端末の署名役につなぐ bunker:// の文字列を出す（nmesh signer bunker）。
// secret は 128 ビットの乱数、10 分で切れ、1 回限り。kind は頼む側の種類（nmesh か app）。
// 署名役の鍵がなければ作る（signer.json）。起動中の署名役は、依頼のたびに signer.json を読む。
func SignerBunker(dir, kind string, now time.Time) (string, error) {
	if kind != SignerClientNmesh && kind != SignerClientApp {
		return "", fmt.Errorf("頼む側の種類は %s か %s", SignerClientNmesh, SignerClientApp)
	}
	st, err := loadState(dir)
	if err != nil {
		return "", err
	}
	r, err := loadAcceptedRoster(st)
	if err != nil {
		return "", err
	}
	me := r.member(st.Pub)
	if me == nil {
		return "", errors.New("この端末は名簿にありません")
	}
	secret := randHex(16)
	sf, err := updateSignerFile(dir, now, func(sf *signerFile) error {
		sf.Secrets = append(sf.Secrets, signerSecretRec{Hash: secretHash(secret), Kind: kind, Exp: now.Add(signerSecretTTL).Unix()})
		return nil
	})
	if err != nil {
		return "", err
	}
	pub, err := nostr.GetPublicKey(sf.SK)
	if err != nil {
		return "", err
	}
	q := url.Values{"relay": {signerRelayURL(r, me)}, "secret": {secret}}
	return "bunker://" + pub + "?" + q.Encode(), nil
}

// SignerAcceptNostrConnect は nostrconnect:// の文字列を受ける（nmesh signer nostrconnect）。relay が
// この端末の署名役のリレーだけのときに受ける。ほかのリレーが書いてあれば断る（§19.1）。
func SignerAcceptNostrConnect(dir, uri, kind string, now time.Time) error {
	st, err := loadState(dir)
	if err != nil {
		return err
	}
	r, err := loadAcceptedRoster(st)
	if err != nil {
		return err
	}
	me := r.member(st.Pub)
	if me == nil {
		return errors.New("この端末は名簿にありません")
	}
	return SignerNostrConnect(dir, signerRelayURL(r, me), uri, kind, now)
}

// SignerCommand は CLI の signer bunker|nostrconnect。
func SignerCommand(dir string, args []string) error {
	const use = "nmesh signer bunker [--kind nmesh|app] / nmesh signer nostrconnect '<nostrconnect://…>' [--kind nmesh|app]"
	if len(args) == 0 {
		return errors.New(use)
	}
	fs := flag.NewFlagSet("signer", flag.ContinueOnError)
	kind := fs.String("kind", SignerClientNmesh, "頼む側の種類（nmesh：このネットワークの管理、app：ほかのアプリ）")
	var pos []string
	rest := args[1:]
	for len(rest) > 0 {
		if err := fs.Parse(rest); err != nil {
			return errors.New(use)
		}
		rest = fs.Args()
		if len(rest) > 0 {
			pos = append(pos, rest[0])
			rest = rest[1:]
		}
	}
	switch args[0] {
	case "bunker":
		if len(pos) != 0 {
			return errors.New(use)
		}
		uri, err := SignerBunker(dir, *kind, time.Now())
		if err != nil {
			return err
		}
		fmt.Println(uri)
		fmt.Println("（10 分で切れ、1 回だけ使えます。メッシュの中からだけつながります。Nostr を通さず、安全な方法で渡してください）")
		return nil
	case "nostrconnect":
		if len(pos) != 1 {
			return errors.New(use)
		}
		if err := SignerAcceptNostrConnect(dir, pos[0], *kind, time.Now()); err != nil {
			return err
		}
		fmt.Println("受け付けました。頼む側がこの署名役のリレーで購読すると、つながります（10 分）。")
		return nil
	}
	return errors.New(use)
}
