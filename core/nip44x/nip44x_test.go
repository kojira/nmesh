package nip44x

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/nbd-wtf/go-nostr"
	"github.com/nbd-wtf/go-nostr/nip44"
	"golang.org/x/crypto/chacha20"
)

// 44.md の例（sec1=1, sec2=2）と、"Extended length prefix test vectors" の表。
const (
	specSec1    = "0000000000000000000000000000000000000000000000000000000000000001"
	specSec2    = "0000000000000000000000000000000000000000000000000000000000000002"
	specCK      = "c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d"
	specNonce   = "0000000000000000000000000000000000000000000000000000000000000001"
	specPayload = "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABee0G5VSK0/9YypIObAtDKfYEAjD35uVkHyB0F4DwrcNaCXlCWZKaArsGrY6M9wnuTMxWfp1RTN9Xga8no+kF5Vsb"
)

func specKeys(t *testing.T) ([32]byte, [32]byte) {
	t.Helper()
	var ck, nonce [32]byte
	b, _ := hex.DecodeString(specCK)
	copy(ck[:], b)
	b, _ = hex.DecodeString(specNonce)
	copy(nonce[:], b)
	return ck, nonce
}

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestSpecExampleVector(t *testing.T) {
	ck, nonce := specKeys(t)
	pub2, _ := nostr.GetPublicKey(specSec2)
	got, err := GenerateConversationKey(pub2, specSec1)
	if err != nil || got != ck {
		t.Fatalf("conversation key %x %v", got, err)
	}
	p, err := EncryptWithNonce("a", ck, nonce)
	if err != nil || p != specPayload {
		t.Fatalf("payload %q %v", p, err)
	}
	if pt, err := Decrypt(specPayload, ck); err != nil || pt != "a" {
		t.Fatalf("decrypt %q %v", pt, err)
	}
}

func TestExtendedPrefixVectors(t *testing.T) {
	ck, nonce := specKeys(t)
	for _, v := range []struct {
		n              int
		prefix         int
		padded         int
		plainSHA, pSHA string
	}{
		{65535, 2, 65536, "6e1bebca6a8229364a162a72ef064826c4cd7457bf54f190ef782bd9deff3e42", "6d8c2810d1e870fbaa1f0a0937126cca837a15f9260e27060c331d70a3c0bc84"},
		{65536, 6, 65536, "bf718b6f653bebc184e1479f1935b8da974d701b893afcf49e701f3e2f9f9c5a", "b7b4edb36ba92e267d322d56d9aebc22e7fa96ff52e3c12adc07f07a43cbc616"},
		{65537, 6, 81920, "008ffc88d3c96a9f307524eb361e47c5222a887fc45fa0c1fb8d429c5c23b430", "eeb7c7c5373894ea2c1547cfd3ccb15d5a0b2d619da852e5c79df792dcc9e435"},
	} {
		if got := CalcPaddedLen(v.n); got != v.padded {
			t.Errorf("%d: padded_len %d, want %d", v.n, got, v.padded)
		}
		if got := prefixLen(v.n); got != v.prefix {
			t.Errorf("%d: prefix %d, want %d", v.n, got, v.prefix)
		}
		plain := strings.Repeat("a", v.n)
		if got := sha(plain); got != v.plainSHA {
			t.Errorf("%d: plaintext_sha256 %s", v.n, got)
		}
		p, err := EncryptWithNonce(plain, ck, nonce)
		if err != nil {
			t.Fatal(err)
		}
		if got := sha(p); got != v.pSHA {
			t.Errorf("%d: payload_sha256 %s", v.n, got)
		}
		raw, _ := base64.StdEncoding.DecodeString(p)
		if len(raw) != 65+v.prefix+v.padded {
			t.Errorf("%d: raw len %d", v.n, len(raw))
		}
		if pt, err := Decrypt(p, ck); err != nil || pt != plain {
			t.Errorf("%d: decrypt %v", v.n, err)
		}
	}
}

// 65535 バイトまでは go-nostr と同じバイト列で、互いに開ける。
func TestSameAsGoNostrForSmall(t *testing.T) {
	ck, nonce := specKeys(t)
	for _, n := range []int{1, 31, 32, 33, 255, 256, 257, 1000, 4097, 65535} {
		plain := strings.Repeat("x", n)
		mine, err := EncryptWithNonce(plain, ck, nonce)
		if err != nil {
			t.Fatal(err)
		}
		theirs, err := nip44.Encrypt(plain, ck, nip44.WithCustomNonce(nonce[:]))
		if err != nil {
			t.Fatal(err)
		}
		if mine != theirs {
			t.Fatalf("%d: differs from go-nostr", n)
		}
		r, _ := Encrypt(plain, ck)
		if pt, err := nip44.Decrypt(r, ck); err != nil || pt != plain {
			t.Fatalf("%d: go-nostr can't decrypt ours: %v", n, err)
		}
		if pt, err := Decrypt(theirs, ck); err != nil || pt != plain {
			t.Fatalf("%d: can't decrypt go-nostr: %v", n, err)
		}
	}
}

// reseal は payload を開いて padded を f で書き換え、正しい MAC で包み直す（前置きの細工の試験）。
func reseal(t *testing.T, payload string, ck [32]byte, f func([]byte) []byte) string {
	t.Helper()
	raw, _ := base64.StdEncoding.DecodeString(payload)
	var nonce [32]byte
	copy(nonce[:], raw[1:33])
	key, cn, hk, _ := messageKeys(ck, nonce)
	c, _ := chacha20.NewUnauthenticatedCipher(key, cn)
	padded := raw[33 : len(raw)-32]
	c.XORKeyStream(padded, padded)
	padded = f(append([]byte(nil), padded...))
	c, _ = chacha20.NewUnauthenticatedCipher(key, cn)
	c.XORKeyStream(padded, padded)
	out := append(append(append([]byte{2}, nonce[:]...), padded...), mac(hk, nonce, padded)...)
	return base64.StdEncoding.EncodeToString(out)
}

func TestRejectsBadPrefix(t *testing.T) {
	ck, nonce := specKeys(t)
	big, _ := EncryptWithNonce(strings.Repeat("a", 65537), ck, nonce)
	small, _ := EncryptWithNonce(strings.Repeat("a", 100), ck, nonce)
	cases := map[string]string{
		// 長い形なのに長さが 65536 未満
		"extended below threshold": reseal(t, big, ck, func(p []byte) []byte { binary.BigEndian.PutUint32(p[2:6], 65535); return p }),
		"extended zero":            reseal(t, big, ck, func(p []byte) []byte { binary.BigEndian.PutUint32(p[2:6], 0); return p }),
		// 長さを変えて padding が合わない
		"extended wrong length": reseal(t, big, ck, func(p []byte) []byte { binary.BigEndian.PutUint32(p[2:6], 90000); return p }),
		"extended over max":     reseal(t, big, ck, func(p []byte) []byte { binary.BigEndian.PutUint32(p[2:6], MaxPlaintextSize+1); return p }),
		"small wrong length":    reseal(t, small, ck, func(p []byte) []byte { binary.BigEndian.PutUint16(p[0:2], 200); return p }),
		// 小さい平文を長い形で書く
		"small in extended form": reseal(t, small, ck, func(p []byte) []byte {
			return append([]byte{0, 0, 0, 0, 0, 100}, p[2:]...)
		}),
	}
	for name, p := range cases {
		if _, err := Decrypt(p, ck); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// MAC を壊したもの（前置きのバイトを暗号文のまま反転）
	raw, _ := base64.StdEncoding.DecodeString(big)
	raw[33] ^= 1
	if _, err := Decrypt(base64.StdEncoding.EncodeToString(raw), ck); err == nil {
		t.Error("tampered prefix accepted")
	}
}

func TestMaxSize(t *testing.T) {
	ck, nonce := specKeys(t)
	maxPlain := strings.Repeat("a", MaxPlaintextSize)
	p, err := EncryptWithNonce(maxPlain, ck, nonce)
	if err != nil || len(p) != MaxPayloadLen {
		t.Fatalf("max: %v %d %d", err, len(p), MaxPayloadLen)
	}
	if pt, err := Decrypt(p, ck); err != nil || pt != maxPlain {
		t.Fatalf("max decrypt: %v", err)
	}
	if _, err := Encrypt(maxPlain+"a", ck); err == nil {
		t.Fatal("over 1 MiB encrypted")
	}
	if _, err := Encrypt("", ck); err == nil {
		t.Fatal("empty encrypted")
	}
	// 長すぎる payload は base64 を解く前に断る
	if _, err := Decrypt(p+"AAAA", ck); err == nil || !strings.Contains(err.Error(), "payload length") {
		t.Fatalf("oversized payload: %v", err)
	}
	if _, err := Decrypt("#"+p[1:], ck); err == nil {
		t.Fatal("# accepted")
	}
}
