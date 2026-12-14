// Package nip44x は NIP-44 v2 の暗号化と復号。go-nostr の nip44 と同じだが、平文が 65536 バイト以上のときの
// 長い長さの前置き（[0x00,0x00][u32 BE] の 6 バイト。nostr-protocol/nips PR #1907）も扱う。
// 65535 バイトまでは go-nostr と同じバイト列になる。平文の上限は MaxPlaintextSize（1 MiB）。
package nip44x

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/nbd-wtf/go-nostr/nip44"
	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/hkdf"
)

const (
	version = 2

	MinPlaintextSize = 1
	// MaxPlaintextSize は、ここで扱う平文の上限（仕様の上限 2^32-1 より小さく決める）。
	MaxPlaintextSize = 1 << 20
	// extendedThreshold 以上の長さは 6 バイトの前置き。
	extendedThreshold = 65536
)

// MaxPayloadLen は、MaxPlaintextSize の平文を包んだ base64 の長さ。これより長いものは base64 を解く前に断る。
var MaxPayloadLen = base64.StdEncoding.EncodedLen(1 + 32 + 6 + CalcPaddedLen(MaxPlaintextSize) + 32)

// GenerateConversationKey は go-nostr の nip44.GenerateConversationKey と同じ。
func GenerateConversationKey(pub, sk string) ([32]byte, error) {
	return nip44.GenerateConversationKey(pub, sk)
}

// CalcPaddedLen は仕様の calc_padded_len（前置きを含まない長さ）。
func CalcPaddedLen(n int) int {
	if n <= 32 {
		return 32
	}
	nextPower := 1
	for nextPower < n { // 1 << (floor(log2(n-1)) + 1)
		nextPower <<= 1
	}
	chunk := 32
	if nextPower > 256 {
		chunk = nextPower / 8
	}
	return chunk * ((n-1)/chunk + 1)
}

func prefixLen(n int) int {
	if n >= extendedThreshold {
		return 6
	}
	return 2
}

// Encrypt は plaintext を conversationKey で包む（nonce はランダム）。
func Encrypt(plaintext string, conversationKey [32]byte) (string, error) {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	return EncryptWithNonce(plaintext, conversationKey, nonce)
}

// EncryptWithNonce は nonce を決めて包む（テストの vector 用）。
func EncryptWithNonce(plaintext string, conversationKey [32]byte, nonce [32]byte) (string, error) {
	size := len(plaintext)
	if size < MinPlaintextSize || size > MaxPlaintextSize {
		return "", fmt.Errorf("nip44: plaintext should be between 1 and %d bytes", MaxPlaintextSize)
	}
	key, cnonce, hkey, err := messageKeys(conversationKey, nonce)
	if err != nil {
		return "", err
	}
	pl := prefixLen(size)
	out := make([]byte, 1+32+pl+CalcPaddedLen(size)+32)
	out[0] = version
	copy(out[1:33], nonce[:])
	padded := out[33 : len(out)-32]
	if pl == 6 {
		binary.BigEndian.PutUint32(padded[2:6], uint32(size))
	} else {
		binary.BigEndian.PutUint16(padded[0:2], uint16(size))
	}
	copy(padded[pl:], plaintext)
	c, err := chacha20.NewUnauthenticatedCipher(key, cnonce)
	if err != nil {
		return "", err
	}
	c.XORKeyStream(padded, padded)
	copy(out[len(out)-32:], mac(hkey, nonce, padded))
	return base64.StdEncoding.EncodeToString(out), nil
}

// Decrypt は payload を conversationKey で開く。
func Decrypt(payload string, conversationKey [32]byte) (string, error) {
	n := len(payload)
	if n == 0 || payload[0] == '#' {
		return "", errors.New("nip44: unknown version")
	}
	if n < 132 || n > MaxPayloadLen {
		return "", fmt.Errorf("nip44: invalid payload length: %d", n)
	}
	data, err := base64.StdEncoding.DecodeString(payload)
	if err != nil {
		return "", fmt.Errorf("nip44: invalid base64: %w", err)
	}
	dlen := len(data)
	if dlen < 99 {
		return "", fmt.Errorf("nip44: invalid data length: %d", dlen)
	}
	if data[0] != version {
		return "", fmt.Errorf("nip44: unknown version %d", data[0])
	}
	var nonce [32]byte
	copy(nonce[:], data[1:33])
	ct := data[33 : dlen-32]
	key, cnonce, hkey, err := messageKeys(conversationKey, nonce)
	if err != nil {
		return "", err
	}
	if !hmac.Equal(data[dlen-32:], mac(hkey, nonce, ct)) {
		return "", errors.New("nip44: invalid hmac")
	}
	c, err := chacha20.NewUnauthenticatedCipher(key, cnonce)
	if err != nil {
		return "", err
	}
	padded := ct // data は使い捨てなので、その場で解く
	c.XORKeyStream(padded, ct)
	return unpad(padded)
}

func unpad(padded []byte) (string, error) {
	bad := errors.New("nip44: invalid padding")
	if len(padded) < 2 {
		return "", bad
	}
	size := int(binary.BigEndian.Uint16(padded[0:2]))
	pl := 2
	if size == 0 {
		if len(padded) < 6 {
			return "", bad
		}
		u := binary.BigEndian.Uint32(padded[2:6])
		if u < extendedThreshold || u > MaxPlaintextSize {
			return "", bad
		}
		size, pl = int(u), 6
	}
	if len(padded) != pl+CalcPaddedLen(size) {
		return "", bad
	}
	return string(padded[pl : pl+size]), nil
}

func mac(key []byte, nonce [32]byte, ct []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(nonce[:])
	h.Write(ct)
	return h.Sum(nil)
}

func messageKeys(conversationKey [32]byte, nonce [32]byte) (key, cnonce, hkey []byte, err error) {
	keys := make([]byte, 76)
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, conversationKey[:], nonce[:]), keys); err != nil {
		return nil, nil, nil, err
	}
	return keys[0:32], keys[32:44], keys[44:76], nil
}
