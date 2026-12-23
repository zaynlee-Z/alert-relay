package crypto

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"
)

func testKey(t *testing.T) []byte {
	t.Helper()
	b := make([]byte, 32)
	for i := range b {
		b[i] = byte(i)
	}
	return b
}

func TestEnvelope(t *testing.T) {
	k, err := NewKeyring("k1", map[string][]byte{"k1": testKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	blob, err := k.Encrypt([]byte("hello"), []byte("event|events|payload"))
	if err != nil {
		t.Fatal(err)
	}
	plain, id, err := k.Decrypt(blob, []byte("event|events|payload"))
	if err != nil || string(plain) != "hello" || id != "k1" {
		t.Fatalf("decrypt = %q %q %v", plain, id, err)
	}
	if _, _, err = k.Decrypt(blob, []byte("wrong")); err == nil {
		t.Fatal("wrong AAD accepted")
	}
	blob[len(blob)-1] ^= 1
	if _, _, err = k.Decrypt(blob, []byte("event|events|payload")); err == nil {
		t.Fatal("tampering accepted")
	}
}

func TestRotation(t *testing.T) {
	old := testKey(t)
	newer := append([]byte(nil), old...)
	newer[0]++
	oldRing, _ := NewKeyring("k1", map[string][]byte{"k1": old})
	blob, _ := oldRing.Encrypt([]byte("x"), []byte("a"))
	newRing, _ := NewKeyring("k2", map[string][]byte{"k1": old, "k2": newer})
	if ok, err := newRing.NeedsRekey(blob); err != nil || !ok {
		t.Fatalf("NeedsRekey = %v, %v", ok, err)
	}
	if p, _, err := newRing.Decrypt(blob, []byte("a")); err != nil || string(p) != "x" {
		t.Fatal(err)
	}
}

func TestTokenAndHMAC(t *testing.T) {
	h := ConstantTimeTokenHash("secret")
	if !VerifyTokenHash("secret", h) || VerifyTokenHash("other", h) {
		t.Fatal("token verification")
	}
	ts := []byte("1700000000")
	body := []byte("body")
	secret := []byte("key")
	m := hmac.New(sha256.New, secret)
	m.Write(ts)
	m.Write([]byte("."))
	m.Write(body)
	sig := hex.EncodeToString(m.Sum(nil))
	now := time.Unix(1700000000, 0)
	if !VerifyHMACSHA256(secret, ts, body, sig, now, time.Minute) {
		t.Fatal("HMAC rejected")
	}
	if VerifyHMACSHA256(secret, ts, body, sig, now.Add(2*time.Minute), time.Minute) {
		t.Fatal("stale HMAC accepted")
	}
}
