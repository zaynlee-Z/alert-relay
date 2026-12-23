// Package crypto provides authenticated encryption and credential helpers.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/hkdf"
)

const envelopeVersion byte = 1
const envelopeInfo = "alert-relay:db:v1"

// Keygen generates a 256-bit key in unpadded base64url form.
func Keygen() (string, error) {
	b := make([]byte, 32)
	if _, err := crand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// ParseKey parses a 32-byte base64, base64url, or 64-character hexadecimal key.
func ParseKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if len(raw) == 64 {
		if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	decoders := []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding}
	for _, d := range decoders {
		if b, err := d.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, errors.New("encryption key must encode exactly 32 bytes")
}

// Keyring stores active and previous master keys.
type Keyring struct {
	activeKeyID string
	keys        map[string][]byte
}

// Cipher is an alias for Keyring, retained as a descriptive API name.
type Cipher = Keyring

// NewKeyring validates and constructs a keyring.
func NewKeyring(activeKeyID string, keys map[string][]byte) (*Keyring, error) {
	if len(activeKeyID) < 1 || len(activeKeyID) > 32 {
		return nil, errors.New("active key ID must be 1-32 bytes")
	}
	if _, ok := keys[activeKeyID]; !ok {
		return nil, errors.New("active key ID is not configured")
	}
	cp := make(map[string][]byte, len(keys))
	for id, key := range keys {
		if len(id) < 1 || len(id) > 32 {
			return nil, fmt.Errorf("key ID %q must be 1-32 bytes", id)
		}
		if len(key) != 32 {
			return nil, fmt.Errorf("key %q must be 32 bytes", id)
		}
		cp[id] = append([]byte(nil), key...)
	}
	return &Keyring{activeKeyID: activeKeyID, keys: cp}, nil
}

// NewCipher constructs a Cipher keyring.
func NewCipher(activeKeyID string, keys map[string][]byte) (*Cipher, error) {
	return NewKeyring(activeKeyID, keys)
}

// ActiveKeyID returns the currently selected key ID.
func (k *Keyring) ActiveKeyID() string { return k.activeKeyID }

func (k *Keyring) derive(id string) ([]byte, error) {
	master, ok := k.keys[id]
	if !ok {
		return nil, fmt.Errorf("unknown key ID %q", id)
	}
	r := hkdf.New(sha256.New, master, []byte(id), []byte(envelopeInfo))
	out := make([]byte, 32)
	if _, err := r.Read(out); err != nil {
		return nil, err
	}
	return out, nil
}

// Encrypt creates a versioned AES-256-GCM envelope bound to aad.
func (k *Keyring) Encrypt(plaintext, aad []byte) ([]byte, error) {
	if len(aad) == 0 {
		return nil, errors.New("AAD is required")
	}
	key, err := k.derive(k.activeKeyID)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = crand.Read(nonce); err != nil {
		return nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)
	out := make([]byte, 2+len(k.activeKeyID)+len(nonce)+len(ciphertext))
	out[0], out[1] = envelopeVersion, byte(len(k.activeKeyID))
	copy(out[2:], k.activeKeyID)
	pos := 2 + len(k.activeKeyID)
	copy(out[pos:], nonce)
	pos += len(nonce)
	copy(out[pos:], ciphertext)
	return out, nil
}

// parseEnvelope validates and extracts an envelope key ID and ciphertext.
func parseEnvelope(blob []byte) (string, []byte, []byte, error) {
	if len(blob) < 2 {
		return "", nil, nil, errors.New("truncated encryption envelope")
	}
	if blob[0] != envelopeVersion {
		return "", nil, nil, fmt.Errorf("unsupported envelope version %d", blob[0])
	}
	n := int(blob[1])
	if n < 1 || n > 32 {
		return "", nil, nil, errors.New("invalid key ID length")
	}
	need := 2 + n + 12 + 16
	if len(blob) < need {
		return "", nil, nil, errors.New("truncated encryption envelope")
	}
	id := string(blob[2 : 2+n])
	nonce := blob[2+n : 2+n+12]
	ciphertext := blob[2+n+12:]
	return id, nonce, ciphertext, nil
}

// Decrypt authenticates and decrypts an envelope with aad.
func (k *Keyring) Decrypt(blob, aad []byte) ([]byte, string, error) {
	if len(aad) == 0 {
		return nil, "", errors.New("AAD is required")
	}
	id, nonce, ciphertext, err := parseEnvelope(blob)
	if err != nil {
		return nil, "", err
	}
	key, err := k.derive(id)
	if err != nil {
		return nil, id, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, id, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, id, err
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, id, errors.New("envelope authentication failed")
	}
	return plain, id, nil
}

// NeedsRekey reports whether an envelope was encrypted with an old key.
func (k *Keyring) NeedsRekey(blob []byte) (bool, error) {
	id, _, _, err := parseEnvelope(blob)
	if err != nil {
		return false, err
	}
	if _, ok := k.keys[id]; !ok {
		return false, fmt.Errorf("unknown key ID %q", id)
	}
	return id != k.activeKeyID, nil
}

// ConstantTimeTokenHash hashes a source token with SHA-256.
func ConstantTimeTokenHash(token string) [32]byte { return sha256.Sum256([]byte(token)) }

// VerifyTokenHash compares a presented token with a precomputed hash.
func VerifyTokenHash(presented string, expected [32]byte) bool {
	got := sha256.Sum256([]byte(presented))
	return subtle.ConstantTimeCompare(got[:], expected[:]) == 1
}

// VerifyHMACSHA256 verifies a timestamped HMAC signature and rejects stale requests.
// timestamp accepts Unix seconds or RFC3339/RFC3339Nano. Signature may include sha256=.
func VerifyHMACSHA256(secret, timestamp, body []byte, signatureHex string, now time.Time, maxSkew time.Duration) bool {
	var ts time.Time
	if unix, err := strconv.ParseInt(string(timestamp), 10, 64); err == nil {
		ts = time.Unix(unix, 0)
	} else if parsed, e := time.Parse(time.RFC3339Nano, string(timestamp)); e == nil {
		ts = parsed
	} else {
		return false
	}
	if maxSkew < 0 || now.Sub(ts) > maxSkew || ts.Sub(now) > maxSkew {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(timestamp)
	mac.Write([]byte("."))
	mac.Write(body)
	expected := mac.Sum(nil)
	s := strings.TrimSpace(signatureHex)
	s = strings.TrimPrefix(strings.ToLower(s), "sha256=")
	presented, err := hex.DecodeString(s)
	if err != nil || len(presented) != sha256.Size {
		return false
	}
	return subtle.ConstantTimeCompare(expected, presented) == 1
}
