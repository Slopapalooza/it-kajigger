package backuparchive

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

const masterKeyInfo = "it-kajigger first-run master key/1"

// Opens reports whether master is the key an archive with header h was made with. It decrypts nothing.
func Opens(h Header, master []byte) bool {
	k, err := deriveKeys(master, h.Salt)
	return err == nil && len(h.KeyCheck) > 0 && hmac.Equal(k.check, h.KeyCheck)
}

func masterKeyAEAD(master []byte) (cipher.AEAD, error) {
	if len(master) != 32 {
		return nil, errors.New("the master key must be 32 bytes (64 hex characters)")
	}
	enc, err := hkdf.Key(sha256.New, master, nil, masterKeyInfo, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(enc)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// SealKey encrypts another server's master key (the one a restored archive was made with) for the updater, under a
// key derived from this server's master key, which the updater reads from the deployment's .env. The key then never
// lies in the update volume in plain text.
func SealKey(master, key []byte) (string, error) {
	aead, err := masterKeyAEAD(master)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(aead.Seal(nonce, nonce, key, []byte(masterKeyInfo))), nil
}

// OpenKey reverses SealKey.
func OpenKey(master []byte, sealed string) ([]byte, error) {
	aead, err := masterKeyAEAD(master)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil || len(raw) < aead.NonceSize()+aead.Overhead() {
		return nil, errors.New("the master key for the restore is unreadable")
	}
	key, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte(masterKeyInfo))
	if err != nil {
		return nil, errors.New("the master key for the restore cannot be opened with this server's master key; was .env changed?")
	}
	if len(key) != 32 {
		return nil, errors.New("the master key for the restore is not 32 bytes")
	}
	return key, nil
}
