package backuparchive

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

const credentialsInfo = "it-kajigger off-host credentials/1"

func credentialKeys(master []byte) (cipher.AEAD, []byte, error) {
	if len(master) != 32 {
		return nil, nil, errors.New("the master key must be 32 bytes (64 hex characters)")
	}
	enc, err := hkdf.Key(sha256.New, master, nil, credentialsInfo+" encryption", 32)
	if err != nil {
		return nil, nil, err
	}
	nonceKey, err := hkdf.Key(sha256.New, master, nil, credentialsInfo+" nonce", 32)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(enc)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	return aead, nonceKey, err
}

// SealCredentials encrypts the off-host target's credentials for the updater, under a key derived from the master
// key (which the updater reads from the deployment's .env), so the update volume never holds them in plain text.
// The nonce is derived from the credentials, so the same credentials always seal the same way and the server can
// tell whether the updater's copy is current.
func SealCredentials(master, plain []byte) (string, error) {
	aead, nonceKey, err := credentialKeys(master)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, nonceKey)
	mac.Write(plain)
	nonce := mac.Sum(nil)[:aead.NonceSize()]
	return base64.StdEncoding.EncodeToString(aead.Seal(nonce, nonce, plain, []byte(credentialsInfo))), nil
}

// OpenCredentials reverses SealCredentials.
func OpenCredentials(master []byte, sealed string) ([]byte, error) {
	aead, _, err := credentialKeys(master)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil || len(raw) < aead.NonceSize()+aead.Overhead() {
		return nil, errors.New("the off-host credentials are unreadable")
	}
	plain, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte(credentialsInfo))
	if err != nil {
		return nil, errors.New("the off-host credentials cannot be opened with this master key")
	}
	return plain, nil
}
