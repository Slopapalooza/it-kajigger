// Package vault encrypts secrets at rest (stored credentials, TOTP seeds, integration tokens)
// with AES-256-GCM under the server master key.
package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
)

// ErrOpen says that a stored value does not open: it was sealed with another master key, or is damaged. Unlike a failed
// query, trying again does not help.
var ErrOpen = errors.New("vault")

// Vault seals and opens small secrets.
type Vault struct{ aead cipher.AEAD }

// New builds a Vault from a 32-byte key.
func New(key []byte) (*Vault, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Vault{aead: aead}, nil
}

// Seal encrypts plaintext. An empty string seals to nil so empty fields stay NULL in the database.
func (v *Vault) Seal(plaintext string) ([]byte, error) {
	if plaintext == "" {
		return nil, nil
	}
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return v.aead.Seal(nonce, nonce, []byte(plaintext), nil), nil
}

// Open decrypts a value produced by Seal. nil opens to "".
func (v *Vault) Open(sealed []byte) (string, error) {
	if len(sealed) == 0 {
		return "", nil
	}
	n := v.aead.NonceSize()
	if len(sealed) < n {
		return "", fmt.Errorf("%w: ciphertext too short", ErrOpen)
	}
	pt, err := v.aead.Open(nil, sealed[:n], sealed[n:], nil)
	if err != nil {
		return "", fmt.Errorf("%w: decryption failed (wrong master key?)", ErrOpen)
	}
	return string(pt), nil
}
