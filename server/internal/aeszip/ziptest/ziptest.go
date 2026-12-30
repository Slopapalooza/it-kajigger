// Package ziptest reads the encrypted ZIP entries that aeszip writes. It is for tests.
package ziptest

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1" //nolint:gosec // what the format uses
	"encoding/binary"
	"errors"
	"io"
)

// Open decrypts one entry the slow way, block by block as the format's description reads.
func Open(f *zip.File, password string) ([]byte, error) {
	if f.Method != 99 || f.Flags&1 == 0 {
		return nil, errors.New("not encrypted")
	}
	ex := f.Extra
	if binary.LittleEndian.Uint16(ex) != 0x9901 || ex[4] != 2 || ex[8] != 3 || f.CRC32 != 0 {
		return nil, errors.New("not AE-2 with AES-256")
	}
	method := binary.LittleEndian.Uint16(ex[9:])
	r, err := f.OpenRaw()
	if err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	keys, err := pbkdf2.Key(sha1.New, password, raw[:16], 1000, 66)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(keys[64:], raw[16:18]) {
		return nil, errors.New("wrong password")
	}
	data, code := raw[18:len(raw)-10], raw[len(raw)-10:]
	mac := hmac.New(sha1.New, keys[32:64])
	mac.Write(data)
	if !hmac.Equal(mac.Sum(nil)[:10], code) {
		return nil, errors.New("damaged")
	}
	block, err := aes.NewCipher(keys[:32])
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(data))
	for i := range data {
		var in, pad [16]byte
		binary.LittleEndian.PutUint64(in[:], uint64(i/16+1))
		block.Encrypt(pad[:], in[:])
		plain[i] = data[i] ^ pad[i%16]
	}
	if method == zip.Deflate {
		return io.ReadAll(flate.NewReader(bytes.NewReader(plain)))
	}
	return plain, nil
}
