// Package aeszip writes ZIP files whose entries are encrypted with AES-256, in the format WinZip introduced (AE-2) and
// 7-Zip, WinRAR, and most other archivers open. Go's archive/zip writes the container; this package encrypts and
// authenticates each entry. It only writes.
//
// Contents are protected; names, sizes, and times are not, which is how the format works.
//
// Format: https://www.winzip.com/en/support/aes-encryption/
package aeszip

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // the format's HMAC and key derivation use SHA-1
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"time"
)

const (
	methodAES     = 99
	saltSize      = 16
	keySize       = 32
	verifierSize  = 2
	macSize       = 10
	overhead      = saltSize + verifierSize + macSize
	kdfIterations = 1000 // fixed by the format; the strength comes from a random password

	flagEncrypted = 0x1
	flagUTF8      = 0x800
)

// Writer writes one encrypted ZIP file.
type Writer struct {
	zw       *zip.Writer
	password string
}

// NewWriter returns a Writer that encrypts every entry under password.
func NewWriter(w io.Writer, password string) *Writer {
	return &Writer{zw: zip.NewWriter(w), password: password}
}

// Close writes the directory of the ZIP file. It does not close the underlying writer.
func (w *Writer) Close() error { return w.zw.Close() }

// Add writes a file held in memory, compressed.
func (w *Writer) Add(name string, modified time.Time, data []byte) error {
	var packed bytes.Buffer
	fw, err := flate.NewWriter(&packed, flate.DefaultCompression)
	if err != nil {
		return err
	}
	if _, err := fw.Write(data); err != nil {
		return err
	}
	if err := fw.Close(); err != nil {
		return err
	}
	if packed.Len() >= len(data) {
		return w.entry(name, modified, zip.Store, int64(len(data)), int64(len(data)), bytes.NewReader(data))
	}
	return w.entry(name, modified, zip.Deflate, int64(len(data)), int64(packed.Len()), &packed)
}

// AddFrom writes a file of a known size from r, without compressing it. It fails when r holds more or less than size.
func (w *Writer) AddFrom(name string, modified time.Time, size int64, r io.Reader) error {
	return w.entry(name, modified, zip.Store, size, size, r)
}

// entry writes one file. size is the file's own size; packed is that of the data in r.
func (w *Writer) entry(name string, modified time.Time, method uint16, size, packed int64, r io.Reader) error {
	if w.password == "" {
		return errors.New("aeszip: a password is required")
	}
	if size < 0 || packed < 0 || max(size, packed) > math.MaxUint32-overhead-1 {
		return fmt.Errorf("aeszip: %s is too large", name)
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	keys, err := pbkdf2.Key(sha1.New, w.password, salt, kdfIterations, 2*keySize+verifierSize)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(keys[:keySize])
	if err != nil {
		return err
	}

	fh := &zip.FileHeader{Name: name, Method: methodAES, Flags: flagEncrypted | flagUTF8, CreatorVersion: 51, ReaderVersion: 51,
		// AE-2 leaves the checksum out: over the plain content it would tell something about it, and the
		// authentication code does its work.
		CRC32: 0, CompressedSize64: uint64(packed + overhead), UncompressedSize64: uint64(size), Extra: extra(method, modified)}
	fh.ModifiedDate, fh.ModifiedTime = dosTime(modified) //nolint:staticcheck // CreateRaw writes these as they are
	out, err := w.zw.CreateRaw(fh)
	if err != nil {
		return err
	}
	if _, err := out.Write(append(salt, keys[2*keySize:]...)); err != nil {
		return err
	}
	enc := &encrypter{w: out, block: block, mac: hmac.New(sha1.New, keys[keySize:2*keySize])}
	n, err := io.Copy(enc, io.LimitReader(r, packed+1))
	if err != nil {
		return err
	}
	if n != packed {
		return fmt.Errorf("aeszip: %s changed while it was read", name)
	}
	_, err = out.Write(enc.mac.Sum(nil)[:macSize])
	return err
}

// extra holds the AES record (the encryption's version and strength, and how the content is compressed) and the exact
// time in UTC, which the ZIP header itself has only in local time.
func extra(method uint16, modified time.Time) []byte {
	le := binary.LittleEndian
	b := le.AppendUint16(nil, 0x9901)
	b = le.AppendUint16(b, 7)
	b = le.AppendUint16(b, 2) // AE-2
	b = append(b, 'A', 'E', 3)
	b = le.AppendUint16(b, method)
	b = le.AppendUint16(b, 0x5455)
	b = le.AppendUint16(b, 5)
	b = append(b, 1)
	return le.AppendUint32(b, uint32(modified.Unix()))
}

func dosTime(t time.Time) (date, clock uint16) {
	t = t.UTC()
	if t.Year() < 1980 || t.Year() > 2107 {
		return 1<<5 | 1, 0
	}
	return uint16(t.Day() | int(t.Month())<<5 | (t.Year()-1980)<<9), uint16(t.Second()/2 | t.Minute()<<5 | t.Hour()<<11)
}

// encrypter is AES in counter mode as the format defines it, with a little-endian counter that starts at 1 (Go's own
// counter mode is big-endian), and an HMAC over the encrypted bytes.
type encrypter struct {
	w       io.Writer
	block   cipher.Block
	mac     hash.Hash
	counter uint64
	pad     [512]byte // key stream made ahead
	left    []byte    // what is unused of it
	buf     []byte
}

func (e *encrypter) Write(p []byte) (int, error) {
	if cap(e.buf) < len(p) {
		e.buf = make([]byte, len(p))
	}
	out := e.buf[:len(p)]
	for done := 0; done < len(p); {
		if len(e.left) == 0 {
			for i := 0; i < len(e.pad); i += aes.BlockSize {
				var in [aes.BlockSize]byte
				e.counter++
				binary.LittleEndian.PutUint64(in[:], e.counter)
				e.block.Encrypt(e.pad[i:], in[:])
			}
			e.left = e.pad[:]
		}
		n := subtle.XORBytes(out[done:], p[done:], e.left)
		e.left = e.left[n:]
		done += n
	}
	e.mac.Write(out)
	return e.w.Write(out)
}
