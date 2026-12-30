// Package kdbxtest reads the KeePass databases that kdbx writes. It is for tests.
package kdbxtest

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"io"
	"math"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20"
)

// Numbers from the format's description, on purpose not shared with the writer.
const (
	signature1 = 0x9AA2D903
	signature2 = 0xB54BFB67
	version4   = 0x00040000

	fieldEnd        = 0
	fieldMasterSeed = 4
	fieldIV         = 7
	fieldKDF        = 11

	innerEnd       = 0
	innerStreamKey = 2
)

func join(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func blockMAC(base []byte, index uint64, parts ...[]byte) []byte {
	key := sha512.Sum512(join(binary.LittleEndian.AppendUint64(nil, index), base))
	mac := hmac.New(sha256.New, key[:])
	mac.Write(join(parts...))
	return mac.Sum(nil)
}

// Open is a small reader, enough to check what kdbx.Write writes: every authentication code, then the document with its
// protected values opened, as path ("Group/Title/Key") to value.
func Open(file []byte, password string) (map[string]string, error) {
	le := binary.LittleEndian
	if le.Uint32(file) != signature1 || le.Uint32(file[4:]) != signature2 || le.Uint32(file[8:]) != version4 {
		return nil, errors.New("not a KDBX 4 file")
	}
	fields := map[byte][]byte{}
	pos := 12
	for {
		id, size := file[pos], int(le.Uint32(file[pos+1:]))
		fields[id] = file[pos+5 : pos+5+size]
		pos += 5 + size
		if id == fieldEnd {
			break
		}
	}
	header, rest := file[:pos], file[pos:]
	if sum := sha256.Sum256(header); !bytes.Equal(sum[:], rest[:32]) {
		return nil, errors.New("header checksum")
	}
	kdf := map[string][]byte{}
	for d := fields[fieldKDF][2:]; d[0] != 0; {
		n := int(le.Uint32(d[1:]))
		name := string(d[5 : 5+n])
		d = d[5+n:]
		n = int(le.Uint32(d))
		kdf[name] = d[4 : 4+n]
		d = d[4+n:]
	}
	// As the format asks; Argon2id is the slow step (see kdbx.Write).
	a := sha256.Sum256([]byte(password))
	b := sha256.Sum256(a[:])
	key := argon2.IDKey(b[:], kdf["S"], uint32(le.Uint64(kdf["I"])), uint32(le.Uint64(kdf["M"])/1024), uint8(le.Uint32(kdf["P"])), 32)
	seed := fields[fieldMasterSeed]
	base := sha512.Sum512(join(seed, key, []byte{1}))
	if !hmac.Equal(blockMAC(base[:], math.MaxUint64, header), rest[32:64]) {
		return nil, errors.New("wrong password or damaged header")
	}
	var sealed []byte
	rest = rest[64:]
	for i := uint64(0); ; i++ {
		n := int(le.Uint32(rest[32:]))
		block := rest[36 : 36+n]
		if !hmac.Equal(blockMAC(base[:], i, le.AppendUint64(nil, i), rest[32:36], block), rest[:32]) {
			return nil, errors.New("damaged block")
		}
		sealed = append(sealed, block...)
		rest = rest[36+n:]
		if n == 0 {
			break
		}
	}
	if len(rest) != 0 {
		return nil, errors.New("data after the last block")
	}
	encKey := sha256.Sum256(join(seed, key))
	c, err := aes.NewCipher(encKey[:])
	if err != nil {
		return nil, err
	}
	plain := make([]byte, len(sealed))
	cipher.NewCBCDecrypter(c, fields[fieldIV]).CryptBlocks(plain, sealed)
	gz, err := gzip.NewReader(bytes.NewReader(plain[:len(plain)-int(plain[len(plain)-1])]))
	if err != nil {
		return nil, err
	}
	doc, err := io.ReadAll(gz)
	if err != nil {
		return nil, err
	}
	var streamKey []byte
	for {
		id, n := doc[0], int(le.Uint32(doc[1:]))
		if id == innerStreamKey {
			streamKey = doc[5 : 5+n]
		}
		doc = doc[5+n:]
		if id == innerEnd {
			break
		}
	}
	sum := sha512.Sum512(streamKey)
	stream, err := chacha20.NewUnauthenticatedCipher(sum[:32], sum[32:44])
	if err != nil {
		return nil, err
	}
	type entry struct {
		Strings []struct {
			Key   string
			Value struct {
				Protected string `xml:",attr"`
				Text      string `xml:",chardata"`
			}
		} `xml:"String"`
	}
	var x struct {
		Root struct {
			Group struct {
				Name   string
				Groups []struct {
					Name    string
					Entries []entry `xml:"Entry"`
				} `xml:"Group"`
			}
		}
	}
	if err := xml.Unmarshal(doc, &x); err != nil {
		return nil, err
	}
	out := map[string]string{"": x.Root.Group.Name}
	for _, g := range x.Root.Group.Groups {
		for _, e := range g.Entries {
			title := ""
			for _, s := range e.Strings {
				v := s.Value.Text
				if s.Value.Protected == "True" {
					raw, err := base64.StdEncoding.DecodeString(v)
					if err != nil {
						return nil, err
					}
					stream.XORKeyStream(raw, raw)
					v = string(raw)
				}
				if s.Key == "Title" {
					title = v
				}
				path := g.Name + "/" + title + "/" + s.Key
				if _, twice := out[path]; twice {
					return nil, errors.New("two values named " + path)
				}
				out[path] = v
			}
		}
	}
	return out, nil
}
