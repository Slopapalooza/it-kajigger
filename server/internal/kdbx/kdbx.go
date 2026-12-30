// Package kdbx writes password databases in the KeePass format (KDBX 4), which KeePass, KeePassXC, and the mobile apps
// built on them open. It only writes: nothing here reads a database.
//
// The file is encrypted with AES-256 under a key derived from the password with Argon2id, and authenticated with
// HMAC-SHA256. Protected values (passwords, one-time code seeds) are also encrypted inside the document, as the format
// asks, so a program can keep them encrypted in memory.
//
// Format: https://keepass.info/help/kb/kdbx.html
package kdbx

import (
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20"
)

// Database is one password database: a name and its groups.
type Database struct {
	Name        string
	Description string
	Groups      []Group
}

// Group is a folder of entries.
type Group struct {
	Name    string
	Entries []Entry
}

// Entry is one record.
type Entry struct {
	Title    string
	Username string
	Password string
	URL      string
	Notes    string
	// OTPSecret is the base32 seed of a time-based one-time code (6 digits, 30 seconds, SHA-1).
	OTPSecret string
	Fields    []Field
	// Modified is when the entry last changed; zero means now.
	Modified time.Time
}

// Field is an additional value of an entry.
type Field struct {
	Name   string
	Value  string
	Secret bool
}

// Clean removes what the format's XML cannot hold (most control characters) from the values that are written as text,
// and reports whether there was any. Write would put a replacement character in their place. Passwords, seeds, and
// other secrets are written encoded, so they keep every character.
func (e *Entry) Clean() bool {
	changed := false
	clean := func(s *string) {
		c := strings.Map(func(r rune) rune {
			if r == '\t' || r == '\n' || r == '\r' || r >= 0x20 && r != 0xFFFE && r != 0xFFFF {
				return r
			}
			return -1
		}, *s)
		changed = changed || c != *s
		*s = c
	}
	for _, s := range []*string{&e.Title, &e.Username, &e.URL, &e.Notes} {
		clean(s)
	}
	for i := range e.Fields {
		clean(&e.Fields[i].Name)
		if !e.Fields[i].Secret {
			clean(&e.Fields[i].Value)
		}
	}
	return changed
}

// The cost of deriving the key from the password. The exported password is random, so it does not need this; it is for
// whoever later replaces it with one of their own. A quarter second or so, and memory a phone has.
const (
	argonTime    = 8
	argonMemory  = 64 * 1024 // KiB
	argonThreads = 2
)

const (
	signature1 = 0x9AA2D903
	signature2 = 0xB54BFB67
	version4   = 0x00040000

	fieldEnd         = 0
	fieldCipher      = 2
	fieldCompression = 3
	fieldMasterSeed  = 4
	fieldIV          = 7
	fieldKDF         = 11

	innerEnd       = 0
	innerStreamID  = 1
	innerStreamKey = 2
	streamChaCha20 = 3
	blockSize      = 1 << 20
)

var (
	cipherAES256 = []byte{0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50, 0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A, 0xFF}
	kdfArgon2id  = []byte{0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73, 0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6}
)

// Write encrypts db under password and writes it to w.
func Write(w io.Writer, db Database, password string) error {
	if password == "" {
		return errors.New("kdbx: a password is required")
	}
	seeds := make([]byte, 32+aes.BlockSize+32+64)
	if _, err := rand.Read(seeds); err != nil {
		return err
	}
	masterSeed, iv, salt, innerKey := seeds[:32], seeds[32:48], seeds[48:80], seeds[80:]

	header := outerHeader(masterSeed, iv, salt)
	// The format hashes the password with SHA-256 twice, only to get 32 bytes. Argon2id then makes guessing slow.
	inner := sha256.Sum256([]byte(password))
	composite := sha256.Sum256(inner[:])
	transformed := argon2.IDKey(composite[:], salt, argonTime, argonMemory, argonThreads, 32)
	encKey := sha256.Sum256(concat(masterSeed, transformed))
	macBase := sha512.Sum512(concat(masterSeed, transformed, []byte{1}))

	payload, err := innerDocument(db, innerKey, time.Now())
	if err != nil {
		return err
	}
	sealed, err := encryptCBC(encKey[:], iv, payload)
	if err != nil {
		return err
	}

	sum := sha256.Sum256(header)
	for _, part := range [][]byte{header, sum[:], blockMAC(macBase[:], math.MaxUint64, header)} {
		if _, err := w.Write(part); err != nil {
			return err
		}
	}
	// The encrypted document in authenticated blocks, ended by an empty one.
	for i := uint64(0); ; i++ {
		n := min(len(sealed), blockSize)
		block := sealed[:n]
		sealed = sealed[n:]
		size := binary.LittleEndian.AppendUint32(nil, uint32(n))
		mac := blockMAC(macBase[:], i, binary.LittleEndian.AppendUint64(nil, i), size, block)
		for _, part := range [][]byte{mac, size, block} {
			if _, err := w.Write(part); err != nil {
				return err
			}
		}
		if n == 0 {
			return nil
		}
	}
}

func concat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// blockMAC authenticates parts under the key of one block. The header uses the index 2^64-1.
func blockMAC(base []byte, index uint64, parts ...[]byte) []byte {
	key := sha512.Sum512(concat(binary.LittleEndian.AppendUint64(nil, index), base))
	mac := hmac.New(sha256.New, key[:])
	for _, p := range parts {
		mac.Write(p)
	}
	return mac.Sum(nil)
}

func encryptCBC(key, iv, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	pad := aes.BlockSize - len(plain)%aes.BlockSize
	out := append(plain, bytes.Repeat([]byte{byte(pad)}, pad)...)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out, out)
	return out, nil
}

func outerHeader(masterSeed, iv, salt []byte) []byte {
	le := binary.LittleEndian
	h := le.AppendUint32(nil, signature1)
	h = le.AppendUint32(h, signature2)
	h = le.AppendUint32(h, version4)
	field := func(id byte, data []byte) {
		h = append(h, id)
		h = le.AppendUint32(h, uint32(len(data)))
		h = append(h, data...)
	}
	field(fieldCipher, cipherAES256)
	field(fieldCompression, le.AppendUint32(nil, 1)) // gzip
	field(fieldMasterSeed, masterSeed)
	field(fieldIV, iv)
	field(fieldKDF, kdfParameters(salt))
	field(fieldEnd, []byte("\r\n\r\n"))
	return h
}

// kdfParameters is the format's "variant dictionary": typed values by name.
func kdfParameters(salt []byte) []byte {
	const (
		typeUint32 = 0x04
		typeUint64 = 0x05
		typeBytes  = 0x42
	)
	le := binary.LittleEndian
	d := le.AppendUint16(nil, 0x0100)
	item := func(typ byte, name string, value []byte) {
		d = append(d, typ)
		d = le.AppendUint32(d, uint32(len(name)))
		d = append(d, name...)
		d = le.AppendUint32(d, uint32(len(value)))
		d = append(d, value...)
	}
	item(typeBytes, "$UUID", kdfArgon2id)
	item(typeBytes, "S", salt)
	item(typeUint32, "P", le.AppendUint32(nil, argonThreads))
	item(typeUint64, "M", le.AppendUint64(nil, argonMemory*1024))
	item(typeUint64, "I", le.AppendUint64(nil, argonTime))
	item(typeUint32, "V", le.AppendUint32(nil, argon2.Version))
	return append(d, 0)
}

// innerDocument is the compressed plaintext: the inner header, then the XML document.
func innerDocument(db Database, innerKey []byte, now time.Time) ([]byte, error) {
	sum := sha512.Sum512(innerKey)
	stream, err := chacha20.NewUnauthenticatedCipher(sum[:32], sum[32:44])
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	le := binary.LittleEndian
	head := append([]byte{innerStreamID}, le.AppendUint32(nil, 4)...)
	head = le.AppendUint32(head, streamChaCha20)
	head = append(head, innerStreamKey)
	head = le.AppendUint32(head, uint32(len(innerKey)))
	head = append(head, innerKey...)
	head = append(head, innerEnd, 0, 0, 0, 0)
	if _, err := gz.Write(head); err != nil {
		return nil, err
	}
	x := &document{w: gz, stream: stream, now: now}
	x.database(db)
	if x.err != nil {
		return nil, x.err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// document writes the XML. Protected values are encrypted with one running key stream, so they must be written in the
// order they appear.
type document struct {
	w      io.Writer
	stream *chacha20.Cipher
	now    time.Time
	err    error
}

func (x *document) raw(s string) {
	if x.err == nil {
		_, x.err = io.WriteString(x.w, s)
	}
}

func (x *document) text(s string) {
	if x.err == nil {
		x.err = xml.EscapeText(x.w, []byte(s))
	}
}

func (x *document) element(name, value string) {
	x.raw("<" + name + ">")
	x.text(value)
	x.raw("</" + name + ">")
}

func (x *document) uuid() string {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil && x.err == nil {
		x.err = err
	}
	return base64.StdEncoding.EncodeToString(id)
}

// timestamp is the format's time: seconds since year 1, UTC, as base64.
func timestamp(t time.Time) string {
	const unixEpoch = 62135596800
	return base64.StdEncoding.EncodeToString(binary.LittleEndian.AppendUint64(nil, uint64(t.Unix()+unixEpoch)))
}

func (x *document) times(modified time.Time) {
	if modified.IsZero() {
		modified = x.now
	}
	x.raw("<Times>")
	for _, name := range []string{"CreationTime", "LastModificationTime", "LastAccessTime", "ExpiryTime", "LocationChanged"} {
		x.element(name, timestamp(modified))
	}
	x.raw("<Expires>False</Expires><UsageCount>0</UsageCount></Times>")
}

func (x *document) database(db Database) {
	now := timestamp(x.now)
	x.raw(`<?xml version="1.0" encoding="utf-8" standalone="yes"?>` + "\n<KeePassFile><Meta>")
	x.element("Generator", "IT-Kajigger")
	x.element("DatabaseName", db.Name)
	x.element("DatabaseNameChanged", now)
	x.element("DatabaseDescription", db.Description)
	x.element("DatabaseDescriptionChanged", now)
	x.element("MasterKeyChanged", now)
	x.raw("<MemoryProtection><ProtectTitle>False</ProtectTitle><ProtectUserName>False</ProtectUserName>" +
		"<ProtectPassword>True</ProtectPassword><ProtectURL>False</ProtectURL><ProtectNotes>False</ProtectNotes></MemoryProtection>")
	x.raw("<RecycleBinEnabled>True</RecycleBinEnabled></Meta><Root>")
	x.openGroup(db.Name)
	for _, g := range db.Groups {
		x.openGroup(g.Name)
		for _, e := range g.Entries {
			x.entry(e)
		}
		x.raw("</Group>")
	}
	x.raw("</Group><DeletedObjects/></Root></KeePassFile>")
}

func (x *document) openGroup(name string) {
	x.raw("<Group>")
	x.element("UUID", x.uuid())
	x.element("Name", name)
	x.element("IconID", "48") // a folder
	x.times(time.Time{})
	x.raw("<IsExpanded>True</IsExpanded>")
}

func (x *document) entry(e Entry) {
	x.raw("<Entry>")
	x.element("UUID", x.uuid())
	x.element("IconID", "0") // a key
	x.times(e.Modified)
	used := map[string]bool{}
	add := func(key, value string, protected bool) {
		used[strings.ToLower(key)] = true
		x.value(key, value, protected)
	}
	add("Title", e.Title, false)
	add("UserName", e.Username, false)
	add("Password", e.Password, true)
	add("URL", e.URL, false)
	add("Notes", e.Notes, false)
	if e.OTPSecret != "" {
		// Two spellings of the same seed: KeePassXC and most mobile apps read the first, KeePass 2 the second.
		add("otp", otpURI(e), true)
		add("TimeOtp-Secret-Base32", e.OTPSecret, true)
	}
	for _, f := range e.Fields {
		if f.Value == "" {
			continue
		}
		// Names are unique within an entry.
		name := f.Name
		for n := 2; used[strings.ToLower(name)]; n++ {
			name = fmt.Sprintf("%s %d", f.Name, n)
		}
		add(name, f.Value, f.Secret)
	}
	x.raw("</Entry>")
}

func (x *document) value(key, value string, protected bool) {
	x.raw("<String>")
	x.element("Key", key)
	if protected && value != "" {
		sealed := make([]byte, len(value))
		x.stream.XORKeyStream(sealed, []byte(value))
		x.raw(`<Value Protected="True">` + base64.StdEncoding.EncodeToString(sealed) + "</Value>")
	} else {
		x.element("Value", value)
	}
	x.raw("</String>")
}

func otpURI(e Entry) string {
	label := e.Title
	if e.Username != "" {
		label += ":" + e.Username
	}
	q := url.Values{"secret": {e.OTPSecret}, "issuer": {e.Title}, "period": {"30"}, "digits": {"6"}}
	// Spaces as %20: some readers do not take "+" for one.
	return "otpauth://totp/" + url.PathEscape(label) + "?" + strings.ReplaceAll(q.Encode(), "+", "%20")
}
