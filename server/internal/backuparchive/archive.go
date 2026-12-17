// Package backuparchive is the portable form of a server backup (docs/self-update.md, "Off-host copies"): the
// backup folder as one tar, encrypted with AES-256-GCM in chunks under a key derived from the server's master key.
// Off-host copies and downloads are archives; the updater writes them, and `kajigger archive` reads them.
//
// Layout: the magic "ITKJBAK" and a format byte, a 4-byte big-endian header length, the header (JSON), then chunks.
// Each chunk is a 4-byte big-endian length and the sealed chunk. The header carries a random salt, from which the
// keys are derived (HKDF-SHA256 over the master key), and a key check, so a wrong master key is reported as such
// before anything is decrypted. Every chunk is sealed with the SHA-256 of the header bytes as additional data and a
// nonce made of its number and a last-chunk flag, so the header cannot be changed, chunks cannot be reordered or
// dropped, and an archive cut short is refused.
package backuparchive

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"
)

// Format is the header's format name.
const Format = "it-kajigger-backup-archive/1"

// Ext is the file name extension of an archive.
const Ext = ".itkj-backup"

var magic = []byte("ITKJBAK\x01")

const (
	// ChunkSize is how much plain data each chunk holds (the last one may hold less).
	ChunkSize = 1 << 20
	maxHeader = 64 << 10
	tagSize   = 16
)

var (
	// ErrNotArchive means the file does not start like an archive.
	ErrNotArchive = errors.New("this is not an IT-Kajigger backup archive")
	// ErrWrongKey means the archive was made with another master key.
	ErrWrongKey = errors.New("this archive was made with a different master key")
	// ErrDamaged means the archive was changed, cut short, or damaged.
	ErrDamaged = errors.New("the archive is damaged or incomplete")
)

// Header describes the backup in an archive. It is readable without the master key.
type Header struct {
	Format     string    `json:"format"`
	Name       string    `json:"name"`       // the backup folder's name
	CreatedAt  time.Time `json:"created_at"` // when the backup was taken
	Version    string    `json:"version"`    // the server version that ran when it was taken
	Kind       string    `json:"kind"`
	Schema     string    `json:"schema,omitempty"`
	ArchivedAt time.Time `json:"archived_at"`
	ChunkSize  int       `json:"chunk_size"`
	Salt       []byte    `json:"salt"`
	KeyCheck   []byte    `json:"key_check"`
}

type keys struct {
	aead  cipher.AEAD
	check []byte
}

func deriveKeys(master, salt []byte) (keys, error) {
	if len(master) != 32 {
		return keys{}, errors.New("the master key must be 32 bytes (64 hex characters)")
	}
	enc, err := hkdf.Key(sha256.New, master, salt, Format+" encryption", 32)
	if err != nil {
		return keys{}, err
	}
	check, err := hkdf.Key(sha256.New, master, salt, Format+" key check", 16)
	if err != nil {
		return keys{}, err
	}
	block, err := aes.NewCipher(enc)
	if err != nil {
		return keys{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return keys{}, err
	}
	return keys{aead: aead, check: check}, nil
}

func nonce(n uint64, last bool) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint64(b, n)
	if last {
		b[11] = 1
	}
	return b
}

// Writer encrypts what is written to it into an archive. Close writes the last chunk; an archive without it is
// refused when read.
type Writer struct {
	w      io.Writer
	k      keys
	ad     []byte
	buf    []byte
	n      uint64
	closed bool
	err    error
}

// NewWriter writes h (its format, chunk size, salt, and key check are filled in) and returns a writer for the
// contents.
func NewWriter(w io.Writer, master []byte, h Header) (*Writer, error) {
	h.Format, h.ChunkSize = Format, ChunkSize
	h.Salt = make([]byte, 32)
	if _, err := rand.Read(h.Salt); err != nil {
		return nil, err
	}
	k, err := deriveKeys(master, h.Salt)
	if err != nil {
		return nil, err
	}
	h.KeyCheck = k.check
	raw, err := json.Marshal(h)
	if err != nil {
		return nil, err
	}
	var head bytes.Buffer
	head.Write(magic)
	_ = binary.Write(&head, binary.BigEndian, uint32(len(raw)))
	head.Write(raw)
	ad := sha256.Sum256(head.Bytes())
	if _, err := w.Write(head.Bytes()); err != nil {
		return nil, err
	}
	return &Writer{w: w, k: k, ad: ad[:], buf: make([]byte, 0, ChunkSize)}, nil
}

func (a *Writer) Write(p []byte) (int, error) {
	if a.err != nil {
		return 0, a.err
	}
	if a.closed {
		return 0, errors.New("write to a closed archive")
	}
	n := 0
	for len(p) > 0 {
		// A full chunk is sealed only once more follows, so the last chunk is empty only in an empty archive.
		if len(a.buf) == ChunkSize {
			if err := a.flush(false); err != nil {
				return n, err
			}
		}
		take := min(ChunkSize-len(a.buf), len(p))
		a.buf = append(a.buf, p[:take]...)
		p, n = p[take:], n+take
	}
	return n, nil
}

func (a *Writer) flush(last bool) error {
	sealed := a.k.aead.Seal(nil, nonce(a.n, last), a.buf, a.ad)
	var size [4]byte
	binary.BigEndian.PutUint32(size[:], uint32(len(sealed)))
	if _, err := a.w.Write(size[:]); err != nil {
		a.err = err
		return err
	}
	if _, err := a.w.Write(sealed); err != nil {
		a.err = err
		return err
	}
	a.n++
	a.buf = a.buf[:0]
	return nil
}

// Close seals the last chunk. It does not close the underlying writer.
func (a *Writer) Close() error {
	if a.closed {
		return a.err
	}
	if a.err != nil {
		return a.err
	}
	err := a.flush(true)
	a.closed = true
	return err
}

// Size returns the size of an archive whose contents are plain bytes long, for a header of headerLen bytes
// (ReadHeader's raw length). Used to tell how big an archive will be before it is written.
func Size(plain int64, headerLen int) int64 {
	chunks := (plain + ChunkSize - 1) / ChunkSize
	if chunks == 0 {
		chunks = 1
	}
	return int64(len(magic)) + 4 + int64(headerLen) + chunks*(4+tagSize) + plain
}

// ReadHeader reads an archive's header without the master key. raw is the header as stored (magic and length
// included), which every chunk is bound to.
func ReadHeader(r io.Reader) (h Header, raw []byte, err error) {
	start := make([]byte, len(magic)+4)
	if _, err := io.ReadFull(r, start); err != nil {
		return h, nil, ErrNotArchive
	}
	if !bytes.Equal(start[:len(magic)], magic) {
		if bytes.Equal(start[:len(magic)-1], magic[:len(magic)-1]) {
			return h, nil, fmt.Errorf("this backup archive has a newer format (%d) than this program reads", start[len(magic)-1])
		}
		return h, nil, ErrNotArchive
	}
	n := binary.BigEndian.Uint32(start[len(magic):])
	if n == 0 || n > maxHeader {
		return h, nil, ErrDamaged
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return h, nil, ErrDamaged
	}
	if err := json.Unmarshal(body, &h); err != nil {
		return h, nil, ErrDamaged
	}
	if h.Format != Format || h.ChunkSize <= 0 || h.ChunkSize > 16<<20 || len(h.Salt) != 32 || len(h.KeyCheck) != 16 {
		return h, nil, ErrDamaged
	}
	return h, append(start, body...), nil
}

// Reader decrypts an archive's contents.
type Reader struct {
	r    *bufio.Reader
	k    keys
	ad   []byte
	max  int
	n    uint64
	buf  []byte
	done bool
}

// NewReader reads the header and checks the master key. It returns ErrNotArchive or ErrWrongKey rather than
// decrypting anything with the wrong key.
func NewReader(r io.Reader, master []byte) (*Reader, Header, error) {
	h, raw, err := ReadHeader(r)
	if err != nil {
		return nil, h, err
	}
	k, err := deriveKeys(master, h.Salt)
	if err != nil {
		return nil, h, err
	}
	if !hmac.Equal(k.check, h.KeyCheck) {
		return nil, h, ErrWrongKey
	}
	ad := sha256.Sum256(raw)
	return &Reader{r: bufio.NewReaderSize(r, 64<<10), k: k, ad: ad[:], max: h.ChunkSize + tagSize}, h, nil
}

func (a *Reader) Read(p []byte) (int, error) {
	for len(a.buf) == 0 {
		if a.done {
			return 0, io.EOF
		}
		if err := a.next(); err != nil {
			return 0, err
		}
	}
	n := copy(p, a.buf)
	a.buf = a.buf[n:]
	return n, nil
}

func (a *Reader) next() error {
	var size [4]byte
	if _, err := io.ReadFull(a.r, size[:]); err != nil {
		return ErrDamaged // ended before the last chunk
	}
	n := int(binary.BigEndian.Uint32(size[:]))
	if n < tagSize || n > a.max {
		return ErrDamaged
	}
	sealed := make([]byte, n)
	if _, err := io.ReadFull(a.r, sealed); err != nil {
		return ErrDamaged
	}
	// A failed Open may overwrite its destination, so neither attempt decrypts in place.
	plain, err := a.k.aead.Open(nil, nonce(a.n, false), sealed, a.ad)
	if err != nil {
		if plain, err = a.k.aead.Open(nil, nonce(a.n, true), sealed, a.ad); err != nil {
			return ErrDamaged
		}
		a.done = true
		// Nothing may follow the last chunk.
		if _, err := a.r.ReadByte(); err != io.EOF {
			return ErrDamaged
		}
	}
	a.n++
	a.buf = plain
	return nil
}
