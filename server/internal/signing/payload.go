package signing

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/andybalholm/brotli"
)

// The ITKJ Remote module and viewer are self-unpacking setup files: a small program followed by a payload
// with the program folder in it (client patch 0024). The payload is the upstream packer's format,
//
//	"rustdesk" { u32be len, path, u32be len, brotli data, 32 hex digits of MD5 } "rustdesk" startup-path
//
// ended by its length (u64 little endian) and the marker "ITKJPAY1". It sits before the certificate table,
// so the setup file's own signature covers it. SignAppended takes it apart, signs the programs in it, and
// puts it back; the caller then signs the setup file as a whole.

var (
	payloadMarker     = []byte("ITKJPAY1")
	payloadIdentifier = []byte("rustdesk")
)

const (
	payloadTrailer = 16
	payloadMD5Hex  = 32
	// The packer's own payload is compressed at quality 11, which is too slow to redo on a server. For the
	// module (16 programs signed, about 70 MB uncompressed) quality 7 took 16 seconds and made the setup file
	// 10% larger (28.6 instead of 26.0 MB); quality 9 took 47 seconds for 8%.
	payloadQuality = 7
	payloadWindow  = 24
	// maxPayloadFile bounds one decompressed file (the largest, the program's library, is under 100 MB).
	maxPayloadFile = 512 << 20
	// maxPayloadTotal bounds all decompressed files together, and maxPayloadFiles their number. The module
	// unpacks to about 70 MB in a few dozen files, so both leave room for growth several times over. Without
	// them a small upload of many highly compressed files would make the server unpack gigabytes (and write
	// them to its disk, where signed programs wait to be packed again).
	maxPayloadTotal = 512 << 20
	maxPayloadFiles = 1024
	// maxPayloadPath bounds one file name.
	maxPayloadPath = 1024
)

// ErrNoPayload is returned for a file without an appended payload.
var ErrNoPayload = errors.New("the file has no appended payload")

// payloadFile is one file of a payload. signed names the file on disk holding the signed program, or is
// empty while the file is unchanged (then compressed and sum are written back as they were). Signed programs
// wait on disk rather than in memory, so packing holds only the few being compressed at a time.
type payloadFile struct {
	path       string
	compressed []byte
	sum        []byte
	signed     string
}

type payload struct {
	files []payloadFile
	exe   []byte
}

// splitPayload returns the program before an appended payload, with its signature (if any) taken off, and
// the payload itself.
func splitPayload(file []byte) (head, body []byte, err error) {
	layout, err := readLayout(bytes.NewReader(file))
	if err != nil {
		return nil, nil, err
	}
	end := int64(len(file))
	if layout.certSize != 0 {
		if layout.certStart <= 0 || layout.certStart > end {
			return nil, nil, problem("The file's certificate table lies outside the file.")
		}
		end = layout.certStart
	}
	// The signer pads to eight bytes before the certificate table.
	for pad := 0; pad < 8 && end > 0 && file[end-1] == 0; pad++ {
		end--
	}
	if end < payloadTrailer || !bytes.Equal(file[end-8:end], payloadMarker) {
		return nil, nil, ErrNoPayload
	}
	n := binary.LittleEndian.Uint64(file[end-payloadTrailer:])
	if n > uint64(end-payloadTrailer) {
		return nil, nil, problem("The setup file's payload length is larger than the file.")
	}
	start := end - payloadTrailer - int64(n)
	head = bytes.Clone(file[:start])
	if layout.certSize != 0 {
		if layout.entryAt+8 > int64(len(head)) {
			return nil, nil, problem("The setup file's headers lie inside its payload.")
		}
		clear(head[layout.entryAt : layout.entryAt+8])
	}
	return head, file[start : end-payloadTrailer], nil
}

func parsePayload(b []byte) (*payload, error) {
	bad := func(what string) error { return problem("The setup file's payload is damaged (%s).", what) }
	if !bytes.HasPrefix(b, payloadIdentifier) {
		return nil, bad("no start marker")
	}
	p := &payload{}
	at := len(payloadIdentifier)
	u32 := func() (int, bool) {
		if at+4 > len(b) {
			return 0, false
		}
		v := int(binary.BigEndian.Uint32(b[at:]))
		at += 4
		return v, true
	}
	take := func(n int) ([]byte, bool) {
		if n < 0 || at+n > len(b) {
			return nil, false
		}
		v := b[at : at+n]
		at += n
		return v, true
	}
	for {
		if bytes.HasPrefix(b[at:], payloadIdentifier) {
			at += len(payloadIdentifier)
			break
		}
		n, ok := u32()
		if !ok {
			return nil, bad("a file name length")
		}
		path, ok := take(n)
		if !ok {
			return nil, bad("a file name")
		}
		if n, ok = u32(); !ok {
			return nil, bad("a file length")
		}
		data, ok := take(n)
		if !ok {
			return nil, bad("the file " + string(path))
		}
		sum, ok := take(payloadMD5Hex)
		if !ok {
			return nil, bad("a checksum")
		}
		if !safePayloadPath(string(path)) {
			return nil, problem("The setup file's payload names a file outside the program folder, or one Windows cannot create: %q.", clipName(path))
		}
		if len(p.files) == maxPayloadFiles {
			return nil, problem("The setup file's payload has more than %d files.", maxPayloadFiles)
		}
		p.files = append(p.files, payloadFile{path: string(path), compressed: data, sum: sum})
	}
	p.exe = b[at:]
	if !safePayloadPath(string(p.exe)) {
		return nil, problem("The setup file's payload names a startup program outside the program folder: %q.", clipName(p.exe))
	}
	return p, nil
}

// safePayloadPath reports whether a payload file name stays inside the folder the setup program unpacks to:
// relative, with no "..", drive, stream (":"), or control characters. The setup program writes these files as
// LocalSystem when the agent installs the module, so the server does not sign a package that names anything
// else.
func safePayloadPath(p string) bool {
	if p == "" || len(p) > maxPayloadPath || !utf8.ValidString(p) {
		return false
	}
	norm := strings.ReplaceAll(p, `\`, "/")
	for strings.HasPrefix(norm, "./") {
		norm = norm[2:]
	}
	if norm == "" || strings.HasPrefix(norm, "/") || strings.ContainsAny(norm, `:*?"<>|`) {
		return false
	}
	for _, r := range norm {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	for _, part := range strings.Split(norm, "/") {
		// Windows drops trailing dots and spaces, so "..." and ". ." name the parent folder or nothing.
		if part == "" || strings.TrimRight(part, ". ") == "" {
			return false
		}
	}
	return true
}

// clipName is a file name from a payload, made printable and short for a message.
func clipName(b []byte) string {
	s := strings.ToValidUTF8(string(b), "?")
	if len(s) > 120 {
		s = strings.ToValidUTF8(s[:120], "") + "..."
	}
	return s
}

// unpackBudget counts what a payload's files decompress to, across all of them.
type unpackBudget struct{ used int64 }

func (u *unpackBudget) decompress(b []byte) ([]byte, error) {
	data, err := decompress(b)
	if err != nil {
		return nil, err
	}
	if u.used += int64(len(data)); u.used > maxPayloadTotal {
		return nil, problem("The setup file's payload unpacks to more than %d MB.", maxPayloadTotal>>20)
	}
	return data, nil
}

// payloadWorkers is how many signed programs are compressed at once. Each brotli writer at this quality
// and window holds tens of megabytes besides the program itself, so a payload of a thousand small programs
// must not start a thousand of them.
func payloadWorkers() int {
	return min(max(runtime.NumCPU(), 1), 4)
}

func (p *payload) bytes() ([]byte, error) {
	// The changed files are compressed side by side, a few at a time; one file takes most of the time.
	errs := make([]error, len(p.files))
	var wg sync.WaitGroup
	slots := make(chan struct{}, payloadWorkers())
	for i := range p.files {
		f := &p.files[i]
		if f.signed == "" {
			continue
		}
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer func() { <-slots; wg.Done() }()
			data, err := os.ReadFile(f.signed)
			if err != nil {
				errs[i] = err
				return
			}
			var c bytes.Buffer
			w := brotli.NewWriterOptions(&c, brotli.WriterOptions{Quality: payloadQuality, LGWin: payloadWindow})
			if _, err := w.Write(data); err != nil {
				errs[i] = err
				return
			}
			if errs[i] = w.Close(); errs[i] != nil {
				return
			}
			sum := md5.Sum(data)
			f.compressed, f.sum, f.signed = c.Bytes(), []byte(hex.EncodeToString(sum[:])), ""
		}()
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.Write(payloadIdentifier)
	var n [4]byte
	for _, f := range p.files {
		if uint64(len(f.compressed)) > 0xffffffff || len(f.path) > 0xffff {
			return nil, errors.New("signing: a payload file is too large")
		}
		binary.BigEndian.PutUint32(n[:], uint32(len(f.path)))
		out.Write(n[:])
		out.WriteString(f.path)
		binary.BigEndian.PutUint32(n[:], uint32(len(f.compressed)))
		out.Write(n[:])
		out.Write(f.compressed)
		out.Write(f.sum)
	}
	out.Write(payloadIdentifier)
	out.Write(p.exe)
	return out.Bytes(), nil
}

func decompress(b []byte) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(brotli.NewReader(bytes.NewReader(b)), maxPayloadFile+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPayloadFile {
		return nil, errors.New("a file in the payload is too large")
	}
	return data, nil
}

// normalPayloadPath is a payload path as compared: forward slashes, no leading "./", lowercase.
func normalPayloadPath(p string) string {
	p = strings.ReplaceAll(p, `\`, "/")
	for strings.HasPrefix(p, "./") {
		p = p[2:]
	}
	return strings.ToLower(p)
}

// PayloadResult says what SignAppended did. Paths are as the payload names them, without the leading "./".
type PayloadResult struct {
	// Signed are the programs signed now; record them, and pass them as resign when signing again.
	Signed []string
	// Kept are programs that arrived signed by someone else (drivers, for example), left as they are.
	Kept []string
	// Skipped are files that look like programs but that Authenticode cannot sign; they stay unsigned.
	Skipped []string
	// TimestampProblem is set when no timestamp service answered for at least one program.
	TimestampProblem string
	// Sealed are the files SignAppendedSealed wrote into the payload.
	Sealed []string
}

// maxSealedFile bounds one file SignAppendedSealed writes into a payload: they are small settings files.
const maxSealedFile = 64 << 10

// SignAppended signs every Windows program (.exe, .dll, any PE image) in src's appended payload with s and
// writes the setup file, with the payload packed again and without a signature of its own, to dst. A
// program that arrived signed is left as it is unless its path is in resign (programs this server signed
// before, from the earlier result). Returns ErrNoPayload when src has no appended payload; dst is then not
// written.
func SignAppended(ctx context.Context, src, dst string, s Signer, opts SignOptions, resign []string) (*PayloadResult, error) {
	return SignAppendedSealed(ctx, src, dst, s, opts, resign, nil)
}

// SignAppendedSealed is SignAppended that first writes the files in sealed (path in the payload -> content) into the
// payload, replacing a file of the same path, so the setup file's signature covers them. ITKJ Remote Support reads
// the address of its server only from such a file (docs/plans/remote-support-code.md, section 3.2). A sealed file
// must not be a program, and must stay inside the program folder.
func SignAppendedSealed(ctx context.Context, src, dst string, s Signer, opts SignOptions, resign []string, sealed map[string][]byte) (*PayloadResult, error) {
	file, err := os.ReadFile(src)
	if err != nil {
		return nil, err
	}
	head, body, err := splitPayload(file)
	if err != nil {
		return nil, err
	}
	p, err := parsePayload(body)
	if err != nil {
		return nil, err
	}
	again := map[string]bool{}
	for _, r := range resign {
		again[normalPayloadPath(r)] = true
	}
	res := &PayloadResult{}
	if err := p.seal(sealed, res); err != nil {
		return nil, err
	}
	work, err := os.MkdirTemp(filepath.Dir(dst), "payload-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(work)
	var budget unpackBudget
	for i := range p.files {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f := &p.files[i]
		name := strings.TrimPrefix(strings.ReplaceAll(f.path, `\`, "/"), "./")
		data, err := budget.decompress(f.compressed)
		var tooMuch *ProblemError
		if errors.As(err, &tooMuch) {
			return nil, err
		}
		if err != nil {
			return nil, problem("The file %s in the setup file's payload could not be unpacked (%v).", name, err)
		}
		layout, err := readLayout(bytes.NewReader(data))
		if err != nil {
			continue // not a program: written back unchanged
		}
		replace := layout.certSize != 0
		if replace && !again[normalPayloadPath(f.path)] {
			res.Kept = append(res.Kept, name)
			continue
		}
		in, out := filepath.Join(work, fmt.Sprintf("%d.in", i)), filepath.Join(work, fmt.Sprintf("%d.out", i))
		if err := os.WriteFile(in, data, 0o600); err != nil {
			return nil, err
		}
		o := opts
		o.ReplaceExisting = replace
		r, err := SignPE(ctx, in, out, s, o)
		if errors.Is(err, ErrNotPE) {
			res.Skipped = append(res.Skipped, name) // looks like a program but is not one Authenticode can sign
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("sign %s: %w", name, err)
		}
		if r.TimestampProblem != "" && res.TimestampProblem == "" {
			res.TimestampProblem = r.TimestampProblem
			// No service answered: sign the remaining programs without asking again (each would wait for every
			// service to time out, minutes in all for a package of a dozen programs).
			opts.TimestampURLs = nil
		}
		f.signed = out // packed again from there (p.bytes); the work folder goes when this returns
		res.Signed = append(res.Signed, name)
		_ = os.Remove(in)
	}
	packed, err := p.bytes()
	if err != nil {
		return nil, err
	}
	var trailer [payloadTrailer]byte
	binary.LittleEndian.PutUint64(trailer[:], uint64(len(packed)))
	copy(trailer[8:], payloadMarker)
	out := make([]byte, 0, len(head)+len(packed)+payloadTrailer)
	out = append(append(append(out, head...), packed...), trailer[:]...)
	if err := os.WriteFile(dst, out, 0o640); err != nil {
		return nil, err
	}
	return res, nil
}

// seal writes the sealed files into the payload, in name order: a file of the same path is replaced in place, a new
// one goes before the others (the setup program unpacks every file before it starts the program).
func (p *payload) seal(sealed map[string][]byte, res *PayloadResult) error {
	names := make([]string, 0, len(sealed))
	for name := range sealed {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		data := sealed[name]
		if !safePayloadPath(name) || strings.HasSuffix(name, "/") || strings.HasSuffix(name, `\`) {
			return fmt.Errorf("signing: cannot seal %q into a payload", name)
		}
		if len(data) > maxSealedFile {
			return fmt.Errorf("signing: the sealed file %s is too large", name)
		}
		if _, err := readLayout(bytes.NewReader(data)); err == nil {
			return fmt.Errorf("signing: the sealed file %s is a program", name)
		}
		var c bytes.Buffer
		w := brotli.NewWriterOptions(&c, brotli.WriterOptions{Quality: payloadQuality, LGWin: payloadWindow})
		if _, err := w.Write(data); err != nil {
			return err
		}
		if err := w.Close(); err != nil {
			return err
		}
		sum := md5.Sum(data)
		f := payloadFile{path: name, compressed: c.Bytes(), sum: []byte(hex.EncodeToString(sum[:]))}
		replaced := false
		for i := range p.files {
			if normalPayloadPath(p.files[i].path) == normalPayloadPath(name) {
				f.path = p.files[i].path // the packer's own spelling of the path
				p.files[i], replaced = f, true
			}
		}
		if !replaced {
			if len(p.files) == maxPayloadFiles {
				return problem("The setup file's payload has more than %d files.", maxPayloadFiles)
			}
			p.files = append([]payloadFile{f}, p.files...)
		}
		res.Sealed = append(res.Sealed, strings.TrimPrefix(strings.ReplaceAll(f.path, `\`, "/"), "./"))
	}
	return nil
}

// PayloadFile returns the content of one file of src's appended payload (path as the payload names it, compared
// without case and the leading "./"), for tests and diagnostics. Returns ErrNoPayload when there is no payload, and
// os.ErrNotExist when the payload has no such file.
func PayloadFile(src, path string) ([]byte, error) {
	file, err := os.ReadFile(src)
	if err != nil {
		return nil, err
	}
	_, body, err := splitPayload(file)
	if err != nil {
		return nil, err
	}
	p, err := parsePayload(body)
	if err != nil {
		return nil, err
	}
	for _, f := range p.files {
		if normalPayloadPath(f.path) == normalPayloadPath(path) {
			var budget unpackBudget
			return budget.decompress(f.compressed)
		}
	}
	return nil, os.ErrNotExist
}

// PayloadPrograms lists the programs in src's appended payload and whether each carries a signature, for
// tests and diagnostics. Returns ErrNoPayload when there is none.
func PayloadPrograms(src string) (map[string]*Info, error) {
	file, err := os.ReadFile(src)
	if err != nil {
		return nil, err
	}
	_, body, err := splitPayload(file)
	if err != nil {
		return nil, err
	}
	p, err := parsePayload(body)
	if err != nil {
		return nil, err
	}
	out := map[string]*Info{}
	var budget unpackBudget
	for _, f := range p.files {
		data, err := budget.decompress(f.compressed)
		if err != nil {
			return nil, err
		}
		sum := md5.Sum(data)
		if hex.EncodeToString(sum[:]) != string(f.sum) {
			return nil, problem("The checksum of %s in the payload does not match its content.", f.path)
		}
		info, err := Inspect(bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		if info.PE {
			out[strings.TrimPrefix(strings.ReplaceAll(f.path, `\`, "/"), "./")] = info
		}
	}
	return out, nil
}
