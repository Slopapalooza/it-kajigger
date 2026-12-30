package clientexport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"kajigger/internal/aeszip"
	"kajigger/internal/app"
	"kajigger/internal/db"
	"kajigger/internal/kdbx"
	"kajigger/internal/psa"
)

const vaultName = "Passwords.kdbx"

// packer writes a source into an encrypted ZIP file.
type packer struct {
	ctx   context.Context
	zip   *aeszip.Writer
	src   *source
	root  string
	now   time.Time
	names nameSet
	paths map[int64]string // the place of each stored file, by its id
	hosts []string         // the names this server has or had, for links to its files
	// openFile opens a stored file by its SHA-256.
	openFile func(sha string) (io.ReadCloser, int64, error)
}

// pack writes the export of src to w: the ZIP under zipKey, the password vault in it under vaultKey.
func pack(ctx context.Context, a *app.App, src *source, w io.Writer, zipKey, vaultKey string, now time.Time) error {
	now = now.In(db.Location())
	p := &packer{ctx: ctx, zip: aeszip.NewWriter(w, zipKey), src: src, now: now, paths: map[int64]string{},
		hosts: hostNames(a.PublicURL(), a.Cfg.PublicURL),
		root:  shortName(src.client, "Client", 40) + " export " + now.Format("2006-01-02"),
		openFile: func(sha string) (io.ReadCloser, int64, error) {
			f, err := psa.OpenBlob(a, sha)
			if err != nil {
				return nil, 0, err
			}
			info, err := f.Stat()
			if err != nil {
				f.Close()
				return nil, 0, err
			}
			return f, info.Size(), nil
		}}
	return p.write(vaultKey)
}

func (p *packer) write(vaultKey string) error {
	for _, step := range []func() error{
		func() error { return p.vault(vaultKey) },
		p.storedFiles, // before the articles, which link to them
		p.documentation,
		p.articles,
		p.readme, // last: it lists what is there
	} {
		if err := step(); err != nil {
			return err
		}
	}
	return p.zip.Close()
}

// add writes a file held in memory. dir holds our own folder names or a record's, from outside in.
func (p *packer) add(dir []string, name string, modified time.Time, data []byte) error {
	if err := p.ctx.Err(); err != nil {
		return err
	}
	return p.zip.Add(p.root+"/"+p.names.file(dir, name, "Unnamed"), modified.In(db.Location()), data)
}

func (p *packer) vault(key string) error {
	var buf bytes.Buffer
	err := kdbx.Write(&buf, kdbx.Database{Name: p.src.client, Description: "Exported " + p.now.Format("2006-01-02"), Groups: p.src.groups}, key)
	if err != nil {
		return err
	}
	return p.add(nil, vaultName, p.now, buf.Bytes())
}

func hostNames(addresses ...string) []string {
	var out []string
	for _, a := range addresses {
		if u, err := url.Parse(a); err == nil && u.Hostname() != "" {
			out = append(out, strings.ToLower(u.Hostname()))
		}
	}
	return out
}

// ---------------------------------------------------------------- files

func (p *packer) storedFiles() error {
	index := &sheet{heads: []string{"File", "Belongs to", "Description", "Added"}}
	for _, f := range p.src.files {
		rel, err := p.storedFile(f)
		if err != nil {
			return err
		}
		if rel != "" {
			index.rows = append(index.rows, row{f.id, []string{rel, f.of, f.description, f.created.In(db.Location()).Format("2006-01-02")}})
			p.paths[f.id] = rel
		}
	}
	p.src.counts["files"] = len(index.rows)
	return p.document("Files", index.table(), len(index.rows))
}

// storedFile copies one file into the ZIP and returns its path there. One that cannot be read is named in the warnings.
func (p *packer) storedFile(f file) (string, error) {
	dir := f.dir
	where := strings.Join(append(append([]string{}, dir...), f.name), " / ")
	if f.of != "" {
		where = f.of + " / " + f.name
		dir = append([]string{own + dir[0]}, dir[1:]...)
	}
	missing := func(why string) (string, error) {
		p.src.warnings = append(p.src.warnings, fmt.Sprintf("The file %s is missing: %s.", where, why))
		return "", nil
	}
	r, size, err := p.openFile(f.sha)
	if errors.Is(err, os.ErrNotExist) {
		return missing("its content is no longer on the server")
	}
	if err != nil {
		return "", err
	}
	defer r.Close()
	if size != f.size {
		return missing("its content on the server is damaged")
	}
	rel := p.names.file(append([]string{"Files"}, dir...), f.name, "File")
	sum := sha256.New()
	if err := p.zip.AddFrom(p.root+"/"+rel, f.created.In(db.Location()), size, &reader{p.ctx, io.TeeReader(r, sum)}); err != nil {
		return "", err
	}
	if hex.EncodeToString(sum.Sum(nil)) != f.sha {
		p.src.warnings = append(p.src.warnings, fmt.Sprintf("The file %s is included, but its content on the server is damaged.", where))
	}
	return rel, nil
}

// reader stops a long copy when its context ends.
type reader struct {
	ctx context.Context
	r   io.Reader
}

func (r *reader) Read(b []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(b)
}

// ---------------------------------------------------------------- documentation

// document writes one Markdown file of Documentation, unless it would be empty.
func (p *packer) document(title, body string, records int) error {
	if records == 0 {
		return nil
	}
	return p.add([]string{"Documentation"}, title+".md", p.now, []byte("# "+title+"\n\n"+strings.TrimRight(body, "\n")+"\n"))
}

func (p *packer) documentation() error {
	s := p.src
	overview := "# " + mdText(s.client) + "\n\n" + s.overview.facts(s.overview.rows[0], 1)
	if err := p.add([]string{"Documentation"}, "Overview.md", p.now, []byte(overview)); err != nil {
		return err
	}
	for _, d := range []struct {
		title string
		sheet *sheet
		write func(*sheet) string
	}{
		{"Contacts", s.contacts, (*sheet).table},
		{"Vendors", s.vendors, (*sheet).sections},
		{"Domains", s.domains, (*sheet).sections},
		{"Certificates", s.certificates, (*sheet).sections},
		{"Licenses", s.licenses, (*sheet).sections},
		{"Devices", s.devices, (*sheet).table},
	} {
		if len(d.sheet.rows) == 0 {
			continue
		}
		if err := p.document(d.title, d.write(d.sheet), len(d.sheet.rows)); err != nil {
			return err
		}
	}
	for _, t := range s.infrastructure {
		sh := &sheet{heads: t.Headings}
		for _, cells := range t.Rows {
			sh.rows = append(sh.rows, row{cells: cells})
		}
		body := "# " + t.Label + "\n\n" + sh.table()
		if err := p.add([]string{"Documentation", "Infrastructure"}, t.Label+".md", p.now, []byte(body)); err != nil {
			return err
		}
	}
	return nil
}

// fileLink is a link to a stored file as the app writes it, with or without a server's address.
var fileLink = regexp.MustCompile(`((?:https?:)?//[^\s()<>"'\[\]|]+?)?/api/v1/files/([0-9]+)/download(?:\?download=1)?`)

// localLinks makes links to files that are in the export lead to them, from a document that is up folders deep. Links
// to other files, and to files on another server, stay as they are.
func (p *packer) localLinks(content string, up int) string {
	var b strings.Builder
	done := 0
	for _, m := range fileLink.FindAllStringSubmatchIndex(content, -1) {
		if m[2] >= 0 {
			u, err := url.Parse(content[m[2]:m[3]])
			if err != nil || u.Path != "" || !slices.Contains(p.hosts, strings.ToLower(u.Hostname())) {
				continue
			}
		} else if m[0] > 0 && (wordByte(content, m[0]-1) || strings.IndexByte("/.-_~%", content[m[0]-1]) >= 0) {
			continue // the end of a longer path
		}
		id, _ := strconv.ParseInt(content[m[4]:m[5]], 10, 64)
		if to := p.paths[id]; to != "" {
			b.WriteString(content[done:m[0]] + strings.Repeat("../", up) + linkPath(to))
			done = m[1]
		}
	}
	return b.String() + content[done:]
}

func (p *packer) articles() error {
	for _, d := range p.src.articles {
		if err := p.ctx.Err(); err != nil {
			return err
		}
		title := strings.Join(strings.Fields(d.title), " ")
		rel := p.names.file(append([]string{"Documentation", "Knowledge base"}, d.folder...), title+".md", "Unnamed")
		text := "# " + mdText(title) + "\n\n" + strings.TrimRight(p.localLinks(d.content, strings.Count(rel, "/")), "\n") + "\n"
		if err := p.zip.Add(p.root+"/"+rel, d.modified.In(db.Location()), []byte(text)); err != nil {
			return err
		}
	}
	return nil
}

var linkEscapes = strings.NewReplacer("%", "%25", " ", "%20", "(", "%28", ")", "%29", "#", "%23", "?", "%3F")

// linkPath writes a path for a Markdown link, where spaces and parentheses would end it.
func linkPath(p string) string { return linkEscapes.Replace(p) }

// ---------------------------------------------------------------- read me

// passwordKinds are the kinds of secret in the order the read-me lists them.
var passwordKinds = []struct{ key, one, many string }{
	{"credentials", "sign-in", "sign-ins, with one-time code seeds where there are any"},
	{"recovery_keys", "BitLocker recovery key", "BitLocker recovery keys"},
	{"admin_passwords", "local administrator password", "local administrator passwords"},
	{"license_keys", "license key", "license keys"},
	{"wifi_keys", "Wi-Fi key", "Wi-Fi keys"},
	{"secret_fields", "other secret", "other secrets"},
}

// readme is for whoever gets the export: the client or its next provider. What the export leaves out is on the page
// where it was made, not here.
func (p *packer) readme() error {
	var b strings.Builder
	line := func(format string, args ...any) { fmt.Fprintf(&b, format+"\r\n", args...) }
	line("%s", p.src.client)
	by := ""
	if p.src.provider != "" {
		by = " by " + p.src.provider
	}
	line("Exported on %s%s.", p.now.Format("2006-01-02"), by)
	line("")
	line("PASSWORDS")
	line("")
	line("%s opens with KeePass, KeePassXC, or a KeePass app on a phone. It has a key of its own, different", vaultName)
	line("from the key of the ZIP file. Set your own password for it once it is open, then keep the file in a safe place.")
	line("")
	any := false
	for _, k := range passwordKinds {
		if n := p.src.counts[k.key]; n > 0 {
			any = true
			label := k.many
			if n == 1 {
				label = k.one
			}
			line("  %d %s", n, label)
		}
	}
	if !any {
		line("  It is empty: no passwords were stored.")
	}
	line("")
	line("The provider that made this export knew these passwords. Change them once the move is done.")
	line("")
	line("DOCUMENTATION")
	line("")
	line("The Documentation folder holds Markdown files (.md). They are plain text: any text editor opens them.")
	line("")
	if n := p.src.counts["files"]; n > 0 {
		line("FILES")
		line("")
		line("The Files folder holds the stored files (%d). Documentation/Files.md lists them.", n)
		line("")
	}
	return p.add(nil, "Read me first.txt", p.now, []byte(b.String()))
}
