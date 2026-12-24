package rmm

// Reading an upload of policy templates: loose .admx and .adml files, and .zip files of a PolicyDefinitions folder with
// its language subfolders. Everything stays in memory, nothing but .admx and .adml entries is read, and of a template's
// languages only the one that is kept.

import (
	"archive/zip"
	"bytes"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"

	"kajigger/internal/httpx"
)

type policyRefusedFile struct {
	FileName string `json:"file_name"`
	Reason   string `json:"reason"`
}

// policyEntry is a file of the upload that has not been read yet, or (loose files) already has.
type policyEntry struct {
	dir  string // lowercase, with /; "" for loose files and the root of a .zip
	name string // as it is in the upload
	data []byte
	zip  *zip.File
}

type policyUpload struct {
	admx, adml []policyEntry
	refused    []policyRefusedFile
	total      int64 // uncompressed bytes read
	entries    int
}

// policyTemplate is a template to import. admx is nil when only its language file was uploaded.
type policyTemplate struct {
	name       string // of the .admx file
	language   string
	admx, adml []byte
}

func (u *policyUpload) refuse(name, format string, args ...any) {
	u.refused = append(u.refused, policyRefusedFile{cutRunes(name, 200), fmt.Sprintf(format, args...)})
}

// add takes one uploaded file. An error ends the upload; a file that is no use is only listed as refused.
func (u *policyUpload) add(name string, r io.Reader) error {
	name = path.Base(strings.ReplaceAll(name, `\`, "/"))
	ext := strings.ToLower(path.Ext(name))
	switch ext {
	case ".admx", ".adml":
		if u.entries++; u.entries > 2*policyFilesMax {
			return httpx.BadRequest(fmt.Sprintf("at most %d files in one upload; use a .zip for more", 2*policyFilesMax))
		}
		data, err := u.read(name, r)
		if err != nil || data == nil {
			return err
		}
		e := policyEntry{name: name, data: data}
		if ext == ".admx" {
			u.admx = append(u.admx, e)
		} else {
			u.adml = append(u.adml, e)
		}
	case ".zip":
		// The request's own limit bounds this.
		data, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			u.refuse(name, "not a readable .zip file")
			return nil
		}
		if len(z.File) > policyEntriesMax {
			return httpx.BadRequest(fmt.Sprintf("%s has more than %d entries", name, policyEntriesMax))
		}
		for _, f := range z.File {
			if f.FileInfo().IsDir() {
				continue
			}
			full := strings.ReplaceAll(f.Name, `\`, "/")
			e := policyEntry{dir: strings.ToLower(strings.Trim(path.Dir(full), "/.")), name: path.Base(full), zip: f}
			switch strings.ToLower(path.Ext(full)) {
			case ".admx":
				u.admx = append(u.admx, e)
			case ".adml":
				u.adml = append(u.adml, e)
			}
		}
	default:
		u.refuse(name, "not an .admx, .adml, or .zip file")
	}
	return nil
}

// read reads one file within the limits; nil data without an error means it is listed as refused.
func (u *policyUpload) read(name string, r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, policyFileMax+1))
	if err != nil {
		return nil, err
	}
	if len(data) > policyFileMax {
		u.refuse(name, "over the limit of %d MB for one file", policyFileMax>>20)
		return nil, nil
	}
	if u.total += int64(len(data)); u.total > policyTotalMax {
		return nil, httpx.BadRequest(fmt.Sprintf("the templates are over the limit of %d MB in all", policyTotalMax>>20))
	}
	if len(data) == 0 {
		u.refuse(name, "the file is empty")
		return nil, nil
	}
	return data, nil
}

func (u *policyUpload) load(e *policyEntry) ([]byte, error) {
	if e.zip == nil {
		return e.data, nil
	}
	// The size a .zip claims is not trusted, only used to refuse early.
	if e.zip.UncompressedSize64 > policyFileMax {
		u.refuse(e.name, "over the limit of %d MB for one file", policyFileMax>>20)
		return nil, nil
	}
	r, err := e.zip.Open()
	if err != nil {
		u.refuse(e.name, "cannot be read from the .zip file")
		return nil, nil
	}
	defer r.Close()
	data, err := u.read(e.name, r)
	if err != nil {
		if _, ok := err.(*httpx.Error); ok {
			return nil, err
		}
		u.refuse(e.name, "cannot be read from the .zip file")
		return nil, nil
	}
	return data, nil
}

func policyBase(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, path.Ext(name)))
}

// language is the name of the folder an entry is in ("en-US"), as it was written; "" outside a language folder.
func (e *policyEntry) language() string {
	if e.zip == nil || e.dir == "" {
		return ""
	}
	dir := path.Base(path.Dir(strings.ReplaceAll(e.zip.Name, `\`, "/")))
	lang, region, _ := strings.Cut(dir, "-")
	if len(lang) < 2 || len(lang) > 3 || len(region) > 10 {
		return ""
	}
	return dir
}

// rank orders the language files of one template: US English, other English, then the others by name.
func (e *policyEntry) rank() string {
	switch l := strings.ToLower(e.language()); {
	case l == "en-us":
		return "0"
	case l == "en" || strings.HasPrefix(l, "en-"):
		return "1" + l
	case l == "":
		return "2"
	default:
		return "3" + l
	}
}

// templates pairs every .admx file with its language file and reads both.
func (u *policyUpload) templates() ([]policyTemplate, error) {
	if len(u.admx) > policyFilesMax {
		return nil, httpx.BadRequest(fmt.Sprintf("at most %d .admx files in one upload", policyFilesMax))
	}
	languages := map[string][]*policyEntry{}
	for i := range u.adml {
		base := policyBase(u.adml[i].name)
		languages[base] = append(languages[base], &u.adml[i])
	}
	// pick finds the language file for a template in dir: from its own language folders, then its own folder, then any.
	pick := func(base, dir string) *policyEntry {
		near := func(e *policyEntry) string {
			switch {
			case strings.Trim(path.Dir(e.dir), "/.") == dir && e.dir != "":
				return "0"
			case e.dir == dir:
				return "1"
			}
			return "2"
		}
		list := languages[base]
		if len(list) == 0 {
			return nil
		}
		best := list[0]
		for _, e := range list[1:] {
			if near(e)+e.rank() < near(best)+best.rank() {
				best = e
			}
		}
		return best
	}
	var out []policyTemplate
	taken := map[string]bool{}
	for i := range u.admx {
		e := &u.admx[i]
		base := policyBase(e.name)
		if taken[base] {
			u.refuse(e.name, "the upload has two files of this name; the first one was used")
			continue
		}
		taken[base] = true
		if runeLen(e.name) > 200 || hasControl(e.name) {
			u.refuse(e.name, "its name is not usable")
			continue
		}
		l := pick(base, e.dir)
		if l == nil {
			u.refuse(e.name, "its language file %s is missing; choose both files, or a .zip with the language folder", strings.TrimSuffix(e.name, path.Ext(e.name))+".adml")
			continue
		}
		x, err := u.load(e)
		if err != nil {
			return nil, err
		}
		if x == nil {
			continue
		}
		words, err := u.load(l)
		if err != nil {
			return nil, err
		}
		if words == nil {
			continue
		}
		out = append(out, policyTemplate{name: strings.TrimSuffix(e.name, path.Ext(e.name)) + ".admx", language: l.language(), admx: x, adml: words})
	}
	// Language files without a template in the upload update the one imported before.
	var alone []string
	for base := range languages {
		if !taken[base] {
			alone = append(alone, base)
		}
	}
	sort.Strings(alone)
	if len(alone) > policyFilesMax {
		return nil, httpx.BadRequest(fmt.Sprintf("the upload has language files for more than %d templates but not the templates", policyFilesMax))
	}
	for _, base := range alone {
		l := pick(base, "")
		words, err := u.load(l)
		if err != nil {
			return nil, err
		}
		if words != nil {
			out = append(out, policyTemplate{name: strings.TrimSuffix(l.name, path.Ext(l.name)) + ".admx", language: l.language(), adml: words})
		}
	}
	return out, nil
}
