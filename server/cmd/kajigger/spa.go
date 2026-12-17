package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
	"os"
	"path"
	"strings"
	"sync"

	"kajigger/internal/config"
	"kajigger/internal/rmm"
	"kajigger/web"
)

// buildHeader names the UI build on every API response. The page carries the same value in a meta tag, so a tab
// still running an older build (signing in and moving between pages never reload the page) can tell that the
// server was upgraded and load the new UI on its next page change.
const buildHeader = "X-Kajigger-Build"

// webUI serves the built web UI and falls back to index.html for client-side routes.
type webUI struct {
	root  fs.FS
	files http.Handler
	live  bool // served from KAJIGGER_WEB_DIR: re-read index.html on each request (it changes on rebuilds)

	once  sync.Once
	page  []byte
	build string
}

func newWebUI(cfg *config.Config) *webUI {
	u := &webUI{}
	if cfg.WebDir != "" {
		u.root, u.live = os.DirFS(cfg.WebDir), true
	} else {
		u.root, _ = fs.Sub(web.Dist, "dist")
	}
	u.files = http.FileServerFS(u.root)
	return u
}

// index returns index.html stamped with its build, or nil when the UI has not been built.
func (u *webUI) index() ([]byte, string) {
	if u.live {
		return stampIndex(u.root)
	}
	u.once.Do(func() { u.page, u.build = stampIndex(u.root) })
	return u.page, u.build
}

// stampIndex names the build after index.html itself: it references the hashed bundles, so it changes whenever
// the UI does.
func stampIndex(root fs.FS) ([]byte, string) {
	raw, err := fs.ReadFile(root, "index.html")
	if err != nil {
		return nil, ""
	}
	sum := sha256.Sum256(raw)
	build := hex.EncodeToString(sum[:8])
	meta := []byte(`<head><meta name="kajigger-build" content="` + build + `" />`)
	if !bytes.Contains(raw, []byte("<head>")) {
		return raw, "" // no place for the tag; the UI then skips the check
	}
	return bytes.Replace(raw, []byte("<head>"), meta, 1), build
}

// stampBuild adds the build header to API responses.
func (u *webUI) stampBuild(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if _, build := u.index(); build != "" {
				w.Header().Set(buildHeader, build)
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (u *webUI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.NotFound(w, r)
		return
	}
	p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if p != "" && p != "index.html" {
		if f, err := u.root.Open(p); err == nil {
			st, _ := f.Stat()
			f.Close()
			if st != nil && !st.IsDir() {
				if strings.HasPrefix(p, "assets/") {
					// Bundle names carry a content hash, so a file never changes under its name.
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				} else {
					w.Header().Set("Cache-Control", "no-cache")
				}
				u.files.ServeHTTP(w, r)
				return
			}
		}
		// A bundle an older page asks for after an upgrade is gone. Answering with the page would hand the browser
		// HTML where it expects a script.
		if strings.HasPrefix(p, "assets/") {
			http.NotFound(w, r)
			return
		}
	}
	page, _ := u.index()
	if page == nil {
		http.Error(w, "The web UI has not been built. Run `npm run build` in web/ (see README).", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Check with the server every time, so an upgrade shows on the next load instead of after a hard refresh.
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(page)
}

// serveGuest serves the guest page (web/src/guest, built into dist/guest): its page for /guest/ and its own files under
// /guest/assets/. Nothing of the technician app is served under /guest/, and nothing else falls back to the page.
func (u *webUI) serveGuest(w http.ResponseWriter, r *http.Request) {
	u.servePublicPage(w, r, "guest", "The guest page", rmm.GuestHeaders)
}

// serveSupport serves the support page of remote support with a code (web/src/support, built into dist/support) the
// same way under /support/.
func (u *webUI) serveSupport(w http.ResponseWriter, r *http.Request) {
	u.servePublicPage(w, r, "support", "The support page", rmm.SupportHeaders)
}

// servePublicPage serves a public page built into dist/<dir>: its page for /<dir>/ and its own files under
// /<dir>/assets/, with the page's own headers.
func (u *webUI) servePublicPage(w http.ResponseWriter, r *http.Request, dir, label string, headers func(http.Header)) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.NotFound(w, r)
		return
	}
	headers(w.Header())
	p := strings.TrimPrefix(strings.TrimPrefix(path.Clean(r.URL.Path), "/"+dir), "/")
	switch {
	case p == "" || p == "index.html":
		page, err := fs.ReadFile(u.root, dir+"/index.html")
		if err != nil {
			http.Error(w, label+" has not been built. Run `npm run build` in web/ (see README).", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		_, _ = w.Write(page)
	case strings.HasPrefix(p, "assets/"):
		if st, err := fs.Stat(u.root, dir+"/"+p); err != nil || st.IsDir() {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		http.ServeFileFS(w, r, u.root, dir+"/"+p)
	default:
		http.NotFound(w, r)
	}
}
