package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const (
	digestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func testManifest(t *testing.T, edit func(m map[string]any)) []byte {
	t.Helper()
	m := map[string]any{
		"version": "1.4.0", "released_at": "2027-01-10T15:00:00Z",
		"image": "ghcr.io/owner/it-kajigger", "digest": digestA,
		"updater_image": "ghcr.io/owner/it-kajigger-updater", "updater_digest": digestB,
	}
	if edit != nil {
		edit(m)
	}
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func fakeRegistry(image, tag string) (string, error) {
	if tag != "1.4.0" {
		return "", nil
	}
	if strings.HasSuffix(image, "-updater") {
		return digestB, nil
	}
	return digestA, nil
}

func TestCheckManifest(t *testing.T) {
	if _, err := checkManifest(testManifest(t, nil), "1.4.0", "ghcr.io/owner/it-kajigger", fakeRegistry); err != nil {
		t.Fatalf("a matching manifest was refused: %v", err)
	}
	cases := map[string]struct {
		edit    func(m map[string]any)
		version string
		want    string
	}{
		"another version":       {nil, "1.4.1", "names version 1.4.0, not 1.4.1"},
		"another image":         {func(m map[string]any) { m["image"] = "ghcr.io/evil/it-kajigger" }, "1.4.0", "names image"},
		"another updater image": {func(m map[string]any) { m["updater_image"] = "ghcr.io/owner/other" }, "1.4.0", "names updater image"},
		"a digest the registry does not serve": {
			func(m map[string]any) { m["digest"] = digestB }, "1.4.0", "the registry serves " + digestA},
		"agent builds": {func(m map[string]any) {
			m["agent_builds"] = []map[string]any{{"component": "agent", "version": "0.1.0", "os": "windows",
				"arch": "x86_64", "asset": "itkj-agent.exe", "sha256": strings.Repeat("a", 64), "size": 10}}
		}, "1.4.0", "lists agent builds"},
		"a malformed digest": {func(m map[string]any) { m["digest"] = "sha256:short" }, "1.4.0", "malformed"},
	}
	for name, c := range cases {
		_, err := checkManifest(testManifest(t, c.edit), c.version, "ghcr.io/owner/it-kajigger", fakeRegistry)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, c.want)
		}
	}
	if _, err := checkManifest(testManifest(t, nil), "", "", fakeRegistry); err == nil {
		t.Error("a check without -version and -image passed")
	}
}

func TestRegistryDigestAt(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/token":
			if r.URL.Query().Get("scope") != "repository:owner/it-kajigger:pull" {
				http.Error(w, "bad scope", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"token":"t0k"}`))
		case r.Method == http.MethodHead && r.URL.Path == "/v2/owner/it-kajigger/manifests/1.4.0":
			if r.Header.Get("Authorization") != "Bearer t0k" || !strings.Contains(r.Header.Get("Accept"), "oci.image.index") {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Docker-Content-Digest", digestA)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	got, err := registryDigestAt(srv.URL, "test", "owner/it-kajigger", "1.4.0")
	if err != nil || got != digestA {
		t.Fatalf("got %q, %v; want %s", got, err, digestA)
	}
	if _, err := registryDigestAt(srv.URL, "test", "owner/it-kajigger", "9.9.9"); err == nil {
		t.Error("a missing tag gave no error")
	}
	if _, err := registryDigest("docker.io/owner/it-kajigger", "1.4.0"); err == nil {
		t.Error("a registry other than ghcr.io was accepted")
	}
}
