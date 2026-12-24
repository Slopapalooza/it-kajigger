//go:build integration

package rmm

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/db"
)

// TestPolicyTemplates drives policy templates end to end: importing, replacing, searching, and removing them, who may,
// and a configuration whose Group Policy settings outlive their template.
func TestPolicyTemplates(t *testing.T) {
	requireTestDB(t)
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	var userID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	clean := func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from configurations where name = 'Policy template test'`)
		_, _ = a.DB.Exec(ctx, `delete from policy_templates where namespace like 'Example.Policies.%'`)
		policyCatalogNow.Store(nil)
	}
	clean()
	t.Cleanup(clean)

	admin := &auth.User{ID: userID, Name: "Template test", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	viewer := &auth.User{ID: userID, Name: "Viewer", Perms: map[string]bool{"devices.view": true}, AllClients: true}
	who := admin
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			next.ServeHTTP(w, req.WithContext(auth.WithUser(req.Context(), who)))
		})
	})
	r.With(m.withPolicyCatalog).Route("/configurations", m.mountConfigurations)
	r.Route("/policy-templates", m.mountPolicyTemplates)
	send := func(req *http.Request, status int) map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != status {
			t.Fatalf("%s %s: %d %s; want %d", req.Method, req.URL, rec.Code, rec.Body, status)
		}
		var res map[string]any
		mustDo(t, json.Unmarshal(rec.Body.Bytes(), &res))
		return res
	}
	call := func(method, path string, body any, status int) map[string]any {
		t.Helper()
		var rd io.Reader
		if body != nil {
			rd = strings.NewReader(toJSON(body))
		}
		return send(httptest.NewRequest(method, path, rd), status)
	}
	upload := func(status int, files map[string][]byte) map[string]any {
		t.Helper()
		var buf bytes.Buffer
		w := multipart.NewWriter(&buf)
		for name, data := range files {
			p, err := w.CreateFormFile("file", name)
			mustDo(t, err)
			_, err = p.Write(data)
			mustDo(t, err)
		}
		mustDo(t, w.Close())
		req := httptest.NewRequest("POST", "/policy-templates", &buf)
		req.Header.Set("Content-Type", w.FormDataContentType())
		return send(req, status)
	}
	setting := func(name string) string {
		return "/policy-templates/setting?policy=" + url.QueryEscape("Example.Policies.Tools::"+name)
	}
	tools, words := policyFixture(t, "tools.admx"), policyFixture(t, "tools.adml")

	who = viewer
	upload(http.StatusForbidden, map[string][]byte{"tools.admx": tools, "tools.adml": words})
	who = admin
	if res := upload(http.StatusBadRequest, map[string][]byte{"tools.admx": tools}); !strings.Contains(toJSON(res), "tools.adml is missing") {
		t.Errorf("without a language file: %v", res)
	}
	call("GET", setting("Simple"), nil, http.StatusNotFound)

	res := upload(http.StatusCreated, map[string][]byte{"templates.zip": zipOf(t, map[string][]byte{"PolicyDefinitions/tools.admx": tools,
		"PolicyDefinitions/en-US/tools.adml": words, "PolicyDefinitions/broken.admx": []byte("<x/>"), "PolicyDefinitions/en-US/broken.adml": words})})
	if got := toJSON(res); res["settings"] != 6.0 || !strings.Contains(got, `"file_name":"broken.admx"`) || !strings.Contains(got, `"policy":"Broken"`) || !strings.Contains(got, `"replaced":false`) {
		t.Errorf("import: %s", got)
	}
	// The category path is whole as soon as the file with the shared names is there too.
	if s := call("GET", setting("Everything"), nil, http.StatusOK); s["category"] != "Editor" {
		t.Errorf("category %v", s["category"])
	}
	upload(http.StatusCreated, map[string][]byte{"base.admx": policyFixture(t, "base.admx"), "base.adml": policyFixture(t, "base.adml")})
	who = viewer
	s := call("GET", setting("Everything"), nil, http.StatusOK)
	if s["category"] != "Example Software > Tools > Editor" || len(s["options"].([]any)) != 14 || toJSON(s["refused"]) != "{}" {
		t.Errorf("setting: %s", toJSON(s))
	}
	if res = call("GET", "/policy-templates/settings?class=machine&limit=2&q=editor&category="+url.QueryEscape("Example Software"), nil, http.StatusOK); res["total"] != 3.0 || len(res["items"].([]any)) != 2 {
		t.Errorf("search: %s", toJSON(res))
	}
	call("GET", "/policy-templates/settings?class=both", nil, http.StatusBadRequest)

	// A configuration takes the title, the category, and the values from the template.
	who = admin
	cfg := call("POST", "/configurations", map[string]any{"name": "Policy template test", "all_clients": true, "parts": []any{map[string]any{"type": "group_policy",
		"settings": map[string]any{"hive": "machine", "policies": []any{map[string]any{"policy": "Example.Policies.Tools::Simple", "state": "enabled"}}}}}}, http.StatusCreated)
	part := cfg["parts"].([]any)[0].(map[string]any)
	stored := toJSON(part["settings"])
	if !strings.Contains(stored, "Start the tools with Windows") || !strings.Contains(stored, `"name":"Simple"`) {
		t.Fatalf("stored settings: %s", stored)
	}
	list := call("GET", "/policy-templates?q=tools", nil, http.StatusOK)
	item := list["items"].([]any)[0].(map[string]any)
	if list["total"] != 1.0 || item["used_by_count"] != 1.0 || item["language"] != "en-US" || item["admx"] != nil || len(item["problems"].([]any)) != 2 {
		t.Errorf("list: %s", toJSON(list))
	}

	// A newer version replaces the file, by its name or by its namespace; new words alone update the texts.
	newer := bytes.ReplaceAll(tools, []byte(`valueName="Simple"`), []byte(`valueName="Simple2"`))
	if res = upload(http.StatusCreated, map[string][]byte{"tools-v2.admx": newer, "tools-v2.adml": words}); !strings.Contains(toJSON(res), `"replaced":true`) {
		t.Errorf("replace: %s", toJSON(res))
	}
	upload(http.StatusCreated, map[string][]byte{"tools-v2.adml": bytes.ReplaceAll(words, []byte("Start the tools with Windows"), []byte("Launch the tools"))})
	if s = call("GET", setting("Simple"), nil, http.StatusOK); s["value_name"] != "Simple2" || s["title"] != "Launch the tools" {
		t.Errorf("newer: %s", toJSON(s))
	}
	if list = call("GET", "/policy-templates", nil, http.StatusOK); !strings.Contains(toJSON(list), "tools-v2.admx") || strings.Contains(toJSON(list), `"tools.admx"`) {
		t.Errorf("list after replacing: %s", toJSON(list))
	}

	// Without the template, the configuration keeps its values and can still be saved.
	var id int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from policy_templates where file_name = 'tools-v2.admx'`).Scan(&id))
	who = viewer
	call("DELETE", "/policy-templates/"+strconv.FormatInt(id, 10), nil, http.StatusForbidden)
	who = admin
	call("DELETE", "/policy-templates/"+strconv.FormatInt(id, 10), nil, http.StatusOK)
	call("DELETE", "/policy-templates/"+strconv.FormatInt(id, 10), nil, http.StatusNotFound)
	call("GET", setting("Simple"), nil, http.StatusNotFound)
	cid := strconv.FormatInt(int64(cfg["id"].(float64)), 10)
	call("PATCH", "/configurations/"+cid, map[string]any{"parts": []any{map[string]any{"id": part["id"], "settings": part["settings"]}}}, http.StatusOK)
	after := call("GET", "/configurations/"+cid, nil, http.StatusOK)
	if got := toJSON(after["parts"].([]any)[0].(map[string]any)["settings"]); got != stored {
		t.Errorf("kept settings: %s, before %s", got, stored)
	}
	var audits int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from audit_log where entity_type = 'policy_template' and user_name = 'Template test'`).Scan(&audits))
	if audits != 5 {
		t.Errorf("%d audit entries, want 5", audits)
	}
	_, _ = a.DB.Exec(ctx, `delete from audit_log where user_name = 'Template test'`)
}
