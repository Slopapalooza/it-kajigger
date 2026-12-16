//go:build integration

// Enrolling with the deployment ID of a client or folder, and removed devices that must not come back on their own,
// against a real database (a throwaway copy; TestMain is in fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'DeployIDs' -v
package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/httpx"
)

// withID sets the {id} route parameter of a request.
func withID(r *http.Request, id string) *http.Request {
	rc := chi.NewRouteContext()
	rc.URLParams.Add("id", id)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rc))
}

func TestDeployIDs(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a
	var clientID, rootID, folderID int64
	var rootDeploy, folderDeploy, globalDeploy string
	mustDo(t, a.DB.QueryRow(ctx, `insert into clients(name) values('Deploy IDs '||$1) returning id`, stamp).Scan(&clientID))
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = a.DB.Exec(ctx, `delete from devices where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	mustDo(t, a.DB.QueryRow(ctx, `select id, deploy_id::text from device_folders where client_id = $1 and kind = 'client'`, clientID).Scan(&rootID, &rootDeploy))
	mustDo(t, a.DB.QueryRow(ctx, `insert into device_folders(client_id, parent_id, kind, name) values($1, $2, 'folder', 'Front desk '||$3)
		returning id, deploy_id::text`, clientID, rootID, stamp).Scan(&folderID, &folderDeploy))
	mustDo(t, a.DB.QueryRow(ctx, `select deploy_id::text from device_folders where kind = 'global'`).Scan(&globalDeploy))

	type answer struct {
		DeviceID int64  `json:"device_id"`
		Approval string `json:"approval"`
	}
	enroll := func(fields map[string]any) (answer, error) {
		t.Helper()
		body, _ := json.Marshal(fields)
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/agent/v1/enroll", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		var out answer
		if err := m.enroll(w, r); err != nil {
			return out, err
		}
		mustDo(t, json.Unmarshal(w.Body.Bytes(), &out))
		return out, nil
	}
	code := func(err error) string {
		var he *httpx.Error
		if errors.As(err, &he) {
			return he.Code
		}
		return ""
	}
	where := func(id int64) (client, folder int64) {
		t.Helper()
		mustDo(t, a.DB.QueryRow(ctx, `select client_id, coalesce(folder_id, 0) from devices where id = $1`, id).Scan(&client, &folder))
		return
	}

	// A folder's ID puts the device in that folder; the client root's ID in the client.
	inFolder, err := enroll(map[string]any{"deploy_id": strings.ToUpper(folderDeploy), "machine_id": "folder-" + stamp, "hostname": "FD-01"})
	mustDo(t, err)
	if c, f := where(inFolder.DeviceID); c != clientID || f != folderID {
		t.Errorf("enrolled with the folder's ID into client %d folder %d, want %d / %d", c, f, clientID, folderID)
	}
	inRoot, err := enroll(map[string]any{"deploy_id": rootDeploy, "machine_id": "root-" + stamp, "hostname": "WS-01"})
	mustDo(t, err)
	if c, _ := where(inRoot.DeviceID); c != clientID {
		t.Errorf("enrolled with the client's ID into client %d, want %d", c, clientID)
	}
	// An older agent sends the ID as its token.
	asToken, err := enroll(map[string]any{"token": " " + rootDeploy + " ", "machine_id": "token-" + stamp, "hostname": "WS-02"})
	mustDo(t, err)
	if c, _ := where(asToken.DeviceID); c != clientID {
		t.Errorf("enrolled with the ID in the token field into client %d, want %d", c, clientID)
	}

	// Not an ID, an unknown one, the global root's, and both kinds at once are all refused.
	for name, fields := range map[string]map[string]any{
		"not a GUID":  {"deploy_id": "kje_nope"},
		"unknown":     {"deploy_id": "0b6f2c1e-8d1a-4f43-9d0e-2a7c5b9e4f10"},
		"global root": {"deploy_id": globalDeploy},
	} {
		fields["machine_id"], fields["hostname"] = "bad-"+stamp, "BAD"
		if _, err := enroll(fields); code(err) != "invalid_deploy_id" {
			t.Errorf("%s: got %v, want invalid_deploy_id", name, err)
		}
	}
	if _, err := enroll(map[string]any{"deploy_id": rootDeploy, "token": "kje_x", "machine_id": "both-" + stamp, "hostname": "BOTH"}); statusOf(err) != 400 {
		t.Errorf("a token and a deployment ID together: got %v, want 400", err)
	}

	// A removed device's agent may not enroll itself again; an installation may, and clears the removal.
	remove := func(id int64) {
		t.Helper()
		r := adminRequest("DELETE", "/", "")
		r = withID(r, strconv.FormatInt(id, 10))
		mustDo(t, m.deleteDevice(httptest.NewRecorder(), r))
	}
	remove(inRoot.DeviceID)
	again := map[string]any{"deploy_id": rootDeploy, "machine_id": "root-" + stamp, "hostname": "WS-01", "reenroll": true}
	if _, err := enroll(again); code(err) != "device_removed" {
		t.Fatalf("a removed device enrolling itself again: got %v, want device_removed", err)
	}
	delete(again, "reenroll")
	back, err := enroll(again)
	mustDo(t, err)
	var removed bool
	mustDo(t, a.DB.QueryRow(ctx, `select exists(select 1 from removed_devices where client_id = $1 and machine_id = $2)`, clientID, "root-"+stamp).Scan(&removed))
	if removed {
		t.Error("an installation left the device marked as removed")
	}
	again["reenroll"] = true
	if again2, err := enroll(again); err != nil || again2.DeviceID != back.DeviceID {
		t.Errorf("after reinstalling, enrolling itself again got %+v, %v; want device %d", again2, err, back.DeviceID)
	}

	// The install commands of a folder carry its ID; the global root has none to offer.
	r := withID(adminRequest("GET", "/", ""), strconv.FormatInt(folderID, 10))
	w := httptest.NewRecorder()
	mustDo(t, m.folderInstall(w, r))
	var inst struct {
		DeployID         string `json:"deploy_id"`
		Kind             string `json:"kind"`
		InstallCommand   string `json:"install_command"`
		ReinstallCommand string `json:"reinstall_command"`
		ManualCommand    string `json:"manual_command"`
	}
	mustDo(t, json.Unmarshal(w.Body.Bytes(), &inst))
	if inst.DeployID != folderDeploy || inst.Kind != "folder" || !strings.Contains(inst.InstallCommand, "-Deploy '"+folderDeploy+"'") ||
		strings.Contains(inst.InstallCommand, "-Force") || inst.ReinstallCommand != inst.InstallCommand+" -Force" ||
		!strings.Contains(inst.ManualCommand, "--deploy "+folderDeploy) {
		t.Errorf("folder install commands: %+v", inst)
	}
	var globalID int64
	mustDo(t, a.DB.QueryRow(ctx, `select id from device_folders where kind = 'global'`).Scan(&globalID))
	if err := m.folderInstall(httptest.NewRecorder(), withID(adminRequest("GET", "/", ""), strconv.FormatInt(globalID, 10))); statusOf(err) != 404 {
		t.Errorf("install commands for the global root: got %v, want 404", err)
	}
}
