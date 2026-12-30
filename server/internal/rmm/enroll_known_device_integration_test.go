//go:build integration

// Enrollments for a device the server knows, over HTTP and the agent's WebSocket, against a real database (a throwaway
// copy; TestMain is in fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'EnrollKnown|EnrollClaim' -v
package rmm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/go-chi/chi/v5"

	"kajigger/internal/httpx"
)

// enrollFixture is a client with the agent API in front of it.
type enrollFixture struct {
	t        *testing.T
	ctx      context.Context
	m        *module
	srv      *httptest.Server
	stamp    string
	clientID int64
	userID   int64
	deploy   string
	from     string // the source address of enrollments, if not this computer's
	isolated bool   // the agents that connect say that they are in lockdown
}

func newEnrollFixture(t *testing.T) *enrollFixture {
	ctx, m, stamp := reviewDB(t)
	f := &enrollFixture{t: t, ctx: ctx, m: m, stamp: stamp}
	f.clientID, f.deploy = f.client("Known devices " + stamp)
	mustDo(t, m.a.DB.QueryRow(ctx, `insert into users(email, name, role_id) values('claims-'||$1||'@example.com', 'Claims Tech',
		(select id from roles where builtin = 'admin')) returning id`, stamp).Scan(&f.userID))
	r := chi.NewRouter()
	r.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if from := r.Header.Get("X-Test-Address"); from != "" {
				r.RemoteAddr = net.JoinHostPort(from, "50000")
			}
			next.ServeHTTP(w, r)
		})
	})
	r.Post("/enroll", httpx.H(m.enroll))
	r.Post("/uninstalled", httpx.H(m.agentUninstalled))
	r.Get("/ws", m.agentSocket)
	r.Get("/whoami", httpx.H(m.agentWhoami))
	r.Post("/tickets", httpx.H(m.agentTicket))
	r.Get("/library/{version}", httpx.H(m.agentLibraryDownload))
	f.srv = httptest.NewServer(httpx.GuardBodies(r)) // as the server does
	t.Cleanup(func() {
		f.srv.Close()
		_, _ = m.a.DB.Exec(context.Background(), `delete from users where id = $1`, f.userID)
	})
	return f
}

func (f *enrollFixture) client(name string) (id int64, deploy string) {
	f.t.Helper()
	mustDo(f.t, f.m.a.DB.QueryRow(f.ctx, `insert into clients(name) values($1) returning id`, name).Scan(&id))
	mustDo(f.t, f.m.a.DB.QueryRow(f.ctx, `select deploy_id::text from device_folders where client_id = $1 and kind = 'client'`, id).Scan(&deploy))
	f.t.Cleanup(func() {
		ctx := context.Background()
		for _, table := range []string{"remote_sessions", "ghost_workspaces", "alerts", "activities", "jobs"} {
			_, _ = f.m.a.DB.Exec(ctx, `delete from `+table+` where device_id in (select id from devices where client_id = $1)`, id)
		}
		_, _ = f.m.a.DB.Exec(ctx, `delete from activities where client_id = $1`, id)
		_, _ = f.m.a.DB.Exec(ctx, `delete from devices where client_id = $1`, id)
		_, _ = f.m.a.DB.Exec(ctx, `delete from clients where id = $1`, id)
	})
	return
}

type enrollAnswer struct {
	Status   int
	Code     string `json:"code"`
	DeviceID int64  `json:"device_id"`
	Key      string `json:"device_key"`
	Approval string `json:"approval"`
	Claim    bool   `json:"claim"`
}

// enroll sends an enrollment for a machine of this fixture; extra fields replace the usual ones.
func (f *enrollFixture) enroll(machine, host string, extra map[string]any) enrollAnswer {
	f.t.Helper()
	fields := map[string]any{"deploy_id": f.deploy, "machine_id": machine + "-" + f.stamp, "hostname": host, "os_family": "windows",
		"os_name": "Windows 11 Pro", "os_version": "25H2", "agent_version": "0.1.43", "manufacturer": "Contoso", "model": "Desk 1"}
	for k, v := range extra {
		fields[k] = v
	}
	body, _ := json.Marshal(fields)
	req, err := http.NewRequest("POST", f.srv.URL+"/enroll", bytes.NewReader(body))
	mustDo(f.t, err)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Test-Address", f.from)
	res, err := http.DefaultClient.Do(req)
	mustDo(f.t, err)
	defer res.Body.Close()
	var out enrollAnswer
	mustDo(f.t, json.NewDecoder(res.Body).Decode(&out))
	out.Status = res.StatusCode
	return out
}

// must is enroll for an enrollment that has to be answered.
func (f *enrollFixture) must(machine, host string, extra map[string]any) enrollAnswer {
	f.t.Helper()
	out := f.enroll(machine, host, extra)
	if out.Status != http.StatusOK || out.DeviceID == 0 || out.Key == "" {
		f.t.Fatalf("enrolling %s: %+v", host, out)
	}
	return out
}

// fakeAgent is an agent's connection. Its frames arrive on frames, which closes with the connection.
type fakeAgent struct {
	ws      *websocket.Conn
	welcome map[string]any
	frames  chan map[string]any
}

func (f *enrollFixture) dial(key string) (*websocket.Conn, int) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	ws, res, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(f.srv.URL, "http")+"/ws",
		&websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + key}}})
	if err != nil {
		if res == nil {
			f.t.Fatal(err)
		}
		return nil, res.StatusCode
	}
	ws.SetReadLimit(4 << 20)
	f.t.Cleanup(func() { _ = ws.CloseNow() })
	return ws, res.StatusCode
}

func (f *enrollFixture) hello(ws *websocket.Conn) *fakeAgent {
	f.t.Helper()
	mustDo(f.t, ws.Write(f.ctx, websocket.MessageText, []byte(fmt.Sprintf(`{"type":"hello","agent_version":"0.1.43","hostname":"X","policy_version":0,
		"isolation_actual":%t,"capabilities":["script","remote","ghost_shell"]}`, f.isolated))))
	a := &fakeAgent{ws: ws, frames: make(chan map[string]any, 256)}
	go func() {
		defer close(a.frames)
		for {
			_, raw, err := ws.Read(context.Background())
			if err != nil {
				return
			}
			var v map[string]any
			if json.Unmarshal(raw, &v) == nil {
				a.frames <- v
			}
		}
	}()
	select {
	case v, ok := <-a.frames:
		if ok {
			a.welcome = v
		}
	case <-time.After(10 * time.Second):
		f.t.Fatal("no welcome")
	}
	return a
}

// connect signs in with a key and returns the connection, or the HTTP status that refused it.
func (f *enrollFixture) connect(key string) (*fakeAgent, int) {
	f.t.Helper()
	ws, status := f.dial(key)
	if ws == nil {
		return nil, status
	}
	return f.hello(ws), status
}

// online connects a device and waits until the server has it.
func (f *enrollFixture) online(key string) *fakeAgent {
	f.t.Helper()
	a, status := f.connect(key)
	if a == nil || a.welcome["approval"] != "approved" {
		f.t.Fatalf("the device's own key: HTTP %d, %+v", status, a)
	}
	return a
}

// closed waits for the end of a connection.
func (a *fakeAgent) closed(t *testing.T) {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case _, ok := <-a.frames:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("the connection stayed open")
		}
	}
}

// types drains the frames that arrived until nothing came for a moment.
func (a *fakeAgent) types() []string {
	var out []string
	for {
		select {
		case v, ok := <-a.frames:
			if !ok {
				return out
			}
			out = append(out, fmt.Sprint(v["type"]))
		case <-time.After(700 * time.Millisecond):
			return out
		}
	}
}

// record is the part of a device's row that an enrollment without proof must leave alone.
func (f *enrollFixture) record(id int64) string {
	f.t.Helper()
	var s string
	mustDo(f.t, f.m.a.DB.QueryRow(f.ctx, `select concat_ws('|', client_id, machine_id, agent_key_hash, hostname, os_name, os_version, model, serial, agent_version,
		approval, folder_id, remote ->> 'id') from devices where id = $1`, id).Scan(&s))
	return s
}

func (f *enrollFixture) wait(what string, ok func() bool) {
	f.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			f.t.Fatalf("waited for: %s", what)
		}
	}
}

// A device keeps its key, its record, and its work when an enrollment repeats its machine ID and host name without
// proving its key, whether the device's agent is connected or not. That enrollment waits, and gets nothing.
func TestEnrollKnownDeviceWithoutProof(t *testing.T) {
	f := newEnrollFixture(t)
	for _, state := range []string{"offline", "online"} {
		t.Run(state, func(t *testing.T) {
			dev := f.must("known-"+state, "KNOWN-PC", nil)
			if dev.Approval != "approved" {
				t.Fatalf("a new device of a client with automatic approval: %+v", dev)
			}
			agent := f.online(dev.Key)
			if state == "offline" {
				_ = agent.ws.CloseNow()
				f.wait("the device to go offline", func() bool { return !f.m.hub.online(dev.DeviceID) })
			}
			before := f.record(dev.DeviceID)

			other := f.must("known-"+state, "KNOWN-PC", map[string]any{"os_name": "Something else", "agent_version": "9.9.9"})
			if other.DeviceID != dev.DeviceID || other.Approval != "pending" || !strings.HasPrefix(other.Key, fmt.Sprintf("kjd_%d_", dev.DeviceID)) {
				t.Errorf("an enrollment without proof was answered %+v", other)
			}
			if after := f.record(dev.DeviceID); after != before {
				t.Errorf("it changed the device's record:\n%s\n%s", before, after)
			}
			waiting, status := f.connect(other.Key)
			if waiting == nil {
				t.Fatalf("its connection was refused with %d; it should wait", status)
			}
			if waiting.welcome["approval"] != "pending" {
				t.Errorf("its welcome: %+v", waiting.welcome)
			}
			// Work for the device goes to the device, or waits for it.
			job, err := f.m.createJob(f.ctx, jobSpec{DeviceID: dev.DeviceID, Kind: "script", Name: "Private", Payload: map[string]any{"content": "secret"}})
			mustDo(t, err)
			if got := waiting.types(); len(got) > 0 {
				t.Errorf("an enrollment that waits was sent %v", got)
			}
			if state == "offline" {
				agent = f.online(dev.Key)
			}
			if got := strings.Join(agent.types(), " "); !strings.Contains(got, "job") {
				t.Errorf("the device's own agent did not get its job %d: %q", job, got)
			}
		})
	}
}

// After a key change a remote session is started only for the remote ID the server knew, until the device reported its
// ID with the new key.
func TestEnrollKnownDeviceRemoteID(t *testing.T) {
	f := newEnrollFixture(t)
	dev := f.must("remote-id", "REMOTE-PC", nil)
	agent := f.online(dev.Key)
	report := func(a *fakeAgent, id string) {
		t.Helper()
		mustDo(t, a.ws.Write(f.ctx, websocket.MessageText,
			[]byte(`{"type":"inventory","section":"remote","data":{"installed":true,"service":"running","configured":true,"id":"`+id+`"}}`)))
		f.wait("the remote ID report", func() bool {
			var got string
			_ = f.m.a.DB.QueryRow(f.ctx, `select coalesce(remote ->> 'id', '') from devices where id = $1`, dev.DeviceID).Scan(&got)
			return got == id
		})
	}
	arm := func(a *fakeAgent, id string) string {
		t.Helper()
		var sid, status string
		mustDo(t, f.m.a.DB.QueryRow(f.ctx, `insert into remote_sessions(device_id, client_id, user_id, user_name, mode, status, ttl_seconds)
			values($1, $2, $3, 'Claims Tech', 'unattended', 'arming', 120) returning id::text`, dev.DeviceID, f.clientID, f.userID).Scan(&sid))
		mustDo(t, a.ws.Write(f.ctx, websocket.MessageText, []byte(`{"type":"remote_state","session_id":"`+sid+`","status":"armed","id":"`+id+`"}`)))
		f.wait("the answer to the request", func() bool {
			mustDo(t, f.m.a.DB.QueryRow(f.ctx, `select status from remote_sessions where id = $1::text::uuid`, sid).Scan(&status))
			return status != "arming"
		})
		return status
	}
	known, fresh := "81"+f.stamp[:7], "82"+f.stamp[:7]
	report(agent, known)
	if s := arm(agent, fresh); s != "armed" {
		t.Errorf("without a key change a new ID is taken: %s", s)
	}
	again := f.must("remote-id", "REMOTE-PC", map[string]any{"previous_key": dev.Key})
	if again.Approval != "approved" {
		t.Fatalf("an enrollment with proof: %+v", again)
	}
	agent = f.online(again.Key)
	if s := arm(agent, fresh); s != "failed" {
		t.Errorf("a remote ID nobody reported yet, after a key change: %s, want failed", s)
	}
	if s := arm(agent, known); s != "armed" {
		t.Errorf("the remote ID known from before the key change: %s, want armed", s)
	}
	report(agent, fresh)
	if s := arm(agent, fresh); s != "armed" {
		t.Errorf("the remote ID reported with the new key: %s, want armed", s)
	}
}
