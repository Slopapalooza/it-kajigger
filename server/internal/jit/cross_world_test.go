package jit

// The shared world of the cross-side wire tests: fixed keys, one device with its broker, one technician, a fixed
// clock and fixed randomness, and the fixture files both sides read (docs/jit-samples/generated).
//
// Regenerate: from server/, KAJIGGER_UPDATE_CROSS=1 go test ./internal/jit/ -run Cross
// (the Rust side: from agent/, KAJIGGER_UPDATE_CROSS=1 cargo test -p kajigger-jit-broker cross).

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/cryptotest"
	"testing/synctest"
	"time"

	"kajigger/internal/app"
	"kajigger/internal/vault"
)

const (
	crossDir      = "../../../docs/jit-samples/generated"
	crossDeviceID = int64(4201)
	crossClientID = int64(7)
	crossTechID   = int64(12)
	crossBootID   = "0b0075ed-5eed-4c00-8000-000000000001"
	crossInstance = "c0055eed-0000-4000-8000-0000000000aa"
	crossUpdate   = "KAJIGGER_UPDATE_CROSS"
)

// crossNow is the fixed time of every frame: the bubble's clock is moved here before anything runs.
var crossNow = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// crossRevision is the policy revision the device acknowledged before the run (a bundle an hour old).
var crossRevision = crossNow.Unix() - 3600

// crossSeed is a fixed Ed25519 seed for test keys: 32 times the byte b. Never a real key.
func crossSeed(b byte) []byte { return bytes.Repeat([]byte{b}, ed25519.SeedSize) }

// The fixed keys. The broker's seed is the same on the Rust side (cross.rs, BROKER_SEED).
var (
	crossPolicyPriv = ed25519.NewKeyFromSeed(crossSeed(0x50))
	crossGrantPriv  = ed25519.NewKeyFromSeed(crossSeed(0x47))
	crossBrokerPriv = ed25519.NewKeyFromSeed(crossSeed(0x42))
)

func crossPub(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

// crossCaps is the capability report the server holds for the device: every route certified, the native route with
// the user_yes continuation, the baseline enforcement profile at rev 1 (the shape caps::compute writes).
const crossCaps = `{"v":2,"matrix_rev":"2026.12.2","os":{"build":"10.0.26200.7840","feature_release":"25H2","product_type":"workstation","arch":"x86_64"},` +
	`"security":{"admin_protection":false,"uac":{"enabled":true,"user_prompt":"credential","secure_desktop":true,"enumerate_admins":false},"app_control":"off","applocker":"off","credential_guard":false,"lsa_protection":null,"hvci":true,"join":"workgroup","credential_providers":{"third_party":0,"unverified":0,"filters":0},"logon_rights":{"temp_account_interactive":"allowed","smartcard_required":false}},` +
	`"providers":{"scan":{"engine":"defender","on_demand":true},"enforcement":{"profile":"baseline","rev":1,"strict":false}},` +
	`"routes":{"fixed_task":{"state":"certified","adapter_rev":1,"reason":null,"identity":"broker_task","observation":null,"continuation":null,"auto_rules":null,"acceptance_tested":null},` +
	`"managed_launch":{"state":"certified","adapter_rev":1,"reason":null,"identity":"temp_account","observation":null,"continuation":null,"auto_rules":null,"acceptance_tested":null},` +
	`"native_uac":{"state":"certified","adapter_rev":1,"reason":null,"identity":"temp_account","observation":"path","continuation":"user_yes","auto_rules":"off","acceptance_tested":false},` +
	`"technician_login":{"state":"certified","adapter_rev":1,"reason":null,"identity":"temp_login","observation":null,"continuation":null,"auto_rules":null,"acceptance_tested":null}},` +
	`"surfaces":[],"is_vm":false,"offline":true}`

const crossOS = `{"build":"10.0.26200.7840","product_type":"workstation","arch":"x86_64"}`

// crossEnv is one run of the server's code against the fake database.
type crossEnv struct {
	t     *testing.T
	ctx   context.Context
	pg    *crossPG
	m     *module
	vault *vault.Vault
	sent  []json.RawMessage // jit_down payloads, in order
	// highest is the broker row's highest_seq.
	highest int64
}

// crossRun runs fn in a synctest bubble at crossNow, with crypto/rand fixed to seed, a module on the fake database,
// and the hooks capturing every frame sent.
func crossRun(t *testing.T, seed uint64, fn func(e *crossEnv)) {
	synctest.Test(t, func(t *testing.T) {
		cryptotest.SetGlobalRandom(t, seed)
		time.Sleep(time.Until(crossNow))
		v, err := vault.New(bytes.Repeat([]byte{0x56}, 32))
		if err != nil {
			t.Fatal(err)
		}
		e := &crossEnv{t: t, ctx: context.Background(), pg: &crossPG{}, vault: v}
		pool := e.pg.pool(t)
		defer pool.Close()
		m := &module{a: &app.App{DB: pool, Vault: v}, push: noopPush{}, lastResend: map[int64]time.Time{}, rateLogged: map[int64]time.Time{}}
		m.issuer = &Issuer{m: m}
		e.m = m
		old := getHooks()
		SetHooks(Hooks{
			Send: func(_ int64, payload any) bool {
				raw, err := json.Marshal(payload)
				if err != nil {
					t.Errorf("a frame does not marshal: %v", err)
				}
				e.sent = append(e.sent, raw)
				return true
			},
			Online: func(int64) bool { return true },
			PolicyJIT: func(context.Context, int64) (JITPolicy, error) {
				return JITPolicy{Enabled: true, QRLogin: true, NativeUAC: true}, nil
			},
		})
		defer SetHooks(old)
		fn(e)
	})
}

// take returns the frames sent since the last call.
func (e *crossEnv) take() []json.RawMessage {
	s := e.sent
	e.sent = nil
	return s
}

// one returns the single frame of kind sent since the last take, failing otherwise.
func (e *crossEnv) one(kind string) json.RawMessage {
	e.t.Helper()
	var got []json.RawMessage
	var kinds []string
	for _, f := range e.take() {
		var k struct {
			Kind string `json:"kind"`
		}
		_ = json.Unmarshal(f, &k)
		kinds = append(kinds, k.Kind)
		if k.Kind == kind {
			got = append(got, f)
		}
	}
	if len(got) != 1 {
		e.t.Fatalf("want one %s frame, got kinds %v (unanswered statements: %v)", kind, kinds, e.pg.misses)
	}
	return got[0]
}

// crossFixtures collects generated files and compares them with the committed ones.
type crossFixtures struct {
	dir   string
	files map[string][]byte
}

func newCrossFixtures(sub string) *crossFixtures {
	return &crossFixtures{dir: filepath.Join(crossDir, sub), files: map[string][]byte{}}
}

// put stores a JSON value as an indented file (LF, final newline).
func (c *crossFixtures) put(t *testing.T, name string, v any) {
	t.Helper()
	raw, ok := v.(json.RawMessage)
	if !ok {
		var err error
		if raw, err = json.Marshal(v); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	buf.WriteByte('\n')
	if _, dup := c.files[name]; dup {
		t.Fatalf("fixture %s generated twice", name)
	}
	c.files[name] = buf.Bytes()
}

// check compares every generated file with the committed one, and the committed folder with the generated set. With
// KAJIGGER_UPDATE_CROSS=1 it rewrites the folder instead.
func (c *crossFixtures) check(t *testing.T) {
	t.Helper()
	names := make([]string, 0, len(c.files))
	for n := range c.files {
		names = append(names, n)
	}
	slices.Sort(names)
	if os.Getenv(crossUpdate) == "1" {
		if err := os.MkdirAll(c.dir, 0o755); err != nil {
			t.Fatal(err)
		}
		old, _ := filepath.Glob(filepath.Join(c.dir, "*.json"))
		for _, p := range old {
			if _, keep := c.files[filepath.Base(p)]; !keep {
				_ = os.Remove(p)
			}
		}
		for _, n := range names {
			if err := os.WriteFile(filepath.Join(c.dir, n), c.files[n], 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return
	}
	regen := "regenerate with: cd server && " + crossUpdate + "=1 go test ./internal/jit/ -run Cross"
	var stale []string
	for _, n := range names {
		have, err := os.ReadFile(filepath.Join(c.dir, n))
		if err != nil || !bytes.Equal(bytes.ReplaceAll(have, []byte("\r\n"), []byte("\n")), c.files[n]) {
			stale = append(stale, n)
		}
	}
	committed, _ := filepath.Glob(filepath.Join(c.dir, "*.json"))
	for _, p := range committed {
		if _, ok := c.files[filepath.Base(p)]; !ok {
			stale = append(stale, filepath.Base(p)+" (no longer generated)")
		}
	}
	if len(stale) > 0 {
		t.Fatalf("the committed fixtures in %s differ from what the server builds now: %s\n%s", c.dir, strings.Join(stale, ", "), regen)
	}
}

func crossB64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// crossJSON marshals v for a jsonb column.
func crossJSON(v any) json.RawMessage {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(fmt.Sprint("cross: ", err))
	}
	return raw
}
