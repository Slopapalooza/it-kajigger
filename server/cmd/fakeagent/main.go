// Command fakeagent simulates a fleet of endpoint agents for development and demos. It speaks the real
// agent protocol (docs/agent-protocol.md) but invents its inventory and only pretends to run jobs.
//
//	go run ./cmd/fakeagent -server http://localhost:8080 -deploy <deployment ID> -prefix BLUE -count 8
//
// The simulated devices also pretend to have ITKJ Remote (section 9 of the protocol): they report the module
// as installed once their policy turns remote access on, and answer a request to arm. One device, named by
// -remote-fail, always fails to arm so the failure path can be seen in the UI; -remote-silent names one
// that never answers at all, which the server gives up on after 30 seconds.
//
// The simulated devices keep their keys in the file -keys names, so the next run connects as the same devices. A device
// whose key is gone enrolls without proof and waits for a technician to accept it (section 1.1), as a reinstalled
// computer does; -forget-keys shows that.
//
// Code signing (section 10): the simulated devices log the publishers the server tells them to accept, and
// whether an offered build is marked signed. They verify nothing and never touch a certificate store.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"math/rand/v2"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

type profile struct {
	name, role, osName, osVer, build, maker, model, user string
	virtual                                              bool
	cores                                                int
	ramGB, diskGB                                        int64
	trait                                                string // "", lowdisk, threat, reboot, avoff, busy
}

type agent struct {
	server string
	p      profile
	id     int64
	key    string
	proof  string // the key it had before, offered at the next enrollment
	keys   *keyFile

	mu        sync.Mutex
	ws        *websocket.Conn
	isolated  bool
	policyVer int
	missing   []map[string]any
	software  []map[string]any
	asr       map[string]string
	diskFree  float64 // fraction
	cpu       float64
	pending   atomic.Bool // the last welcome said approval is pending: only heartbeats and system inventory go out

	// Simulated ITKJ Remote module.
	rmu           sync.Mutex
	remoteOn      bool   // the policy enables remote access, so the module is "installed"
	remoteVersion string // the package version from the policy
	remoteFail    bool   // this device never manages to arm
	remoteSilent  bool   // this device never answers an arm request
	remoteArmed   string // the session the module is armed for, "" when disarmed
	version       string // simulated agent version; changes when an update is "installed"
	failAt        string // an update to this version is simulated as failing and rolling back
}

// failUpdateVersion is the -fail-update flag.
var failUpdateVersion string

// agentVersion is what a simulated device reports until it "updates".
const simVersion = "0.1.0-sim"

func (a *agent) ver() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.version == "" {
		return simVersion
	}
	return a.version
}

// simulateUpdate plays an agent self-update: report the start, then either come back on the new version
// (by dropping the connection, as a restarting service does) or report a rollback.
func (a *agent) simulateUpdate(ctx context.Context, drop context.CancelFunc, version string) {
	if version == "" || version == a.ver() {
		return
	}
	event := func(state, reason, severity string) {
		_ = a.send(ctx, map[string]any{"type": "event", "kind": "agent_update", "severity": severity,
			"message": "Agent update to " + version + ": " + state + " (simulated)",
			"data":    map[string]any{"version": version, "state": state, "reason": reason, "from": a.ver()}})
	}
	event("started", "", "info")
	sleep(ctx, 4*time.Second)
	if version == failUpdateVersion {
		event("rolled_back", "version "+version+" did not stay up after the update (simulated)", "error")
		return
	}
	a.mu.Lock()
	a.version = version
	a.mu.Unlock()
	log.Printf("%s: updated to %s", a.p.name, version)
	drop()
}

func main() {
	server := flag.String("server", "http://localhost:8080", "IT-Kajigger server URL")
	deploy := flag.String("deploy", "", "deployment ID of a client or folder (Add device in the web app)")
	token := flag.String("token", "", "enrollment token (kje_...), in place of -deploy")
	prefix := flag.String("prefix", "DEMO", "hostname prefix")
	count := flag.Int("count", 6, "number of simulated devices")
	beat := flag.Duration("heartbeat", 20*time.Second, "heartbeat interval")
	remoteFail := flag.String("remote-fail", "WS-102", "device (name without the prefix) whose ITKJ Remote module fails to arm; empty for none")
	remoteSilent := flag.String("remote-silent", "", "device (name without the prefix) that never answers a request to arm; empty for none")
	keysPath := flag.String("keys", defaultKeysPath(), "file the simulated devices keep their keys in; empty to keep none")
	forget := flag.Bool("forget-keys", false, "start without the kept keys, as computers that were reset do")
	failUpdate := flag.String("fail-update", "", "simulate a failed, rolled back agent update when this version is offered")
	flag.Parse()
	failUpdateVersion = *failUpdate
	// What the simulated agents enroll with (protocol section 1).
	cred := map[string]any{"deploy_id": *deploy}
	switch {
	case (*deploy == "") == (*token == ""):
		log.Fatal("give -deploy (or -token)")
	case *token != "":
		cred = map[string]any{"token": *token}
	}
	keys, err := openKeys(*keysPath, *forget)
	if err != nil {
		log.Fatalf("read the kept keys: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var wg sync.WaitGroup
	for i, p := range fleet(*prefix, *count) {
		a := &agent{server: strings.TrimRight(*server, "/"), p: p, keys: keys, diskFree: 0.25 + rand.Float64()*0.5, cpu: 5 + rand.Float64()*20}
		if p.trait == "lowdisk" {
			a.diskFree = 0.04
		}
		a.remoteFail = *remoteFail != "" && strings.EqualFold(p.name, *prefix+"-"+*remoteFail)
		a.remoteSilent = *remoteSilent != "" && strings.EqualFold(p.name, *prefix+"-"+*remoteSilent)
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			time.Sleep(time.Duration(i) * 300 * time.Millisecond)
			a.run(ctx, cred, *beat)
		}(i)
	}
	wg.Wait()
}

func fleet(prefix string, n int) []profile {
	users := []string{"jsmith", "mgarcia", "apatel", "lchen", "tnguyen", "kbrown", "rdavis", "smiller"}
	base := []profile{
		{name: "DC01", role: "server", osName: "Windows Server 2022 Standard", osVer: "21H2", build: "20348.3207", maker: "Microsoft Corporation", model: "Virtual Machine", virtual: true, cores: 4, ramGB: 16, diskGB: 200},
		{name: "FS01", role: "server", osName: "Windows Server 2022 Standard", osVer: "21H2", build: "20348.3207", maker: "Microsoft Corporation", model: "Virtual Machine", virtual: true, cores: 4, ramGB: 16, diskGB: 2000, trait: "lowdisk"},
		{name: "APP01", role: "server", osName: "Windows Server 2025 Standard", osVer: "24H2", build: "26100.4061", maker: "Microsoft Corporation", model: "Virtual Machine", virtual: true, cores: 8, ramGB: 32, diskGB: 400, trait: "busy"},
		{name: "WS-101", role: "workstation", osName: "Windows 11 Pro", osVer: "25H2", build: "26200.6584", maker: "Dell Inc.", model: "OptiPlex 7020", cores: 8, ramGB: 16, diskGB: 512},
		{name: "WS-102", role: "workstation", osName: "Windows 11 Pro", osVer: "25H2", build: "26200.6584", maker: "Dell Inc.", model: "OptiPlex 7020", cores: 8, ramGB: 16, diskGB: 512, trait: "reboot"},
		{name: "LT-201", role: "workstation", osName: "Windows 11 Pro", osVer: "24H2", build: "26100.4061", maker: "LENOVO", model: "ThinkPad T14 Gen 5", cores: 12, ramGB: 32, diskGB: 1000, trait: "threat"},
		{name: "LT-202", role: "workstation", osName: "Windows 11 Pro", osVer: "25H2", build: "26200.6584", maker: "HP", model: "EliteBook 840 G11", cores: 12, ramGB: 16, diskGB: 512, trait: "avoff"},
		{name: "WS-103", role: "workstation", osName: "Windows 10 Pro", osVer: "22H2", build: "19045.5371", maker: "Dell Inc.", model: "OptiPlex 5090", cores: 6, ramGB: 8, diskGB: 256},
	}
	out := make([]profile, 0, n)
	for i := 0; i < n; i++ {
		p := base[i%len(base)]
		if i >= len(base) {
			p.name = fmt.Sprintf("WS-%d", 100+i)
			p.trait = ""
		}
		p.name = prefix + "-" + p.name
		if p.role == "workstation" {
			p.user = strings.ToUpper(prefix) + `\` + users[i%len(users)]
		} else {
			p.user = strings.ToUpper(prefix) + `\administrator`
		}
		out = append(out, p)
	}
	return out
}

// keyFile holds the simulated devices' keys between runs, by server and device name.
type keyFile struct {
	mu   sync.Mutex
	path string // empty: kept in memory only
	keys map[string]savedKey
}

type savedKey struct {
	DeviceID int64  `json:"device_id"`
	Key      string `json:"key"`
}

func defaultKeysPath() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "kajigger-fakeagent", "keys.json")
}

func openKeys(path string, forget bool) (*keyFile, error) {
	f := &keyFile{path: path, keys: map[string]savedKey{}}
	if path == "" {
		return f, nil
	}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return f, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &f.keys); err != nil {
		return nil, err
	}
	if forget {
		f.keys = map[string]savedKey{}
	}
	return f, nil
}

func (f *keyFile) get(name string) savedKey {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.keys[name]
}

func (f *keyFile) put(name string, k savedKey) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys[name] = k
	if f.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(f.path), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(f.keys, "", "  ")
	return os.WriteFile(f.path, b, 0o600)
}

func (a *agent) keyName() string { return a.server + " " + a.p.name }

func (a *agent) run(ctx context.Context, cred map[string]any, beat time.Duration) {
	kept := a.keys.get(a.keyName())
	a.id, a.key = kept.DeviceID, kept.Key
	for ctx.Err() == nil {
		if a.key == "" {
			if err := a.enroll(ctx, cred); err != nil {
				log.Printf("%s: enroll: %v", a.p.name, err)
				sleep(ctx, 10*time.Second)
				continue
			}
		}
		err := a.session(ctx, beat)
		if errors.Is(err, errUnknownDevice) {
			a.key, a.proof = "", a.key // enroll again, with the old key as the proof
		}
		if ctx.Err() == nil {
			log.Printf("%s: session ended: %v", a.p.name, err)
			sleep(ctx, 5*time.Second)
		}
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func (a *agent) enroll(ctx context.Context, cred map[string]any) error {
	fields := map[string]any{"machine_id": "fake-" + strings.ToLower(a.p.name), "hostname": a.p.name,
		"os_family": "windows", "os_name": a.p.osName, "os_version": a.p.osVer, "os_build": a.p.build, "arch": "x86_64", "agent_version": "0.1.0-sim",
		"role_hint": a.p.role, "is_virtual": a.p.virtual, "manufacturer": a.p.maker, "model": a.p.model, "serial": serial(a.p.name), "domain": "corp.local"}
	for k, v := range cred {
		fields[k] = v
	}
	if a.proof != "" {
		fields["previous_key"] = a.proof
	}
	body, _ := json.Marshal(fields)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, a.server+"/agent/v1/enroll", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	var out struct {
		DeviceID  int64  `json:"device_id"`
		DeviceKey string `json:"device_key"`
		Claim     bool   `json:"claim"`
		Error     string `json:"error"`
	}
	_ = json.NewDecoder(res.Body).Decode(&out)
	if res.StatusCode != 200 {
		return fmt.Errorf("HTTP %d: %s", res.StatusCode, out.Error)
	}
	a.id, a.key = out.DeviceID, out.DeviceKey
	if out.Claim {
		log.Printf("%s: the server knows device %d already; a technician has to accept this one on its page", a.p.name, a.id)
	} else {
		a.proof = ""
	}
	return a.keys.put(a.keyName(), savedKey{DeviceID: a.id, Key: a.key})
}

func serial(name string) string {
	h := uint32(2166136261)
	for _, c := range name {
		h = (h ^ uint32(c)) * 16777619
	}
	return fmt.Sprintf("%07X", h%0xFFFFFFF)
}

func (a *agent) send(ctx context.Context, v any) error {
	b, _ := json.Marshal(v)
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ws.Write(ctx, websocket.MessageText, b)
}

// errUnknownDevice: the server does not take the key.
var errUnknownDevice = errors.New("the server does not know this device's key")

func (a *agent) session(ctx context.Context, beat time.Duration) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	wsURL := "ws" + strings.TrimPrefix(a.server, "http") + "/agent/v1/ws"
	ws, res, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + a.key}}})
	if res != nil && res.StatusCode == http.StatusUnauthorized {
		return errUnknownDevice
	}
	if err != nil {
		return err
	}
	defer ws.CloseNow()
	ws.SetReadLimit(4 << 20)
	a.ws = ws
	if err := a.send(ctx, map[string]any{"type": "hello", "agent_version": a.ver(), "os_family": "windows", "hostname": a.p.name,
		"policy_version": a.policyVer, "isolation_actual": a.isolated, "safe_mode": false,
		"capabilities": []string{"script", "choco", "windows_update", "defender", "lockdown", "tray", "run_as_user", "remote", "software_replace"}}); err != nil {
		return err
	}
	log.Printf("%s: connected as device %d", a.p.name, a.id)
	go func() {
		sleep(ctx, time.Second)
		a.sendInventory(ctx)
		t := time.NewTicker(beat)
		defer t.Stop()
		inventory := time.NewTicker(time.Hour) // the default policy's interval; without it the antivirus report gets overdue
		defer inventory.Stop()
		for {
			_ = a.send(ctx, a.heartbeat())
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			case <-inventory.C:
				a.sendInventory(ctx)
			}
		}
	}()
	for {
		_, raw, err := ws.Read(ctx)
		if err != nil {
			return err
		}
		var msg struct {
			Type             string          `json:"type"`
			JobID            int64           `json:"job_id"`
			Kind             string          `json:"kind"`
			Name             string          `json:"name"`
			Payload          json.RawMessage `json:"payload"`
			Version          json.RawMessage `json:"version"` // a number in "policy", text in "update"
			IsolationDesired *bool           `json:"isolation_desired"`
			Reason           string          `json:"isolation_reason"`
			// "remote" messages. The one-session password is deliberately not read: a simulated module has no use for it.
			Action     string `json:"action"`
			SessionID  string `json:"session_id"`
			Mode       string `json:"mode"`
			TTLSeconds int    `json:"ttl_seconds"`
		}
		if json.Unmarshal(raw, &msg) != nil {
			continue
		}
		switch msg.Type {
		case "ping":
			_ = a.send(ctx, map[string]any{"type": "pong"})
		case "update":
			var up struct {
				Version string `json:"version"`
				URL     string `json:"url"`
				Signed  bool   `json:"signed"`
			}
			_ = json.Unmarshal(raw, &up)
			log.Printf("%s: update offered: version %s from %s, signed=%v", a.p.name, up.Version, up.URL, up.Signed)
			go a.simulateUpdate(ctx, cancel, up.Version)
		case "policy":
			policyVersion := 0
			_ = json.Unmarshal(msg.Version, &policyVersion)
			a.policyVer = policyVersion
			// Pretend to apply the policy's attack surface reduction rules and report them back.
			var pol struct {
				Config struct {
					Antivirus struct {
						Manage bool              `json:"manage"`
						ASR    map[string]string `json:"asr_rules"`
					} `json:"antivirus"`
					Lockdown struct {
						Allow []string `json:"allow"`
					} `json:"lockdown"`
					Remote struct {
						Enabled bool   `json:"enabled"`
						Access  string `json:"access"`
						Server  struct {
							Rendezvous string `json:"rendezvous"`
							Relay      string `json:"relay"`
							API        string `json:"api"`
						} `json:"server"`
						Package struct {
							Version string `json:"version"`
							URL     string `json:"url"`
							Signed  bool   `json:"signed"`
						} `json:"package"`
					} `json:"remote"`
				} `json:"config"`
			}
			if json.Unmarshal(raw, &pol) != nil {
				continue
			}
			rem := pol.Config.Remote
			log.Printf("%s: policy %d: remote enabled=%v access=%s rendezvous=%s relay=%s api=%s package=%s (%s, signed=%v) lockdown allow=%v", a.p.name, policyVersion,
				rem.Enabled, rem.Access, rem.Server.Rendezvous, rem.Server.Relay, rem.Server.API, rem.Package.Version, rem.Package.URL, rem.Package.Signed, pol.Config.Lockdown.Allow)
			go a.applyRemotePolicy(ctx, pol.Config.Remote.Enabled, pol.Config.Remote.Package.Version)
			if pol.Config.Antivirus.Manage {
				if a.asr == nil {
					a.asr = map[string]string{}
				}
				for id, mode := range pol.Config.Antivirus.ASR {
					a.asr[id] = mode
				}
				go a.sendInventory(ctx)
			}
		case "signing":
			// A changed publisher list while connected: the same content as "signing" in welcome.
			a.logSigning("signing message", raw)
		case "welcome", "state":
			if msg.Type == "welcome" {
				var w struct {
					Signing  json.RawMessage `json:"signing"`
					Approval string          `json:"approval"`
				}
				if json.Unmarshal(raw, &w) == nil {
					a.pending.Store(w.Approval == "pending")
				}
				if json.Unmarshal(raw, &w) == nil && len(w.Signing) > 0 {
					a.logSigning("welcome", w.Signing)
				} else {
					log.Printf("%s: welcome carries no signing list", a.p.name)
				}
			}
			if msg.IsolationDesired != nil && *msg.IsolationDesired != a.isolated {
				a.isolated = *msg.IsolationDesired
				verb := "released"
				if a.isolated {
					verb = "engaged"
				}
				_ = a.send(ctx, map[string]any{"type": "event", "kind": "isolation_changed", "severity": "warning",
					"message": "Network isolation " + verb + " (simulated)", "data": map[string]any{"isolated": a.isolated, "source": "server", "reason": msg.Reason}})
			}
		case "job":
			go a.runJob(ctx, cancel, msg.JobID, msg.Kind, msg.Name, msg.Payload)
		case "remote":
			switch msg.Action {
			case "arm":
				go a.armRemote(ctx, msg.SessionID, msg.Mode, msg.TTLSeconds)
			case "disarm":
				go a.disarmRemote(ctx, msg.SessionID)
			}
		}
	}
}

// logSigning prints the publishers the server tells this device to accept (protocol section 10). A real
// agent stores the list, checks signed downloads against it, and (with install_trust) adds self-issued
// certificates to the machine's trusted stores; the simulated one only shows what it was told.
func (a *agent) logSigning(where string, raw []byte) {
	var s struct {
		InstallTrust bool `json:"install_trust"`
		Publishers   []struct {
			Match         string `json:"match"`
			SHA256        string `json:"sha256"`
			Subject       string `json:"subject"`
			SubjectSHA256 string `json:"subject_sha256"`
			Certificate   string `json:"certificate"`
			SelfIssued    bool   `json:"self_issued"`
		} `json:"publishers"`
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		log.Printf("%s: signing (%s): unreadable: %v", a.p.name, where, err)
		return
	}
	log.Printf("%s: signing (%s): install_trust=%v, %d publisher(s)", a.p.name, where, s.InstallTrust, len(s.Publishers))
	for i, p := range s.Publishers {
		short := func(hex string) string {
			if len(hex) > 16 {
				return hex[:16] + "..."
			}
			return hex
		}
		log.Printf("%s:   publisher %d: match=%s subject=%q subject_sha256=%s sha256=%s self_issued=%v certificate=%d base64 chars", a.p.name, i+1, p.Match, p.Subject,
			short(p.SubjectSHA256), short(p.SHA256), p.SelfIssued, len(p.Certificate))
	}
}

func (a *agent) heartbeat() map[string]any {
	a.cpu += (rand.Float64() - 0.5) * 12
	lo, hi := 2.0, 65.0
	if a.p.trait == "busy" {
		lo, hi = 88, 99
	}
	a.cpu = min(max(a.cpu, lo), hi)
	total := a.p.diskGB << 30
	mem := a.p.ramGB << 30
	return map[string]any{"type": "heartbeat", "ts": time.Now().UTC(), "policy_version": a.policyVer, "isolation_actual": a.isolated,
		"metrics": map[string]any{"cpu_percent": a.cpu, "mem_total": mem, "mem_used": int64(float64(mem) * (0.35 + rand.Float64()*0.3)),
			"uptime_seconds": 86400*3 + rand.IntN(3600), "net_rx_bps": rand.IntN(900000), "net_tx_bps": rand.IntN(200000),
			"volumes":         []map[string]any{{"name": "C:", "label": "Windows", "fs": "NTFS", "total": total, "free": int64(float64(total) * a.diskFree)}},
			"logged_in_users": []string{a.p.user}, "last_user": a.p.user, "reboot_pending": a.p.trait == "reboot"}}
}

func (a *agent) sendInventory(ctx context.Context) {
	n := 10 + int(a.id%200)
	inv := func(section string, data any) {
		_ = a.send(ctx, map[string]any{"type": "inventory", "section": section, "data": data})
	}
	inv("system", map[string]any{"hostname": a.p.name, "domain": "corp.local", "os_name": a.p.osName, "os_version": a.p.osVer, "os_build": a.p.build,
		"arch": "x86_64", "manufacturer": a.p.maker, "model": a.p.model, "serial": serial(a.p.name), "is_virtual": a.p.virtual,
		"cpu_model": "Intel(R) Core(TM) i7-13700", "cpu_cores": a.p.cores, "ram_bytes": a.p.ramGB << 30, "timezone": "America/New_York",
		"utc_offset_minutes": -300, "last_boot_at": time.Now().Add(-73 * time.Hour).UTC(), "local_ips": []string{fmt.Sprintf("10.20.30.%d", n)},
		"mac_addresses": []string{fmt.Sprintf("00:15:5D:%02X:%02X:%02X", n, n*3%256, n*7%256)},
		"bios":          map[string]any{"vendor": a.p.maker, "version": "1.18.2", "date": "2025-03-11"},
		"disks":         []map[string]any{{"model": "NVMe Samsung PM9A1", "size": a.p.diskGB << 30, "media_type": "SSD", "serial": "S" + serial(a.p.name), "health": "Healthy"}},
		"nics": []map[string]any{{"name": "Ethernet", "description": "Intel(R) Ethernet Connection I219-LM", "mac": fmt.Sprintf("00:15:5D:%02X:%02X:%02X", n, n*3%256, n*7%256),
			"ips": []string{fmt.Sprintf("10.20.30.%d", n)}, "gateway": "10.20.30.1", "dns": []string{"10.20.30.10", "1.1.1.1"}, "dhcp": a.p.role == "workstation", "speed_bps": 1000000000}},
		"gpus":      []map[string]any{{"name": "Intel(R) UHD Graphics 770", "driver_version": "31.0.101.5186"}},
		"bitlocker": []map[string]any{{"volume": "C:", "protection_status": map[bool]string{true: "on", false: "off"}[a.p.role == "workstation"]}},
		"tpm":       map[string]any{"present": true, "version": "2.0"}, "secure_boot": true})

	if a.pending.Load() {
		return // docs/agent-protocol.md section 2.2: a pending agent sends only heartbeats and system inventory
	}
	if a.software == nil {
		a.software = []map[string]any{
			sw("Microsoft Edge", "131.0.2903.86", "Microsoft Corporation", "registry", ""),
			sw("Microsoft 365 Apps for business", "16.0.18227.20162", "Microsoft Corporation", "registry", ""),
			sw("Google Chrome", "131.0.6778.86", "Google LLC", "choco", "googlechrome"),
			sw("7-Zip 24.08 (x64)", "24.08", "Igor Pavlov", "choco", "7zip"),
			sw("Adobe Acrobat Reader", "24.004.20272", "Adobe", "registry", ""),
			sw("Chocolatey", "2.3.0", "Chocolatey Software", "choco", "chocolatey"),
		}
		if a.p.role == "workstation" {
			a.software = append(a.software, sw("Zoom Workplace", "6.2.11", "Zoom Video Communications", "choco", "zoom"),
				sw("Mozilla Firefox", "132.0.2", "Mozilla", "choco", "firefox"), sw("Notepad++", "8.7.1", "Notepad++ Team", "choco", "notepadplusplus"))
		} else {
			a.software = append(a.software, sw("Veeam Agent for Microsoft Windows", "6.2.0.121", "Veeam Software", "registry", ""))
		}
	}
	inv("software", map[string]any{"items": a.software})
	if a.missing == nil {
		rel := func(days int) string { return time.Now().AddDate(0, 0, -days).UTC().Format(time.RFC3339) }
		a.missing = []map[string]any{
			{"update_id": "c0b9a8f3-2f1e-4d7a-9c55-5e0d3a1b7711", "kind": "os", "kb": "KB5046617", "title": "2026-11 Cumulative Update for Windows 11 Version 25H2 for x64-based Systems (KB5046617)",
				"severity": "critical", "category": "Security Updates", "size_bytes": 812 << 20, "released_at": rel(15), "reboot_required": true},
			{"update_id": "7d1e44a2-88f0-4c3b-b1d2-90ab33c4ee02", "kind": "os", "kb": "KB5045934", "title": "2026-11 Cumulative Update for .NET Framework 3.5 and 4.8.1 (KB5045934)",
				"severity": "important", "category": "Security Updates", "size_bytes": 71 << 20, "released_at": rel(15), "reboot_required": false},
			{"update_id": "1b6f0c9d-5a44-47e1-8f0a-2c9e7d5b6a10", "kind": "os", "kb": "KB890830", "title": "Windows Malicious Software Removal Tool x64 - v5.130 (KB890830)",
				"severity": "unspecified", "category": "Update Rollups", "size_bytes": 68 << 20, "released_at": rel(15), "reboot_required": false},
			{"update_id": "e3a7b2c1-0d4f-4e6a-a9b8-7c6d5e4f3a21", "kind": "os", "kb": "", "title": "Intel - Net - 12.19.2.60", "severity": "unspecified", "category": "Drivers", "size_bytes": 2 << 20, "released_at": rel(60)},
			{"update_id": "googlechrome", "kind": "software", "title": "Google Chrome", "severity": "unspecified", "category": "Applications", "current_version": "131.0.6778.86", "new_version": "131.0.6778.109"},
			{"update_id": "7zip", "kind": "software", "title": "7-Zip", "severity": "unspecified", "category": "Applications", "current_version": "24.08", "new_version": "24.09"},
		}
		if a.id%3 == 0 {
			a.missing = a.missing[1:]
		}
	}
	complete := map[string]any{"state": "complete", "error": nil}
	inv("patches", map[string]any{"scanned_at": time.Now().UTC(), "scans": map[string]any{"os": complete, "software": complete}, "missing": a.missing, "recently_installed": []any{}})
	rt := a.p.trait != "avoff"
	age := 0.4
	if a.p.trait == "avoff" {
		age = 11
	}
	inv("antivirus", map[string]any{"product": "Microsoft Defender", "status": map[string]any{"am_service_enabled": true, "antivirus_enabled": true,
		"antispyware_enabled": true, "realtime_enabled": rt, "behavior_monitor_enabled": rt, "ioav_enabled": true, "nis_enabled": true, "tamper_protected": true,
		"running_mode": "Normal", "engine_version": "1.1.24090.11", "product_version": "4.18.24090.11", "signature_version": "1.421.812.0",
		"signature_updated_at": time.Now().Add(-time.Duration(age*24) * time.Hour).UTC(), "signature_age_days": age,
		"quick_scan_at": time.Now().Add(-20 * time.Hour).UTC(), "full_scan_at": time.Now().Add(-5 * 24 * time.Hour).UTC()},
		"preferences": map[string]any{"realtime_protection": rt, "cloud_protection": "advanced", "pua_protection": "enabled"},
		"asr_rules":   asrList(a.asr), "other_products": []any{}})
	threats := []map[string]any{}
	if a.p.trait == "threat" {
		threats = append(threats, map[string]any{"threat_key": "2147735503:{9F2C1A70-3B5E-4D11-9A66-0C1F2E3D4B5A}", "name": "Trojan:Win32/Wacatac.B!ml", "severity": "severe",
			"category": "Trojan", "status": "active", "resources": []string{`file:C:\Users\apatel\Downloads\invoice_8841.pdf.exe`}, "process_name": "explorer.exe",
			"user_name": a.p.user, "action": "none", "detected_at": time.Now().Add(-42 * time.Minute).UTC()},
			map[string]any{"threat_key": "2147519003:{11AA22BB-33CC-44DD-55EE-66FF778899AA}", "name": "PUA:Win32/InstallCore", "severity": "low",
				"category": "Potentially Unwanted Software", "status": "quarantined", "resources": []string{`file:C:\Users\apatel\Downloads\free-pdf-tool.exe`},
				"process_name": "chrome.exe", "user_name": a.p.user, "action": "quarantine", "detected_at": time.Now().Add(-6 * 24 * time.Hour).UTC()})
	}
	inv("threats", map[string]any{"items": threats})
	a.sendRemoteInventory(ctx)
}

// remoteID is the module's rendezvous ID: nine digits, stable for a device name.
func (a *agent) remoteID() string {
	h := uint32(2166136261)
	for _, c := range "remote:" + strings.ToLower(a.p.name) {
		h = (h ^ uint32(c)) * 16777619
	}
	return fmt.Sprintf("%09d", 100000000+h%900000000)
}

// sendRemoteInventory reports the simulated module (protocol section 9.2).
func (a *agent) sendRemoteInventory(ctx context.Context) {
	a.rmu.Lock()
	on, version := a.remoteOn, a.remoteVersion
	a.rmu.Unlock()
	data := map[string]any{"installed": false, "version": "", "id": "", "service": "missing", "configured": false, "error": nil}
	if on {
		data = map[string]any{"installed": true, "version": version, "id": a.remoteID(), "service": "running", "configured": true, "error": nil}
	}
	_ = a.send(ctx, map[string]any{"type": "inventory", "section": "remote", "data": data})
}

// applyRemotePolicy "installs" or "removes" the module when the policy's remote section changes.
func (a *agent) applyRemotePolicy(ctx context.Context, enabled bool, version string) {
	if version == "" {
		version = "1.5.3-itkj.1"
	}
	a.rmu.Lock()
	changed := a.remoteOn != enabled || (enabled && a.remoteVersion != version)
	a.remoteOn, a.remoteVersion = enabled, version
	if !enabled {
		a.remoteArmed = "" // the agent disarms when the policy disables remote access
	}
	a.rmu.Unlock()
	if changed {
		sleep(ctx, 2*time.Second) // installing takes a moment
		a.sendRemoteInventory(ctx)
	}
}

// armRemote answers an arm request (protocol section 9.3) and disarms again after ttl seconds.
func (a *agent) armRemote(ctx context.Context, sessionID, mode string, ttl int) {
	state := func(status string, errText any) {
		m := map[string]any{"type": "remote_state", "session_id": sessionID, "status": status, "id": a.remoteID(), "error": errText}
		_ = a.send(ctx, m)
	}
	if a.remoteSilent {
		return
	}
	sleep(ctx, 1500*time.Millisecond)
	a.rmu.Lock()
	on := a.remoteOn
	if on && !a.remoteFail {
		a.remoteArmed = sessionID
	}
	a.rmu.Unlock()
	switch {
	case !on:
		state("failed", "ITKJ Remote is not installed on this device (simulated)")
		return
	case a.remoteFail:
		state("failed", "The ITKJ Remote service did not start (simulated failure)")
		return
	}
	log.Printf("%s: remote armed for session %s (%s, %d s)", a.p.name, sessionID, mode, ttl)
	state("armed", nil)
	if ttl <= 0 {
		ttl = 120
	}
	sleep(ctx, time.Duration(ttl)*time.Second)
	a.disarmRemote(ctx, sessionID)
}

// disarmRemote closes the module again if it is still armed for that session.
func (a *agent) disarmRemote(ctx context.Context, sessionID string) {
	a.rmu.Lock()
	armed := a.remoteArmed == sessionID && sessionID != ""
	if armed {
		a.remoteArmed = ""
	}
	a.rmu.Unlock()
	if armed && ctx.Err() == nil {
		log.Printf("%s: remote disarmed (session %s)", a.p.name, sessionID)
		_ = a.send(ctx, map[string]any{"type": "remote_state", "session_id": sessionID, "status": "disarmed", "id": a.remoteID(), "error": nil})
	}
}

func sw(name, version, publisher, source, pkg string) map[string]any {
	m := map[string]any{"name": name, "version": version, "publisher": publisher, "source": source, "install_date": time.Now().AddDate(0, -3, 0).Format("2006-01-02")}
	if pkg != "" {
		m["package_id"] = pkg
	}
	return m
}

func (a *agent) runJob(ctx context.Context, drop context.CancelFunc, id int64, kind, name string, payload json.RawMessage) {
	update := func(status, output string, final bool, extra map[string]any) {
		m := map[string]any{"type": "job_update", "job_id": id, "status": status, "output": output, "final": final}
		for k, v := range extra {
			m[k] = v
		}
		_ = a.send(ctx, m)
	}
	update("running", "", false, nil)
	sleep(ctx, time.Duration(600+rand.IntN(1800))*time.Millisecond)
	var p map[string]any
	_ = json.Unmarshal(payload, &p)
	switch kind {
	case "script":
		out := fmt.Sprintf("[simulated on %s]\nRunning %q...\n", a.p.name, name)
		update("running", out, false, nil)
		sleep(ctx, time.Second)
		update("success", "Completed successfully.\n", true, map[string]any{"exit_code": 0})
	case "patch_scan":
		a.sendInventory(ctx)
		update("success", fmt.Sprintf("Scan complete: %d update(s) missing.\n", len(a.missing)), true, map[string]any{"exit_code": 0})
	case "patch_install":
		ids, _ := p["update_ids"].([]any)
		var results []map[string]any
		for _, v := range ids {
			uid, _ := v.(string)
			results = append(results, map[string]any{"update_id": uid, "result": "installed", "hresult": 0, "reboot_required": false})
			a.removeMissing(uid)
		}
		update("success", fmt.Sprintf("Installed %d update(s).\n", len(ids)), true, map[string]any{"exit_code": 0, "result": map[string]any{"updates": results}})
		a.sendInventory(ctx)
	case "software_upgrade":
		pk, _ := p["packages"].([]any)
		for _, v := range pk {
			s, _ := v.(string)
			a.removeMissing(s)
		}
		update("success", fmt.Sprintf("Chocolatey upgraded %d package(s).\n", len(pk)), true, map[string]any{"exit_code": 0})
		a.sendInventory(ctx)
	case "software_install":
		pkg, _ := p["package"].(string)
		a.software = append(a.software, sw(pkg, "1.0.0", "Chocolatey package", "choco", pkg))
		update("success", "Chocolatey installed 1/1 packages.\n", true, map[string]any{"exit_code": 0})
		a.sendInventory(ctx)
	case "software_uninstall":
		pkg, _ := p["package"].(string)
		kept := a.software[:0]
		for _, s := range a.software {
			if s["package_id"] != pkg {
				kept = append(kept, s)
			}
		}
		a.software = kept
		update("success", "Chocolatey uninstalled 1/1 packages.\n", true, map[string]any{"exit_code": 0})
		a.sendInventory(ctx)
	case "software_replace":
		pkg, _ := p["package"].(string)
		remove, _ := p["remove"].([]any)
		gone := map[string]bool{}
		var removed []string
		for _, v := range remove {
			r, _ := v.(map[string]any)
			name, _ := r["name"].(string)
			version, _ := r["version"].(string)
			gone[name+"|"+version] = true
			removed = append(removed, strings.TrimSpace(name+" "+version))
		}
		kept := a.software[:0]
		has := false
		for _, s := range a.software {
			v, _ := s["version"].(string)
			if n, _ := s["name"].(string); s["source"] == "registry" && gone[n+"|"+v] {
				continue
			}
			has = has || s["package_id"] == pkg
			kept = append(kept, s)
		}
		a.software = kept
		if !has {
			a.software = append(a.software, sw(pkg, "1.0.0", "Chocolatey package", "choco", pkg))
		}
		update("success", fmt.Sprintf("Removed %d program(s); Chocolatey installed %s.\n", len(removed), pkg), true,
			map[string]any{"exit_code": 0, "result": map[string]any{"removed": removed, "not_installed": []string{}, "failed": []string{}, "reboot_required": false}})
		a.sendInventory(ctx)
	case "list_processes":
		update("success", "", true, map[string]any{"exit_code": 0, "result": map[string]any{"processes": []map[string]any{
			{"pid": 4, "name": "System", "user": "SYSTEM", "cpu_percent": 0.4, "mem_bytes": 180 << 10},
			{"pid": 1188, "name": "MsMpEng.exe", "user": "SYSTEM", "cpu_percent": 1.9, "mem_bytes": 310 << 20},
			{"pid": 5120, "name": "chrome.exe", "user": a.p.user, "cpu_percent": 6.2, "mem_bytes": 890 << 20},
			{"pid": 6044, "name": "OUTLOOK.EXE", "user": a.p.user, "cpu_percent": 0.8, "mem_bytes": 420 << 20}}}})
	case "reboot", "shutdown":
		update("success", "Restart scheduled.\n", true, map[string]any{"exit_code": 0})
		sleep(ctx, 2*time.Second)
		if a.p.trait == "reboot" {
			a.p.trait = ""
		}
		drop() // simulate going down; run() reconnects after a pause
	default:
		update("success", "Done (simulated).\n", true, map[string]any{"exit_code": 0})
		if kind == "inventory" || strings.HasPrefix(kind, "av_") {
			a.sendInventory(ctx)
		}
	}
}

func (a *agent) removeMissing(updateID string) {
	kept := a.missing[:0]
	for _, m := range a.missing {
		if m["update_id"] != updateID {
			kept = append(kept, m)
		}
	}
	a.missing = kept
}

func asrList(m map[string]string) []map[string]string {
	out := []map[string]string{}
	for id, mode := range m {
		out = append(out, map[string]string{"id": id, "action": mode})
	}
	return out
}
