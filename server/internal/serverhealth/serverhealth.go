// Package serverhealth is Administration > Server health: the IT-Kajigger server's own CPU, memory, disks, data
// folder, and database, with a verdict on each (GET /system/health, administrators only). Managed devices are not
// here; they report through the agent.
//
// In Docker the server sees two things: its container (cgroup limits and use) and the Docker host underneath
// (/proc, which is not namespaced). Both are reported under their own names. The host's figures say whether the
// machine is short of memory or CPU; the container's say whether the server is near a limit Docker enforces.
package serverhealth

import (
	"context"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/version"
)

// processStart is when the server process started (close enough: package initialization runs before main).
var processStart = time.Now()

const (
	sampleEvery = 15 * time.Second
	historyLen  = 240 // one hour of samples
	folderTTL   = 10 * time.Minute

	// Disk thresholds. The file library refuses uploads that would leave less than 2 GB free (rmm.libraryKeepFree).
	diskWarnPercent = 10
	diskCritPercent = 5
	diskWarnBytes   = 5 << 30
	diskCritBytes   = 2 << 30

	memWarnPercent  = 90
	memCritPercent  = 95
	cpuWarnPercent  = 90
	connWarnPercent = 80
	connCritPercent = 95
	slowPing        = 500 * time.Millisecond
)

// Status of a check and of the whole server.
const (
	statusOK       = "ok"
	statusWarning  = "warning"
	statusCritical = "critical"
)

type diskInfo struct {
	total, free, avail uint64
	id                 string // the file system, to tell folders on one disk from folders on two
}

// FreeBytes returns how much the server can still write to the file system that holds path.
func FreeBytes(path string) (uint64, error) {
	d, err := readDisk(path)
	return d.avail, err
}

type cgroupInfo struct {
	version     int
	memoryUsed  uint64  // without page cache the kernel can drop
	memoryLimit uint64  // 0: none
	cpuLimit    float64 // CPUs; 0: none
	cpuUsage    time.Duration
	hasCPU      bool
}

type module struct {
	a       *app.App
	s       *sampler
	folders folderCache
}

// Mount registers GET /system/health (administrators only) and starts the sampler, which reads CPU and memory every
// 15 seconds for as long as the server runs and keeps the last hour. It runs with or without background workers:
// it measures this process's machine, which a second instance sharing the database does not share.
func Mount(priv chi.Router, a *app.App) {
	m := &module{a: a, s: newSampler(inContainer())}
	go m.s.run(context.Background())
	priv.With(auth.RequireAdmin).Get("/system/health", httpx.H(m.get))
}

// ---------------------------------------------------------------- response

type report struct {
	Status     string        `json:"status"` // the worst check: ok, warning, or critical
	Checks     []check       `json:"checks"`
	MeasuredAt time.Time     `json:"measured_at"`
	Server     serverOut     `json:"server"`
	Host       hostOut       `json:"host"`
	Container  *containerOut `json:"container"` // nil outside a container
	Disks      []diskOut     `json:"disks"`
	DataFolder *foldersOut   `json:"data_folder"` // nil until first measured
	Database   dbOut         `json:"database"`
	// UpdateBackupNeed is the free space an update needs for its backup (database, data folder, and 1 GB), when this
	// server is updated from Administration > Server updates; nil otherwise or while unknown.
	UpdateBackupNeed *uint64  `json:"update_backup_need"`
	History          []sample `json:"history"`
}

type check struct {
	Key    string `json:"key"`
	Status string `json:"status"`
	Title  string `json:"title"`
	Detail string `json:"detail,omitempty"`
}

type serverOut struct {
	Version       string    `json:"version"`
	Commit        string    `json:"commit"`
	GoVersion     string    `json:"go_version"`
	OS            string    `json:"os"`
	Arch          string    `json:"arch"`
	Hostname      string    `json:"hostname"`
	StartedAt     time.Time `json:"started_at"`
	UptimeSeconds int64     `json:"uptime_seconds"`
	Container     bool      `json:"container"`
	Workers       bool      `json:"workers"`
	MemoryRSS     *uint64   `json:"memory_rss"` // resident memory (working set on Windows); nil when unknown
	GoMemory      uint64    `json:"go_memory"`  // what the Go runtime holds from the operating system
	Goroutines    int       `json:"goroutines"`
}

type hostOut struct {
	CPUs            int         `json:"cpus"`
	CPUPercent      *float64    `json:"cpu_percent"` // the last 15 seconds; nil until the second sample
	Load            *[3]float64 `json:"load"`        // 1, 5, 15 minutes; nil on Windows
	UptimeSeconds   *int64      `json:"uptime_seconds"`
	MemoryTotal     uint64      `json:"memory_total"`
	MemoryAvailable uint64      `json:"memory_available"`
	MemoryPercent   *float64    `json:"memory_percent"` // used
	SwapTotal       uint64      `json:"swap_total"`
	SwapUsed        uint64      `json:"swap_used"`
	Error           string      `json:"error,omitempty"`
}

type containerOut struct {
	Cgroup        int      `json:"cgroup"`      // 1 or 2
	CPULimit      *float64 `json:"cpu_limit"`   // CPUs; nil without a limit
	CPUPercent    *float64 `json:"cpu_percent"` // of the limit, or of all the host's CPUs without one
	MemoryUsed    uint64   `json:"memory_used"`
	MemoryLimit   *uint64  `json:"memory_limit"`   // nil without a limit
	MemoryPercent *float64 `json:"memory_percent"` // of the limit
}

type diskOut struct {
	Roles       []string `json:"roles"` // data, update, database
	Paths       []string `json:"paths"`
	Total       uint64   `json:"total"`
	Available   uint64   `json:"available"` // what the server can still write
	Used        uint64   `json:"used"`
	UsedPercent float64  `json:"used_percent"` // used / (used + available), as df counts it
	Status      string   `json:"status"`
	Error       string   `json:"error,omitempty"`
	id          string
}

type dbOut struct {
	Version        string   `json:"version"`
	Name           string   `json:"name"`
	Host           string   `json:"host"`  // as the server reaches it: "postgres" in Docker Compose
	Local          bool     `json:"local"` // on this machine; then its disk is in Disks
	Size           *int64   `json:"size"`
	Connections    *int     `json:"connections"` // client connections to the whole Postgres server
	MaxConnections *int     `json:"max_connections"`
	PingMS         *float64 `json:"ping_ms"`
	Pool           poolOut  `json:"pool"`
	LargestTables  []table  `json:"largest_tables"`
	Error          string   `json:"error,omitempty"`
	dataDir        string
}

type poolOut struct {
	InUse int32 `json:"in_use"`
	Idle  int32 `json:"idle"`
	Max   int32 `json:"max"`
	// Waits counts, since the server started, the times a request had to wait for a free connection.
	Waits int64 `json:"waits"`
}

type table struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
	Rows  *int64 `json:"rows"` // Postgres's estimate; nil before the table is first analyzed
}

type folderOut struct {
	Name  string `json:"name"` // "" for files directly in the data folder
	Bytes uint64 `json:"bytes"`
	Files int64  `json:"files"`
}

type foldersOut struct {
	Path       string      `json:"path"`
	Bytes      uint64      `json:"bytes"`
	Files      int64       `json:"files"`
	Items      []folderOut `json:"items"` // its subfolders, largest first
	MeasuredAt time.Time   `json:"measured_at"`
	Error      string      `json:"error,omitempty"`
}

// ---------------------------------------------------------------- handler

// GET /system/health
func (m *module) get(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	now := time.Now()
	latest, history := m.s.snapshot()
	rep := &report{MeasuredAt: now, History: history}
	rep.Server = serverInfo(m.a, now)
	rep.Host = hostInfo(latest)
	rep.Container = containerInfo(m.s.container, latest)
	rep.Database = m.database(ctx)
	rep.DataFolder = m.folders.get(m.a.Cfg.DataDir)
	rep.Disks = m.disks(rep.Database)
	if m.a.Cfg.UpdateDir != "" && rep.DataFolder != nil && rep.DataFolder.Error == "" && rep.Database.Size != nil {
		need := uint64(*rep.Database.Size) + rep.DataFolder.Bytes + 1<<30
		rep.UpdateBackupNeed = &need
	}
	rep.Checks = evaluate(rep, m.s.average(now, 5*time.Minute))
	rep.Status = worst(rep.Checks)
	httpx.OK(w, rep)
	return nil
}

func serverInfo(a *app.App, now time.Time) serverOut {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	host, _ := os.Hostname()
	out := serverOut{
		Version: version.Version, Commit: version.Commit, GoVersion: runtime.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH,
		Hostname: host, StartedAt: processStart, UptimeSeconds: int64(now.Sub(processStart).Seconds()),
		Container: inContainer(), Workers: a.Cfg.Workers, GoMemory: ms.Sys, Goroutines: runtime.NumGoroutine(),
	}
	if rss := processRSS(); rss > 0 {
		out.MemoryRSS = &rss
	}
	return out
}

func hostInfo(latest *sample) hostOut {
	h := hostOut{CPUs: runtime.NumCPU(), Load: readLoad()}
	if latest != nil {
		h.CPUPercent = latest.CPU
	}
	if up, ok := hostUptime(); ok {
		s := int64(up.Seconds())
		h.UptimeSeconds = &s
	}
	mem, err := readMemory()
	if err != nil {
		h.Error = err.Error()
		return h
	}
	h.MemoryTotal, h.MemoryAvailable, h.SwapTotal = mem.total, mem.available, mem.swapTotal
	if mem.swapTotal > mem.swapFree {
		h.SwapUsed = mem.swapTotal - mem.swapFree
	}
	p := percent(mem.total-mem.available, mem.total)
	h.MemoryPercent = &p
	return h
}

func containerInfo(in bool, latest *sample) *containerOut {
	if !in {
		return nil
	}
	cg, err := readCgroup()
	if err != nil {
		return nil
	}
	c := &containerOut{Cgroup: cg.version, MemoryUsed: cg.memoryUsed}
	if cg.cpuLimit > 0 {
		v := cg.cpuLimit
		c.CPULimit = &v
	}
	if latest != nil {
		c.CPUPercent = latest.ContainerCPU
	}
	if cg.memoryLimit > 0 {
		l := cg.memoryLimit
		p := percent(cg.memoryUsed, l)
		c.MemoryLimit, c.MemoryPercent = &l, &p
	}
	return c
}

// disks measures the file systems the server and (when it runs on this machine) Postgres write to, one entry per
// file system.
func (m *module) disks(db dbOut) []diskOut {
	type place struct{ role, path string }
	places := []place{{"data", absPath(m.a.Cfg.DataDir)}}
	if m.a.Cfg.UpdateDir != "" {
		places = append(places, place{"update", absPath(m.a.Cfg.UpdateDir)})
	}
	if db.Local && db.dataDir != "" {
		if _, err := os.Stat(db.dataDir); err == nil {
			places = append(places, place{"database", db.dataDir})
		}
	}
	var out []diskOut
	for _, p := range places {
		d, err := readDisk(p.path)
		if err != nil {
			out = append(out, diskOut{Roles: []string{p.role}, Paths: []string{p.path}, Status: statusWarning, Error: err.Error()})
			continue
		}
		merged := false
		for i := range out {
			if d.id != "" && out[i].id == d.id {
				out[i].Roles = append(out[i].Roles, p.role)
				out[i].Paths = append(out[i].Paths, p.path)
				merged = true
				break
			}
		}
		if merged {
			continue
		}
		used := d.total - d.free
		o := diskOut{Roles: []string{p.role}, Paths: []string{p.path}, Total: d.total, Available: d.avail, Used: used, id: d.id}
		o.UsedPercent = percent(used, used+d.avail)
		o.Status = diskStatus(o)
		out = append(out, o)
	}
	return out
}

func diskStatus(d diskOut) string {
	freePct := 100 - d.UsedPercent
	switch {
	case d.Available < diskCritBytes || freePct < diskCritPercent:
		return statusCritical
	case d.Available < diskWarnBytes || freePct < diskWarnPercent:
		return statusWarning
	}
	return statusOK
}

func absPath(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		return a
	}
	return p
}

// ---------------------------------------------------------------- database

func (m *module) database(ctx context.Context) dbOut {
	cfg := m.a.DB.Config().ConnConfig
	d := dbOut{Name: cfg.Database, Host: cfg.Host, Local: isLocalHost(cfg.Host)}
	st := m.a.DB.Stat()
	d.Pool = poolOut{InUse: st.AcquiredConns(), Idle: st.IdleConns(), Max: st.MaxConns(), Waits: st.EmptyAcquireCount()}

	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	start := time.Now()
	if err := m.a.DB.Ping(ctx); err != nil {
		d.Error = err.Error()
		return d
	}
	ms := float64(time.Since(start).Microseconds()) / 1000
	d.PingMS = &ms

	var size int64
	var conns, maxConns int
	var dataDir *string
	err := m.a.DB.QueryRow(ctx, statsSQL).
		Scan(&d.Version, &size, &conns, &maxConns, &dataDir)
	if err != nil {
		d.Error = err.Error()
		return d
	}
	d.Size, d.Connections, d.MaxConnections = &size, &conns, &maxConns
	if dataDir != nil {
		d.dataDir = *dataDir
	}

	rows, err := m.a.DB.Query(ctx, `select c.relname, pg_total_relation_size(c.oid), c.reltuples::bigint
		from pg_class c join pg_namespace n on n.oid = c.relnamespace
		where c.relkind in ('r', 'm', 'p') and n.nspname = 'public'
		order by 2 desc limit 8`)
	if err != nil {
		d.Error = err.Error()
		return d
	}
	defer rows.Close()
	d.LargestTables = []table{}
	for rows.Next() {
		var t table
		var est int64
		if err := rows.Scan(&t.Name, &t.Bytes, &est); err != nil {
			d.Error = err.Error()
			return d
		}
		if est >= 0 {
			t.Rows = &est
		}
		d.LargestTables = append(d.LargestTables, t)
	}
	if err := rows.Err(); err != nil {
		d.Error = err.Error()
	}
	return d
}

// statsSQL reads Postgres's version, the database's size, the connections in use and allowed, and where Postgres keeps
// its files. Reading data_directory without superuser or pg_read_all_settings is an error, so it is asked for only
// with them (pg_has_role is true for superusers); otherwise it is null and the database's disk is not measured.
const statsSQL = `select current_setting('server_version'), pg_database_size(current_database()),
	(select count(*) from pg_stat_activity where backend_type = 'client backend')::int,
	current_setting('max_connections')::int,
	case when pg_has_role(current_user, 'pg_read_all_settings', 'usage') then current_setting('data_directory') end`

// isLocalHost reports whether the database runs on this machine: a loopback address or a Unix socket. In Docker
// Compose it is "postgres", another container.
func isLocalHost(h string) bool {
	if h == "" || strings.HasPrefix(h, "/") || strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// ---------------------------------------------------------------- data folder sizes

// folderCache measures the data folder's subfolders in the background, at most every ten minutes: walking a large
// file store on every refresh would cost more than the page is worth.
type folderCache struct {
	mu      sync.Mutex
	val     *foldersOut
	running chan struct{} // closed when the measurement in progress ends; nil when none runs
}

func (c *folderCache) get(dir string) *foldersOut {
	c.mu.Lock()
	val, running := c.val, c.running
	if running == nil && (val == nil || time.Since(val.MeasuredAt) > folderTTL) {
		running = make(chan struct{})
		c.running = running
		go func() {
			out := measureFolders(dir)
			c.mu.Lock()
			c.val, c.running = out, nil
			c.mu.Unlock()
			close(running)
		}()
	}
	c.mu.Unlock()
	if val != nil {
		return val
	}
	// The first time, wait a little: a small data folder is measured at once.
	select {
	case <-running:
	case <-time.After(3 * time.Second):
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.val
}

func measureFolders(dir string) *foldersOut {
	out := &foldersOut{Path: absPath(dir), Items: []folderOut{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		out.Error, out.MeasuredAt = err.Error(), time.Now()
		return out
	}
	loose := folderOut{}
	for _, e := range entries {
		if !e.IsDir() {
			if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
				loose.Bytes += uint64(info.Size())
				loose.Files++
			}
			continue
		}
		f := folderOut{Name: e.Name()}
		_ = filepath.WalkDir(filepath.Join(dir, e.Name()), func(_ string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil // an unreadable folder is skipped, not fatal
			}
			if info, err := d.Info(); err == nil && info.Mode().IsRegular() {
				f.Bytes += uint64(info.Size())
				f.Files++
			}
			return nil
		})
		out.Items = append(out.Items, f)
	}
	if loose.Files > 0 {
		out.Items = append(out.Items, loose)
	}
	sort.Slice(out.Items, func(i, j int) bool { return out.Items[i].Bytes > out.Items[j].Bytes })
	for _, f := range out.Items {
		out.Bytes += f.Bytes
		out.Files += f.Files
	}
	out.MeasuredAt = time.Now()
	return out
}
