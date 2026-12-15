package rmm

// A device's software as one row per app (docs/api/rmm.md, "Software"): a Chocolatey package and the installed
// program it put there are one app, the packages it pulled in (7zip.install, extensions) fold into it, and two
// installs of the same app on one device are flagged, with a plan to replace them with the Chocolatey package.
//
// Programs belong to a package by the package list's names (matchCatalog), an earlier repository lookup, or, among
// the packages installed on the device, a package ID that the program's name spells or starts
// ("LibreOffice 26.8.3.1" is libreoffice-fresh).

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// swItem is one row of device_software.
type swItem struct {
	Name        string  `json:"name"`
	Version     *string `json:"version"`
	Publisher   *string `json:"publisher"`
	InstallDate *string `json:"install_date"`
	Source      string  `json:"source"`
	PackageID   *string `json:"package_id"`
	SizeBytes   *int64  `json:"size_bytes"`
	IconHash    *string `json:"icon_hash"`
}

func (s swItem) version() string {
	if s.Version == nil {
		return ""
	}
	return *s.Version
}

func (s swItem) packageID() string {
	if s.PackageID == nil {
		return ""
	}
	return strings.ToLower(*s.PackageID)
}

// swProgram names an installed program the way the inventory reported it.
type swProgram struct {
	Name    string  `json:"name"`
	Version *string `json:"version"`
}

func (s swItem) program() swProgram { return swProgram{Name: s.Name, Version: s.Version} }

func (p swProgram) label() string {
	if p.Version == nil || *p.Version == "" {
		return p.Name
	}
	return p.Name + " " + *p.Version
}

// swReplace is what "Replace with Chocolatey" does on a device: remove these programs, then install the package
// (again, with force, when it is installed already).
type swReplace struct {
	Package string      `json:"package"`
	Remove  []swProgram `json:"remove"`
	Force   bool        `json:"force"`
}

// swApp is one row of a device's software list. A row for a program that a Chocolatey package manages shows the
// program, with the package beside it.
type swApp struct {
	swItem
	// Managed: a Chocolatey package on the device put this program there (package_id names it).
	Managed        bool    `json:"managed"`
	PackageVersion *string `json:"package_version"`
	// Packages folded into this row: the package's .install or .portable variant, Chocolatey's extensions.
	Includes []string `json:"includes"`
	// Other installs of the same app on this device, which Replace removes.
	Duplicates []swProgram `json:"duplicates"`
	// Programs of the same package for another architecture (both redistributables of vcredist140): not duplicates.
	Also    []swProgram `json:"also"`
	Replace *swReplace  `json:"replace"`
	// What the list's search matches.
	search []string
}

// softwareLinker tells which package an installed program belongs to.
type softwareLinker struct {
	entries []chocoEntry
	listed  map[string]int
	looked  map[string]chocoLooked
}

func (m *module) newSoftwareLinker(ctx context.Context, items []swItem) (*softwareLinker, error) {
	entries, err := m.loadChocoCatalog(ctx)
	if err != nil {
		return nil, err
	}
	var programs []installedProgram
	for _, it := range items {
		if it.Source == "registry" {
			programs = append(programs, installedProgram{source: "registry", name: it.Name})
		}
	}
	looked, err := m.chocoNameMatches(ctx, programs)
	if err != nil {
		return nil, err
	}
	l := &softwareLinker{entries: entries, listed: map[string]int{}, looked: looked}
	for i, e := range entries {
		l.listed[e.id] = i
	}
	return l, nil
}

func stripVariant(id string) string {
	return strings.TrimSuffix(strings.TrimSuffix(id, ".install"), ".portable")
}

// link returns the package an installed program belongs to, by its base name: a package installed on the device
// (mains) if one fits, else the package the package list or a repository lookup names, else "".
func (l *softwareLinker) link(base string, mains map[string]bool) string {
	if base == "" {
		return ""
	}
	known := matchCatalog(l.entries, base)
	if known == "" {
		if lk, ok := l.looked[base]; ok {
			known = strings.ToLower(lk.packageID)
		}
	}
	if known != "" {
		known = chocoMainPackage(known, l.listed, mains)
		if mains[known] {
			return known
		}
	}
	// A package on the device whose ID the name spells ("Google Chrome", googlechrome) or starts ("LibreOffice",
	// libreoffice-fresh; "Notepad++", notepadplusplus). Only that way round: "Microsoft Edge WebView2 Runtime" is
	// not microsoft-edge.
	c := compactName(base)
	ids := make([]string, 0, len(mains))
	for id := range mains {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		mc := compactName(stripVariant(id))
		if mc == c || (len(c) >= 5 && strings.HasPrefix(mc, c)) {
			return id
		}
	}
	return known
}

// softwareArch is the architecture a program's name states ("x64", "x86", "arm64"), or "" when it states none.
func softwareArch(name string) string {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "arm64"):
		return "arm64"
	case strings.Contains(n, "x64"), strings.Contains(n, "64-bit"), strings.Contains(n, "64 bit"), strings.Contains(n, "amd64"), strings.Contains(n, "win64"):
		return "x64"
	case strings.Contains(n, "x86"), strings.Contains(n, "32-bit"), strings.Contains(n, "32 bit"), strings.Contains(n, "win32"):
		return "x86"
	}
	return ""
}

// sameArch: two programs can be the same install when their names state the same architecture, or either states none.
func sameArch(a, b string) bool {
	x, y := softwareArch(a), softwareArch(b)
	return x == "" || y == "" || x == y
}

// versionParts are a version's numbers without trailing zeros: "26.06" and "26.6.0" are both [26 6].
func versionParts(v string) []int {
	var out []int
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r < '0' || r > '9' }) {
		n, err := strconv.Atoi(f)
		if err != nil {
			return nil
		}
		out = append(out, n)
	}
	for len(out) > 0 && out[len(out)-1] == 0 {
		out = out[:len(out)-1]
	}
	return out
}

// sameVersion reports whether a program's version is the package's, as far as the shorter one goes ("26.8.3.1" is
// LibreOffice's 26.8.3 package).
func sameVersion(program, pkg string) bool {
	a, b := versionParts(program), versionParts(pkg)
	if len(a) == 0 || len(b) == 0 {
		return false
	}
	n := min(len(a), len(b))
	return slices.Equal(a[:n], b[:n])
}

// groupSoftware turns a device's inventory into one row per app, sorted by name.
func groupSoftware(items []swItem, l *softwareLinker) []swApp {
	// Packages on the device, and the main package each one counts toward.
	versions := map[string]*string{}
	for _, it := range items {
		if it.Source == "choco" && it.packageID() != "" {
			versions[it.packageID()] = it.Version
		}
	}
	installed := map[string]bool{}
	for id := range versions {
		installed[id] = true
	}
	mainOf := func(id string) string { return chocoMainPackage(id, l.listed, installed) }
	mains := map[string]bool{}
	for id := range versions {
		if !chocoDependency(id) && mainOf(id) == id {
			mains[id] = true
		}
	}

	type group struct {
		pkg      *swItem
		includes []string
		programs []swItem
	}
	groups := map[string]*group{}
	get := func(id string) *group {
		g := groups[id]
		if g == nil {
			g = &group{}
			groups[id] = g
		}
		return g
	}
	var rows []swApp
	var deps []string
	for _, it := range items {
		switch {
		case it.Source == "choco" && it.packageID() != "":
			id := it.packageID()
			switch {
			case chocoDependency(id) && id != "chocolatey":
				deps = append(deps, id)
			case mainOf(id) != id:
				get(mainOf(id)).includes = append(get(mainOf(id)).includes, id)
			default:
				item := it
				get(id).pkg = &item
			}
		case it.Source == "registry":
			if id := l.link(softwareBaseName(it.Name), mains); id != "" {
				get(id).programs = append(get(id).programs, it)
				continue
			}
			rows = append(rows, swApp{swItem: it, search: []string{it.Name}})
		default:
			rows = append(rows, swApp{swItem: it, search: []string{it.Name, it.packageID()}})
		}
	}
	// Chocolatey's own extensions and the Windows updates it installs for itself fold into Chocolatey's row.
	if len(deps) > 0 {
		if g := groups["chocolatey"]; g != nil && g.pkg != nil {
			g.includes = append(g.includes, deps...)
		} else {
			for _, it := range items {
				if it.Source == "choco" && slices.Contains(deps, it.packageID()) {
					rows = append(rows, swApp{swItem: it, search: []string{it.Name}})
				}
			}
		}
	}

	for id, g := range groups {
		slices.Sort(g.includes)
		if len(g.programs) == 0 {
			if g.pkg == nil {
				continue
			}
			rows = append(rows, swApp{swItem: *g.pkg, Includes: g.includes, search: append([]string{g.pkg.Name}, g.includes...)})
			continue
		}
		// The program the package manages: the one at the package's version (or its variant's), else the newest.
		managed := g.pkg != nil
		pkgVersion := versions[id]
		for _, inc := range g.includes {
			if v := versions[inc]; v != nil && isVariant(inc) {
				pkgVersion = v
			}
		}
		slices.SortStableFunc(g.programs, func(a, b swItem) int { return -cmpNatural(a.version(), b.version()) })
		keep := 0
		if managed && pkgVersion != nil {
			for i, p := range g.programs {
				if sameVersion(p.version(), *pkgVersion) {
					keep = i
					break
				}
			}
		}
		primary := g.programs[keep]
		row := swApp{swItem: primary, Includes: g.includes, search: append([]string{primary.Name, id}, g.includes...)}
		var dups []swProgram
		for i, p := range g.programs {
			row.search = append(row.search, p.Name)
			if i == keep {
				continue
			}
			if sameArch(p.Name, primary.Name) {
				dups = append(dups, p.program())
			} else {
				row.Also = append(row.Also, p.program())
			}
		}
		row.Duplicates = dups
		if managed {
			pid := id
			row.Managed, row.PackageID, row.PackageVersion, row.Source = true, &pid, pkgVersion, "choco"
			if len(dups) > 0 {
				row.Replace = &swReplace{Package: id, Remove: dups, Force: true}
			}
		} else if validPackageID(id) {
			// Installed some other way: Replace removes it (and its duplicates), then installs the package.
			row.Replace = &swReplace{Package: id, Remove: append([]swProgram{primary.program()}, dups...)}
		}
		rows = append(rows, row)
	}
	for i := range rows {
		if rows[i].Includes == nil {
			rows[i].Includes = []string{}
		}
		if rows[i].Duplicates == nil {
			rows[i].Duplicates = []swProgram{}
		}
		if rows[i].Also == nil {
			rows[i].Also = []swProgram{}
		}
	}
	slices.SortFunc(rows, func(a, b swApp) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), cmpNatural(a.version(), b.version()))
	})
	return rows
}

// matches reports whether a row matches the list's search text (name, publisher, package IDs, folded programs).
func (a swApp) matches(q string) bool {
	if q == "" {
		return true
	}
	q = strings.ToLower(q)
	if a.Publisher != nil && strings.Contains(strings.ToLower(*a.Publisher), q) {
		return true
	}
	for _, s := range a.search {
		if strings.Contains(strings.ToLower(s), q) {
			return true
		}
	}
	return false
}

// deviceSoftwareItems reads a device's inventory.
func (m *module) deviceSoftwareItems(ctx context.Context, deviceID int64) ([]swItem, error) {
	rows, err := m.a.DB.Query(ctx, `select name, nullif(version, ''), publisher, install_date::text, source, package_id, size_bytes, icon_hash
		from device_software where device_id = $1 order by lower(name) limit 5000`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []swItem
	for rows.Next() {
		var it swItem
		if err := rows.Scan(&it.Name, &it.Version, &it.Publisher, &it.InstallDate, &it.Source, &it.PackageID, &it.SizeBytes, &it.IconHash); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// deviceApps is a device's software, one row per app.
func (m *module) deviceApps(ctx context.Context, deviceID int64) ([]swApp, error) {
	items, err := m.deviceSoftwareItems(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	l, err := m.newSoftwareLinker(ctx, items)
	if err != nil {
		return nil, err
	}
	return groupSoftware(items, l), nil
}

// ---------------------------------------------------------------- replacing with the Chocolatey package

// replaceMinAgent is the first agent version with the software_replace job.
const replaceMinAgent = "0.1.34"

// maxReplacePrograms is the most programs one replace removes (the agent's limit too).
const maxReplacePrograms = 20

// agentCan reports whether a device's agent runs a job that needs a capability: the connected agent announced it,
// or, while the device is offline, the version it last reported has it. The second value is that version.
func (m *module) agentCan(ctx context.Context, deviceID int64, capability, minVersion string) (bool, string, error) {
	if c := m.hub.get(deviceID); c != nil {
		return c.caps[capability], c.version, nil
	}
	var version string
	if err := m.a.DB.QueryRow(ctx, `select coalesce(agent_version, '') from devices where id = $1`, deviceID).Scan(&version); err != nil {
		return false, "", err
	}
	return version != "" && cmpVersion(version, minVersion) >= 0, version, nil
}

// removable is the programs a replace may remove for a package on a device: those of the package's row (the program
// and its duplicates), and whether the package is installed already.
func removable(apps []swApp, pkg string) (programs []swProgram, managed, found bool) {
	for _, a := range apps {
		switch {
		case a.Managed && a.packageID() == pkg:
			return append([]swProgram{a.program()}, a.Duplicates...), true, true
		case a.Replace != nil && a.Replace.Package == pkg:
			return a.Replace.Remove, false, true
		}
	}
	return nil, false, false
}

// POST /rmm/devices/{id}/software/replace {package, remove: [{name, version}]}: removes the programs (other installs
// of the package's app on this device), then installs the package, or installs it again when it is installed.
func (m *module) replaceSoftware(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Package string      `json:"package"`
		Remove  []swProgram `json:"remove"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	pkg := strings.ToLower(strings.TrimSpace(in.Package))
	if !validPackageID(pkg) {
		return httpx.BadRequest("package must be a Chocolatey package id (letters, digits, dot, dash, underscore)")
	}
	if len(in.Remove) == 0 {
		return httpx.BadRequest("choose at least one program to remove; to install the package alone, use Install package")
	}
	if len(in.Remove) > maxReplacePrograms {
		return httpx.BadRequest(fmt.Sprintf("at most %d programs can be removed at a time", maxReplacePrograms))
	}
	dev, err := m.deviceBrief(ctx, id)
	if err != nil {
		return err
	}
	if dev.Approval != "approved" {
		return httpx.BadRequest("the device is not approved")
	}
	ok, version, err := m.agentCan(ctx, id, "software_replace", replaceMinAgent)
	if err != nil {
		return err
	}
	if !ok {
		return httpx.BadRequest(fmt.Sprintf("this device's agent (%s) cannot replace programs; it needs agent %s or later",
			nonEmpty(version, "version unknown"), replaceMinAgent))
	}
	apps, err := m.deviceApps(ctx, id)
	if err != nil {
		return err
	}
	allowed, managed, found := removable(apps, pkg)
	if !found {
		return httpx.BadRequest("nothing on this device is an install of " + pkg)
	}
	seen := map[string]bool{}
	var labels []string
	for _, p := range in.Remove {
		label := p.label()
		ok := slices.ContainsFunc(allowed, func(a swProgram) bool { return a.Name == p.Name && ptrEq(a.Version, p.Version) })
		if !ok {
			return httpx.BadRequest(fmt.Sprintf("%s is not an install of %s on this device", label, pkg))
		}
		if !seen[label] {
			seen[label] = true
			labels = append(labels, label)
		}
	}
	jobID, err := m.createJob(ctx, jobSpec{DeviceID: id, CreatedBy: auth.From(ctx).ID, Kind: "software_replace",
		Name: "Replace with Chocolatey: " + pkg, Timeout: 3600,
		Payload: map[string]any{"package": pkg, "remove": in.Remove, "force": managed}})
	if err != nil {
		return err
	}
	m.a.Audit(r, "run", "device", id, dev.ClientID, fmt.Sprintf("Replace with Chocolatey on %s: remove %s, then install %s",
		dev.Name, strings.Join(labels, ", "), pkg))
	httpx.OK(w, map[string]any{"job_id": jobID, "online": m.hub.online(id)})
	return nil
}

func ptrEq(a, b *string) bool {
	return (a == nil || *a == "") == (b == nil || *b == "") && (a == nil || b == nil || *a == *b)
}

// ---------------------------------------------------------------- duplicates across devices

type swDuplicateDevice struct {
	DeviceID   int64      `json:"device_id"`
	Name       string     `json:"name"`
	ClientID   int64      `json:"client_id"`
	ClientName string     `json:"client_name"`
	Online     bool       `json:"online"`
	Keep       swProgram  `json:"keep"`
	Managed    bool       `json:"managed"`
	Replace    *swReplace `json:"replace"`
}

type swDuplicate struct {
	Package  string              `json:"package"`
	Name     string              `json:"name"`
	IconHash *string             `json:"icon_hash"`
	Devices  []swDuplicateDevice `json:"devices"`
}

// GET /rmm/software/duplicates?client_id=: apps installed more than once on a device, by package, with each device's
// replace plan. Most devices first.
func (m *module) softwareDuplicates(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	clientID, _ := httpx.QInt64(r, "client_id")
	// Devices with two programs whose names start alike: the only ones that can have a duplicate.
	var ids []int64
	rows, err := m.a.DB.Query(ctx, `select distinct s.device_id from device_software s join devices d on d.id = s.device_id
		where s.source = 'registry' and d.approval = 'approved' and ($1 = 0 or d.client_id = $1) and ($2::bigint[] is null or d.client_id = any($2))
		group by s.device_id, lower(split_part(btrim(s.name), ' ', 1)) having count(*) > 1`, clientID, access.Clients(r))
	if err != nil {
		return err
	}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	out := []swDuplicate{}
	if len(ids) == 0 {
		httpx.OK(w, httpx.List{Items: out, Total: 0})
		return nil
	}
	byDevice := map[int64][]swItem{}
	var all []swItem
	rows, err = m.a.DB.Query(ctx, `select device_id, name, nullif(version, ''), publisher, install_date::text, source, package_id, size_bytes, icon_hash
		from device_software where device_id = any($1)`, ids)
	if err != nil {
		return err
	}
	for rows.Next() {
		var d int64
		var it swItem
		if err := rows.Scan(&d, &it.Name, &it.Version, &it.Publisher, &it.InstallDate, &it.Source, &it.PackageID, &it.SizeBytes, &it.IconHash); err != nil {
			rows.Close()
			return err
		}
		byDevice[d] = append(byDevice[d], it)
		all = append(all, it)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	l, err := m.newSoftwareLinker(ctx, all)
	if err != nil {
		return err
	}
	type devInfo struct {
		name, client string
		clientID     int64
	}
	info := map[int64]devInfo{}
	drows, err := m.a.DB.Query(ctx, `select d.id, coalesce(d.display_name, d.hostname), d.client_id, coalesce(c.name, '')
		from devices d left join clients c on c.id = d.client_id where d.id = any($1)`, ids)
	if err != nil {
		return err
	}
	for drows.Next() {
		var id int64
		var di devInfo
		if err := drows.Scan(&id, &di.name, &di.clientID, &di.client); err != nil {
			drows.Close()
			return err
		}
		info[id] = di
	}
	drows.Close()
	if err := drows.Err(); err != nil {
		return err
	}
	names := map[string]string{}
	for _, e := range l.entries {
		names[e.id] = e.name
	}
	byPackage := map[string]*swDuplicate{}
	for _, id := range ids {
		for _, a := range groupSoftware(byDevice[id], l) {
			if len(a.Duplicates) == 0 || a.Replace == nil {
				continue
			}
			pkg := a.Replace.Package
			dup := byPackage[pkg]
			if dup == nil {
				dup = &swDuplicate{Package: pkg, Name: cmp.Or(names[pkg], pkg)}
				byPackage[pkg] = dup
			}
			if dup.IconHash == nil {
				dup.IconHash = a.IconHash
			}
			di := info[id]
			dup.Devices = append(dup.Devices, swDuplicateDevice{DeviceID: id, Name: di.name, ClientID: di.clientID, ClientName: di.client,
				Online: m.hub.online(id), Keep: a.program(), Managed: a.Managed, Replace: a.Replace})
		}
	}
	for _, d := range byPackage {
		slices.SortFunc(d.Devices, func(a, b swDuplicateDevice) int {
			return strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
		})
		out = append(out, *d)
	}
	slices.SortFunc(out, func(a, b swDuplicate) int {
		return cmp.Or(len(b.Devices)-len(a.Devices), strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)))
	})
	httpx.OK(w, httpx.List{Items: out, Total: int64(len(out))})
	return nil
}
