package rmm

// Packages found on devices: Chocolatey's own inventory, plus programs installed some other way, matched to a package
// by the package list's installed names, its names and IDs, or (in the background) the community repository.

import (
	"context"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"kajigger/internal/access"
	"kajigger/internal/httpx"
)

const (
	// Repository lookups per run, and the pause between two of them, to stay well inside the repository's limits.
	chocoLookupBatch = 40
	chocoLookupGap   = time.Second
	// How long a lookup stands before the name is looked up again.
	chocoMatchFresh   = 30 * 24 * time.Hour
	chocoNoMatchFresh = 7 * 24 * time.Hour
)

// chocoSettings is the "choco" setting. LookUpInstalled (on unless switched off) lets the server send the names of
// installed programs that match nothing in the package list to the community repository, to find their package.
type chocoSettings struct {
	LookUpInstalled *bool `json:"lookup_installed"`
}

type chocoKnown struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Category *string `json:"category"`
	// In the package list (otherwise only found on devices).
	Listed  bool `json:"listed"`
	Devices int  `json:"devices"`
	// The name most of those devices list the program under, when it was found as an installed program.
	SeenAs *string `json:"seen_as"`
}

type chocoEntry struct {
	id       string
	name     string
	category *string
	hidden   bool
	patterns []chocoPattern
}

type chocoPattern struct {
	text   string
	prefix bool
}

// installedProgram is one name on the devices in scope.
type installedProgram struct {
	source, packageID, name string
	devices                 []int64
}

// GET /rmm/choco/packages?client_id=: the package list and the packages found on devices (of one client when
// client_id is given), most used first. The browser filters this list as the technician types.
func (m *module) chocoPackages(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var clientID *int64
	if id, ok := httpx.QInt64(r, "client_id"); ok {
		clientID = &id
	}
	entries, err := m.loadChocoCatalog(ctx)
	if err != nil {
		return err
	}
	rows, err := m.a.DB.Query(ctx, `select s.source, lower(coalesce(s.package_id, '')), s.name, array_agg(distinct s.device_id)
		from device_software s join devices d on d.id = s.device_id
		where s.source in ('choco', 'registry') and ($1::bigint is null or d.client_id = $1)
			and ($2::bigint[] is null or d.client_id = any($2))
		group by 1, 2, 3`, clientID, access.Clients(r))
	if err != nil {
		return err
	}
	var programs []installedProgram
	for rows.Next() {
		var p installedProgram
		if err := rows.Scan(&p.source, &p.packageID, &p.name, &p.devices); err != nil {
			rows.Close()
			return err
		}
		programs = append(programs, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	looked, err := m.chocoNameMatches(ctx, programs)
	if err != nil {
		return err
	}
	items, unknown := chocoSuggestions(entries, programs, looked)
	if len(unknown) > 0 && m.chocoLookUpOn(ctx) {
		m.lookUpInstalled(unknown)
	}
	httpx.OK(w, map[string]any{"items": items})
	return nil
}

func (m *module) loadChocoCatalog(ctx context.Context) ([]chocoEntry, error) {
	rows, err := m.a.DB.Query(ctx, `select lower(package_id), name, category, hidden, installed_as from choco_catalog order by id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []chocoEntry
	for rows.Next() {
		var e chocoEntry
		var installed []string
		if err := rows.Scan(&e.id, &e.name, &e.category, &e.hidden, &installed); err != nil {
			return nil, err
		}
		e.patterns = chocoPatterns(e.name, installed)
		out = append(out, e)
	}
	return out, rows.Err()
}

// chocoPatterns are the installed names an entry matches: its own name, and each name it lists.
func chocoPatterns(name string, installed []string) []chocoPattern {
	out := []chocoPattern{{text: softwareBaseName(name)}}
	for _, s := range installed {
		s = strings.TrimSpace(s)
		p := chocoPattern{prefix: strings.HasSuffix(s, "*")}
		if p.text = softwareBaseName(strings.TrimSuffix(s, "*")); p.text != "" {
			out = append(out, p)
		}
	}
	return out
}

type chocoLooked struct {
	packageID, title string
	fresh            bool
}

// chocoNameMatches returns the repository lookups already made for the installed programs' names.
func (m *module) chocoNameMatches(ctx context.Context, programs []installedProgram) (map[string]chocoLooked, error) {
	names := []string{}
	for _, p := range programs {
		if p.source == "registry" {
			names = append(names, softwareBaseName(p.name))
		}
	}
	out := map[string]chocoLooked{}
	if len(names) == 0 {
		return out, nil
	}
	rows, err := m.a.DB.Query(ctx, `select name, coalesce(package_id, ''), coalesce(title, ''), checked_at from choco_name_matches where name = any($1)`, names)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var l chocoLooked
		var at time.Time
		if err := rows.Scan(&name, &l.packageID, &l.title, &at); err != nil {
			return nil, err
		}
		fresh := chocoNoMatchFresh
		if l.packageID != "" {
			fresh = chocoMatchFresh
		}
		l.fresh = time.Since(at) < fresh
		out[name] = l
	}
	return out, rows.Err()
}

// chocoSuggestions merges the package list with what devices have installed. It returns the visible list entries and
// the packages found on devices that are not in the list (hidden entries are left out entirely), most devices first,
// then list entries in their order. unknown holds installed names nothing matched and no fresh lookup covers, most
// devices first.
func chocoSuggestions(entries []chocoEntry, programs []installedProgram, looked map[string]chocoLooked) (items []chocoKnown, unknown []string) {
	byID := map[string]int{}
	for i, e := range entries {
		byID[e.id] = i
	}
	type found struct {
		devices map[int64]bool
		seen    map[string]int
		name    string
	}
	finds := map[string]*found{}
	add := func(id, name string, seenAs string, devices []int64) {
		f := finds[id]
		if f == nil {
			f = &found{devices: map[int64]bool{}, seen: map[string]int{}, name: name}
			finds[id] = f
		}
		for _, d := range devices {
			f.devices[d] = true
		}
		if seenAs != "" {
			f.seen[seenAs] += len(devices)
		}
	}
	chocoIDs := map[string]bool{}
	for _, p := range programs {
		if p.source == "choco" {
			chocoIDs[p.packageID] = true
		}
	}
	unknownDevices := map[string]int{}
	for _, p := range programs {
		if p.source == "choco" {
			if validPackageID(p.packageID) && !chocoDependency(p.packageID) {
				add(chocoMainPackage(p.packageID, byID, chocoIDs), p.name, "", p.devices)
			}
			continue
		}
		base := softwareBaseName(p.name)
		if base == "" {
			continue
		}
		if id := matchCatalog(entries, base); id != "" {
			add(id, "", p.name, p.devices)
			continue
		}
		l, ok := looked[base]
		if ok && l.packageID != "" {
			add(l.packageID, l.title, p.name, p.devices)
		}
		if !ok || !l.fresh {
			unknownDevices[base] += len(p.devices)
		}
	}
	for _, e := range entries {
		if e.hidden {
			continue
		}
		k := chocoKnown{ID: e.id, Name: e.name, Category: e.category, Listed: true}
		if f := finds[e.id]; f != nil {
			k.Devices, k.SeenAs = len(f.devices), mostSeen(f.seen)
		}
		items = append(items, k)
	}
	for id, f := range finds {
		if _, listed := byID[id]; listed {
			continue
		}
		name := f.name
		if name == "" {
			name = id
		}
		items = append(items, chocoKnown{ID: id, Name: name, Devices: len(f.devices), SeenAs: mostSeen(f.seen)})
	}
	slices.SortStableFunc(items, func(a, b chocoKnown) int {
		switch {
		case a.Devices != b.Devices:
			return b.Devices - a.Devices
		case a.Listed != b.Listed:
			if a.Listed {
				return -1
			}
			return 1
		case a.Listed:
			return byID[a.ID] - byID[b.ID]
		}
		return strings.Compare(a.ID, b.ID)
	})
	for name := range unknownDevices {
		unknown = append(unknown, name)
	}
	slices.SortFunc(unknown, func(a, b string) int {
		if unknownDevices[a] != unknownDevices[b] {
			return unknownDevices[b] - unknownDevices[a]
		}
		return strings.Compare(a, b)
	})
	return items, unknown
}

var chocoKBPackage = regexp.MustCompile(`^kb\d+$`)

// chocoDependency reports a package Chocolatey installs for itself or as another package's dependency: Chocolatey,
// its extensions, and Windows updates. Nobody picks those to install.
func chocoDependency(id string) bool {
	return id == "chocolatey" || strings.HasSuffix(id, ".extension") || chocoKBPackage.MatchString(id)
}

// chocoMainPackage counts a .install or .portable package toward its main package (7zip.install toward 7zip) when
// the main package is in the list or on devices: installing the main package is what installs the variant.
func chocoMainPackage(id string, listed map[string]int, onDevices map[string]bool) string {
	if !isVariant(id) {
		return id
	}
	main := strings.TrimSuffix(strings.TrimSuffix(id, ".install"), ".portable")
	if _, ok := listed[main]; ok || onDevices[main] {
		return main
	}
	return id
}

func mostSeen(seen map[string]int) *string {
	best, n := "", 0
	for name, c := range seen {
		if c > n || (c == n && name < best) {
			best, n = name, c
		}
	}
	if best == "" {
		return nil
	}
	return &best
}

// matchCatalog finds the package list entry an installed program (by its base name) belongs to: an entry whose name
// or one of whose installed names matches, else one whose package ID is the name without spaces and punctuation
// ("Google Chrome" is googlechrome). Hidden entries match too, so a removed package stays out of the suggestions.
func matchCatalog(entries []chocoEntry, base string) string {
	for _, e := range entries {
		for _, p := range e.patterns {
			if matchesInstalled(base, p) {
				return e.id
			}
		}
	}
	compact := compactName(base)
	for _, e := range entries {
		if compact != "" && compactName(e.id) == compact {
			return e.id
		}
	}
	return ""
}

// matchesInstalled compares a program's base name with an installed name: equal, or for a name written with a
// trailing *, starting with it at a word boundary ("Java 8 Update*" matches "Java 8 Update 401").
func matchesInstalled(base string, p chocoPattern) bool {
	if p.text == "" {
		return false
	}
	if !p.prefix {
		return base == p.text
	}
	if !strings.HasPrefix(base, p.text) {
		return false
	}
	if len(base) == len(p.text) {
		return true
	}
	next, _ := utf8.DecodeRuneInString(base[len(p.text):])
	return !unicode.IsLetter(next) && !unicode.IsDigit(next)
}

func compactName(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return unicode.ToLower(r)
		}
		return -1
	}, s)
}

var (
	softwareBracketed = regexp.MustCompile(`\s*[\(\[][^\)\]]*[\)\]]`)
	// " - 14.38.33130", " - en-us"
	softwareDashTail = regexp.MustCompile(`\s+-\s+(v?\d[\w.+\-]*|[a-z]{2}(-[a-z]{2,4})?)$`)
	softwareVersion  = regexp.MustCompile(`^(v?\d+(\.\d+)+([.+\-_][a-z0-9.+\-_]*)?|\d{4,})$`)
	softwareNoise    = map[string]bool{"x64": true, "x86": true, "64-bit": true, "32-bit": true, "amd64": true, "arm64": true,
		"win64": true, "win32": true, "version": true, "release": true, "-": true}
)

// softwareBaseName is a program's name without what changes from one install to the next: lower case, without
// bracketed notes, versions, architectures, and languages. "7-Zip 26.06 (x64)" is "7-zip", "Microsoft 365 Apps for
// business - en-us" is "microsoft 365 apps for business", "PuTTY release 0.80 (64-bit)" is "putty".
func softwareBaseName(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	s = strings.NewReplacer("®", "", "™", "", "©", "").Replace(s)
	s = softwareBracketed.ReplaceAllString(s, "")
	for {
		t := softwareDashTail.ReplaceAllString(s, "")
		if t == s {
			break
		}
		s = t
	}
	fields := strings.Fields(s)
	for len(fields) > 1 {
		last := fields[len(fields)-1]
		if !softwareNoise[last] && !softwareVersion.MatchString(last) {
			break
		}
		fields = fields[:len(fields)-1]
	}
	return strings.Join(fields, " ")
}

// ---------------------------------------------------------------- repository lookups

func (m *module) chocoLookUpOn(ctx context.Context) bool {
	var cfg chocoSettings
	if _, err := m.a.GetSetting(ctx, "choco", &cfg); err != nil {
		slog.Warn("read the choco setting", "err", err)
		return false
	}
	return cfg.LookUpInstalled == nil || *cfg.LookUpInstalled
}

var chocoLookups struct {
	mu      sync.Mutex
	running bool
}

// lookUpInstalled looks names up in the community repository in the background, one at a time, and records what it
// finds (or that it found nothing). Only one run happens at a time; names left over wait for the next request.
func (m *module) lookUpInstalled(names []string) {
	chocoLookups.mu.Lock()
	if chocoLookups.running {
		chocoLookups.mu.Unlock()
		return
	}
	chocoLookups.running = true
	chocoLookups.mu.Unlock()
	if len(names) > chocoLookupBatch {
		names = names[:chocoLookupBatch]
	}
	go m.safely("choco lookups", func() {
		defer func() {
			chocoLookups.mu.Lock()
			chocoLookups.running = false
			chocoLookups.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		for i, name := range names {
			if i > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(chocoLookupGap):
				}
			}
			var hits []chocoHit
			if q := cleanChocoSearch(name); utf8.RuneCountInString(q) >= 2 {
				var err error
				if hits, err = searchChocolatey(ctx, q); err != nil {
					slog.Info("look up installed programs in the Chocolatey community repository", "err", err)
					return
				}
			}
			id, title := pickInstalledMatch(name, hits)
			if _, err := m.a.DB.Exec(ctx, `insert into choco_name_matches(name, package_id, title, checked_at) values ($1, nullif($2, ''), nullif($3, ''), now())
				on conflict (name) do update set package_id = excluded.package_id, title = excluded.title, checked_at = now()`, name, id, title); err != nil {
				slog.Warn("record a Chocolatey lookup", "err", err)
				return
			}
		}
	})
}

// pickInstalledMatch chooses the moderated package whose title is the program's name (both as base names), or whose
// ID is the name without spaces and punctuation. When several match, the one without a .install or .portable suffix
// (the package people install) wins, then the most downloaded (the order the repository returns them in).
func pickInstalledMatch(base string, hits []chocoHit) (id, title string) {
	compact := compactName(base)
	var best *chocoHit
	for i := range hits {
		h := &hits[i]
		if !h.Approved || (softwareBaseName(h.Name) != base && compactName(h.ID) != compact) {
			continue
		}
		if best == nil || (isVariant(best.ID) && !isVariant(h.ID)) {
			best = h
		}
	}
	if best == nil {
		return "", ""
	}
	return best.ID, best.Name
}

func isVariant(id string) bool {
	return strings.HasSuffix(id, ".install") || strings.HasSuffix(id, ".portable")
}
