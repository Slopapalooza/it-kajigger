package accounting

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"unicode"

	"kajigger/internal/app"
	"kajigger/internal/httpx"
)

// Matching links IT-Kajigger clients to the accounting system's customers, and vendors to its vendors, so an
// existing company is not filled with duplicates. Suggestions come from the catalog by tax ID, email, and name.
// Each client or vendor is linked (to a chosen record), set to create a new one, or skipped (never sent); the
// decision is kept in accounting_sync (entity client or vendor). Ones with no decision follow the rule in the
// settings: "create" links an exact match by itself, waits when a likely match exists, and creates otherwise;
// "wait" sends nothing for it until someone decides.

const (
	scoreTaxID     = 100
	scoreExactName = 95
	scoreEmail     = 90
	scoreNormName  = 85
	scoreContains  = 82 // one name is the other plus words ("Summit Ridge Accounting" and "... Group")
	scoreTaxLast4  = 80
	// scoreAutoLink and above with no rival links by itself under the "create" rule; scoreLikely and above waits
	// for a decision instead of creating a possible duplicate.
	scoreAutoLink = 95
	scoreLikely   = 80
	scoreShown    = 50
)

// party is a client or vendor on the IT-Kajigger side.
type party struct {
	ID     int64
	Name   string
	Emails []string
	TaxID  string
}

// candidate is a suggested accounting record for a party.
type candidate struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Email    string `json:"email,omitempty"`
	Score    int    `json:"score"`
	Reason   string `json:"reason"`
	LinkedTo string `json:"linked_to,omitempty"` // another client or vendor already linked to it
}

var nameNoise = map[string]bool{"inc": true, "incorporated": true, "llc": true, "ltd": true, "limited": true, "co": true, "corp": true,
	"corporation": true, "company": true, "the": true, "pllc": true, "pc": true, "plc": true, "llp": true, "lp": true, "gmbh": true,
	"pty": true, "and": true, "of": true}

// nameTokens lowercases a name, drops punctuation and words like Inc. or LLC, and splits it.
func nameTokens(name string) []string {
	s := strings.ToLower(strings.ReplaceAll(name, "&", " and "))
	s = strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return r
		}
		if r == '.' || r == '\'' {
			return -1 // "L.L.C." -> "llc", "O'Brien" -> "obrien"
		}
		return ' '
	}, s)
	var out []string
	for _, t := range strings.Fields(s) {
		if !nameNoise[t] {
			out = append(out, t)
		}
	}
	return out
}

// taxDigits keeps a tax ID's letters and digits, and reports whether it was masked ("XXXXX1234").
func taxDigits(s string) (string, bool) {
	masked := strings.ContainsAny(s, "*•")
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if strings.HasPrefix(out, "XXX") {
		masked = true
	}
	return out, masked
}

func last4(s string) string {
	if len(s) < 4 {
		return ""
	}
	return s[len(s)-4:]
}

// matcher indexes the catalog's customers or vendors.
type matcher struct {
	byTax, byTaxLast4, byEmail, byExact, byNorm, byToken map[string][]*entry
	tokens                                               map[*entry][]string
	linked                                               map[string]int64 // external id -> the local record linked to it
	names                                                map[int64]string // local id -> name, for "already linked to"
}

func newMatcher(entries []*entry) *matcher {
	mt := &matcher{byTax: map[string][]*entry{}, byTaxLast4: map[string][]*entry{}, byEmail: map[string][]*entry{}, byExact: map[string][]*entry{},
		byNorm: map[string][]*entry{}, byToken: map[string][]*entry{}, tokens: map[*entry][]string{}, linked: map[string]int64{}, names: map[int64]string{}}
	for _, e := range entries {
		if t, masked := taxDigits(e.TaxID); len(t) >= 4 {
			if masked {
				mt.byTaxLast4[last4(t)] = append(mt.byTaxLast4[last4(t)], e)
			} else {
				mt.byTax[t] = append(mt.byTax[t], e)
			}
		}
		if em := strings.ToLower(strings.TrimSpace(e.Email)); em != "" {
			mt.byEmail[em] = append(mt.byEmail[em], e)
		}
		mt.byExact[strings.ToLower(strings.TrimSpace(e.Name))] = append(mt.byExact[strings.ToLower(strings.TrimSpace(e.Name))], e)
		toks := nameTokens(e.Name)
		mt.tokens[e] = toks
		if len(toks) > 0 {
			mt.byNorm[strings.Join(toks, " ")] = append(mt.byNorm[strings.Join(toks, " ")], e)
		}
		for _, t := range uniq(toks) {
			mt.byToken[t] = append(mt.byToken[t], e)
		}
	}
	return mt
}

func uniq(s []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, v := range s {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func jaccard(a, b []string) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	in := map[string]bool{}
	for _, t := range a {
		in[t] = true
	}
	common, union := 0, len(in)
	seen := map[string]bool{}
	for _, t := range b {
		if seen[t] {
			continue
		}
		seen[t] = true
		if in[t] {
			common++
		} else {
			union++
		}
	}
	return float64(common) / float64(union)
}

// containsName reports whether every word of the shorter name (two words at least) is in the longer one, and the
// names differ: "Summit Ridge Accounting" and "Summit Ridge Accounting Group", but not "Apple" and "Apple Valley Dental".
func containsName(a, b []string) bool {
	a, b = uniq(a), uniq(b)
	if len(a) > len(b) {
		a, b = b, a
	}
	if len(a) < 2 || len(a) == len(b) {
		return false
	}
	in := map[string]bool{}
	for _, t := range b {
		in[t] = true
	}
	for _, t := range a {
		if !in[t] {
			return false
		}
	}
	return true
}

// match returns the best candidates for a party (at most three, best first).
func (mt *matcher) match(p *party) []candidate {
	best := map[*entry]candidate{}
	consider := func(e *entry, score int, reason string) {
		if c, ok := best[e]; ok && c.Score >= score {
			return
		}
		best[e] = candidate{ID: e.ID, Name: e.Name, Email: e.Email, Score: score, Reason: reason}
	}
	if t, _ := taxDigits(p.TaxID); len(t) >= 4 {
		for _, e := range mt.byTax[t] {
			consider(e, scoreTaxID, "same tax ID")
		}
		for _, e := range mt.byTaxLast4[last4(t)] {
			consider(e, scoreTaxLast4, "tax ID ending in "+last4(t))
		}
	}
	for _, em := range p.Emails {
		for _, e := range mt.byEmail[strings.ToLower(strings.TrimSpace(em))] {
			consider(e, scoreEmail, "same email")
		}
	}
	for _, e := range mt.byExact[strings.ToLower(strings.TrimSpace(p.Name))] {
		consider(e, scoreExactName, "same name")
	}
	toks := nameTokens(p.Name)
	if len(toks) > 0 {
		for _, e := range mt.byNorm[strings.Join(toks, " ")] {
			consider(e, scoreNormName, "same name apart from punctuation or Inc./LLC")
		}
		seen := map[*entry]bool{}
		for _, t := range uniq(toks) {
			if len(mt.byToken[t]) > 200 {
				continue // a word too common to suggest anything
			}
			for _, e := range mt.byToken[t] {
				if seen[e] {
					continue
				}
				seen[e] = true
				if j := jaccard(toks, mt.tokens[e]); j >= 0.5 {
					consider(e, min(40+int(40*j), scoreLikely-1), "similar name")
				}
				if containsName(toks, mt.tokens[e]) {
					consider(e, scoreContains, "one name contains the other")
				}
			}
		}
	}
	out := make([]candidate, 0, len(best))
	for _, c := range best {
		if c.Score < scoreShown {
			continue
		}
		if other, ok := mt.linked[c.ID]; ok && other != p.ID {
			c.LinkedTo = nonEmpty(mt.names[other], fmt.Sprint("#", other))
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > 3 {
		out = out[:3]
	}
	return out
}

// strongMatch is a candidate safe to link without asking: an exact match no other record shares, not linked to
// anything else.
func strongMatch(cs []candidate, min int) *candidate {
	if len(cs) == 0 || cs[0].Score < min || cs[0].LinkedTo != "" || (len(cs) > 1 && cs[1].Score >= min) {
		return nil
	}
	return &cs[0]
}

// ---------------------------------------------------------------- loading

// partyKind is the catalog kind for a local entity.
func partyKind(entity string) string {
	if entity == "vendor" {
		return "vendor"
	}
	return "customer"
}

func loadMatcher(ctx context.Context, a *app.App, provider, entity string) (*matcher, error) {
	cat, err := loadCatalog(ctx, a, provider, partyKind(entity), "contact")
	if err != nil {
		return nil, err
	}
	entries := make([]*entry, 0, len(cat.byKey))
	for _, e := range cat.byKey {
		entries = append(entries, e)
	}
	mt := newMatcher(entries)
	rows, err := a.DB.Query(ctx, `select s.external_id, s.local_id, coalesce(c.name, v.name, '') from accounting_sync s
		left join clients c on s.entity = 'client' and c.id = s.local_id
		left join vendors v on s.entity = 'vendor' and v.id = s.local_id
		where s.provider = $1 and s.entity = $2 and s.status = 'synced' and s.external_id is not null`, provider, entity)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var ext, name string
		var id int64
		if err := rows.Scan(&ext, &id, &name); err != nil {
			return nil, err
		}
		mt.linked[ext], mt.names[id] = id, name
	}
	return mt, rows.Err()
}

const partySQL = `select id, name, array_remove(array[nullif(billing_email::text, ''), nullif(email, '')], null), coalesce(tax_id, '') from clients`
const vendorSQL = `select id, name, array_remove(array[nullif(email, '')], null), coalesce(tax_id, '') from vendors`

// loadParties reads the clients (active ones) or vendors (the company's own, and any a purchase uses) to match.
func loadParties(ctx context.Context, a *app.App, entity string, id int64) ([]*party, error) {
	sql := partySQL + ` where archived_at is null and ($1 = 0 or id = $1) order by name`
	if entity == "vendor" {
		sql = vendorSQL + ` where ($1 = 0 or id = $1) and ((archived_at is null and client_id is null) or id in (select vendor_id from purchases where vendor_id is not null))
			order by name`
	}
	if id != 0 {
		sql = strings.Replace(sql, "archived_at is null and ", "", 1)
	}
	rows, err := a.DB.Query(ctx, sql, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*party
	for rows.Next() {
		p := &party{}
		if err := rows.Scan(&p.ID, &p.Name, &p.Emails, &p.TaxID); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// decisions are the kept links and decisions for clients or vendors.
type decision struct {
	Status, ExternalID, ExternalName, MatchedBy, Error string
}

func loadDecisions(ctx context.Context, a *app.App, provider, entity string) (map[int64]decision, error) {
	rows, err := a.DB.Query(ctx, `select local_id, status, coalesce(external_id, ''), coalesce(external_number, ''), coalesce(matched_by, ''), coalesce(error, '')
		from accounting_sync where provider = $1 and entity = $2`, provider, entity)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]decision{}
	for rows.Next() {
		var id int64
		var d decision
		if err := rows.Scan(&id, &d.Status, &d.ExternalID, &d.ExternalName, &d.MatchedBy, &d.Error); err != nil {
			return nil, err
		}
		out[id] = d
	}
	return out, rows.Err()
}

// state is how a client or vendor stands: linked, create, skipped, or undecided.
func (d decision) state() string {
	switch {
	case d.Status == "synced" && d.ExternalID != "":
		return "linked"
	case d.Status == "create" || d.Status == "skipped":
		return d.Status
	}
	return "undecided"
}

type reviewCounts struct {
	Undecided int `json:"undecided"`
	Likely    int `json:"likely"` // undecided with a likely match: these wait instead of being created
	Linked    int `json:"linked"`
	Create    int `json:"create"`
	Skipped   int `json:"skipped"`
}

type matchRow struct {
	LocalID      int64       `json:"local_id"`
	Name         string      `json:"name"`
	Email        string      `json:"email,omitempty"`
	TaxID        string      `json:"tax_id,omitempty"`
	State        string      `json:"state"`
	ExternalID   string      `json:"external_id,omitempty"`
	ExternalName string      `json:"external_name,omitempty"`
	MatchedBy    string      `json:"matched_by,omitempty"`
	Error        string      `json:"error,omitempty"`
	Suggestions  []candidate `json:"suggestions"`
}

// review works out every client's or vendor's state and suggestions.
func review(ctx context.Context, a *app.App, provider, entity string) ([]matchRow, *reviewCounts, error) {
	mt, err := loadMatcher(ctx, a, provider, entity)
	if err != nil {
		return nil, nil, err
	}
	parties, err := loadParties(ctx, a, entity, 0)
	if err != nil {
		return nil, nil, err
	}
	dec, err := loadDecisions(ctx, a, provider, entity)
	if err != nil {
		return nil, nil, err
	}
	rc := &reviewCounts{}
	rows := make([]matchRow, 0, len(parties))
	for _, p := range parties {
		d := dec[p.ID]
		r := matchRow{LocalID: p.ID, Name: p.Name, TaxID: p.TaxID, State: d.state(), ExternalID: d.ExternalID, ExternalName: d.ExternalName,
			MatchedBy: d.MatchedBy, Error: d.Error, Suggestions: []candidate{}}
		if len(p.Emails) > 0 {
			r.Email = p.Emails[0]
		}
		if r.State == "undecided" || r.State == "create" {
			r.Suggestions = mt.match(p)
		}
		switch r.State {
		case "linked":
			rc.Linked++
		case "create":
			rc.Create++
		case "skipped":
			rc.Skipped++
		default:
			rc.Undecided++
			if len(r.Suggestions) > 0 && r.Suggestions[0].Score >= scoreLikely {
				rc.Likely++
			}
		}
		rows = append(rows, r)
	}
	return rows, rc, nil
}

// ---------------------------------------------------------------- endpoints

func entityParam(r *http.Request) (string, error) {
	switch e := r.URL.Query().Get("kind"); e {
	case "client", "vendor":
		return e, nil
	case "":
		return "client", nil
	}
	return "", httpx.BadRequest("kind is client or vendor")
}

// GET /accounting/matches?kind=client|vendor&state=review|undecided|linked|create|skipped&q=
func (m *module) matches(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	cfg, err := loadSettings(ctx, m.a)
	if err != nil {
		return err
	}
	entity, err := entityParam(r)
	if err != nil {
		return err
	}
	rows, rc, err := review(ctx, m.a, cfg.Provider, entity)
	if err != nil {
		return err
	}
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	state := r.URL.Query().Get("state")
	out := []matchRow{}
	for _, row := range rows {
		likely := len(row.Suggestions) > 0 && row.Suggestions[0].Score >= scoreLikely
		switch state {
		case "", "all":
		case "review":
			if row.State != "undecided" || !likely {
				continue
			}
		default:
			if row.State != state {
				continue
			}
		}
		if q != "" && !strings.Contains(strings.ToLower(row.Name+" "+row.Email+" "+row.ExternalName), q) {
			continue
		}
		out = append(out, row)
	}
	// Decisions to make first: likely matches by score, then the rest by name.
	sort.SliceStable(out, func(i, j int) bool {
		si, sj := 0, 0
		if out[i].State == "undecided" && len(out[i].Suggestions) > 0 {
			si = out[i].Suggestions[0].Score
		}
		if out[j].State == "undecided" && len(out[j].Suggestions) > 0 {
			sj = out[j].Suggestions[0].Score
		}
		return si > sj
	})
	total := len(out)
	if len(out) > 500 {
		out = out[:500]
	}
	httpx.OK(w, map[string]any{"items": out, "total": total, "counts": rc, "rule": map[string]string{"client": cfg.NewCustomers, "vendor": cfg.NewVendors}[entity]})
	return nil
}

// POST /accounting/matches {kind, items: [{local_id, action: link|create|skip|clear, external_id}]}
func (m *module) decide(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	cfg, err := loadSettings(ctx, m.a)
	if err != nil {
		return err
	}
	if cfg.Provider == "" {
		return httpx.BadRequest("choose the accounting system first")
	}
	var in struct {
		Kind  string `json:"kind"`
		Items []struct {
			LocalID    int64  `json:"local_id"`
			Action     string `json:"action"`
			ExternalID string `json:"external_id"`
		} `json:"items"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Kind != "client" && in.Kind != "vendor" {
		return httpx.BadRequest("kind is client or vendor")
	}
	if len(in.Items) == 0 || len(in.Items) > 1000 {
		return httpx.BadRequest("send 1 to 1000 decisions")
	}
	cat, err := loadCatalog(ctx, m.a, cfg.Provider, partyKind(in.Kind), "contact")
	if err != nil {
		return err
	}
	done := 0
	for _, it := range in.Items {
		ps, err := loadParties(ctx, m.a, in.Kind, it.LocalID)
		if err != nil {
			return err
		}
		if len(ps) == 0 {
			return httpx.NotFound(in.Kind)
		}
		name := ps[0].Name
		var summary string
		switch it.Action {
		case "link":
			e := cat.party(partyKind(in.Kind), it.ExternalID)
			if e == nil {
				return httpx.BadRequest(fmt.Sprintf("%s has no %s with that ID; refresh the lists", providerName(cfg.Provider), partyKind(in.Kind)))
			}
			if err := linkParty(ctx, m.a, cfg.Provider, in.Kind, it.LocalID, e.ID, e.Name, "manual"); err != nil {
				return err
			}
			summary = fmt.Sprintf("Linked %s to %s %s %q", name, providerName(cfg.Provider), partyKind(in.Kind), e.Name)
		case "create", "skip":
			status := map[string]string{"create": "create", "skip": "skipped"}[it.Action]
			if _, err := m.a.DB.Exec(ctx, `insert into accounting_sync(provider, entity, local_id, status, updated_at) values($1,$2,$3,$4,now())
				on conflict (provider, entity, local_id) do update set status = excluded.status, external_id = null, external_number = null,
					error = null, missing = null, matched_by = null, attempts = 0, next_try_at = null, updated_at = now()`,
				cfg.Provider, in.Kind, it.LocalID, status); err != nil {
				return err
			}
			summary = fmt.Sprintf("Set %s to %s in %s", name, map[string]string{"create": "be created", "skip": "be skipped"}[it.Action], providerName(cfg.Provider))
			if it.Action == "skip" {
				// Records that waited for this link are not sent now; forget their failures.
				if _, err := m.a.DB.Exec(ctx, `delete from accounting_sync where provider = $1 and status = 'failed' and missing = $2`,
					cfg.Provider, fmt.Sprintf("link:%s:%d", in.Kind, it.LocalID)); err != nil {
					return err
				}
			}
		case "clear":
			if _, err := m.a.DB.Exec(ctx, `delete from accounting_sync where provider = $1 and entity = $2 and local_id = $3`, cfg.Provider, in.Kind, it.LocalID); err != nil {
				return err
			}
			summary = fmt.Sprintf("Cleared the %s link of %s", providerName(cfg.Provider), name)
		default:
			return httpx.BadRequest("action is link, create, skip, or clear")
		}
		if err := retryMissing(ctx, m.a, cfg.Provider, fmt.Sprintf("link:%s:%d", in.Kind, it.LocalID)); err != nil {
			return err
		}
		entityType := map[string]string{"client": "client", "vendor": "vendor"}[in.Kind]
		clientID := int64(0)
		if in.Kind == "client" {
			clientID = it.LocalID
		}
		m.a.Audit(r, "accounting_link", entityType, it.LocalID, clientID, summary)
		done++
	}
	httpx.OK(w, map[string]any{"updated": done})
	return nil
}

// POST /accounting/matches/accept {kind}: link every undecided client or vendor whose best suggestion is an exact
// or near-exact match (same tax ID, name, email, or name apart from punctuation) that nothing else shares.
func (m *module) acceptMatches(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	cfg, err := loadSettings(ctx, m.a)
	if err != nil {
		return err
	}
	var in struct {
		Kind string `json:"kind"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Kind != "client" && in.Kind != "vendor" {
		return httpx.BadRequest("kind is client or vendor")
	}
	rows, _, err := review(ctx, m.a, cfg.Provider, in.Kind)
	if err != nil {
		return err
	}
	taken := map[string]bool{}
	n := 0
	for _, row := range rows {
		if row.State != "undecided" {
			continue
		}
		c := strongMatch(row.Suggestions, scoreNormName)
		if c == nil || taken[c.ID] {
			continue
		}
		taken[c.ID] = true
		if err := linkParty(ctx, m.a, cfg.Provider, in.Kind, row.LocalID, c.ID, c.Name, "accepted"); err != nil {
			return err
		}
		if err := retryMissing(ctx, m.a, cfg.Provider, fmt.Sprintf("link:%s:%d", in.Kind, row.LocalID)); err != nil {
			return err
		}
		n++
	}
	if n > 0 {
		m.a.Audit(r, "accounting_link", in.Kind, 0, 0, fmt.Sprintf("Linked %d %ss to their exact matches in %s", n, in.Kind, providerName(cfg.Provider)))
	}
	httpx.OK(w, map[string]any{"linked": n})
	return nil
}

// linkParty keeps a link between a client or vendor and an accounting record.
func linkParty(ctx context.Context, a *app.App, provider, entity string, localID int64, extID, extName, by string) error {
	_, err := a.DB.Exec(ctx, `insert into accounting_sync(provider, entity, local_id, status, external_id, external_number, matched_by, synced_at, updated_at)
		values($1,$2,$3,'synced',$4,$5,$6,now(),now())
		on conflict (provider, entity, local_id) do update set status = 'synced', external_id = excluded.external_id,
			external_number = excluded.external_number, matched_by = excluded.matched_by, error = null, missing = null, attempts = 0,
			next_try_at = null, synced_at = now(), updated_at = now()`, provider, entity, localID, extID, trunc(extName, 500), by)
	return err
}

// ---------------------------------------------------------------- during a sync

var errSkipped = errors.New("skipped")

// resolver finds the accounting record a client or vendor goes to during a sync.
type resolver struct {
	a        *app.App
	provider string
	cfg      *Settings
	matchers map[string]*matcher
}

func newResolver(a *app.App, provider string, cfg *Settings) *resolver {
	return &resolver{a: a, provider: provider, cfg: cfg, matchers: map[string]*matcher{}}
}

// target returns the linked record's id, or create = true when a new one should be made. A party waiting for a
// decision returns a missingError ("link:client:12") naming what to do.
func (rv *resolver) target(ctx context.Context, entity string, localID int64) (id string, create bool, err error) {
	rec, err := getRecord(ctx, rv.a, rv.provider, entity, localID)
	if err != nil {
		return "", false, err
	}
	if rec != nil {
		switch {
		case rec.Status == "synced" && rec.ExternalID != "":
			return rec.ExternalID, false, nil
		case rec.Status == "skipped":
			return "", false, errSkipped
		case rec.Status == "create":
			return "", true, nil
		}
	}
	ps, err := loadParties(ctx, rv.a, entity, localID)
	if err != nil {
		return "", false, err
	}
	if len(ps) == 0 {
		return "", false, fmt.Errorf("%s %d not found", entity, localID)
	}
	p := ps[0]
	word, tab, rule := "customer", "Customers", rv.cfg.NewCustomers
	if entity == "vendor" {
		word, tab, rule = "vendor", "Vendors", rv.cfg.NewVendors
	}
	key := fmt.Sprintf("link:%s:%d", entity, localID)
	sys := providerName(rv.provider)
	if rule == "wait" {
		return "", false, missingf(key, "%s is not linked to a %s %s yet: link it, or choose Create new, under Administration > Accounting > %s", p.Name, sys, word, tab)
	}
	mt := rv.matchers[entity]
	if mt == nil {
		if mt, err = loadMatcher(ctx, rv.a, rv.provider, entity); err != nil {
			return "", false, err
		}
		rv.matchers[entity] = mt
	}
	cs := mt.match(p)
	if c := strongMatch(cs, scoreAutoLink); c != nil {
		if err := linkParty(ctx, rv.a, rv.provider, entity, localID, c.ID, c.Name, "auto"); err != nil {
			return "", false, err
		}
		mt.linked[c.ID], mt.names[localID] = localID, p.Name
		return c.ID, false, nil
	}
	if len(cs) > 0 && cs[0].Score >= scoreLikely {
		return "", false, missingf(key, "%s may already be in %s as %q (%s): link it, or choose Create new, under Administration > Accounting > %s",
			p.Name, sys, cs[0].Name, cs[0].Reason, tab)
	}
	return "", true, nil
}

// created keeps a customer or vendor the sync just made (or found by its exact name) in the accounting system.
func (rv *resolver) created(ctx context.Context, entity string, localID int64, extID, extName, email string, existing bool) error {
	by := "created"
	if existing {
		by = "auto"
	}
	if err := linkParty(ctx, rv.a, rv.provider, entity, localID, extID, extName, by); err != nil {
		return err
	}
	kind := partyKind(entity)
	if rv.provider == "xero" {
		kind = "contact"
	}
	addToCatalog(ctx, rv.a, rv.provider, entry{Kind: kind, ID: extID, Name: extName, Email: email})
	if mt := rv.matchers[entity]; mt != nil {
		mt.linked[extID] = localID
	}
	return nil
}
