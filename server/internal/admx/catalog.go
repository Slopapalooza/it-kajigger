package admx

import (
	"sort"
	"strings"
)

// Catalog is the settings of every imported template, with the names that cross files resolved, ready to be searched.
type Catalog struct {
	entries []*entry
	byID    map[string]*entry
}

type entry struct {
	*Setting
	namespace string
	title     string // lowercase, as are the ones below
	names     string // the setting's own name and the registry value names it writes
	rest      string // category and explain text
}

// CategorySeparator stands between the levels of a category's path.
const CategorySeparator = " > "

// Build puts files together. Categories and "supported on" texts may be defined in another file than the setting that
// names them; a level nobody defines is left out. Of two files with one namespace, the later one's settings win.
func Build(files []*File) *Catalog {
	categories, supported := map[string]category{}, map[string]string{}
	for _, f := range files {
		for k, v := range f.categories {
			categories[k] = v
		}
		for k, v := range f.supported {
			supported[k] = v
		}
	}
	paths := map[string]string{}
	path := func(id string) string {
		if p, ok := paths[id]; ok {
			return p
		}
		var labels []string
		// A category never has 32 levels; the limit ends a circle.
		for at, n := id, 0; at != "" && n < 32; n++ {
			c, ok := categories[at]
			if !ok {
				break
			}
			labels = append([]string{c.label}, labels...)
			at = c.parent
		}
		p := strings.Join(labels, CategorySeparator)
		paths[id] = p
		return p
	}
	c := &Catalog{byID: map[string]*entry{}}
	for _, f := range files {
		for _, s := range f.Settings {
			own := *s
			own.Category, own.SupportedOn = path(s.category), supported[s.supported]
			e := &entry{Setting: &own, namespace: strings.ToLower(f.Namespace), title: strings.ToLower(own.Title)}
			_, name, _ := strings.Cut(own.Policy, "::")
			e.names = strings.ToLower(name + "\n" + strings.Join(own.valueNames(), "\n"))
			e.rest = strings.ToLower(own.Category + "\n" + own.Explain)
			c.byID[strings.ToLower(own.Policy)] = e
		}
	}
	for _, e := range c.byID {
		c.entries = append(c.entries, e)
	}
	sort.Slice(c.entries, func(i, j int) bool {
		a, b := c.entries[i], c.entries[j]
		if a.title != b.title {
			return a.title < b.title
		}
		if a.Category != b.Category {
			return a.Category < b.Category
		}
		return a.Policy < b.Policy
	})
	return c
}

// valueNames lists the registry value names a setting may write, each once.
func (s *Setting) valueNames() []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range s.Places() {
		if k := strings.ToLower(p.Name); p.Name != "" && !seen[k] {
			seen[k] = true
			out = append(out, p.Name)
		}
	}
	return out
}

// Len is how many settings the catalog has.
func (c *Catalog) Len() int { return len(c.entries) }

// Get finds a setting by its <namespace>::<name>, case ignored; nil when no imported template defines it.
func (c *Catalog) Get(policy string) *Setting {
	if e := c.byID[strings.ToLower(policy)]; e != nil {
		return e.Setting
	}
	return nil
}

// Query is a search. Every word of Text must appear in the setting; Class machine or user also finds settings for both.
type Query struct {
	Text, Class, Category string
	Limit, Offset         int
}

// Branch is a category directly below the one searched, with how many of the results are in it or below it.
type Branch struct {
	Category string `json:"category"`
	Name     string `json:"name"`
	Count    int    `json:"count"`
}

// Search finds settings, best match first: the words together in the title, then all in the title, then in the names
// of the setting and its registry values, then anywhere. It returns one page, the number of matches, and the
// categories below the one searched that hold them.
func (c *Catalog) Search(q Query) ([]*Setting, int, []Branch) {
	phrase := strings.ToLower(strings.Join(strings.Fields(q.Text), " "))
	tokens := strings.Fields(phrase)
	category := strings.ToLower(strings.TrimSpace(q.Category))
	type hit struct {
		e    *entry
		rank int
	}
	var hits []hit
	branches := map[string]*Branch{}
	for _, e := range c.entries {
		if q.Class != "" && e.Class != q.Class && e.Class != "both" {
			continue
		}
		below := e.Category
		if category != "" {
			lower := strings.ToLower(e.Category)
			if lower != category && !strings.HasPrefix(lower, category+strings.ToLower(CategorySeparator)) {
				continue
			}
			below = strings.TrimPrefix(e.Category[len(category):], CategorySeparator)
		}
		rank := e.rank(phrase, tokens)
		if rank < 0 {
			continue
		}
		hits = append(hits, hit{e, rank})
		if below != "" {
			name, _, _ := strings.Cut(below, CategorySeparator)
			full := e.Category[:len(e.Category)-len(below)] + name
			if b := branches[full]; b != nil {
				b.Count++
			} else {
				branches[full] = &Branch{Category: full, Name: name, Count: 1}
			}
		}
	}
	// The entries are in title order already.
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].rank < hits[j].rank })
	list := make([]Branch, 0, len(branches))
	for _, b := range branches {
		list = append(list, *b)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Category < list[j].Category })
	page := []*Setting{}
	for i := q.Offset; i >= 0 && i < len(hits) && len(page) < q.Limit; i++ {
		page = append(page, hits[i].e.Setting)
	}
	return page, len(hits), list
}

// rank says how well a setting matches: 0 is best, -1 is no match.
func (e *entry) rank(phrase string, tokens []string) int {
	if phrase == "" {
		return 0
	}
	if strings.Contains(e.title, phrase) {
		return 0
	}
	all := func(texts ...string) bool {
	next:
		for _, t := range tokens {
			for _, s := range texts {
				if strings.Contains(s, t) {
					continue next
				}
			}
			return false
		}
		return true
	}
	switch {
	case all(e.title):
		return 1
	case all(e.names):
		return 2
	case all(e.title, e.names, e.rest):
		return 3
	}
	return -1
}
