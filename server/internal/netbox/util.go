package netbox

import (
	"strings"
	"sync"
)

// Slugify turns a name into a NetBox slug (lowercase letters, digits, hyphens; at most 100 characters).
// fallback is returned when nothing usable is left.
func Slugify(name, fallback string) string { return slugify(name, fallback) }

func slugify(name, fallback string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(name) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			if dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = false
			b.WriteRune(r)
		case r == '\'' || r == '’' || r == '.':
			// dropped, so "O'Brien & Co." becomes "obrien-co"
		default:
			dash = true
		}
		if b.Len() >= 100 {
			break
		}
	}
	s := b.String()
	if len(s) > 100 {
		s = s[:100] // ASCII only, so a byte cut is safe
	}
	s = strings.Trim(s, "-")
	if s == "" {
		return fallback
	}
	return s
}

// keyedMutex serializes work per key (for example one find-or-create per catalog name).
type keyedMutex struct {
	mu sync.Mutex
	m  map[string]*keyedEntry
}

type keyedEntry struct {
	mu   sync.Mutex
	refs int
}

// lock blocks until the key is free and returns the function that releases it.
func (k *keyedMutex) lock(key string) (unlock func()) {
	k.mu.Lock()
	if k.m == nil {
		k.m = map[string]*keyedEntry{}
	}
	e := k.m[key]
	if e == nil {
		e = &keyedEntry{}
		k.m[key] = e
	}
	e.refs++
	k.mu.Unlock()
	e.mu.Lock()
	return func() {
		e.mu.Unlock()
		k.mu.Lock()
		if e.refs--; e.refs == 0 {
			delete(k.m, key)
		}
		k.mu.Unlock()
	}
}
