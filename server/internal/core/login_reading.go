package core

import "time"

// reading counts a sign-in attempt against the caller's address before its body is read, so an address can keep only so
// many of them open; ok is false when the address has reached its limit. arrived takes the count back once the body is
// there (take then counts the attempt by email as well). An attempt whose body never comes, or is not JSON, stays counted.
func (l *loginLimiter) reading(ip string) (arrived func(), ok bool) {
	key := ip + "|"
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.recent(addressKey(key), now.Add(-limitWindow)) >= limitPerAddress {
		return nil, false
	}
	l.fails[addressKey(key)] = append(l.fails[addressKey(key)], now)
	l.sweep(now)
	return func() { l.forgive(now, key, "") }, true
}
