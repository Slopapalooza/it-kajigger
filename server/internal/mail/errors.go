package mail

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ThrottledError means the provider is limiting how fast the mailbox may send. It is not a failure: the message
// should be sent again after RetryAfter (0 when the provider did not say).
type ThrottledError struct {
	Provider   string // "Microsoft 365", "Google Workspace"
	Mailbox    string
	RetryAfter time.Duration
	Detail     string // the provider's own words
}

func (e *ThrottledError) Error() string {
	who := "this mailbox"
	if e.Mailbox != "" {
		who = e.Mailbox
	}
	s := fmt.Sprintf("%s is limiting how fast %s can send; try again in %s", e.Provider, who, humanWait(e.RetryAfter))
	if e.Detail != "" {
		s += " (" + e.Provider + ": " + e.Detail + ")"
	}
	return s
}

// IsThrottled reports whether err is a ThrottledError, and returns it.
func IsThrottled(err error) (*ThrottledError, bool) {
	var t *ThrottledError
	ok := errors.As(err, &t)
	return t, ok
}

func humanWait(d time.Duration) string {
	switch {
	case d <= time.Minute:
		return "a minute"
	case d < time.Hour:
		return fmt.Sprintf("%d minutes", int((d+time.Minute-1)/time.Minute))
	case d < 2*time.Hour:
		return "an hour"
	}
	return fmt.Sprintf("%d hours", int((d+time.Hour-1)/time.Hour))
}

// retryAfter reads a Retry-After header: seconds, or an HTTP date. 0 when absent or unreadable.
func retryAfter(h http.Header, now time.Time) time.Duration {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil && n >= 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return 0
}

// TooLargeError means a message is larger than the sending method accepts.
type TooLargeError struct {
	Size, Max int
	Provider  string // "Microsoft 365", "Google Workspace"
	Route     string // how, when it matters: "through Graph in one request"
}

func (e *TooLargeError) Error() string {
	s := fmt.Sprintf("The email is %s; %s takes at most %s", megabytes(e.Size), e.Provider, megabytes(e.Max))
	if e.Route != "" {
		s += " " + e.Route
	}
	return s + "."
}

// megabytes formats a size in decimal megabytes ("5.2 MB", "3 MB").
func megabytes(n int) string {
	mb := float64(n) / 1e6
	if mb >= 10 || mb == float64(int(mb)) {
		return fmt.Sprintf("%d MB", int(mb+0.5))
	}
	return strings.TrimSuffix(strings.TrimSuffix(fmt.Sprintf("%.1f", mb), "0"), ".") + " MB"
}

// firstLine returns the first line of a provider's message, at most n bytes, for error text.
func firstLine(s string, n int) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	if len(s) > n {
		s = s[:n] + "…"
	}
	return s
}
