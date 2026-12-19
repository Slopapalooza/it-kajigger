package rmm

import (
	"context"
	"net/http"
	"net/mail"
	"strings"
)

// Server-side limits for help requests from the tray. The agent already allows each Windows account 10 an hour;
// these catch a device (or a stolen device key) that posts to /agent/v1/tickets directly, and a client whose
// devices together send far more than people ever do. They are counted from the tickets table, so a restart does
// not reset them. The agent treats 429 as "try again later" and keeps the request.
const (
	helpRequestsPerDeviceHour = 30
	helpRequestsPerDeviceDay  = 100
	helpRequestsPerClientDay  = 500
)

// helpRequestBudget refuses a help request when the device or its client has used its budget.
func (m *module) helpRequestBudget(ctx context.Context, deviceID, clientID int64) error {
	var hour, day, client int
	err := m.a.DB.QueryRow(ctx, `select
			count(*) filter (where device_id = $1 and created_at > now() - interval '1 hour'),
			count(*) filter (where device_id = $1),
			(select count(*) from tickets where client_id = $2 and source = 'agent' and created_at > now() - interval '1 day')
		from tickets where device_id = $1 and source = 'agent' and created_at > now() - interval '1 day'`,
		deviceID, clientID).Scan(&hour, &day, &client)
	if err != nil {
		return err
	}
	switch {
	case hour >= helpRequestsPerDeviceHour:
		return helpRequestLimited("this computer sent too many help requests in the last hour; please call your IT provider")
	case day >= helpRequestsPerDeviceDay:
		return helpRequestLimited("this computer sent too many help requests today; please call your IT provider")
	case client >= helpRequestsPerClientDay:
		return helpRequestLimited("too many help requests today; please call your IT provider")
	}
	return nil
}

func helpRequestLimited(msg string) error {
	return agentErr(http.StatusTooManyRequests, "rate_limited", msg)
}

// validRequesterEmail reports whether s is exactly one plain email address (no display name, no list).
func validRequesterEmail(s string) bool {
	a, err := mail.ParseAddress(s)
	if err != nil || a.Name != "" || a.Address != s {
		return false
	}
	at := strings.LastIndexByte(s, '@')
	return at > 0 && strings.Contains(s[at+1:], ".")
}

// markdownText escapes text a device or a user typed so that it shows as written inside a Markdown ticket body.
func markdownText(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\', '`', '*', '_', '{', '}', '[', ']', '(', ')', '<', '>', '#', '+', '-', '.', '!', '|', '~':
			b.WriteByte('\\')
		case '\r', '\n':
			r = ' '
		}
		b.WriteRune(r)
	}
	return b.String()
}
