package mail

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-imap/client"
)

// IMAP reads one mailbox folder over IMAP. Most providers want an app password; Microsoft 365 turned off password
// sign-in for IMAP, so use Graph for it instead.
type IMAP struct {
	Host     string
	Port     int    // 0 = 993 with TLS, 143 otherwise
	Security string // tls (default) | starttls | none
	Username string
	Password string
	Folder   string // default INBOX
	// InsecureSkipVerify is for tests against a local server only.
	InsecureSkipVerify bool
}

func (c IMAP) dial() (*client.Client, error) {
	host := strings.TrimSpace(c.Host)
	if host == "" {
		return nil, errors.New("the IMAP server is missing")
	}
	port := c.Port
	if port == 0 {
		port = 993
		if c.Security == "starttls" || c.Security == "none" {
			port = 143
		}
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	tlsCfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, InsecureSkipVerify: c.InsecureSkipVerify}
	dialer := &net.Dialer{Timeout: 20 * time.Second}
	var cl *client.Client
	var err error
	switch c.Security {
	case "starttls":
		if cl, err = client.DialWithDialer(dialer, addr); err != nil {
			return nil, err
		}
		if err = cl.StartTLS(tlsCfg); err != nil {
			_ = cl.Logout()
			return nil, err
		}
	case "none":
		cl, err = client.DialWithDialer(dialer, addr)
	default:
		cl, err = client.DialWithDialerTLS(dialer, addr, tlsCfg)
	}
	if err != nil {
		return nil, err
	}
	cl.Timeout = 90 * time.Second
	if err := cl.Login(c.Username, c.Password); err != nil {
		_ = cl.Logout()
		return nil, err
	}
	return cl, nil
}

func (c IMAP) folder() string {
	if f := strings.TrimSpace(c.Folder); f != "" {
		return f
	}
	return "INBOX"
}

// Check signs in and opens the folder.
func (c IMAP) Check(ctx context.Context) error {
	cl, err := c.dial()
	if err != nil {
		return err
	}
	defer cl.Logout()
	_, err = cl.Select(c.folder(), true)
	return err
}

// FetchUnseen reads up to max unseen messages, oldest first, and calls handle with each one's content, one message
// at a time (so at most one message is held in memory). A message larger than MaxMessage is passed cut at that size
// with tooLarge set. A message is marked seen only when handle returns nil, so a failure is tried again at the next
// poll.
func (c IMAP) FetchUnseen(ctx context.Context, max int, handle func(raw []byte, tooLarge bool) error) (handled int, err error) {
	cl, err := c.dial()
	if err != nil {
		return 0, err
	}
	defer cl.Logout()
	if _, err := cl.Select(c.folder(), false); err != nil {
		return 0, err
	}
	crit := imap.NewSearchCriteria()
	crit.WithoutFlags = []string{imap.SeenFlag, imap.DeletedFlag}
	uids, err := cl.UidSearch(crit)
	if err != nil {
		return 0, err
	}
	if len(uids) > max {
		uids = uids[:max]
	}
	section := &imap.BodySectionName{Peek: true}
	seen := new(imap.SeqSet)
	for _, uid := range uids {
		if ctx.Err() != nil {
			break
		}
		set := new(imap.SeqSet)
		set.AddNum(uid)
		msgs := make(chan *imap.Message, 1)
		done := make(chan error, 1)
		go func() { done <- cl.UidFetch(set, []imap.FetchItem{section.FetchItem(), imap.FetchUid}, msgs) }()
		var raw []byte
		var readErr error
		for msg := range msgs {
			if r := msg.GetBody(section); r != nil {
				raw, readErr = io.ReadAll(io.LimitReader(r, MaxMessage+1))
			}
		}
		if err := <-done; err != nil {
			return handled, err
		}
		if raw == nil || readErr != nil {
			continue // tried again at the next poll
		}
		tooLarge := len(raw) > MaxMessage
		if tooLarge {
			raw = raw[:MaxMessage]
		}
		if handle(raw, tooLarge) == nil {
			seen.AddNum(uid)
			handled++
		}
	}
	if !seen.Empty() {
		if err := cl.UidStore(seen, imap.FormatFlagsOp(imap.AddFlags, true), []any{imap.SeenFlag}, nil); err != nil {
			return handled, err
		}
	}
	return handled, nil
}
