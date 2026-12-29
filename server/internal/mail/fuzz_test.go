package mail

import "testing"

// FuzzParse reads what anyone on the internet can send: a message to a ticket mailbox or a backup report address.
func FuzzParse(f *testing.F) {
	f.Add([]byte("From: Ada <ada@example.com>\r\nTo: help@example.net\r\nSubject: Printer\r\nMessage-ID: <1@example.com>\r\n\r\nIt is broken.\r\n"))
	f.Add([]byte("From: ada@example.com\r\nSubject: =?UTF-8?B?w4RyZ2Vy?=\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/html; charset=iso-8859-1\r\n" +
		"Content-Transfer-Encoding: quoted-printable\r\n\r\n<p>caf=E9</p>\r\n--b\r\nContent-Type: application/octet-stream\r\n" +
		"Content-Disposition: attachment; filename=\"a.bin\"\r\nContent-Transfer-Encoding: base64\r\n\r\nAAEC\r\n--b--\r\n"))
	f.Add([]byte("Subject: no body"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		in, err := Parse(raw)
		if err == nil && in == nil {
			t.Fatal("neither a message nor an error")
		}
	})
}
