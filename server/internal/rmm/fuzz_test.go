package rmm

import (
	"bytes"
	"net/url"
	"testing"
	"time"

	"kajigger/internal/mail"
)

// FuzzFitReport fits what a device reports about itself (its metrics, or its antivirus) to the types the lists
// draw. A list page shows many devices at once, so a fitted report must stay fitted: fitting it again changes
// nothing, and the metrics read back.
func FuzzFitReport(f *testing.F) {
	f.Add([]byte(`{"cpu_percent":12.5,"mem_total":16,"volumes":[{"name":"C:","total":100,"free":40},{"name":7}],"logged_in_users":["ada",3],"reboot_pending":"yes"}`), false)
	f.Add([]byte(`{"product":"Defender","status":{"realtime_enabled":"yes","signature_age_days":1},"asr_rules":[{"id":"x","action":1}],"other_products":[{"name":"x"}]}`), true)
	f.Add([]byte(`{"volumes":{"name":"C:"},"status":[],"preferences":null}`), true)
	f.Add([]byte(`[]`), false)
	f.Fuzz(func(t *testing.T, raw []byte, antivirus bool) {
		like := metricsLike
		if antivirus {
			like = avLike
		}
		fitted, err := fitObject(raw, like)
		if err != nil {
			return
		}
		again, err := fitObject(fitted, like)
		if err != nil {
			t.Fatalf("a fitted report no longer fits: %v\n%s", err, fitted)
		}
		if !bytes.Equal(fitted, again) {
			t.Fatalf("fitting twice changes the report:\n%s\n%s", fitted, again)
		}
		if !antivirus {
			var mt metrics
			if err := decodeReport(fitted, &mt); err != nil {
				t.Fatalf("fitted metrics do not read: %v\n%s", err, fitted)
			}
		}
	})
}

// FuzzRemoteReports reads the three reports the ITKJ Remote module posts about a session: its connections, its
// file transfers, and its chat.
func FuzzRemoteReports(f *testing.F) {
	f.Add([]byte(`{"id":"123456789","uuid":"u","conn_id":3,"session_id":0,"nonce":"n","ip":"203.0.113.7","action":"new","conn_audit_ref":"ref"}`))
	f.Add([]byte(`{"id":"123456789","uuid":"u","conn_id":3,"session_id":77,"nonce":"n","peer":["987654321","TECH-PC"],"type":0}`))
	f.Add([]byte(`{"id":"123456789","uuid":"u","conn_id":3,"session_id":77,"nonce":"n","action":"close"}`))
	f.Add([]byte(`{"id":123,"peer":"x","info":"{\"files\":[[\"a.txt\",12]]}","is_file":true}`))
	now := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	f.Fuzz(func(t *testing.T, body []byte) {
		parseRemoteConnReport(body)
		parseRemoteFileReport(body)
		parseRemoteChatReport(body, now)
	})
}

// FuzzBackupEmail reads a backup product's report email, which arrives from outside, and runs every built-in
// product's rules over it.
func FuzzBackupEmail(f *testing.F) {
	f.Add([]byte("From: veeam@example.com\r\nSubject: [Success] Daily Backup (3 machines)\r\n\r\nJob finished.\r\n"))
	f.Add([]byte("Subject: SQL Server Job System: 'Logs' completed on \\\\SQL01\r\n\r\nSTATUS:\tSucceeded\r\nMESSAGES:\tThe job succeeded.\r\n"))
	f.Add([]byte("Subject: vzdump backup status (pve1.example.com): backup failed: job errors\n\nlog"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		inputs := []*backupInput{emailInput(parseEmailText(string(raw)))}
		if in, err := mail.Parse(raw); err == nil {
			inputs = append(inputs, emailInput(in))
		}
		for _, in := range inputs {
			in.list()
			for _, src := range backupSources {
				if src.Email != nil {
					src.Email.evaluate(in)
				}
				for _, r := range src.EmailDetect {
					r.match(in)
				}
			}
		}
	})
}

// FuzzBackupWebhook reads a backup product's webhook call (JSON, a form, or text, plus the query string) and a
// trap sent as text, and runs every built-in product's rules over them.
func FuzzBackupWebhook(f *testing.F) {
	f.Add("application/json", []byte(`{"status":"ok","job":{"name":"Nightly"},"sizes":[1,2.5,null],"deep":{"a":{"b":{"c":true}}}}`), "source=nas")
	f.Add("application/x-www-form-urlencoded", []byte("status=failed&job=Nightly&message=disk+full"), "")
	f.Add("text/plain; charset=utf-8", []byte("Backup finished with warnings"), "job=Nightly")
	f.Fuzz(func(t *testing.T, contentType string, body []byte, query string) {
		values, _ := url.ParseQuery(query)
		for _, in := range []*backupInput{webhookInput(contentType, body, values), textTrapInput(string(body), "192.0.2.1")} {
			in.list()
			for _, src := range backupSources {
				if src.Webhook != nil {
					src.Webhook.evaluate(in)
				}
				if src.SNMP != nil {
					src.SNMP.evaluate(in)
				}
				for _, r := range src.SNMPDetect {
					r.match(in)
				}
			}
		}
	})
}

// FuzzChocoFeed reads the Chocolatey community repository's answer to a package search.
func FuzzChocoFeed(f *testing.F) {
	f.Add([]byte(`<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">` +
		`<entry><title type="text">someone.tool</title><m:properties><d:Version>0.1</d:Version><d:DownloadCount m:type="Edm.Int32">12</d:DownloadCount><d:IsApproved m:type="Edm.Boolean">false</d:IsApproved></m:properties></entry>` +
		`<entry><title type="text">bad id with spaces</title><m:properties><d:Version>1</d:Version></m:properties></entry></feed>`))
	f.Fuzz(func(t *testing.T, body []byte) {
		_, _ = parseChocoFeed(bytes.NewReader(body))
	})
}
