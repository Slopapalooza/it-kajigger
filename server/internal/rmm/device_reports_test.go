package rmm

import (
	_ "embed"
	"encoding/json"
	"reflect"
	"testing"
)

//go:embed testdata/av_fleet.json
var avReports []byte

// TestFitKeepsOrdinaryReports: nothing is left out of a report that an agent sends, and nothing in it changes.
func TestFitKeepsOrdinaryReports(t *testing.T) {
	var fleet []struct {
		Name   string
		Device struct{ AV json.RawMessage }
	}
	if err := json.Unmarshal(avReports, &fleet); err != nil || len(fleet) == 0 {
		t.Fatal(len(fleet), err)
	}
	same := func(name string, report []byte, like map[string]any) {
		t.Helper()
		got, err := fitObject(report, like)
		var a, b any
		if err != nil || json.Unmarshal(got, &a) != nil || json.Unmarshal(report, &b) != nil || !reflect.DeepEqual(a, b) {
			t.Errorf("%s: %s became %s, %v", name, report, got, err)
		}
	}
	for _, d := range fleet {
		if string(d.Device.AV) != "null" {
			same(d.Name, d.Device.AV, avLike)
		}
	}
	same("a report with everything", []byte(`{"product":"Microsoft Defender","status":{"am_service_enabled":true,"antivirus_enabled":true,"antispyware_enabled":true,
		"realtime_enabled":false,"behavior_monitor_enabled":true,"ioav_enabled":true,"nis_enabled":true,"tamper_protected":false,"running_mode":"Normal",
		"engine_version":"1.1","product_version":"4.18","signature_version":"1.4","signature_updated_at":"2026-12-25T00:00:00Z","signature_age_days":0.5,
		"quick_scan_at":null,"full_scan_at":null},"preferences":{"cloud_protection":"advanced","pua_protection":"audit","network_protection":"disabled",
		"quick_scan":{"enabled":true,"time":"12:00"},"exclusions":{"paths":["C:\\x"],"extensions":[],"processes":null}},"asr_rules":[{"id":"a","action":"block"}],
		"asr_exclusions":[{"id":"a","paths":[]}],"other_products":[{"name":"","enabled":true,"up_to_date":false}],
		"policy_locks":[{"feature":"cloud_protection","source":"mdm","setting":"x"}],"status_error":"0x800106ba","later":[null,{"a":1}]}`), avLike)
	same("a report without Defender", []byte(`{"product":"unknown","status":null,"preferences":null,"asr_rules":[],"asr_exclusions":[],"other_products":[],"policy_locks":[]}`), avLike)
	same("a heartbeat", []byte(`{"cpu_percent":0,"mem_total":17179869184,"mem_used":4294967296,"uptime_seconds":1,"volumes":[{"name":"C:","label":"","fs":"NTFS","total":0,
		"free":0}],"net_rx_bps":0,"net_tx_bps":0,"logged_in_users":[],"last_user":null,"reboot_pending":false}`), metricsLike)
	same("a device without disks", []byte(`{"volumes":null}`), metricsLike)
}

// TestDecodeReport: a value of the wrong type costs only itself.
func TestDecodeReport(t *testing.T) {
	var v metrics
	if err := decodeReport([]byte(`{"mem_used":1e25,"cpu_percent":"x","mem_total":1.5,"uptime_seconds":60,"last_user":{},"reboot_pending":true}`), &v); err != nil {
		t.Fatal(err)
	}
	if want := (metrics{UptimeSeconds: 60, RebootPending: true}); !reflect.DeepEqual(v, want) {
		t.Errorf("read %+v", v)
	}
	if decodeReport([]byte(`{"mem_used":`), &v) == nil {
		t.Error("half a report was read")
	}
}
