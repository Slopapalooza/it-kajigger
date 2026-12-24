package rmm

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"
)

// testCerts makes a root, an intermediate it signed, and a leaf for code signing, plus an expired root and a small key.
type testCertSet struct {
	rootPEM, rootThumb, caDER, leafPEM, expiredPEM, weakPEM, rootWithKey string
}

func makeTestCerts(t *testing.T) testCertSet {
	t.Helper()
	now := time.Now()
	key := func(bits int) *rsa.PrivateKey {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	mk := func(tpl, parent *x509.Certificate, pub any, signer any) *x509.Certificate {
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	pemOf := func(c *x509.Certificate) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	rootKey := key(2048)
	rootTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Acme Root CA 2026"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	root := mk(rootTpl, rootTpl, &rootKey.PublicKey, rootKey)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := mk(&x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Acme Issuing CA"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(300 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}, root, &ecKey.PublicKey, rootKey)
	leafKey := key(2048)
	leaf := mk(&x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "Acme Code Signing"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(200 * 24 * time.Hour), BasicConstraintsValid: true, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}},
		root, &leafKey.PublicKey, rootKey)
	expTpl := &x509.Certificate{SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: "Old Root"}, NotBefore: now.Add(-48 * time.Hour),
		NotAfter: now.Add(-24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	expired := mk(expTpl, expTpl, &rootKey.PublicKey, rootKey)
	weakKey := key(1024)
	weakTpl := &x509.Certificate{SerialNumber: big.NewInt(5), Subject: pkix.Name{CommonName: "Weak Root"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	weak := mk(weakTpl, weakTpl, &weakKey.PublicKey, weakKey)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rootKey)}))
	c, _ := parseCertData(pemOf(root))
	return testCertSet{rootPEM: pemOf(root), rootThumb: c.thumbprint, caDER: base64.StdEncoding.EncodeToString(ca.Raw), leafPEM: pemOf(leaf),
		expiredPEM: pemOf(expired), weakPEM: pemOf(weak), rootWithKey: pemOf(root) + keyPEM}
}

// TestStage3Examples: the examples of docs/agent-protocol.md 16.19 to 16.31 are accepted, with their scopes and keys.
func TestStage3Examples(t *testing.T) {
	certs := makeTestCerts(t)
	certsRaw := toJSON(map[string]any{"certificates": []any{
		map[string]any{"store": "root", "name": "Acme Root CA 2026", "data": certs.rootPEM},
		map[string]any{"store": "ca", "data": certs.caDER},
		map[string]any{"store": "trusted_publisher", "data": certs.leafPEM}}})
	caThumb := func() string { c, _ := parseCertData(certs.caDER); return c.thumbprint }()
	leafThumb := func() string { c, _ := parseCertData(certs.leafPEM); return c.thumbprint }()
	cases := []struct {
		typ, raw, scope, keys string
	}{
		{"domain_join", `{"domain": "corp.example", "username": "CORP\\svc-join", "ou": "OU=Workstations,OU=Acme,DC=corp,DC=example",
			"reuse_existing_account": false, "restart": {"mode": "when_idle"}}`, "machine", "domain:join"},
		{"domain_join", `{"domain": "corp.example", "username": "svc-join@corp.example", "ou": "OU=PCs, dc=Corp, DC=Example"}`, "machine", "domain:join"},
		{"device_name", `{"pattern": "{client}-{serial:6}", "restart": {"mode": "at_time", "time": "02:00"}}`, "machine", "device:name"},
		{"device_name", `{"pattern": "PC-{RANDOM4}"}`, "machine", "device:name"},
		{"admin_password", `{"account": "named", "name": "itkj-admin", "take_over_existing": false, "every_days": 30, "length": 24}`, "machine",
			"accounts:itkj-admin.password"},
		{"admin_password", `{"account": "builtin"}`, "machine", "accounts:administrator.password"},
		{"local_groups", `{"groups": [{"group": "administrators", "add": ["CORP\\IT Admins", "S-1-12-1-1234-5678-9012-3456"], "remove": ["PC01\\pat"]},
			{"group": "remote_desktop_users", "add": ["CORP\\Sales"]}]}`, "machine",
			`group:s-1-5-32-544:corp\it admins group:s-1-5-32-544:s-1-12-1-1234-5678-9012-3456 group:s-1-5-32-544:pc01\pat group:s-1-5-32-555:corp\sales`},
		{"local_groups", `{"groups": [{"group": "hyper_v_administrators", "add": [".\\lab"]}, {"group": "Kiosk Users", "remove": ["CORP\\old"]},
			{"group": "s-1-5-32-559", "add": ["CORP\\perf"]}]}`,
			"machine", `group:s-1-5-32-578:.\lab group:kiosk users:corp\old group:s-1-5-32-559:corp\perf`},
		// The names of the table count exactly, as the agent reads them: "Administrators" is a group by name.
		{"local_groups", `{"groups": [{"group": "Administrators", "add": ["CORP\\x"]}, {"group": "administrators", "add": ["CORP\\y"]}]}`,
			"machine", `group:administrators:corp\x group:s-1-5-32-544:corp\y`},
		{"mapped_drives", `{"skip_admins": false, "drives": [{"letter": "S", "path": "\\\\files01.corp.example\\shared", "label": "Shared", "mode": "enforce"},
			{"letter": "h", "path": "\\\\files01\\home$\\%USERNAME%", "replace_user_mapping": true}]}`, "user", "drive:s drive:h"},
		{"printers", `{"shared": [{"path": "\\\\print01.corp.example\\Accounting"}],
			"tcpip": [{"name": "Front desk", "address": "10.0.5.20", "protocol": "raw", "port": 9100, "driver": "pcl6", "location": "Reception"},
				{"name": "Lab", "address": "lab-printer.corp.example", "protocol": "ipp", "tls": true}],
			"default_printer": {"printer": "Front desk", "skip_admins": false}}`, "machine",
			`printer:\\print01.corp.example\accounting printer:front desk printer:lab printer:default`},
		{"certificates", certsRaw, "machine", "cert:root:" + certs.rootThumb + " cert:ca:" + caThumb + " cert:trusted_publisher:" + leafThumb},
		{"wifi", `{"ssid": "Acme-Corp", "security": "wpa2_enterprise", "auto_connect": true, "hidden": false,
			"eap": {"method": "peap_mschapv2", "authentication": "user", "credentials": "windows_sign_in",
				"server_names": ["nps01.corp.example"], "trusted_root_thumbprints": ["A1B2C3D4E5F60718293A4B5C6D7E8F9012345678"]}}`, "machine", "wifi:acme-corp"},
		{"firewall_rules", `{"rules": [{"name": "Line-of-business app", "direction": "in", "action": "allow", "protocol": "tcp",
			"local_ports": ["8443", "9000-9010"], "remote_addresses": ["local_subnet", "10.20.0.0/16"],
			"program": "%ProgramFiles%\\Acme\\server.exe", "profiles": ["domain", "private"], "enabled": true},
			{"name": "No SMB out to the internet", "direction": "out", "action": "block", "protocol": "tcp",
			"remote_ports": ["445"], "remote_addresses": ["internet"]}, {"name": "GRE", "direction": "in", "action": "allow", "protocol": 47}]}`, "machine",
			"firewall:{part}:line-of-business app firewall:{part}:no smb out to the internet firewall:{part}:gre"},
		{"vpn", `{"name": "Acme VPN", "server": "vpn.acme.example", "tunnel": "ikev2", "authentication": "eap_mschapv2",
			"split_tunneling": true, "routes": ["10.20.0.0/16", "10.30.0.0/16"], "dns_suffix": "corp.example",
			"remember_credentials": true, "replace_existing": false}`, "machine", "vpn:acme vpn"},
		{"onedrive", `{"tenant_id": "11111111-2222-3333-4444-555555555555",
			"folder_backup": {"folders": ["desktop", "documents", "pictures"], "notify": false, "block_opt_out": true},
			"files_on_demand": true, "silent_account_config": true}`, "machine",
			"onedrive:folder_backup onedrive:files_on_demand onedrive:silent_account_config"},
		{"remote_desktop", `{"enabled": true, "nla_required": true, "firewall": true}`, "machine", "rdp:enabled rdp:firewall rdp:nla_required"},
		{"office", `{"apps": ["word", "excel", "access"], "block_internet_macros": true, "vba_warnings": "disable_with_notification",
			"protected_view": {"internet_files": true, "attachments": true, "unsafe_locations": true},
			"update_channel": "monthly_enterprise", "skip_admins": false}`, "user",
			"office:word.block_internet_macros office:word.vba_warnings office:word.protected_view " +
				"office:excel.block_internet_macros office:excel.vba_warnings office:excel.protected_view " +
				"office:access.block_internet_macros office:access.vba_warnings office:update_channel"},
		{"office", `{"update_channel": "current"}`, "machine", "office:update_channel"},
	}
	for _, c := range cases {
		s := mustNormalize(t, c.typ, c.raw)
		if got := partScope(c.typ, s); got != c.scope {
			t.Errorf("%s scope %s, want %s", c.typ, got, c.scope)
		}
		if got := strings.Join(conflictKeys(c.typ, s), " "); got != c.keys {
			t.Errorf("%s keys\n got %s\nwant %s", c.typ, got, c.keys)
		}
		if strings.Contains(toJSON(s), "null") {
			t.Errorf("%s keeps a null: %s", c.typ, toJSON(s))
		}
	}
	// Defaults and stored shapes.
	for _, c := range []struct{ typ, raw, want string }{
		{"domain_join", `{"domain": "corp.example", "username": "CORP\\j"}`,
			`{"domain":"corp.example","restart":{"message":"IT is restarting this computer to finish setting it up.","mode":"none"},` +
				`"reuse_existing_account":false,"username":"CORP\\j"}`},
		{"device_name", `{"pattern": "X-{serial}", "restart": {"mode": "when_idle", "time": "03:00", "message": "Bye"}}`,
			`{"pattern":"X-{serial}","restart":{"message":"Bye","mode":"when_idle"}}`},
		{"admin_password", `{"account": "named", "name": "helpdesk"}`,
			`{"account":"named","every_days":30,"length":24,"name":"helpdesk","take_over_existing":false}`},
		{"printers", `{"tcpip": [{"name": "A", "address": "a.example", "protocol": "lpr", "queue": "q1"}, {"name": "B", "address": "10.0.0.9", "protocol": "ipp"}]}`,
			`{"shared":[],"tcpip":[{"address":"a.example","driver":"pcl6","name":"A","port":515,"protocol":"lpr","queue":"q1"},` +
				`{"address":"10.0.0.9","name":"B","port":631,"protocol":"ipp","queue":"ipp/print","tls":false}]}`},
		{"vpn", `{"name": "Branch", "server": "203.0.113.5", "tunnel": "l2tp"}`,
			`{"authentication":"mschapv2","name":"Branch","remember_credentials":true,"replace_existing":false,"routes":[],"server":"203.0.113.5",` +
				`"split_tunneling":false,"tunnel":"l2tp"}`},
		{"firewall_rules", `{"rules": [{"name": "Ping", "direction": "in", "action": "allow", "protocol": "icmpv4"}]}`,
			`{"rules":[{"action":"allow","direction":"in","enabled":true,"local_ports":[],"name":"Ping","profiles":["domain","private","public"],` +
				`"protocol":"icmpv4","remote_addresses":[],"remote_ports":[]}]}`},
		{"wifi", `{"ssid": "Corp", "security": "wpa3_enterprise", "eap": {"method": "peap_mschapv2", "server_names": ["radius.corp.example"],
			"trusted_root_thumbprints": ["a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"], "roots_on_devices": true}}`,
			`{"auto_connect":true,"eap":{"authentication":"user","credentials":"windows_sign_in","method":"peap_mschapv2","roots_on_devices":true,` +
				`"server_names":["radius.corp.example"],"trusted_root_thumbprints":["a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"]},"hidden":false,` +
				`"security":"wpa3_enterprise","ssid":"Corp"}`},
	} {
		if got := toJSON(mustNormalize(t, c.typ, c.raw)); got != c.want {
			t.Errorf("%s stored\n got %s\nwant %s", c.typ, got, c.want)
		}
	}
	if s := mustNormalize(t, "vpn", `{"name": "Acme VPN", "server": "vpn.acme.example", "tunnel": "sstp"}`); partLabel("vpn", s) != "Acme VPN" {
		t.Fatalf("vpn label: %s", partLabel("vpn", s))
	}
	if s := mustNormalize(t, "firewall_rules", `{"rules": [{"name": "A", "direction": "in", "action": "allow"}]}`); strings.Join(partKeys(71, "firewall_rules", s), " ") !=
		"firewall:71:a" {
		t.Fatalf("firewall keys hold the part: %v", partKeys(71, "firewall_rules", s))
	}
}

// TestStage3Refusals: what each stage 3 type refuses, with the field it names.
func TestStage3Refusals(t *testing.T) {
	certs := makeTestCerts(t)
	cert := func(store, data string) string {
		return toJSON(map[string]any{"certificates": []any{map[string]any{"store": store, "data": data}}})
	}
	cases := []struct{ typ, raw, field string }{
		{"domain_join", `{"domain": "corp", "username": "CORP\\j"}`, "settings.domain"},
		{"domain_join", `{"domain": "-corp.example", "username": "CORP\\j"}`, "settings.domain"},
		{"domain_join", `{"domain": "corp.example", "username": "j"}`, "settings.username"},
		{"domain_join", `{"domain": "corp.example", "username": "CORP\\a\\b"}`, "settings.username"},
		{"domain_join", `{"domain": "corp.example", "username": "j@corp"}`, "settings.username"},
		{"domain_join", `{"domain": "corp.example", "username": "CORP\\j", "ou": "OU=PCs,DC=other,DC=example"}`, "settings.ou"},
		{"domain_join", `{"domain": "corp.example", "username": "CORP\\j", "ou": "DC=corp,DC=example"}`, "settings.ou"},
		{"domain_join", `{"domain": "corp.example", "username": "CORP\\j", "ou": "OU=PCs,DC=corp"}`, "settings.ou"},
		{"domain_join", `{"domain": "corp.example", "username": "CORP\\j", "restart": {"mode": "at_time"}}`, "settings.restart.time"},
		{"domain_join", `{"domain": "corp.example", "username": "CORP\\j", "restart": {"mode": "at_time", "time": "24:00"}}`, "settings.restart.time"},
		{"domain_join", `{"domain": "corp.example", "username": "CORP\\j", "restart": {"mode": "soon"}}`, "settings.restart.mode"},
		{"domain_join", `{"domain": "corp.example", "username": "CORP\\j", "restart": {"message": ""}}`, "settings.restart.message"},
		{"domain_join", `{"domain": "corp.example", "username": "CORP\\j", "password": "x"}`, "settings"},
		{"device_name", `{"pattern": "{client}-{serial:6}", "client_code": "ACME"}`, "settings.client_code"},
		{"device_name", `{"pattern": "{serial:16}"}`, "settings.pattern"},
		{"device_name", `{"pattern": "PC-{serial:+5}"}`, "settings.pattern"},
		{"device_name", `{"pattern": "PC-{serial: 5}"}`, "settings.pattern"},
		{"device_name", `{"pattern": "PC-{serial:0}"}`, "settings.pattern"},
		{"device_name", `{"pattern": "{name}"}`, "settings.pattern"},
		{"device_name", `{"pattern": "PC-{type:0}"}`, "settings.pattern"},
		{"device_name", `{"pattern": "PC-{type:8}"}`, "settings.pattern"},
		{"device_name", `{"pattern": "PC-{type:}"}`, "settings.pattern"},
		{"device_name", `{"pattern": "PC_{serial}"}`, "settings.pattern"},
		{"device_name", `{"pattern": "-{serial}"}`, "settings.pattern"},
		{"device_name", `{"pattern": "ACME-LAPTOP-{random4}"}`, "settings.pattern"},
		{"device_name", `{"pattern": "12345"}`, "settings.pattern"},
		{"device_name", `{"pattern": "PC-{serial"}`, "settings.pattern"},
		{"admin_password", `{"account": "local"}`, "settings.account"},
		{"admin_password", `{"account": "named"}`, "settings.name"},
		{"admin_password", `{"account": "named", "name": "Administrator"}`, "settings.name"},
		{"admin_password", `{"account": "named", "name": "ITKJJIT_x"}`, "settings.name"},
		{"admin_password", `{"account": "named", "name": "a/b"}`, "settings.name"},
		{"admin_password", `{"account": "builtin", "name": "x"}`, "settings.name"},
		{"admin_password", `{"account": "builtin", "take_over_existing": true}`, "settings.take_over_existing"},
		{"admin_password", `{"account": "builtin", "every_days": 0}`, "settings.every_days"},
		{"admin_password", `{"account": "builtin", "length": 15}`, "settings.length"},
		{"admin_password", `{"account": "builtin", "length": 65}`, "settings.length"},
		{"local_groups", `{"groups": []}`, "settings.groups"},
		{"local_groups", `{"groups": [{"group": "administrators"}]}`, "settings.groups[0]"},
		{"local_groups", `{"groups": [{"group": "administrators", "add": ["a\\b"]}, {"group": "S-1-5-32-544", "add": ["c\\d"]}]}`, "settings.groups[1].group"},
		{"local_groups", `{"groups": [{"group": "S-1-5-21-1-2-3-1000", "add": ["a\\b"]}]}`, "settings.groups[0].group"},
		{"local_groups", `{"groups": [{"group": "a*b", "add": ["a\\b"]}]}`, "settings.groups[0].group"},
		{"local_groups", `{"groups": [{"group": "users", "add": ["pat"]}]}`, "settings.groups[0].add[0]"},
		{"local_groups", `{"groups": [{"group": "users", "add": ["CORP\\pat"], "remove": ["corp\\PAT"]}]}`, "settings.groups[0].remove[0]"},
		{"local_groups", `{"groups": [{"group": "users", "add": ["CORP\\pat", "corp\\pat"]}]}`, "settings.groups[0].add[1]"},
		{"local_groups", `{"groups": [{"group": "administrators", "remove": ["S-1-5-21-1-2-3-500"]}]}`, "settings.groups[0].remove[0]"},
		{"local_groups", `{"groups": [{"group": "users", "remove": ["S-1-5-11"]}]}`, "settings.groups[0].remove[0]"},
		{"local_groups", `{"groups": [{"group": "administrators", "remove": [".\\itkjjit_ab12"]}]}`, "settings.groups[0].remove[0]"},
		{"mapped_drives", `{"drives": []}`, "settings.drives"},
		{"mapped_drives", `{"drives": [{"letter": "C", "path": "\\\\s\\x"}]}`, "settings.drives[0].letter"},
		{"mapped_drives", `{"drives": [{"letter": "S", "path": "\\\\s\\x"}, {"letter": "s", "path": "\\\\s\\y"}]}`, "settings.drives[1].letter"},
		{"mapped_drives", `{"drives": [{"letter": "S", "path": "\\\\s"}]}`, "settings.drives[0].path"},
		{"mapped_drives", `{"drives": [{"letter": "S", "path": "s\\x"}]}`, "settings.drives[0].path"},
		{"mapped_drives", `{"drives": [{"letter": "S", "path": "\\\\s@ssl\\x"}]}`, "settings.drives[0].path"},
		{"mapped_drives", `{"drives": [{"letter": "S", "path": "\\\\s\\..\\x"}]}`, "settings.drives[0].path"},
		{"mapped_drives", `{"drives": [{"letter": "S", "path": "\\\\s\\a:b"}]}`, "settings.drives[0].path"},
		{"mapped_drives", `{"drives": [{"letter": "S", "path": "\\\\s\\%USERNAME%"}]}`, "settings.drives[0].path"},
		{"mapped_drives", `{"drives": [{"letter": "S", "path": "\\\\s\\x", "mode": "always"}]}`, "settings.drives[0].mode"},
		{"mapped_drives", `{"drives": [{"letter": "S", "path": "\\\\s\\x", "label": "a label that is much too long for it"}]}`, "settings.drives[0].label"},
		{"printers", `{}`, "settings"},
		{"printers", `{"shared": [{"path": "\\\\p\\a,b"}]}`, "settings.shared[0].path"},
		{"printers", `{"shared": [{"path": "\\\\p\\a\\b"}]}`, "settings.shared[0].path"},
		{"printers", `{"shared": [{"path": "\\\\p\\Acc*"}]}`, "settings.shared[0].path"},
		{"printers", `{"shared": [{"path": "\\\\p\\Acc?"}]}`, "settings.shared[0].path"},
		{"printers", `{"tcpip": [{"name": "Lab[1]", "address": "a.example", "protocol": "raw"}]}`, "settings.tcpip[0].name"},
		{"printers", `{"tcpip": [{"name": "A", "address": "a.example", "protocol": "lpr"}]}`, "settings.tcpip[0].queue"},
		{"printers", `{"tcpip": [{"name": "A", "address": "a.example", "protocol": "raw", "queue": "x"}]}`, "settings.tcpip[0].queue"},
		{"printers", `{"tcpip": [{"name": "A", "address": "a.example", "protocol": "raw", "tls": true}]}`, "settings.tcpip[0].tls"},
		{"printers", `{"tcpip": [{"name": "A", "address": "a.example", "protocol": "ipp", "driver": "pcl6"}]}`, "settings.tcpip[0].driver"},
		{"printers", `{"tcpip": [{"name": "A", "address": "a.example", "protocol": "raw", "port": 0}]}`, "settings.tcpip[0].port"},
		{"printers", `{"tcpip": [{"name": "A!", "address": "a.example", "protocol": "raw"}]}`, "settings.tcpip[0].name"},
		{"printers", `{"tcpip": [{"name": "A", "address": "fe80::1", "protocol": "raw"}]}`, "settings.tcpip[0].address"},
		{"printers", `{"tcpip": [{"name": "A", "address": "a.example", "protocol": "raw"}, {"name": "a", "address": "b.example", "protocol": "raw"}]}`,
			"settings.tcpip[1].name"},
		{"printers", `{"tcpip": [{"name": "A", "address": "a.example", "protocol": "raw"}], "default_printer": {"printer": "B"}}`,
			"settings.default_printer.printer"},
		{"certificates", `{"certificates": []}`, "settings.certificates"},
		{"certificates", cert("root", certs.expiredPEM), "settings.certificates[0].data"},
		{"certificates", cert("root", certs.weakPEM), "settings.certificates[0].data"},
		{"certificates", cert("root", certs.rootWithKey), "settings.certificates[0].data"},
		{"certificates", cert("root", certs.leafPEM), "settings.certificates[0].data"},
		{"certificates", cert("ca", certs.rootPEM), "settings.certificates[0].data"},
		{"certificates", cert("ca", certs.leafPEM), "settings.certificates[0].data"},
		{"certificates", cert("trusted_publisher", certs.rootPEM), "settings.certificates[0].data"},
		{"certificates", cert("root", "not a certificate"), "settings.certificates[0].data"},
		{"certificates", cert("personal", certs.rootPEM), "settings.certificates[0].store"},
		{"certificates", toJSON(map[string]any{"certificates": []any{map[string]any{"store": "root", "data": certs.rootPEM},
			map[string]any{"store": "root", "data": certs.rootPEM}}}), "settings.certificates[1].data"},
		{"wifi", `{"ssid": "Corp", "security": "wpa2_enterprise"}`, "settings.eap"},
		{"wifi", `{"ssid": "Corp", "security": "wpa2_personal", "eap": {"method": "peap_mschapv2"}}`, "settings.eap"},
		{"wifi", `{"ssid": "Corp", "security": "wpa2_enterprise", "eap": {"method": "eap_tls", "server_names": ["r.example"],
			"trusted_root_thumbprints": ["a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"]}}`, "settings.eap.method"},
		{"wifi", `{"ssid": "Corp", "security": "wpa2_enterprise", "eap": {"method": "peap_mschapv2", "server_names": [],
			"trusted_root_thumbprints": ["a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"]}}`, "settings.eap.server_names"},
		{"wifi", `{"ssid": "Corp", "security": "wpa2_enterprise", "eap": {"method": "peap_mschapv2", "server_names": ["10.0.0.1"],
			"trusted_root_thumbprints": ["a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"]}}`, "settings.eap.server_names[0]"},
		{"wifi", `{"ssid": "Corp", "security": "wpa2_enterprise", "eap": {"method": "peap_mschapv2", "server_names": ["r.example"],
			"trusted_root_thumbprints": ["a1b2"]}}`, "settings.eap.trusted_root_thumbprints[0]"},
		{"wifi", `{"ssid": "Corp", "security": "wpa2_enterprise", "eap": {"method": "peap_mschapv2", "server_names": ["r.example"],
			"trusted_root_thumbprints": ["a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"], "authentication": "device"}}`, "settings.eap.authentication"},
		{"firewall_rules", `{"rules": []}`, "settings.rules"},
		{"firewall_rules", `{"rules": [{"name": "A", "direction": "both", "action": "allow"}]}`, "settings.rules[0].direction"},
		{"firewall_rules", `{"rules": [{"name": "A", "direction": "in", "action": "deny"}]}`, "settings.rules[0].action"},
		{"firewall_rules", `{"rules": [{"name": "A", "direction": "in", "action": "allow", "protocol": 256}]}`, "settings.rules[0].protocol"},
		{"firewall_rules", `{"rules": [{"name": "A", "direction": "in", "action": "allow", "protocol": "gre"}]}`, "settings.rules[0].protocol"},
		{"firewall_rules", `{"rules": [{"name": "A", "direction": "in", "action": "allow", "local_ports": ["80"]}]}`, "settings.rules[0].local_ports"},
		{"firewall_rules", `{"rules": [{"name": "A", "direction": "in", "action": "allow", "protocol": "tcp", "local_ports": ["90-80"]}]}`,
			"settings.rules[0].local_ports[0]"},
		{"firewall_rules", `{"rules": [{"name": "A", "direction": "in", "action": "allow", "protocol": "tcp", "local_ports": ["+80"]}]}`,
			"settings.rules[0].local_ports[0]"},
		{"firewall_rules", `{"rules": [{"name": "A", "direction": "in", "action": "allow", "protocol": "tcp", "local_ports": ["80-+90"]}]}`,
			"settings.rules[0].local_ports[0]"},
		{"firewall_rules", `{"rules": [{"name": "A", "direction": "in", "action": "allow", "remote_addresses": ["10.0.0.0/33"]}]}`,
			"settings.rules[0].remote_addresses[0]"},
		{"firewall_rules", `{"rules": [{"name": "A", "direction": "in", "action": "allow", "remote_addresses": ["10.0.0.1-::1"]}]}`,
			"settings.rules[0].remote_addresses[0]"},
		{"firewall_rules", `{"rules": [{"name": "A", "direction": "in", "action": "allow", "program": "\\\\server\\x.exe"}]}`, "settings.rules[0].program"},
		{"firewall_rules", `{"rules": [{"name": "A", "direction": "in", "action": "allow", "program": "C:\\a\\..\\b.exe"}]}`, "settings.rules[0].program"},
		{"firewall_rules", `{"rules": [{"name": "A", "direction": "in", "action": "allow", "program": "%TEMP%\\b.exe"}]}`, "settings.rules[0].program"},
		{"firewall_rules", `{"rules": [{"name": "A", "direction": "in", "action": "allow", "profiles": []}]}`, "settings.rules[0].profiles"},
		{"firewall_rules", `{"rules": [{"name": "A", "direction": "in", "action": "allow"}, {"name": "a", "direction": "out", "action": "allow"}]}`,
			"settings.rules[1].name"},
		{"firewall_rules", `{"rules": [{"name": "A", "direction": "in", "action": "allow"}, {"name": "B", "direction": "out", "action": "block", "protocol": "udp",
			"remote_ports": ["67"]}]}`, "settings.rules[1]"},
		{"vpn", `{"name": "A/B", "server": "v.example", "tunnel": "ikev2"}`, "settings.name"},
		{"vpn", `{"name": "A", "server": "v_x", "tunnel": "ikev2"}`, "settings.server"},
		{"vpn", `{"name": "A", "server": "v.example", "tunnel": "pptp"}`, "settings.tunnel"},
		{"vpn", `{"name": "A", "server": "v.example", "tunnel": "ikev2", "authentication": "mschapv2"}`, "settings.authentication"},
		{"vpn", `{"name": "A", "server": "v.example", "tunnel": "sstp", "authentication": "pap"}`, "settings.authentication"},
		{"vpn", `{"name": "A", "server": "v.example", "tunnel": "sstp", "routes": ["10.0.0.0/8"]}`, "settings.routes"},
		{"vpn", `{"name": "A", "server": "v.example", "tunnel": "sstp", "split_tunneling": true, "routes": ["10.0.0.1"]}`, "settings.routes[0]"},
		{"vpn", `{"name": "A", "server": "v.example", "tunnel": "sstp", "dns_suffix": "10.0.0.1"}`, "settings.dns_suffix"},
		{"onedrive", `{}`, "settings"},
		{"onedrive", `{"folder_backup": {"folders": ["desktop"]}}`, "settings.tenant_id"},
		{"onedrive", `{"tenant_id": "x", "folder_backup": {"folders": ["desktop"]}}`, "settings.tenant_id"},
		{"onedrive", `{"tenant_id": "11111111-2222-3333-4444-555555555555", "folder_backup": {"folders": []}}`, "settings.folder_backup.folders"},
		{"onedrive", `{"tenant_id": "11111111-2222-3333-4444-555555555555", "folder_backup": {"folders": ["music"]}}`, "settings.folder_backup.folders"},
		{"onedrive", `{"tenant_id": "11111111-2222-3333-4444-555555555555", "files_on_demand": true}`, "settings.tenant_id"},
		{"remote_desktop", `{}`, "settings"},
		{"remote_desktop", `{"port": 3390}`, "settings"},
		{"office", `{"apps": ["word"]}`, "settings"},
		{"office", `{"vba_warnings": "enable_all"}`, "settings.vba_warnings"},
		{"office", `{"protected_view": {}}`, "settings.protected_view"},
		{"office", `{"update_channel": "beta"}`, "settings.update_channel"},
		{"office", `{"block_internet_macros": true, "apps": ["outlook"]}`, "settings.apps"},
		{"office", `{"block_internet_macros": true, "apps": []}`, "settings.apps"},
	}
	for _, c := range cases {
		t.Run(c.typ+"/"+c.field, func(t *testing.T) {
			_, err := normalizeSettings(cfgTypes[c.typ], json.RawMessage(c.raw))
			se, ok := err.(*settingError)
			if !ok {
				t.Fatalf("%s %s: want a setting error on %s, got %v", c.typ, c.raw, c.field, err)
			}
			if se.field != c.field {
				t.Fatalf("%s %s: error on %s (%s), want %s", c.typ, c.raw, se.field, se.msg, c.field)
			}
		})
	}
}

// TestStage3Secrets: domain_join and L2TP VPN parts need their secret; enterprise and open Wi-Fi and other VPNs use
// none, keep none, and enterprise items carry no secret_version.
func TestStage3Secrets(t *testing.T) {
	join := json.RawMessage(`{"domain": "corp.example", "username": "CORP\\j"}`)
	l2tp := json.RawMessage(`{"name": "Branch", "server": "vpn.example", "tunnel": "l2tp"}`)
	ent := json.RawMessage(`{"ssid": "Corp", "security": "wpa2_enterprise", "eap": {"method": "peap_mschapv2", "server_names": ["r.example"],
		"trusted_root_thumbprints": ["a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"], "roots_on_devices": true}}`)
	pw := func(v string) map[string]*string { return map[string]*string{"password": &v} }
	psk := func(v string) map[string]*string { return map[string]*string{"psk": &v} }
	if _, err := applyParts(nil, []cfgPartInput{{Type: "domain_join", Settings: join}}); err == nil || !strings.Contains(err.Error(), "parts[0].secrets.password") {
		t.Fatalf("join without a password: %v", err)
	}
	if _, err := applyParts(nil, []cfgPartInput{{Type: "vpn", Settings: l2tp}}); err == nil || !strings.Contains(err.Error(), "parts[0].secrets.psk") {
		t.Fatalf("L2TP without a key: %v", err)
	}
	if _, err := applyParts(nil, []cfgPartInput{{Type: "vpn", Settings: l2tp, Secrets: psk("caf\u00e9")}}); err == nil {
		t.Fatal("a key that is not printable ASCII")
	}
	parts, err := applyParts(nil, []cfgPartInput{{Type: "domain_join", Settings: join, Secrets: pw("s3cret!")},
		{Type: "vpn", Settings: l2tp, Secrets: psk("shared-key")}, {Type: "wifi", Settings: ent, Secrets: pw("ignored-password")}})
	if err != nil {
		t.Fatal(err)
	}
	if parts[0].SecretVersion != 1 || parts[1].SecretVersion != 1 || len(parts[2].Secrets) != 0 || parts[2].SecretVersion != 0 {
		t.Fatalf("secrets: %+v", parts)
	}
	// The VPN connection that stops being L2TP drops its key.
	parts[1].ID, parts[0].ID, parts[2].ID = 2, 1, 3
	id := int64(2)
	next, err := applyParts(parts[1:2], []cfgPartInput{{ID: &id, Settings: json.RawMessage(`{"name": "Branch", "server": "vpn.example", "tunnel": "sstp"}`)}})
	if err != nil || len(next[0].Secrets) != 0 || next[0].SecretVersion != 2 {
		t.Fatalf("no longer L2TP: %+v %v", next, err)
	}
	if got := partSecretsNeeded("vpn", next[0].Settings); len(got) != 0 {
		t.Fatalf("sstp needs %v", got)
	}
	// Items: domain_join and vpn carry secret_version, the enterprise network does not, and roots_on_devices stays here.
	rc := &resolvedConfig{ID: 7, Name: "Office", Revision: 2}
	for i, p := range parts {
		item := cfgItem(rc, &resolvedPart{ID: int64(i + 1), Type: p.Type, Settings: p.Settings, SecretVersion: p.SecretVersion})
		_, has := item["secret_version"]
		if has != (p.Type != "wifi") {
			t.Fatalf("%s secret_version: %v", p.Type, item)
		}
		if strings.Contains(toJSON(item), "roots_on_devices") {
			t.Fatalf("server-only field sent: %s", toJSON(item))
		}
	}
	if eap := parts[2].Settings["eap"].(map[string]any); eap["roots_on_devices"] != true {
		t.Fatal("cfgItem changed the stored settings")
	}
}

// TestStage3Bundles: enterprise Wi-Fi roots come from the bundle's certificates parts; firewall rules of two parts never
// conflict; enterprise networks need config.wifi_enterprise; offline devices need the stage 3 agent.
func TestStage3Bundles(t *testing.T) {
	certs := makeTestCerts(t)
	wifi := func(thumb string, onDevices bool) json.RawMessage {
		eap := map[string]any{"method": "peap_mschapv2", "server_names": []string{"r.example"}, "trusted_root_thumbprints": []string{thumb}}
		if onDevices {
			eap["roots_on_devices"] = true
		}
		return json.RawMessage(toJSON(map[string]any{"ssid": "Corp", "security": "wpa2_enterprise", "eap": eap}))
	}
	certPart := cfgPartInput{Type: "certificates", Settings: json.RawMessage(toJSON(map[string]any{"certificates": []any{
		map[string]any{"store": "root", "data": certs.rootPEM}, map[string]any{"store": "ca", "data": certs.caDER}}}))}
	caThumb := func() string { c, _ := parseCertData(certs.caDER); return c.thumbprint }()
	if _, err := applyParts(nil, []cfgPartInput{{Type: "wifi", Settings: wifi(certs.rootThumb, false)}}); err == nil ||
		!strings.Contains(err.Error(), "parts[0].settings.eap.trusted_root_thumbprints") {
		t.Fatalf("root not in the bundle: %v", err)
	}
	if _, err := applyParts(nil, []cfgPartInput{{Type: "wifi", Settings: wifi(caThumb, false)}, certPart}); err == nil {
		t.Fatal("an intermediate is not a trusted root")
	}
	if _, err := applyParts(nil, []cfgPartInput{{Type: "wifi", Settings: wifi(strings.ToUpper(certs.rootThumb), false)}, certPart}); err != nil {
		t.Fatalf("root in the bundle: %v", err)
	}
	if _, err := applyParts(nil, []cfgPartInput{{Type: "wifi", Settings: wifi(certs.rootThumb, true)}}); err != nil {
		t.Fatalf("roots on the devices: %v", err)
	}
	// Two certificates parts holding the same root conflict within a bundle; firewall parts with the same rule names do not.
	if _, err := applyParts(nil, []cfgPartInput{certPart, certPart}); err == nil || !strings.Contains(err.Error(), "cert:root:") {
		t.Fatalf("one root twice: %v", err)
	}
	fw := cfgPartInput{Type: "firewall_rules", Settings: json.RawMessage(`{"rules": [{"name": "A", "direction": "in", "action": "allow"}]}`)}
	if _, err := applyParts(nil, []cfgPartInput{fw, fw}); err != nil {
		t.Fatalf("firewall rules add up: %v", err)
	}
	// One part per type for single types, several for multiple ones.
	join := cfgPartInput{Type: "domain_join", Settings: json.RawMessage(`{"domain": "corp.example", "username": "CORP\\j"}`),
		Secrets: map[string]*string{"password": new(string)}}
	*join.Secrets["password"] = "x"
	if _, err := applyParts(nil, []cfgPartInput{join, join}); err == nil {
		t.Fatal("two domain joins in one bundle")
	}
	// Capabilities.
	ent := mustNormalize(t, "wifi", string(wifi(certs.rootThumb, true)))
	if got := partCaps("wifi", ent); strings.Join(got, ",") != "wifi,wifi_enterprise" {
		t.Fatalf("caps %v", got)
	}
	onlyWifi := func(c string) bool { return c == "wifi" }
	if partSupported(onlyWifi, "wifi", ent) || !partSupported(onlyWifi, "wifi", map[string]any{"security": "open"}) {
		t.Fatal("enterprise networks need config.wifi_enterprise")
	}
	if partMinAgent("wifi", ent) != configStage3MinAgent || minAgentFor("vpn") != configStage3MinAgent {
		t.Fatal("stage 3 agent version")
	}
	m := &module{hub: newHub()}
	if ok, typeOK := m.configSupport(-1, configStage3MinAgent); !ok || !typeOK("domain_join") || !typeOK("wifi_enterprise") {
		t.Fatal("offline stage 3 agent")
	}
	if _, typeOK := m.configSupport(-1, "0.1.43"); typeOK("office") {
		t.Fatal("older agents")
	}
	// client_code: the abbreviation, uppercase, letters, digits, and "-" only.
	if clientCode(" acme co_2-x ") != "ACMECO2-X" || clientCode("__") != "" {
		t.Fatal(clientCode(" acme co_2-x "))
	}
	if !patternUsesClient(map[string]any{"pattern": "{Client}-{serial}"}) || patternUsesClient(map[string]any{"pattern": "PC-{serial}"}) {
		t.Fatal("patternUsesClient")
	}
	// The device's type goes into the pattern before it is sent.
	mustNormalize(t, "device_name", `{"pattern": "{client}-{Type:3}-{serial:4}"}`)
	for _, c := range []struct{ pattern, typ, want string }{
		{"{client}-{type}-{serial:4}", "laptop", "{client}-LAPTOP-{serial:4}"}, {"{Type:1}T-{serial:6}", "desktop", "DT-{serial:6}"},
		{"{type:3}-{asset}", "vm", "VM-{asset}"}, {"{type}{TYPE:3}", "tablet", "TABLETTAB"}, {"{serial}", "server", "{serial}"},
	} {
		if got := fillDeviceType(c.pattern, c.typ); got != c.want {
			t.Errorf("%s on a %s: %s, want %s", c.pattern, c.typ, got, c.want)
		}
		if patternUsesType(c.pattern) != (c.pattern != "{serial}") {
			t.Errorf("patternUsesType(%s)", c.pattern)
		}
	}
}

// TestStage3RegistryPlaces: registry parts refuse the stage 3 places (16.18) and the typed places of the stage 3 types.
func TestStage3RegistryPlaces(t *testing.T) {
	cases := []struct{ hive, path, name, want string }{
		{"machine", `SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates\ab`, "Blob", "never written"},
		{"machine", `SOFTWARE\WOW6432Node\Policies\Microsoft\SystemCertificates\Root`, "x", "never written"},
		{"machine", `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`, "ComputerName", "never written"},
		{"machine", `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, "NV Hostname", "never written"},
		{"machine", `SYSTEM\CurrentControlSet\Control\Print\Connections\x`, "Server", "never written"},
		{"machine", `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, "PortNumber", "never written"},
		{"machine", `SOFTWARE\Microsoft\Policies\LAPS`, "BackupDirectory", "never written"},
		{"machine", `SOFTWARE\Policies\Microsoft Services\AdmPwd`, "AdmPwdEnabled", "never written"},
		{"user", `Network\S`, "RemotePath", "use the mapped_drives type"},
		{"user", `Network\s\Sub`, "x", "use the mapped_drives type"},
		{"user", `Network\SS`, "RemotePath", "never written"},
		{"user", `Network`, "x", "never written"},
		{"user", `Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\##files01#shared`, "_LabelFromReg", "use the mapped_drives type"},
		{"user", `Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\{d1b2}`, "_LabelFromReg", ""},
		{"user", `Software\Microsoft\Windows NT\CurrentVersion\Windows`, "LegacyDefaultPrinterMode", "use the printers type"},
		{"machine", `SYSTEM\CurrentControlSet\Control\Terminal Server`, "fDenyTSConnections", "use the remote_desktop type"},
		{"machine", `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, "UserAuthentication", "use the remote_desktop type"},
		{"machine", `SOFTWARE\Policies\Microsoft\OneDrive`, "KFMSilentOptIn", "use the onedrive type"},
		{"user", `Software\Policies\Microsoft\Office\16.0\Excel\Security`, "VBAWarnings", "use the office type"},
		{"user", `Software\Policies\Microsoft\Office\16.0\Outlook\Security`, "VBAWarnings", ""},
		{"user", `Software\Policies\Microsoft\Office\16.0\Access\Security\ProtectedView`, "DisableAttachmentsInPV", ""},
		{"user", `Software\Microsoft\SystemCertificates\Root\Certificates\ab`, "Blob", "never written"},
		{"user", `Software\Policies\Microsoft\SystemCertificates\Root`, "x", "never written"},
		{"user", `Software\Policies\Microsoft\Office\16.0\Word\Security\ProtectedView`, "DisableAttachmentsInPV", "use the office type"},
		{"machine", `SOFTWARE\Policies\Microsoft\Office\16.0\Common\OfficeUpdate`, "UpdateBranch", "use the office type"},
		{"machine", `SOFTWARE\Policies\Microsoft\OneDrive`, "DisablePersonalSync", ""},
		{"machine", `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, "SearchList", ""},
	}
	for _, c := range cases {
		got := registryRefusal(c.hive, c.path, c.name)
		if (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%s %s\\%s: %q, want %q", c.hive, c.path, c.name, got, c.want)
		}
	}
}

// TestStage3Reports: waiting_network is a reported state and a waiting one; keys keep reason credentials_refused only;
// admin_password items keep their rotation (never anything else).
func TestStage3Reports(t *testing.T) {
	var it cfgReportItem
	_ = json.Unmarshal([]byte(`{"id": 75, "revision": 1, "type": "domain_join", "state": "failed",
		"keys": [{"key": "domain:join", "state": "failed", "detail": "no version", "reason": "credentials_refused"},
			{"key": "domain:join", "state": "failed", "detail": "the domain refused (1326)", "reason": "credentials_refused", "secret_version": 3},
			{"key": "x", "state": "waiting_network", "reason": "something_else"}],
		"rotation": {"account": "PC01\\itkj-admin", "sid": "S-1-5-21-1-2-3-1004", "rotated_at": "2026-12-01T10:00:00Z", "due_at": null,
			"password": "never"}}`), &it)
	it, keys, _, ok := cleanReportItem(it)
	if !ok || it.credentialRefused != "the domain refused (1326)" || it.credentialRefusedVersion != 3 || keys[0]["reason"] != "credentials_refused" ||
		keys[0]["secret_version"] != nil || keys[1]["secret_version"] != 3 || keys[2]["reason"] != nil || keys[2]["state"] != "waiting_network" {
		t.Fatalf("keys %v %+v", keys, it)
	}
	if toJSON(it.rotation) != `{"account":"PC01\\itkj-admin","due_at":null,"rotated_at":"2026-12-01T10:00:00Z","sid":"S-1-5-21-1-2-3-1004"}` {
		t.Fatalf("rotation %s", toJSON(it.rotation))
	}
	it.State = "waiting_network"
	if _, _, _, ok := cleanReportItem(it); !ok || cfgStateGroup("waiting_network") != "waiting" {
		t.Fatal("waiting_network")
	}
	if !validAdminPassword("Abcdefgh23456789!#%+") || validAdminPassword("Abcdefgh2345678") || validAdminPassword("Abcdefgh23456789lIO0") {
		t.Fatal("validAdminPassword")
	}
}

// TestCertificateAlgorithms: a root must be self-signed in an algorithm the agent verifies (16.25): RSA PKCS #1 with
// SHA-256/384/512 or ECDSA P-256/P-384 with SHA-256/384. RSA-PSS and P-521 roots are refused; a P-521 intermediate is
// fine (the agent checks only roots' signatures). A self-issued certificate is refused in ca even when its signature
// would not verify.
func TestCertificateAlgorithms(t *testing.T) {
	now := time.Now()
	self := func(key any, pub any, alg x509.SignatureAlgorithm, ca bool) string {
		tpl := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "Algo " + alg.String()}, NotBefore: now.Add(-time.Hour),
			NotAfter: now.Add(24 * time.Hour), IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SignatureAlgorithm: alg}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p521, _ := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	root := func(data string) error {
		_, err := normalizeSettings(cfgTypes["certificates"], json.RawMessage(toJSON(map[string]any{"certificates": []any{
			map[string]any{"store": "root", "data": data}}})))
		return err
	}
	for _, c := range []struct {
		name string
		data string
		ok   bool
	}{
		{"RSA SHA-512", self(rsaKey, &rsaKey.PublicKey, x509.SHA512WithRSA, true), true},
		{"ECDSA P-384 SHA-384", self(p384, &p384.PublicKey, x509.ECDSAWithSHA384, true), true},
		{"ECDSA P-384 SHA-256", self(p384, &p384.PublicKey, x509.ECDSAWithSHA256, true), true},
		{"RSA-PSS", self(rsaKey, &rsaKey.PublicKey, x509.SHA256WithRSAPSS, true), false},
		{"ECDSA P-521", self(p521, &p521.PublicKey, x509.ECDSAWithSHA512, true), false},
	} {
		if err := root(c.data); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		} else if !c.ok && !strings.Contains(err.Error(), "cannot be checked by the agent") {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// A P-521 key is fine outside root (a publisher certificate that is not a CA).
	if _, err := normalizeSettings(cfgTypes["certificates"], json.RawMessage(toJSON(map[string]any{"certificates": []any{
		map[string]any{"store": "trusted_publisher", "data": self(p521, &p521.PublicKey, x509.ECDSAWithSHA512, false)}}}))); err != nil {
		t.Fatalf("P-521 publisher: %v", err)
	}
	// Self-issued but signed in an algorithm the agent does not check: still not for ca.
	if _, err := normalizeSettings(cfgTypes["certificates"], json.RawMessage(toJSON(map[string]any{"certificates": []any{
		map[string]any{"store": "ca", "data": self(rsaKey, &rsaKey.PublicKey, x509.SHA256WithRSAPSS, true)}}}))); err == nil ||
		!strings.Contains(err.Error(), "belongs in root") {
		t.Fatalf("self-issued in ca: %v", err)
	}
}

//go:embed testdata/dhcp_rules.json
var dhcpRules []byte

// The agent and the form in the browser refuse the same rules: they read these cases too.
func TestRulesThatBlockDHCP(t *testing.T) {
	var cases []struct {
		Blocks bool
		Rule   json.RawMessage
	}
	if err := json.Unmarshal(dhcpRules, &cases); err != nil || len(cases) < 20 {
		t.Fatalf("%d cases: %v", len(cases), err)
	}
	for _, c := range cases {
		_, err := normalizeFirewallRules(json.RawMessage(`{"rules": [` + string(c.Rule) + `]}`))
		if refused := err != nil && strings.Contains(err.Error(), "would block DHCP"); refused != c.Blocks || (err != nil && !refused) {
			t.Errorf("%s: %v", c.Rule, err)
		}
	}
}
