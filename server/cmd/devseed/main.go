// Command devseed fills a development database and its NetBox instance with realistic demo data:
// three clients, a linked NetBox tenant for each, and per tenant sites, a rack with devices and interfaces,
// a virtualization cluster with virtual machines, VLANs, prefixes, IP addresses, a WAN circuit, and
// wireless LANs. It is idempotent: running it again creates nothing new.
//
// Run it from the server directory, like the server itself: go run ./cmd/devseed
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/config"
	"kajigger/internal/db"
	"kajigger/internal/netbox"
	"kajigger/internal/vault"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "devseed:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	pool, err := db.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	v, err := vault.New(cfg.MasterKey)
	if err != nil {
		return err
	}
	a := &app.App{Cfg: cfg, DB: pool, Vault: v, Auth: &auth.Service{DB: pool}}

	nb, err := netbox.NewClient(ctx, a)
	if errors.Is(err, netbox.ErrNotConfigured) {
		// First run on a fresh database: adopt the dev instance named in .env, the same way an admin
		// would save it under Settings.
		devURL, devToken := os.Getenv("KAJIGGER_DEV_NETBOX_URL"), os.Getenv("KAJIGGER_DEV_NETBOX_TOKEN")
		if devURL == "" || devToken == "" {
			return errors.New("NetBox is not configured: save the URL and token in the app (Settings > NetBox), or set KAJIGGER_DEV_NETBOX_URL and KAJIGGER_DEV_NETBOX_TOKEN in .env")
		}
		if err := a.SetSetting(ctx, "netbox", netbox.Config{URL: strings.TrimRight(devURL, "/"), VerifyTLS: true}); err != nil {
			return err
		}
		if err := a.SetSecret(ctx, "netbox.token", devToken); err != nil {
			return err
		}
		fmt.Println("Saved the dev NetBox connection from .env")
		nb, err = netbox.NewClient(ctx, a)
	}
	if err != nil {
		return err
	}
	version, err := nb.Status(ctx)
	if err != nil {
		return fmt.Errorf("NetBox connection test failed: %w", err)
	}
	fmt.Println("Connected to NetBox", version)

	s := &seeder{ctx: ctx, a: a, nb: nb, created: map[string]int{}, existing: map[string]int{}}
	cat, err := s.catalog()
	if err != nil {
		return err
	}
	// Tenants do not share records, so they are seeded side by side (the client caps parallel requests).
	errs := make([]error, len(tenants))
	lines := make([]string, len(tenants))
	var wg sync.WaitGroup
	for i, spec := range tenants {
		wg.Add(1)
		go func() {
			defer wg.Done()
			lines[i], errs[i] = s.tenant(spec, cat)
		}()
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}

	fmt.Println()
	for _, l := range lines {
		fmt.Println(l)
	}
	fmt.Println()
	fmt.Printf("%-36s %8s %8s\n", "NetBox object", "created", "existing")
	names := make([]string, 0, len(s.created)+len(s.existing))
	seen := map[string]bool{}
	for _, m := range []map[string]int{s.created, s.existing} {
		for k := range m {
			if !seen[k] {
				seen[k] = true
				names = append(names, k)
			}
		}
	}
	sort.Strings(names)
	totalCreated := 0
	for _, k := range names {
		fmt.Printf("%-36s %8d %8d\n", k, s.created[k], s.existing[k])
		totalCreated += s.created[k]
	}
	if totalCreated == 0 && s.clientsCreated == 0 {
		fmt.Println("\nEverything was already in place; nothing created.")
	} else {
		fmt.Printf("\nCreated %d NetBox objects and %d clients.\n", totalCreated, s.clientsCreated)
	}
	return nil
}

// ---------------------------------------------------------------- seeder

type obj = map[string]any

type seeder struct {
	ctx context.Context
	a   *app.App
	nb  *netbox.Client

	mu             sync.Mutex
	created        map[string]int
	existing       map[string]int
	clientsCreated int
}

// seedFailure carries an error out of the deeply nested seeding steps; tenant() and catalog() recover it.
type seedFailure struct{ err error }

func fail(format string, args ...any) { panic(seedFailure{fmt.Errorf(format, args...)}) }

func recoverSeed(err *error) {
	if r := recover(); r != nil {
		sf, ok := r.(seedFailure)
		if !ok {
			panic(r)
		}
		*err = sf.err
	}
}

func id(o obj) int64 {
	switch t := o["id"].(type) {
	case json.Number:
		n, _ := t.Int64()
		return n
	case float64:
		return int64(t)
	}
	return 0
}

// ref returns the id of a nested relation such as o["cluster"]["id"], or 0.
func ref(o obj, key string) int64 {
	if sub, ok := o[key].(map[string]any); ok {
		return id(sub)
	}
	return 0
}

func q(pairs ...any) url.Values {
	v := url.Values{}
	for i := 0; i+1 < len(pairs); i += 2 {
		v.Set(fmt.Sprint(pairs[i]), fmt.Sprint(pairs[i+1]))
	}
	return v
}

// ensure finds the record matching lookup or creates it from body.
func (s *seeder) ensure(endpoint string, lookup url.Values, body obj) obj {
	o, created, err := s.nb.Ensure(s.ctx, endpoint, lookup, body)
	if err != nil {
		fail("%s %v: %w", endpoint, lookup, err)
	}
	// NetBox ignores filter names it does not know, which would make every lookup match the first record.
	// Catch that by comparing plain fields that were part of the lookup.
	for k, want := range lookup {
		switch got := o[k].(type) {
		case string:
			if !strings.EqualFold(got, want[0]) {
				fail("%s: lookup %s=%q returned a record with %s=%q", endpoint, k, want[0], k, got)
			}
		case json.Number:
			if got.String() != want[0] {
				fail("%s: lookup %s=%q returned a record with %s=%s", endpoint, k, want[0], k, got)
			}
		}
	}
	s.mu.Lock()
	if created {
		s.created[endpoint]++
	} else {
		s.existing[endpoint]++
	}
	s.mu.Unlock()
	return o
}

func (s *seeder) update(endpoint string, objID int64, patch obj) {
	if _, err := s.nb.Update(s.ctx, endpoint, objID, patch); err != nil {
		fail("update %s %d: %w", endpoint, objID, err)
	}
}

// ---------------------------------------------------------------- shared catalog

type catalog struct {
	deviceType  map[string]int64 // by short key: firewall, switch, hypervisor, nas, ups, ap
	role        map[string]int64 // same keys, plus server
	platform    map[string]int64 // fortios, unifi, esxi, dsm, windows
	clusterType int64
	circuitType int64
	provider    map[string]int64 // by name
}

func (s *seeder) named(endpoint, name string, extra obj) int64 {
	body := obj{"name": name, "slug": netbox.Slugify(name, "item")}
	for k, v := range extra {
		body[k] = v
	}
	return id(s.ensure(endpoint, q("name", name), body))
}

func (s *seeder) catalog() (cat *catalog, err error) {
	defer recoverSeed(&err)
	cat = &catalog{deviceType: map[string]int64{}, role: map[string]int64{}, platform: map[string]int64{}, provider: map[string]int64{}}

	mfr := map[string]int64{}
	for _, name := range []string{"Fortinet", "Ubiquiti", "Dell", "Synology", "APC"} {
		mfr[name] = s.named("dcim/manufacturers", name, nil)
	}
	for _, dt := range []struct {
		key, mfr, model, part string
		height                int
	}{
		{"firewall", "Fortinet", "FortiGate 60F", "FG-60F", 1},
		{"switch", "Ubiquiti", "USW-Pro-24-PoE", "USW-Pro-24-POE", 1},
		{"hypervisor", "Dell", "PowerEdge R650", "R650", 1},
		{"nas", "Synology", "RS1221+", "RS1221+", 2},
		{"ups", "APC", "Smart-UPS 1500VA RM 2U", "SMT1500RM2UC", 2},
		{"ap", "Ubiquiti", "U6-Pro", "U6-Pro", 0},
	} {
		cat.deviceType[dt.key] = id(s.ensure("dcim/device-types", q("manufacturer_id", mfr[dt.mfr], "model", dt.model), obj{
			"manufacturer": mfr[dt.mfr], "model": dt.model, "slug": netbox.Slugify(dt.mfr+" "+dt.model, "device-type"),
			"part_number": dt.part, "u_height": dt.height, "is_full_depth": dt.key == "hypervisor" || dt.key == "nas" || dt.key == "ups",
		}))
	}
	for _, r := range []struct{ key, name, color string }{
		{"firewall", "Firewall", "f44336"}, {"switch", "Switch", "2196f3"}, {"hypervisor", "Hypervisor", "9c27b0"},
		{"nas", "NAS", "ff9800"}, {"ups", "UPS", "795548"}, {"ap", "Access Point", "4caf50"}, {"server", "Server", "3f51b5"},
	} {
		cat.role[r.key] = s.named("dcim/device-roles", r.name, obj{"color": r.color, "vm_role": r.key == "server"})
	}
	for _, p := range []struct{ key, name, mfr string }{
		{"fortios", "FortiOS", "Fortinet"}, {"unifi", "UniFi", "Ubiquiti"}, {"esxi", "VMware ESXi", ""},
		{"dsm", "Synology DSM", "Synology"}, {"windows", "Windows Server 2022", ""},
	} {
		extra := obj{}
		if p.mfr != "" {
			extra["manufacturer"] = mfr[p.mfr]
		}
		cat.platform[p.key] = s.named("dcim/platforms", p.name, extra)
	}
	cat.clusterType = s.named("virtualization/cluster-types", "VMware vSphere", nil)
	cat.circuitType = s.named("circuits/circuit-types", "Internet", nil)
	for _, name := range []string{"Comcast Business", "AT&T Business", "Spectrum Enterprise"} {
		cat.provider[name] = s.named("circuits/providers", name, nil)
	}
	return cat, nil
}

// ---------------------------------------------------------------- tenant data

type vmSpec struct {
	Name        string
	Description string
	VCPUs       int
	MemoryMB    int
	DiskGB      int
	Host        int // last octet in the server VLAN
}

type tenantSpec struct {
	Client   string // IT-Kajigger client name; the tenant takes the same name
	Code     string // device name prefix
	Octet    int    // second octet of the 10.x.0.0/16 the tenant uses
	WAN      string // first three octets of the /29 handed off by the provider
	Site     string
	Address  string
	Branch   string // optional second site
	BranchAt string
	Provider string
	Circuit  string
	Mbps     int
	Cluster  string
	VMs      []vmSpec
	SSID     string
}

var tenants = []tenantSpec{
	{
		Client: "Bluewater Logistics", Code: "BLUE", Octet: 10, WAN: "203.0.113",
		Site: "Bluewater HQ", Address: "4100 Harbor Industrial Pkwy, Savannah, GA 31408",
		Branch: "Bluewater Warehouse", BranchAt: "880 Port Terminal Rd, Savannah, GA 31415",
		Provider: "Comcast Business", Circuit: "CB-8155-204417", Mbps: 500, Cluster: "BLUE-HV-CLUSTER", SSID: "Bluewater",
		VMs: []vmSpec{
			{"BLUE-DC01", "Domain controller, DNS, DHCP", 2, 8192, 120, 10},
			{"BLUE-FS01", "File and print server", 4, 16384, 800, 11},
			{"BLUE-APP01", "Warehouse management application server", 8, 32768, 250, 12},
		},
	},
	{
		Client: "Harborview Dental", Code: "HARB", Octet: 20, WAN: "198.51.100",
		Site: "Harborview Dental - Main Office", Address: "215 Bayfront Ave, Suite 300, Tacoma, WA 98402",
		Provider: "AT&T Business", Circuit: "ATT-FBR-66120938", Mbps: 300, Cluster: "HARB-HV-CLUSTER", SSID: "Harborview",
		VMs: []vmSpec{
			{"HARB-DC01", "Domain controller, DNS, DHCP", 2, 8192, 120, 10},
			{"HARB-PMS01", "Practice management and imaging database", 4, 24576, 500, 11},
		},
	},
	{
		Client: "Summit Ridge Accounting", Code: "SUMM", Octet: 30, WAN: "192.0.2",
		Site: "Summit Ridge - Downtown Office", Address: "1700 Larimer St, Floor 12, Denver, CO 80202",
		Branch: "Summit Ridge - Boulder Office", BranchAt: "2040 Pearl St, Boulder, CO 80302",
		Provider: "Spectrum Enterprise", Circuit: "SPE-DEN-0071452", Mbps: 1000, Cluster: "SUMM-HV-CLUSTER", SSID: "SummitRidge",
		VMs: []vmSpec{
			{"SUMM-DC01", "Domain controller, DNS, DHCP", 2, 8192, 120, 10},
			{"SUMM-FS01", "Client document file server", 4, 16384, 1200, 11},
			{"SUMM-RDS01", "Remote Desktop host for tax and accounting software", 8, 49152, 300, 12},
		},
	},
}

type ifaceSpec struct {
	Name     string
	Type     string
	IP       string // CIDR to assign, "" for none
	Primary  bool   // make the IP the device's primary IPv4
	MgmtOnly bool
	Desc     string
	Uplink   string // switch port this interface is cabled to, "" for none
}

type deviceSpec struct {
	Name     string
	Kind     string // catalog key for device type and role
	Platform string // catalog key, "" for none
	Position int    // lowest rack unit, 0 = not racked
	Serial   string
	Desc     string
	Ifaces   []ifaceSpec
}

func (t tenantSpec) ip(vlan, host int) string {
	return fmt.Sprintf("10.%d.%d.%d/24", t.Octet, vlan, host)
}

// mainDevices is the equipment in the main site's rack plus two access points on the floor.
func (t tenantSpec) mainDevices() []deviceSpec {
	c := t.Code
	sw := deviceSpec{Name: c + "-SW01", Kind: "switch", Platform: "unifi", Position: 20, Serial: "USW24P" + c + "7C21",
		Desc: "Core access switch", Ifaces: []ifaceSpec{
			{Name: "vlan10", Type: "virtual", IP: t.ip(10, 2), Primary: true, MgmtOnly: true, Desc: "Management SVI"},
		}}
	for p := 1; p <= 8; p++ {
		sw.Ifaces = append(sw.Ifaces, ifaceSpec{Name: fmt.Sprintf("Port %d", p), Type: "1000base-t"})
	}
	sw.Ifaces = append(sw.Ifaces, ifaceSpec{Name: "SFP+ 1", Type: "10gbase-x-sfpp"}, ifaceSpec{Name: "SFP+ 2", Type: "10gbase-x-sfpp"})
	return []deviceSpec{
		sw,
		{Name: c + "-FW01", Kind: "firewall", Platform: "fortios", Position: 22, Serial: "FGT60F" + c + "3G18", Desc: "Edge firewall and VPN gateway",
			Ifaces: []ifaceSpec{
				{Name: "wan1", Type: "1000base-t", IP: t.WAN + ".2/29", Desc: "Internet - " + t.Provider},
				{Name: "wan2", Type: "1000base-t", Desc: "Spare WAN"},
				{Name: "internal1", Type: "1000base-t", IP: t.ip(10, 1), Primary: true, Desc: "LAN trunk to " + c + "-SW01", Uplink: "Port 1"},
				{Name: "internal2", Type: "1000base-t"},
			}},
		{Name: c + "-HV01", Kind: "hypervisor", Platform: "esxi", Position: 10, Serial: "DL" + c + "R650X1", Desc: "Virtualization host",
			Ifaces: []ifaceSpec{
				{Name: "vmnic0", Type: "10gbase-t", Desc: "VM and management uplink", Uplink: "Port 2"},
				{Name: "vmnic1", Type: "10gbase-t", Desc: "Redundant uplink", Uplink: "Port 3"},
				{Name: "vmk0", Type: "virtual", IP: t.ip(10, 10), Primary: true, MgmtOnly: true, Desc: "ESXi management"},
				{Name: "iDRAC", Type: "1000base-t", IP: t.ip(10, 11), MgmtOnly: true, Desc: "Out-of-band management", Uplink: "Port 4"},
			}},
		{Name: c + "-NAS01", Kind: "nas", Platform: "dsm", Position: 7, Serial: "SYN" + c + "1221P4", Desc: "Backup repository",
			Ifaces: []ifaceSpec{
				{Name: "LAN 1", Type: "1000base-t", IP: t.ip(20, 5), Primary: true, Uplink: "Port 5"},
				{Name: "LAN 2", Type: "1000base-t"},
			}},
		{Name: c + "-UPS01", Kind: "ups", Position: 1, Serial: "APC" + c + "15002U", Desc: "Rack UPS",
			Ifaces: []ifaceSpec{
				{Name: "NMC", Type: "100base-tx", IP: t.ip(10, 20), Primary: true, MgmtOnly: true, Desc: "Network management card", Uplink: "Port 6"},
			}},
		{Name: c + "-AP01", Kind: "ap", Platform: "unifi", Serial: "U6P" + c + "A001", Desc: "Access point - front office",
			Ifaces: []ifaceSpec{
				{Name: "eth0", Type: "1000base-t", IP: t.ip(10, 31), Primary: true, Uplink: "Port 7"},
				{Name: "wlan0", Type: "ieee802.11ax", Desc: "5 GHz radio"},
			}},
		{Name: c + "-AP02", Kind: "ap", Platform: "unifi", Serial: "U6P" + c + "A002", Desc: "Access point - back office",
			Ifaces: []ifaceSpec{
				{Name: "eth0", Type: "1000base-t", IP: t.ip(10, 32), Primary: true, Uplink: "Port 8"},
				{Name: "wlan0", Type: "ieee802.11ax", Desc: "5 GHz radio"},
			}},
	}
}

var vlans = []struct {
	VID  int
	Name string
	Desc string
}{
	{10, "Management", "Network equipment and out-of-band management"},
	{20, "Servers", "Servers and storage"},
	{30, "Workstations", "Staff workstations and printers"},
	{40, "VoIP", "Desk phones"},
	{50, "Guest", "Guest wireless, internet only"},
}

func (s *seeder) tenant(t tenantSpec, cat *catalog) (line string, err error) {
	defer recoverSeed(&err)
	ctx := s.ctx

	// IT-Kajigger client and its linked NetBox tenant.
	var clientID int64
	var linked *int64
	err = s.a.DB.QueryRow(ctx, `select id, netbox_tenant_id from clients where lower(name) = lower($1) and archived_at is null`,
		t.Client).Scan(&clientID, &linked)
	if errors.Is(err, pgx.ErrNoRows) {
		if err = s.a.DB.QueryRow(ctx, `insert into clients(name, type) values($1, 'Managed services') returning id`, t.Client).Scan(&clientID); err == nil {
			s.mu.Lock()
			s.clientsCreated++
			s.mu.Unlock()
		}
	}
	if err != nil {
		return "", err
	}
	var tenant obj
	if linked != nil {
		raw, gerr := s.nb.Get(ctx, "tenancy/tenants", *linked, nil)
		if gerr != nil && !netbox.IsNotFound(gerr) {
			return "", gerr
		}
		if gerr == nil {
			if err := json.Unmarshal(raw, &tenant); err != nil {
				return "", err
			}
			tenant["id"] = json.Number(strconv.FormatInt(*linked, 10))
			s.mu.Lock()
			s.existing["tenancy/tenants"]++
			s.mu.Unlock()
		}
	}
	if tenant == nil {
		tenant = s.ensure("tenancy/tenants", q("name", t.Client), obj{
			"name": t.Client, "slug": netbox.Slugify(t.Client, "client"), "description": "IT-Kajigger client"})
	}
	tid := id(tenant)
	if linked == nil || *linked != tid {
		if _, err := s.a.DB.Exec(ctx, `update clients set netbox_tenant_id = $2, netbox_tenant_slug = $3, netbox_tenant_name = $4,
			updated_at = now() where id = $1`, clientID, tid, tenant["slug"], tenant["name"]); err != nil {
			return "", fmt.Errorf("link client %q to tenant %d: %w", t.Client, tid, err)
		}
	}
	code := strings.ToLower(t.Code)

	// Sites, a location, and the rack.
	site := id(s.ensure("dcim/sites", q("slug", netbox.Slugify(t.Site, "site")), obj{
		"name": t.Site, "slug": netbox.Slugify(t.Site, "site"), "status": "active", "tenant": tid,
		"physical_address": t.Address, "description": "Main office"}))
	room := id(s.ensure("dcim/locations", q("site_id", site, "name", "Server Room"), obj{
		"name": "Server Room", "slug": "server-room", "site": site, "tenant": tid, "status": "active"}))
	rack := id(s.ensure("dcim/racks", q("site_id", site, "name", t.Code+"-R01"), obj{
		"name": t.Code + "-R01", "site": site, "location": room, "tenant": tid, "status": "active",
		"u_height": 24, "width": 19, "description": "Wall-mount network and server rack"}))

	// VLANs and prefixes.
	s.ensure("ipam/prefixes", q("tenant_id", tid, "prefix", fmt.Sprintf("10.%d.0.0/16", t.Octet)), obj{
		"prefix": fmt.Sprintf("10.%d.0.0/16", t.Octet), "tenant": tid, "status": "container", "description": t.Client + " internal address space"})
	vlanID := map[int]int64{}
	for _, v := range vlans {
		vlanID[v.VID] = id(s.ensure("ipam/vlans", q("tenant_id", tid, "site_id", site, "vid", v.VID), obj{
			"vid": v.VID, "name": v.Name, "site": site, "tenant": tid, "status": "active", "description": v.Desc}))
		prefix := fmt.Sprintf("10.%d.%d.0/24", t.Octet, v.VID)
		s.ensure("ipam/prefixes", q("tenant_id", tid, "prefix", prefix), obj{
			"prefix": prefix, "tenant": tid, "status": "active", "vlan": vlanID[v.VID],
			"scope_type": "dcim.site", "scope_id": site, "description": v.Name})
	}
	s.ensure("ipam/prefixes", q("tenant_id", tid, "prefix", t.WAN+".0/29"), obj{
		"prefix": t.WAN + ".0/29", "tenant": tid, "status": "active", "scope_type": "dcim.site", "scope_id": site,
		"description": "Internet handoff - " + t.Provider})

	// Devices, interfaces, addresses.
	devices := t.mainDevices()
	deviceID := map[string]int64{}
	ifaceID := map[string]int64{} // "<device>/<interface>"
	for _, d := range devices {
		body := obj{"name": d.Name, "device_type": cat.deviceType[d.Kind], "role": cat.role[d.Kind], "site": site,
			"location": room, "tenant": tid, "status": "active", "serial": d.Serial, "description": d.Desc}
		if d.Platform != "" {
			body["platform"] = cat.platform[d.Platform]
		}
		if d.Position > 0 {
			body["rack"], body["position"], body["face"] = rack, d.Position, "front"
		}
		dev := s.ensure("dcim/devices", q("tenant_id", tid, "name", d.Name), body)
		deviceID[d.Name] = id(dev)
		for _, ifc := range d.Ifaces {
			ib := obj{"device": id(dev), "name": ifc.Name, "type": ifc.Type, "mgmt_only": ifc.MgmtOnly, "description": ifc.Desc}
			iface := id(s.ensure("dcim/interfaces", q("device_id", id(dev), "name", ifc.Name), ib))
			ifaceID[d.Name+"/"+ifc.Name] = iface
			if ifc.IP == "" {
				continue
			}
			addr := s.ensure("ipam/ip-addresses", q("tenant_id", tid, "address", ifc.IP), obj{
				"address": ifc.IP, "tenant": tid, "status": "active", "dns_name": strings.ToLower(d.Name) + "." + code + ".example.net",
				"assigned_object_type": "dcim.interface", "assigned_object_id": iface, "description": d.Name + " " + ifc.Name})
			if ifc.Primary && ref(dev, "primary_ip4") != id(addr) {
				s.update("dcim/devices", id(dev), obj{"primary_ip4": id(addr)})
			}
		}
	}
	// Cabling from each device to the core switch.
	for _, d := range devices {
		for _, ifc := range d.Ifaces {
			if ifc.Uplink != "" {
				s.cable(tid, ifaceID[d.Name+"/"+ifc.Name], ifaceID[t.Code+"-SW01/"+ifc.Uplink])
			}
		}
	}

	// Virtualization cluster on the hypervisor host, with its virtual machines.
	cluster := id(s.ensure("virtualization/clusters", q("tenant_id", tid, "name", t.Cluster), obj{
		"name": t.Cluster, "type": cat.clusterType, "tenant": tid, "status": "active",
		"scope_type": "dcim.site", "scope_id": site, "description": "Production virtualization cluster"}))
	host := deviceID[t.Code+"-HV01"]
	hostObj, err := s.nb.First(ctx, "dcim/devices", q("id", host, "omit", "config_context"))
	if err != nil || hostObj == nil {
		fail("reload device %d: %v", host, err)
	}
	if ref(hostObj, "cluster") != cluster {
		s.update("dcim/devices", host, obj{"cluster": cluster})
	}
	for _, v := range t.VMs {
		vm := s.ensure("virtualization/virtual-machines", q("tenant_id", tid, "name", v.Name), obj{
			"name": v.Name, "cluster": cluster, "device": host, "site": site, "tenant": tid, "status": "active",
			"role": cat.role["server"], "platform": cat.platform["windows"], "vcpus": v.VCPUs, "memory": v.MemoryMB,
			"description": v.Description})
		nic := id(s.ensure("virtualization/interfaces", q("virtual_machine_id", id(vm), "name", "Ethernet0"), obj{
			"virtual_machine": id(vm), "name": "Ethernet0", "enabled": true, "description": "Servers VLAN"}))
		s.ensure("virtualization/virtual-disks", q("virtual_machine_id", id(vm), "name", "Hard disk 1"), obj{
			"virtual_machine": id(vm), "name": "Hard disk 1", "size": v.DiskGB * 1000})
		addr := s.ensure("ipam/ip-addresses", q("tenant_id", tid, "address", t.ip(20, v.Host)), obj{
			"address": t.ip(20, v.Host), "tenant": tid, "status": "active", "dns_name": strings.ToLower(v.Name) + "." + code + ".example.net",
			"assigned_object_type": "virtualization.vminterface", "assigned_object_id": nic, "description": v.Name})
		if ref(vm, "primary_ip4") != id(addr) {
			s.update("virtualization/virtual-machines", id(vm), obj{"primary_ip4": id(addr)})
		}
	}

	// WAN circuit, terminated at the main site.
	circuit := id(s.ensure("circuits/circuits", q("cid", t.Circuit, "provider_id", cat.provider[t.Provider]), obj{
		"cid": t.Circuit, "provider": cat.provider[t.Provider], "type": cat.circuitType, "tenant": tid, "status": "active",
		"commit_rate": t.Mbps * 1000, "description": fmt.Sprintf("%d Mbps business internet", t.Mbps)}))
	s.ensure("circuits/circuit-terminations", q("circuit_id", circuit, "term_side", "A"), obj{
		"circuit": circuit, "term_side": "A", "termination_type": "dcim.site", "termination_id": site,
		"port_speed": t.Mbps * 1000, "upstream_speed": t.Mbps * 1000, "description": "Handoff in " + t.Code + "-R01"})

	// Wireless networks.
	for _, w := range []struct {
		suffix string
		vlan   int
		desc   string
	}{{"-Staff", 30, "Staff wireless"}, {"-Guest", 50, "Guest wireless, internet only"}} {
		s.ensure("wireless/wireless-lans", q("tenant_id", tid, "ssid", t.SSID+w.suffix), obj{
			"ssid": t.SSID + w.suffix, "tenant": tid, "status": "active", "vlan": vlanID[w.vlan],
			"auth_type": "wpa-personal", "auth_cipher": "aes", "scope_type": "dcim.site", "scope_id": site, "description": w.desc})
	}

	// Optional branch site: a small switch and one access point.
	sites := 1
	if t.Branch != "" {
		sites = 2
		branch := id(s.ensure("dcim/sites", q("slug", netbox.Slugify(t.Branch, "site")), obj{
			"name": t.Branch, "slug": netbox.Slugify(t.Branch, "site"), "status": "active", "tenant": tid,
			"physical_address": t.BranchAt, "description": "Branch location"}))
		closet := id(s.ensure("dcim/locations", q("site_id", branch, "name", "Network Closet"), obj{
			"name": "Network Closet", "slug": "network-closet", "site": branch, "tenant": tid, "status": "active"}))
		prefix := fmt.Sprintf("10.%d.110.0/24", t.Octet)
		vlan := id(s.ensure("ipam/vlans", q("tenant_id", tid, "site_id", branch, "vid", 110), obj{
			"vid": 110, "name": "Branch LAN", "site": branch, "tenant": tid, "status": "active"}))
		s.ensure("ipam/prefixes", q("tenant_id", tid, "prefix", prefix), obj{
			"prefix": prefix, "tenant": tid, "status": "active", "vlan": vlan, "scope_type": "dcim.site", "scope_id": branch,
			"description": "Branch LAN"})
		for i, d := range []deviceSpec{
			{Name: t.Code + "-BR-SW01", Kind: "switch", Platform: "unifi", Serial: "USW24P" + t.Code + "9B02", Desc: "Branch switch"},
			{Name: t.Code + "-BR-AP01", Kind: "ap", Platform: "unifi", Serial: "U6P" + t.Code + "B001", Desc: "Branch access point"},
		} {
			dev := s.ensure("dcim/devices", q("tenant_id", tid, "name", d.Name), obj{
				"name": d.Name, "device_type": cat.deviceType[d.Kind], "role": cat.role[d.Kind], "platform": cat.platform[d.Platform],
				"site": branch, "location": closet, "tenant": tid, "status": "active", "serial": d.Serial, "description": d.Desc})
			iface := id(s.ensure("dcim/interfaces", q("device_id", id(dev), "name", "mgmt"), obj{
				"device": id(dev), "name": "mgmt", "type": "virtual", "mgmt_only": true}))
			ip := fmt.Sprintf("10.%d.110.%d/24", t.Octet, 2+i)
			addr := s.ensure("ipam/ip-addresses", q("tenant_id", tid, "address", ip), obj{
				"address": ip, "tenant": tid, "status": "active", "assigned_object_type": "dcim.interface",
				"assigned_object_id": iface, "description": d.Name + " management"})
			if ref(dev, "primary_ip4") != id(addr) {
				s.update("dcim/devices", id(dev), obj{"primary_ip4": id(addr)})
			}
		}
	}
	return fmt.Sprintf("%-26s client #%d <-> tenant #%d  (%d site(s), %d devices, %d VMs)", t.Client, clientID, tid,
		sites, len(devices)+2*(sites-1), len(t.VMs)), nil
}

// cable connects two interfaces unless either end is already cabled.
func (s *seeder) cable(tenant, a, b int64) {
	if a == 0 || b == 0 {
		fail("cable: missing interface (%d, %d)", a, b)
	}
	for _, end := range []int64{a, b} {
		o, err := s.nb.First(s.ctx, "dcim/interfaces", q("id", end))
		if err != nil || o == nil {
			fail("cable: interface %d: %v", end, err)
		}
		if o["cable"] != nil {
			s.mu.Lock()
			s.existing["dcim/cables"]++
			s.mu.Unlock()
			return
		}
	}
	term := func(i int64) []obj { return []obj{{"object_type": "dcim.interface", "object_id": i}} }
	if _, err := s.nb.Create(s.ctx, "dcim/cables", obj{"a_terminations": term(a), "b_terminations": term(b),
		"tenant": tenant, "status": "connected", "type": "cat6"}); err != nil {
		fail("cable %d <-> %d: %w", a, b, err)
	}
	s.mu.Lock()
	s.created["dcim/cables"]++
	s.mu.Unlock()
}
