package rmm

import (
	"context"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestChocoCommonPackages(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range chocoCommonPackages {
		if !validPackageID(c.ID) || c.Name == "" || c.Category == "" {
			t.Fatalf("bad entry %+v", c)
		}
		if c.ID != strings.ToLower(c.ID) || seen[c.ID] {
			t.Fatalf("%s is repeated or not lower case", c.ID)
		}
		seen[c.ID] = true
	}
}

func TestChocoCommonInstalledNames(t *testing.T) {
	for _, c := range chocoCommonPackages {
		for _, p := range chocoPatterns(c.Name, c.Installed) {
			if p.text == "" {
				t.Fatalf("%s: an installed name is empty after tidying", c.ID)
			}
		}
	}
}

func TestSoftwareBaseName(t *testing.T) {
	for in, want := range map[string]string{
		"7-Zip 26.06 (x64)":                                                  "7-zip",
		"Mozilla Firefox (x64 en-US)":                                        "mozilla firefox",
		"Microsoft 365 Apps for business - en-us":                            "microsoft 365 apps for business",
		"Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33130": "microsoft visual c++ 2015-2022 redistributable",
		"PuTTY release 0.80 (64-bit)":                                        "putty",
		"OpenVPN 2.6.8-I001 amd64":                                           "openvpn",
		"TreeSize Free V4.7.1 (64 bit)":                                      "treesize free",
		"Malwarebytes version 4.6.8.311":                                     "malwarebytes",
		"Java 8 Update 401 (64-bit)":                                         "java 8 update 401",
		"Citrix Workspace 2311":                                              "citrix workspace",
		"Eclipse Temurin JDK with Hotspot 21.0.1+12 (x64)":                   "eclipse temurin jdk with hotspot",
		"Google Chrome":                                                      "google chrome",
		"HWiNFO® 64":                                                         "hwinfo 64",
		"1.2.3":                                                              "1.2.3",
		"  ":                                                                 "",
	} {
		if got := softwareBaseName(in); got != want {
			t.Fatalf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestMatchCatalog(t *testing.T) {
	var entries []chocoEntry
	for _, c := range chocoCommonPackages {
		entries = append(entries, chocoEntry{id: c.ID, name: c.Name, patterns: chocoPatterns(c.Name, c.Installed)})
	}
	for in, want := range map[string]string{
		"7-Zip 26.06 (x64)":                           "7zip",
		"Google Chrome":                               "googlechrome",
		"Adobe Acrobat Reader":                        "adobereader",
		"Adobe Acrobat Reader DC - English":           "adobereader",
		"Java 8 Update 401 (64-bit)":                  "jre8",
		"PowerShell 7-x64":                            "powershell-core",
		"PowerShell 70":                               "",
		"Microsoft 365 Apps for business - en-us":     "office365business",
		"Microsoft Visual Studio Code (User)":         "vscode",
		"Microsoft Edge":                              "microsoft-edge",
		"Microsoft Edge WebView2 Runtime":             "",
		"Microsoft Edge Update":                       "",
		"Dell Command | Update for Windows Universal": "dellcommandupdate",
		"Veeam Agent for Microsoft Windows":           "",
	} {
		if got := matchCatalog(entries, softwareBaseName(in)); got != want {
			t.Fatalf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestChocoSuggestions(t *testing.T) {
	cat := "Utilities"
	entries := []chocoEntry{
		{id: "7zip", name: "7-Zip", category: &cat, patterns: chocoPatterns("7-Zip", nil)},
		{id: "notepadplusplus", name: "Notepad++", patterns: chocoPatterns("Notepad++", nil)},
		{id: "brave", name: "Brave Browser", hidden: true, patterns: chocoPatterns("Brave Browser", []string{"Brave"})},
		{id: "googlechrome", name: "Google Chrome", patterns: chocoPatterns("Google Chrome", nil)},
	}
	programs := []installedProgram{
		{source: "choco", packageID: "7zip", name: "7-Zip", devices: []int64{1, 2}},
		{source: "choco", packageID: "7zip.install", name: "7-Zip (Install)", devices: []int64{1, 2}},
		{source: "choco", packageID: "obs-studio.install", name: "OBS Studio (Install)", devices: []int64{9}},
		{source: "registry", name: "7-Zip 26.06 (x64)", devices: []int64{2, 3}},
		{source: "registry", name: "Brave", devices: []int64{1, 2, 3, 4}},
		{source: "choco", packageID: "chocolatey", name: "Chocolatey", devices: []int64{1, 2, 3, 4, 5}},
		{source: "choco", packageID: "chocolatey-core.extension", name: "Chocolatey Core Extensions", devices: []int64{1}},
		{source: "choco", packageID: "customapp", name: "Custom App", devices: []int64{7}},
		{source: "registry", name: "Veeam Agent for Microsoft Windows", devices: []int64{1, 2, 3}},
		{source: "registry", name: "Contoso Payroll 3.1", devices: []int64{1}},
		{source: "registry", name: "Old Thing", devices: []int64{1, 2, 3, 4, 5, 6}},
		{source: "registry", name: "Fresh Nothing", devices: []int64{1}},
	}
	looked := map[string]chocoLooked{
		"veeam agent for microsoft windows": {packageID: "veeam-agent", title: "Veeam Agent for Microsoft Windows", fresh: true},
		"old thing":                         {fresh: false},
		"fresh nothing":                     {fresh: true},
	}
	items, unknown := chocoSuggestions(entries, programs, looked)
	ids := []string{}
	for _, k := range items {
		ids = append(ids, k.ID)
	}
	if got := strings.Join(ids, ","); got != "7zip,veeam-agent,customapp,obs-studio.install,notepadplusplus,googlechrome" {
		t.Fatalf("order %s", got)
	}
	if k := items[0]; !k.Listed || k.Devices != 3 || k.Name != "7-Zip" || k.Category == nil || *k.Category != cat ||
		k.SeenAs == nil || *k.SeenAs != "7-Zip 26.06 (x64)" {
		t.Fatalf("a listed package counts each device once and keeps its own name: %+v", k)
	}
	if k := items[1]; k.Listed || k.Devices != 3 || k.Name != "Veeam Agent for Microsoft Windows" || k.Category != nil {
		t.Fatalf("a package found through a lookup: %+v", k)
	}
	if k := items[2]; k.Listed || k.Devices != 1 || k.Name != "Custom App" || k.SeenAs != nil {
		t.Fatalf("a Chocolatey package that is not in the list: %+v", k)
	}
	if got := strings.Join(unknown, ","); got != "old thing,contoso payroll" {
		t.Fatalf("unknown %s", got)
	}
}

func TestPickInstalledMatch(t *testing.T) {
	hits := []chocoHit{
		{ID: "obs-studio.install", Name: "OBS Studio", Approved: true, Downloads: 900},
		{ID: "obs-studio", Name: "OBS Studio", Approved: true, Downloads: 800},
		{ID: "obs-ndi", Name: "OBS NDI", Approved: true},
	}
	if id, title := pickInstalledMatch("obs studio", hits); id != "obs-studio" || title != "OBS Studio" {
		t.Fatalf("got %s %s", id, title)
	}
	if id, _ := pickInstalledMatch("obs studio", hits[:1]); id != "obs-studio.install" {
		t.Fatalf("a variant when it is the only match: %s", id)
	}
	if id, _ := pickInstalledMatch("obs studio", []chocoHit{{ID: "obs-studio", Name: "OBS Studio"}}); id != "" {
		t.Fatalf("an unmoderated package is never picked: %s", id)
	}
	if id, _ := pickInstalledMatch("greenshot", []chocoHit{{ID: "greenshot", Name: "Greenshot (Install)", Approved: true}}); id != "greenshot" {
		t.Fatalf("matched by ID: %s", id)
	}
	if id, _ := pickInstalledMatch("copilot", []chocoHit{{ID: "aws-copilot", Name: "AWS Copilot CLI", Approved: true}}); id != "" {
		t.Fatalf("a different program: %s", id)
	}
}

func TestCheckChocoEntry(t *testing.T) {
	in := map[string]any{"package_id": "  GoogleChrome ", "name": " Chrome ", "category": "  ", "installed_as": nil}
	if err := checkChocoEntry(nil, 0, in); err != nil {
		t.Fatal(err)
	}
	if in["package_id"] != "googlechrome" || in["name"] != "Chrome" || in["category"] != nil || len(in["installed_as"].([]any)) != 0 {
		t.Fatalf("tidied %+v", in)
	}
	for _, bad := range []map[string]any{
		{"package_id": "has space"},
		{"package_id": 12},
		{"name": "  "},
		{"category": strings.Repeat("c", 61)},
		{"installed_as": make([]any, 21)},
		{"installed_as": []any{strings.Repeat("n", 201)}},
	} {
		if err := checkChocoEntry(nil, 1, bad); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}

func TestCleanChocoSearch(t *testing.T) {
	for in, want := range map[string]string{
		"  Google   Chrome ":    "Google Chrome",
		"o'neil & co":           "o neil co",
		"notepad++":             "notepad++",
		"dell command | update": "dell command update",
		"7zip.install":          "7zip.install",
		"&&":                    "",
	} {
		if got := cleanChocoSearch(in); got != want {
			t.Fatalf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestChocoSearchQuery(t *testing.T) {
	u, err := url.Parse(chocoSearchQuery("o'neil & co"))
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("searchTerm") != "'o''neil & co'" {
		t.Fatalf("searchTerm %q", q.Get("searchTerm"))
	}
	if q.Get("$filter") != "IsLatestVersion" || q.Get("$orderby") != "DownloadCount desc,Id" || q.Get("targetFramework") != "''" ||
		q.Get("includePrerelease") != "false" || q.Get("$top") != "20" {
		t.Fatalf("query %v", q)
	}
}

// Searches the real repository; run with KAJIGGER_LIVE_CHOCO=1.
func TestSearchChocolateyLive(t *testing.T) {
	if os.Getenv("KAJIGGER_LIVE_CHOCO") == "" {
		t.Skip("set KAJIGGER_LIVE_CHOCO=1 to search the Chocolatey community repository")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	hits, err := searchChocolatey(ctx, cleanChocoSearch("google & chrome"))
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) == 0 || !strings.EqualFold(hits[0].ID, "googlechrome") || hits[0].Downloads < 1_000_000 || !hits[0].Approved {
		t.Fatalf("hits %+v", hits)
	}
	t.Logf("%d hits, first %+v", len(hits), hits[0])
	// Installed programs found on the lab devices, looked up the way the server does it.
	for name, want := range map[string]string{
		"Veeam Agent for Microsoft Windows": "veeam-agent",
		"Mozilla Maintenance Service":       "",
		"Greenshot 1.2.10.6":                "greenshot",
	} {
		base := softwareBaseName(name)
		hits, err := searchChocolatey(ctx, cleanChocoSearch(base))
		if err != nil {
			t.Fatal(err)
		}
		if id, title := pickInstalledMatch(base, hits); id != want {
			t.Fatalf("%s: got %q (%s), want %q", name, id, title, want)
		}
	}
}

func TestParseChocoFeed(t *testing.T) {
	const feed = `<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<feed xml:base="https://community.chocolatey.org/api/v2/" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata" xmlns="http://www.w3.org/2005/Atom">
  <title type="text">Search</title>
  <entry>
    <id>https://community.chocolatey.org/api/v2/Packages(Id='7zip',Version='26.6.0')</id>
    <title type="text">7zip</title>
    <summary type="text">7-Zip is a file archiver with a high compression ratio.</summary>
    <m:properties>
      <d:Version>26.6.0</d:Version>
      <d:Title>7-Zip</d:Title>
      <d:DownloadCount m:type="Edm.Int32">45887898</d:DownloadCount>
      <d:IsApproved m:type="Edm.Boolean">true</d:IsApproved>
    </m:properties>
  </entry>
  <entry>
    <title type="text">bad id with spaces</title>
    <m:properties><d:Version>1</d:Version></m:properties>
  </entry>
  <entry>
    <title type="text">someone.tool</title>
    <m:properties>
      <d:Version>0.1</d:Version>
      <d:DownloadCount m:type="Edm.Int32">12</d:DownloadCount>
      <d:IsApproved m:type="Edm.Boolean">false</d:IsApproved>
    </m:properties>
  </entry>
</feed>`
	hits, err := parseChocoFeed(strings.NewReader(feed))
	if err != nil {
		t.Fatal(err)
	}
	if len(hits) != 2 {
		t.Fatalf("%d hits: %+v", len(hits), hits)
	}
	if h := hits[0]; h.ID != "7zip" || h.Name != "7-Zip" || h.Version != "26.6.0" || h.Downloads != 45887898 || !h.Approved ||
		!strings.HasPrefix(h.Summary, "7-Zip is") {
		t.Fatalf("first hit %+v", h)
	}
	if h := hits[1]; h.ID != "someone.tool" || h.Name != "someone.tool" || h.Approved {
		t.Fatalf("second hit %+v", h)
	}
}
