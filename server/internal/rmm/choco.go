package rmm

// Chocolatey package suggestions for the device's Install package dialog and the policy's managed packages: the
// package list administrators keep under Settings (filled once from the built-in list below), the packages found on
// devices (see choco_installed.go), and a search of the Chocolatey community repository for anything else.

import (
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"kajigger/internal/crud"
	"kajigger/internal/httpx"
)

const (
	chocoSearchURL = "https://community.chocolatey.org/api/v2/Search()"
	chocoSearchTTL = 10 * time.Minute
	// Cached searches; the cache is emptied when it reaches this size.
	chocoSearchKept = 500
	chocoSearchTop  = 20
	chocoFeedMax    = 4 << 20
	// Settings key recording that the package list was filled from the built-in list, so it is filled only once.
	chocoSeededKey = "choco_catalog_seeded"
)

var chocoHTTP = &http.Client{Timeout: 12 * time.Second}

// chocoCommon is a built-in package. Installed holds the names Windows lists the program under when they differ
// from Name (see matchesInstalled for the form).
type chocoCommon struct {
	ID, Name, Category string
	Installed          []string
}

// chocoCommonPackages fill the package list on a new installation. Each ID was checked against the community
// repository on 2026-11-30 (all moderated).
var chocoCommonPackages = []chocoCommon{
	{"googlechrome", "Google Chrome", "Browsers", nil},
	{"firefox", "Mozilla Firefox", "Browsers", nil},
	{"microsoft-edge", "Microsoft Edge", "Browsers", nil},
	{"brave", "Brave Browser", "Browsers", []string{"Brave"}},
	{"adobereader", "Adobe Acrobat Reader DC", "Documents", []string{"Adobe Acrobat Reader*"}},
	{"foxitreader", "Foxit PDF Reader", "Documents", nil},
	{"sumatrapdf", "Sumatra PDF", "Documents", []string{"SumatraPDF"}},
	{"pdf24", "PDF24 Creator", "Documents", nil},
	{"cutepdf", "CutePDF Writer", "Documents", nil},
	{"libreoffice-fresh", "LibreOffice Fresh", "Documents", nil},
	{"libreoffice-still", "LibreOffice Still", "Documents", nil},
	{"office365business", "Microsoft 365 Apps for business", "Office and collaboration", nil},
	{"office365proplus", "Microsoft 365 Apps for enterprise", "Office and collaboration", nil},
	{"microsoft-teams-new-bootstrapper", "Microsoft Teams (new, machine-wide)", "Office and collaboration", []string{"Microsoft Teams", "MSTeams"}},
	{"zoom", "Zoom Workplace", "Office and collaboration", []string{"Zoom"}},
	{"webex", "Cisco Webex", "Office and collaboration", []string{"Webex*"}},
	{"slack", "Slack", "Office and collaboration", nil},
	{"thunderbird", "Thunderbird", "Office and collaboration", []string{"Mozilla Thunderbird"}},
	{"onedrive", "Microsoft OneDrive", "Office and collaboration", nil},
	{"dropbox", "Dropbox", "Office and collaboration", nil},
	{"googledrive", "Google Drive", "Office and collaboration", nil},
	{"7zip", "7-Zip", "Utilities", nil},
	{"winrar", "WinRAR", "Utilities", nil},
	{"peazip", "PeaZip", "Utilities", nil},
	{"notepadplusplus", "Notepad++", "Utilities", nil},
	{"everything", "Everything", "Utilities", nil},
	{"treesizefree", "TreeSize Free", "Utilities", nil},
	{"windirstat", "WinDirStat", "Utilities", nil},
	{"powertoys", "PowerToys", "Utilities", nil},
	{"greenshot", "Greenshot", "Utilities", nil},
	{"sharex", "ShareX", "Utilities", nil},
	{"keepassxc", "KeePassXC", "Utilities", nil},
	{"bitwarden", "Bitwarden", "Utilities", nil},
	{"vlc", "VLC media player", "Media and graphics", nil},
	{"audacity", "Audacity", "Media and graphics", nil},
	{"paint.net", "Paint.NET", "Media and graphics", nil},
	{"gimp", "GIMP", "Media and graphics", nil},
	{"inkscape", "Inkscape", "Media and graphics", nil},
	{"irfanview", "IrfanView", "Media and graphics", nil},
	{"googleearthpro", "Google Earth Pro", "Media and graphics", nil},
	{"vcredist140", "Microsoft Visual C++ Redistributable 2015 and later", "Runtimes", []string{"Microsoft Visual C++ 2015*"}},
	{"vcredist-all", "Microsoft Visual C++ Runtime, all versions", "Runtimes", nil},
	{"dotnetfx", "Microsoft .NET Framework 4.8", "Runtimes", nil},
	{"dotnet-8.0-desktopruntime", "Microsoft .NET 8.0 Desktop Runtime", "Runtimes", nil},
	{"jre8", "Java SE Runtime Environment 8", "Runtimes", []string{"Java 8 Update*"}},
	{"temurin", "Eclipse Temurin JDK", "Runtimes", []string{"Eclipse Temurin JDK*"}},
	{"python", "Python", "Runtimes", nil},
	{"nodejs-lts", "Node.js LTS", "Runtimes", []string{"Node.js"}},
	{"citrix-workspace", "Citrix Workspace", "Remote access and VPN", []string{"Citrix Workspace*"}},
	{"openvpn", "OpenVPN", "Remote access and VPN", nil},
	{"forticlientvpn", "FortiClient VPN", "Remote access and VPN", nil},
	{"wireguard", "WireGuard", "Remote access and VPN", nil},
	{"teamviewer", "TeamViewer", "Remote access and VPN", nil},
	{"anydesk", "AnyDesk", "Remote access and VPN", nil},
	{"putty", "PuTTY", "IT tools", nil},
	{"winscp", "WinSCP", "IT tools", nil},
	{"filezilla", "FileZilla", "IT tools", []string{"FileZilla Client"}},
	{"wireshark", "Wireshark", "IT tools", nil},
	{"nmap", "Nmap", "IT tools", nil},
	{"advanced-ip-scanner", "Advanced IP Scanner", "IT tools", nil},
	{"mremoteng", "mRemoteNG", "IT tools", nil},
	{"rdcman", "Remote Desktop Connection Manager", "IT tools", nil},
	{"sysinternals", "Sysinternals Suite", "IT tools", nil},
	{"procexp", "Process Explorer", "IT tools", nil},
	{"autoruns", "Autoruns", "IT tools", nil},
	{"crystaldiskinfo", "CrystalDiskInfo", "IT tools", nil},
	{"hwinfo", "HWiNFO", "IT tools", nil},
	{"cpu-z", "CPU-Z", "IT tools", []string{"CPUID CPU-Z"}},
	{"rufus", "Rufus", "IT tools", nil},
	{"powershell-core", "PowerShell 7", "IT tools", []string{"PowerShell 7*"}},
	{"microsoft-windows-terminal", "Windows Terminal", "IT tools", nil},
	{"git", "Git", "IT tools", nil},
	{"vscode", "Visual Studio Code", "IT tools", []string{"Microsoft Visual Studio Code"}},
	{"malwarebytes", "Malwarebytes", "Security", nil},
	{"dellcommandupdate", "Dell Command | Update", "Hardware vendors", []string{"Dell Command | Update*"}},
	{"lenovo-thinkvantage-system-update", "Lenovo System Update", "Hardware vendors", nil},
	{"hp-universal-print-driver-pcl", "HP Universal Print Driver (PCL)", "Hardware vendors", nil},
}

// seedChocoCatalog fills the package list from the built-in list the first time the server starts with it. Later
// changes are the administrators' own, so it never runs again (a package they delete does not come back).
func (m *module) seedChocoCatalog(ctx context.Context) error {
	var seeded bool
	if _, err := m.a.GetSetting(ctx, chocoSeededKey, &seeded); err != nil || seeded {
		return err
	}
	for _, c := range chocoCommonPackages {
		if _, err := m.a.DB.Exec(ctx, `insert into choco_catalog(package_id, name, category, installed_as)
			values ($1, $2, $3, coalesce($4::text[], '{}')) on conflict do nothing`, c.ID, c.Name, c.Category, c.Installed); err != nil {
			return err
		}
	}
	return m.a.SetSetting(ctx, chocoSeededKey, true)
}

// chocoCatalog is the package list, for administrators (Settings). Removing a package from the list sets hidden, so
// it stops being suggested even when it is found on devices; deleting the row forgets it.
var chocoCatalog = &crud.Resource{
	Table: "choco_catalog",
	Label: "Chocolatey package",
	Fields: []crud.Field{
		{Name: "package_id", Required: true},
		{Name: "name", Required: true},
		{Name: "category"},
		{Name: "installed_as", Kind: crud.TextArray},
		{Name: "hidden", Kind: crud.Bool},
	},
	Search:     []string{"t.package_id", "t.name", "t.category"},
	Sort:       "t.id",
	BeforeSave: checkChocoEntry,
}

const (
	chocoInstalledMax    = 20
	chocoInstalledMaxLen = 200
	chocoBulkMax         = 1000
)

// POST /rmm/choco/catalog/bulk {ids, hidden}: removes several packages from the list at once (hidden: true), or adds
// them back (false). -> {changed}: the packages whose state changed.
func (m *module) chocoCatalogBulk(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		IDs    []int64 `json:"ids"`
		Hidden *bool   `json:"hidden"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if len(in.IDs) == 0 || len(in.IDs) > chocoBulkMax {
		return httpx.BadRequest(fmt.Sprintf("choose between 1 and %d packages", chocoBulkMax))
	}
	if in.Hidden == nil {
		return httpx.BadRequest("hidden is required")
	}
	rows, err := m.a.DB.Query(r.Context(), `update choco_catalog set hidden = $2, updated_at = now()
		where id = any($1) and hidden <> $2 returning package_id`, in.IDs, *in.Hidden)
	if err != nil {
		return err
	}
	changed := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		changed = append(changed, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(changed) > 0 {
		slices.Sort(changed)
		verb := "Added back to"
		if *in.Hidden {
			verb = "Removed from"
		}
		m.a.Audit(r, "update", "Chocolatey package", 0, 0,
			truncate(fmt.Sprintf("%s the package list: %s", verb, strings.Join(changed, ", ")), 1000))
	}
	httpx.OK(w, map[string]any{"changed": len(changed)})
	return nil
}

// checkChocoEntry validates and tidies a package list entry before it is saved: the package ID in lower case, names
// trimmed, an empty category stored as none.
func checkChocoEntry(_ *http.Request, _ int64, in map[string]any) error {
	if v, ok := in["package_id"]; ok {
		s, _ := v.(string)
		s = strings.ToLower(strings.TrimSpace(s))
		if !validPackageID(s) {
			return httpx.BadRequest("enter the package ID as Chocolatey shows it, such as googlechrome (letters, digits, dots, dashes, and underscores)")
		}
		in["package_id"] = s
	}
	if v, ok := in["name"]; ok {
		s, _ := v.(string)
		s = strings.TrimSpace(s)
		if s == "" || utf8.RuneCountInString(s) > 120 {
			return httpx.BadRequest("enter a name of up to 120 characters")
		}
		in["name"] = s
	}
	if v, ok := in["category"]; ok {
		s, _ := v.(string)
		if s = strings.TrimSpace(s); s == "" {
			in["category"] = nil
		} else if utf8.RuneCountInString(s) > 60 {
			return httpx.BadRequest("the category is limited to 60 characters")
		} else {
			in["category"] = s
		}
	}
	if v, ok := in["installed_as"]; ok {
		if v == nil {
			in["installed_as"] = []any{}
		} else if arr, ok := v.([]any); ok {
			if len(arr) > chocoInstalledMax {
				return httpx.BadRequest(fmt.Sprintf("list at most %d installed names", chocoInstalledMax))
			}
			for _, e := range arr {
				if s, ok := e.(string); ok && utf8.RuneCountInString(s) > chocoInstalledMaxLen {
					return httpx.BadRequest(fmt.Sprintf("an installed name is limited to %d characters", chocoInstalledMaxLen))
				}
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------- community repository search

type chocoHit struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Downloads int64  `json:"downloads"`
	Approved  bool   `json:"approved"`
	Summary   string `json:"summary"`
}

type chocoCached struct {
	hits []chocoHit
	at   time.Time
}

var chocoSearches = struct {
	mu   sync.Mutex
	kept map[string]chocoCached
}{kept: map[string]chocoCached{}}

// GET /rmm/choco/search?q=: the latest packages in the Chocolatey community repository that match q, most
// downloaded first. Results are kept for ten minutes.
func (m *module) chocoSearch(w http.ResponseWriter, r *http.Request) error {
	q := cleanChocoSearch(r.URL.Query().Get("q"))
	if utf8.RuneCountInString(q) < 2 {
		return httpx.BadRequest("type at least two letters or digits to search")
	}
	if utf8.RuneCountInString(q) > 100 {
		return httpx.BadRequest("the search is limited to 100 characters")
	}
	key := strings.ToLower(q)
	chocoSearches.mu.Lock()
	cached, ok := chocoSearches.kept[key]
	chocoSearches.mu.Unlock()
	if ok && time.Since(cached.at) < chocoSearchTTL {
		httpx.OK(w, map[string]any{"items": cached.hits})
		return nil
	}
	hits, err := searchChocolatey(r.Context(), q)
	if err != nil {
		slog.Warn("search the Chocolatey community repository", "err", err)
		return &httpx.Error{Status: http.StatusBadGateway, Code: "choco_unreachable",
			Message: "the Chocolatey community repository could not be searched; try again, or type the package ID"}
	}
	chocoSearches.mu.Lock()
	if len(chocoSearches.kept) >= chocoSearchKept {
		clear(chocoSearches.kept)
	}
	chocoSearches.kept[key] = chocoCached{hits: hits, at: time.Now()}
	chocoSearches.mu.Unlock()
	httpx.OK(w, map[string]any{"items": hits})
	return nil
}

// cleanChocoSearch keeps letters, digits, and the characters package IDs and names use; anything else becomes a space.
// The repository refuses some characters outright ("&" is answered with 406).
func cleanChocoSearch(q string) string {
	mapped := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(".-_+#", r) {
			return r
		}
		return ' '
	}, q)
	return strings.Join(strings.Fields(mapped), " ")
}

// chocoSearchQuery is the URL of a search, in the shape `choco search --order-by-popularity` sends: the repository
// refuses other combinations of OData parameters.
func chocoSearchQuery(q string) string {
	term := "'" + strings.ReplaceAll(q, "'", "''") + "'"
	return fmt.Sprintf("%s?$filter=IsLatestVersion&$orderby=DownloadCount%%20desc,Id&$skip=0&$top=%d&searchTerm=%s&targetFramework=%%27%%27&includePrerelease=false",
		chocoSearchURL, chocoSearchTop, url.QueryEscape(term))
}

type chocoFeed struct {
	Entries []struct {
		ID      string `xml:"title"`
		Summary string `xml:"summary"`
		Props   struct {
			Title         string `xml:"Title"`
			Version       string `xml:"Version"`
			DownloadCount int64  `xml:"DownloadCount"`
			IsApproved    bool   `xml:"IsApproved"`
		} `xml:"properties"`
	} `xml:"entry"`
}

func searchChocolatey(ctx context.Context, q string) ([]chocoHit, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, chocoSearchQuery(q), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "IT-Kajigger")
	req.Header.Set("Accept", "application/atom+xml")
	resp, err := chocoHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return parseChocoFeed(io.LimitReader(resp.Body, chocoFeedMax))
}

func parseChocoFeed(body io.Reader) ([]chocoHit, error) {
	var feed chocoFeed
	if err := xml.NewDecoder(body).Decode(&feed); err != nil {
		return nil, fmt.Errorf("read the search results: %w", err)
	}
	hits := []chocoHit{}
	for _, e := range feed.Entries {
		// IDs are not case-sensitive; lower case matches the package list and the device inventory.
		id := strings.ToLower(strings.TrimSpace(e.ID))
		// The agent installs only IDs of this form, so others are left out.
		if !validPackageID(id) {
			continue
		}
		name := strings.TrimSpace(e.Props.Title)
		if name == "" {
			name = id
		}
		hits = append(hits, chocoHit{ID: id, Name: name, Version: e.Props.Version, Downloads: e.Props.DownloadCount,
			Approved: e.Props.IsApproved, Summary: truncate(strings.TrimSpace(e.Summary), 240)})
	}
	return hits, nil
}
