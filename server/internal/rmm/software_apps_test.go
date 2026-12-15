package rmm

import (
	"strings"
	"testing"
)

func testLinker(entries ...[2]string) *softwareLinker {
	l := &softwareLinker{listed: map[string]int{}, looked: map[string]chocoLooked{}}
	for i, e := range entries {
		var installed []string
		id, name, _ := strings.Cut(e[0], "|")
		if name != "" {
			installed = []string{name}
		}
		l.entries = append(l.entries, chocoEntry{id: id, name: e[1], patterns: chocoPatterns(e[1], installed)})
		l.listed[id] = i
	}
	return l
}

func reg(name, version string) swItem {
	return swItem{Name: name, Version: &version, Source: "registry"}
}

func pkg(id, version string) swItem {
	return swItem{Name: id, Version: &version, Source: "choco", PackageID: &id}
}

func labels(ps []swProgram) string {
	var out []string
	for _, p := range ps {
		out = append(out, p.label())
	}
	return strings.Join(out, " | ")
}

func TestGroupSoftware(t *testing.T) {
	l := testLinker(
		[2]string{"7zip", "7-Zip"},
		[2]string{"googlechrome", "Google Chrome"},
		[2]string{"libreoffice-fresh", "LibreOffice Fresh"},
		[2]string{"notepadplusplus", "Notepad++"},
		[2]string{"microsoft-edge", "Microsoft Edge"},
		[2]string{"vcredist140|Microsoft Visual C++ 2015-2022 Redistributable", "Visual C++ Redistributable 2015-2022"},
	)
	items := []swItem{
		reg("7-Zip 19.00 (x64 edition)", "19.00.00.0"),
		reg("7-Zip 26.06 (x64)", "26.06"),
		pkg("7zip", "26.6.0"),
		pkg("7zip.install", "26.6.0"),
		reg("Google Chrome", "159.0.8154.59"),
		pkg("GoogleChrome", "160.0.8195.19"),
		reg("LibreOffice 26.8.3.1", "26.8.3.1"),
		pkg("libreoffice-fresh", "26.8.3"),
		pkg("chocolatey", "2.3.0"),
		pkg("chocolatey-core.extension", "1.4.0"),
		pkg("KB2919442", "1.0.20160915"),
		reg("Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33130", "14.38.33130.0"),
		reg("Microsoft Visual C++ 2015-2022 Redistributable (x86) - 14.38.33130", "14.38.33130.0"),
		pkg("vcredist140", "14.38.33130"),
		reg("Microsoft Edge", "143.0.3650.80"),
		reg("Microsoft Edge WebView2 Runtime", "143.0.3650.80"),
		pkg("microsoft-edge", "143.0.3650.80"),
		reg("Notepad++ (64-bit x64)", "8.8.8"),
		{Name: "Microsoft.WindowsCalculator", Source: "appx"},
	}
	rows := groupSoftware(items, l)
	byName := map[string]swApp{}
	var names []string
	for _, r := range rows {
		byName[r.Name] = r
		names = append(names, r.Name)
	}
	want := "7-Zip 26.06 (x64), chocolatey, Google Chrome, LibreOffice 26.8.3.1, Microsoft Edge, Microsoft Edge WebView2 Runtime, " +
		"Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33130, Microsoft.WindowsCalculator, Notepad++ (64-bit x64)"
	if got := strings.Join(names, ", "); got != want {
		t.Fatalf("rows:\n got %s\nwant %s", got, want)
	}

	// 7-Zip: one row for the program, the two packages, and the old install, which Replace removes.
	z := byName["7-Zip 26.06 (x64)"]
	if !z.Managed || z.packageID() != "7zip" || *z.PackageVersion != "26.6.0" || strings.Join(z.Includes, ",") != "7zip.install" {
		t.Errorf("7-Zip row: %+v", z)
	}
	if labels(z.Duplicates) != "7-Zip 19.00 (x64 edition) 19.00.00.0" || z.Replace == nil || !z.Replace.Force ||
		z.Replace.Package != "7zip" || labels(z.Replace.Remove) != "7-Zip 19.00 (x64 edition) 19.00.00.0" {
		t.Errorf("7-Zip duplicates: %+v %+v", z.Duplicates, z.Replace)
	}
	// Chrome: managed though Chocolatey's version is ahead of the program's; nothing to replace.
	c := byName["Google Chrome"]
	if !c.Managed || c.packageID() != "googlechrome" || len(c.Duplicates) != 0 || c.Replace != nil {
		t.Errorf("Chrome row: %+v", c)
	}
	// LibreOffice: the program's name starts the package ID.
	if lo := byName["LibreOffice 26.8.3.1"]; !lo.Managed || lo.packageID() != "libreoffice-fresh" {
		t.Errorf("LibreOffice row: %+v", lo)
	}
	// Chocolatey's extensions and its Windows update fold into its row.
	if ch := byName["chocolatey"]; strings.Join(ch.Includes, ",") != "chocolatey-core.extension,kb2919442" {
		t.Errorf("chocolatey row: %+v", ch)
	}
	// The two redistributables are one package for two architectures, not duplicates.
	v := byName["Microsoft Visual C++ 2015-2022 Redistributable (x64) - 14.38.33130"]
	if !v.Managed || len(v.Duplicates) != 0 || labels(v.Also) != "Microsoft Visual C++ 2015-2022 Redistributable (x86) - 14.38.33130 14.38.33130.0" || v.Replace != nil {
		t.Errorf("redistributable row: %+v", v)
	}
	// WebView2 is not Edge.
	if wv := byName["Microsoft Edge WebView2 Runtime"]; wv.Managed || wv.Replace != nil {
		t.Errorf("WebView2 row: %+v", wv)
	}
	// Notepad++ installed some other way: Replace removes it, then installs the package.
	n := byName["Notepad++ (64-bit x64)"]
	if n.Managed || n.Replace == nil || n.Replace.Package != "notepadplusplus" || n.Replace.Force || labels(n.Replace.Remove) != "Notepad++ (64-bit x64) 8.8.8" {
		t.Errorf("Notepad++ row: %+v %+v", n, n.Replace)
	}
	if calc := byName["Microsoft.WindowsCalculator"]; calc.Managed || calc.Replace != nil {
		t.Errorf("Store app row: %+v", calc)
	}

	// Search covers folded programs and package IDs.
	if !z.matches("19.00") || !z.matches("7zip.install") || z.matches("chrome") {
		t.Error("7-Zip row search")
	}
	removeOK, managed, found := removable(rows, "7zip")
	if !found || !managed || labels(removeOK) != "7-Zip 26.06 (x64) 26.06 | 7-Zip 19.00 (x64 edition) 19.00.00.0" {
		t.Errorf("removable 7zip: %v %v %v", labels(removeOK), managed, found)
	}
	if _, _, found := removable(rows, "firefox"); found {
		t.Error("removable firefox")
	}
}

func TestSoftwareVersionsAndArch(t *testing.T) {
	for _, c := range []struct {
		program, pkg string
		same         bool
	}{
		{"26.06", "26.6.0", true},
		{"26.8.3.1", "26.8.3", true},
		{"19.00.00.0", "26.6.0", false},
		{"159.0.8154.59", "160.0.8195.19", false},
		{"", "1.0", false},
	} {
		if got := sameVersion(c.program, c.pkg); got != c.same {
			t.Errorf("sameVersion(%q, %q) = %v", c.program, c.pkg, got)
		}
	}
	for name, arch := range map[string]string{
		"7-Zip 19.00 (x64 edition)": "x64", "Python 3.12.4 (64-bit)": "x64", "Foo (x86)": "x86", "Foo 32-bit": "x86",
		"Foo ARM64": "arm64", "Google Chrome": "",
	} {
		if got := softwareArch(name); got != arch {
			t.Errorf("softwareArch(%q) = %q", name, got)
		}
	}
	if !sameArch("Google Chrome", "7-Zip (x64)") || sameArch("Foo (x86)", "Foo (x64)") {
		t.Error("sameArch")
	}
	if !ptrEq(nil, new(string)) || ptrEq(nil, strPtr("1")) || !ptrEq(strPtr("1"), strPtr("1")) {
		t.Error("ptrEq")
	}
}

func strPtr(s string) *string { return &s }
