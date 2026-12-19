package rmm

import (
	"strings"
	"testing"
)

// TestInstallScript: the script names the server and both service names, and where the agent is already installed it
// returns (not exits, which would close the technician's PowerShell window) before it downloads anything, unless -Force.
func TestInstallScript(t *testing.T) {
	s := installScriptFor("https://itkj.example.test")
	if strings.Contains(s, "{{") {
		t.Fatalf("a placeholder is left:\n%s", s)
	}
	for _, want := range []string{
		"$server = 'https://itkj.example.test'",
		"[switch]$Force",
		"Get-Service -Name '" + agentServiceName + "', '" + legacyAgentServiceName + "'",
		"if ($installed -and -not $Force) {",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("the script lacks %q", want)
		}
	}
	check, download := strings.Index(s, "if ($installed -and -not $Force)"), strings.Index(s, "Invoke-WebRequest")
	if check < 0 || download < 0 || check > download {
		t.Error("the installed check must come before the download")
	}
	block := s[check:download]
	if !strings.Contains(block, "return") || strings.Contains(block, "exit") {
		t.Errorf("an installed agent must end the script with return:\n%s", block)
	}
}

// TestInstallScriptStaging: the downloads are staged in a folder only SYSTEM and Administrators can use, which is
// closed and found empty before anything is downloaded into it; never in the temporary folder, which is
// C:\Windows\Temp for SYSTEM (B-18).
func TestInstallScriptStaging(t *testing.T) {
	s := installScriptFor("https://itkj.example.test")
	if strings.Contains(strings.ToLower(s), "env:temp") || strings.Contains(strings.ToLower(s), "env:tmp") {
		t.Fatal("the script stages in the temporary folder")
	}
	steps := []string{
		"$dir = Join-Path $env:ProgramFiles",
		"$acl.SetAccessRuleProtection($true, $false)",
		"'S-1-5-18', 'S-1-5-32-544'",
		"Set-Acl -LiteralPath $dir -AclObject $acl",
		"@(Get-ChildItem -LiteralPath $dir -Force).Count -ne 0",
		"Invoke-WebRequest",
		"Remove-Item -Recurse -Force $dir",
	}
	at := 0
	for _, step := range steps {
		i := strings.Index(s[at:], step)
		if i < 0 {
			t.Fatalf("the script lacks %q after the earlier steps", step)
		}
		at += i
	}
}
