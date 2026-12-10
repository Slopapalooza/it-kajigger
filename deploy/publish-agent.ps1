<#
.SYNOPSIS
    Publishes agent builds to an IT-Kajigger server from a build machine or pipeline.

.DESCRIPTION
    Uploads itkj-tray.exe and then itkj-agent.exe for one version (the tray first, so agents can take both
    together) and optionally starts a rollout. The version is read from the agent binary's file properties
    unless -Version is given.

    Authentication is an API key of an administrator (Administration > API keys). Pass it in the
    ITKJ_API_KEY environment variable so that it does not end up in the command history or process list.

.EXAMPLE
    $env:ITKJ_API_KEY = '<key>'
    .\publish-agent.ps1 -Server https://rmm.example.com -BuildDir ..\agent\target\release

    Publishes the build without rolling it out: it is used for new installs, pinned policies, and
    "Update now".

.EXAMPLE
    .\publish-agent.ps1 -Server https://rmm.example.com -BuildDir .\out -Rollout pilot -PilotPercent 10 -AutoPromoteHours 48

    Offers the build to a tenth of the devices first, and to everyone after two days without a failure.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Server,
    [Parameter(Mandatory = $true)][string]$BuildDir,
    [string]$Version,
    [ValidateSet('none', 'pilot', 'all')][string]$Rollout = 'none',
    [int]$PilotPercent = 0,
    [long]$PilotGroupId = 0,
    [int]$MaxFailures = 2,
    [int]$AutoPromoteHours = 0,
    [string]$Arch = 'x86_64'
)
$ErrorActionPreference = 'Stop'

$key = $env:ITKJ_API_KEY
if (-not $key) { throw 'Set the ITKJ_API_KEY environment variable to an administrator''s API key.' }
$agent = Join-Path $BuildDir 'itkj-agent.exe'
$tray = Join-Path $BuildDir 'itkj-tray.exe'
if (-not (Test-Path $agent)) { throw "itkj-agent.exe was not found in $BuildDir." }
if (-not $Version) { $Version = (Get-Item $agent).VersionInfo.FileVersion }
if ($Version -notmatch '^\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$') { throw "'$Version' is not a version like 1.2.3. Pass -Version." }
if ($Rollout -eq 'pilot' -and $PilotPercent -le 0 -and $PilotGroupId -le 0) {
    throw 'A pilot needs -PilotPercent, -PilotGroupId, or both.'
}
# The API key must not travel in clear text. Plain http is only accepted for a server on this computer.
$serverUri = [uri]$Server
if ($serverUri.Scheme -ne 'https' -and -not ($serverUri.Scheme -eq 'http' -and $serverUri.IsLoopback)) {
    throw "Use an https:// address for -Server. Plain http is only accepted for localhost."
}
$base = $Server.TrimEnd('/') + '/api/v1/rmm/agent-releases'

function Publish-Build([string]$Component, [string]$Path, [string[]]$Extra) {
    # The key travels in a header read from a file that only this user can read, not on the command line.
    $headers = New-TemporaryFile
    try {
        Set-Content -Path $headers -Value "Authorization: Bearer $key", 'X-Requested-With: kajigger' -Encoding ascii
        $fields = @('--form-string', "version=$Version", '--form-string', "component=$Component",
            '--form-string', 'os=windows', '--form-string', "arch=$Arch") + $Extra
        $out = & curl.exe --silent --show-error --fail-with-body --header "@$headers" @fields --form "file=@$Path" $base
        if ($LASTEXITCODE -ne 0) { throw "Publishing the $Component build failed: $out" }
        return $out | ConvertFrom-Json
    }
    finally { Remove-Item $headers -Force -ErrorAction SilentlyContinue }
}

if (Test-Path $tray) {
    $t = Publish-Build 'tray' $tray @()
    Write-Host "Published the tray helper $Version (SHA-256 $($t.sha256))."
}
else {
    Write-Warning "itkj-tray.exe was not found in $BuildDir. Agents will keep the tray helper they have."
}

$extra = @()
if ($Rollout -ne 'none') {
    $extra += '--form-string', "rollout=$Rollout", '--form-string', "max_failures=$MaxFailures"
    if ($PilotPercent -gt 0) { $extra += '--form-string', "pilot_percent=$PilotPercent" }
    if ($PilotGroupId -gt 0) { $extra += '--form-string', "pilot_group_id=$PilotGroupId" }
    if ($AutoPromoteHours -gt 0) { $extra += '--form-string', "auto_promote_hours=$AutoPromoteHours" }
}
$a = Publish-Build 'agent' $agent $extra
Write-Host "Published the agent $Version (SHA-256 $($a.sha256))."
if ($a.rollout) {
    Write-Host "Rollout started: stage $($a.rollout.stage), stops by itself after $($a.rollout.max_failures) failed device(s)."
}
else {
    Write-Host 'Not rolling out. Start a rollout under Administration > Agent updates when you are ready.'
}
