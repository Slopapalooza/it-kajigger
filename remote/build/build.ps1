<#
.SYNOPSIS
    Builds ITKJ Remote (RustDesk plus our patches) for Windows x64 from a pinned upstream commit.
    One run builds one flavor: host, viewer, support, or unmodified upstream.

.DESCRIPTION
    Follows the Windows x64 Flutter job in upstream's .github/workflows/flutter-build.yml:
    check out the commit, apply patches, patch Flutter, install the vcpkg dependencies, generate
    the flutter_rust_bridge files, run build.py, collect the output folder, and pack it into a
    single self-extracting installer with upstream's portable packer.

    Run setup-toolchain.ps1 first. Works from Windows PowerShell 5.1; no elevation needed if the
    account can write to the source, output, vcpkg, and Flutter folders.

.PARAMETER Commit
    Upstream commit to build. Defaults to the commit this folder was verified against.

.PARAMETER Flavor
    upstream (default): unpatched RustDesk, output rustdesk.exe.
    host: the module for managed devices, output ITKJ-Remote.exe. Needs -PatchesDir.
    viewer: the technician's program, output ITKJ-Remote-Viewer.exe. Needs -PatchesDir.
    support: ITKJ Remote Support, for remote support with a code, output ITKJ-Remote-Support.exe.
    Needs -PatchesDir.
    The patched tree reads the flavor from the ITKJ_FLAVOR environment variable, which this
    script sets. All flavors share one source tree; switching flavor removes flutter\build.

.PARAMETER PatchesDir
    Folder with *.patch files. Patches directly in the folder apply to the repository root, in name
    order. Patches in a subfolder named hbb_common apply to the libs/hbb_common submodule.

.PARAMETER Version
    The release label, for example 1.5.3-itkj.2: the upstream version the build is based on and
    our own release number. Used in the installer's file name and in build-info.json, and, for
    the patched flavors, compiled in as the version the program shows (ITKJ_VERSION). Defaults to
    the version in Cargo.toml. The version the two sides of a session exchange stays upstream's.

.PARAMETER SourceUrl
    Required for the patched flavors. Where the source of this build can be had: the address of the
    repository that holds this folder and the patch series (or of your copy of it). An operator who
    installs ITKJ Remote on a client's device conveys AGPL-3.0 software and must be able to point
    to the source. It is shown on the viewer's About page and written to NOTICE.txt.

.PARAMETER PinRendezvous
    Optional, viewer only, together with -PinKey: the rendezvous server (host or host:port) and its
    public key the viewer is built for. The viewer then refuses links that name another server or
    key. Without them, the viewer is held to the server of the first session it opens.

.PARAMETER Stages
    Subset of stages to run: source, flutterpatch, vcpkg, bridge, build, package, installer.
    Default is all.

.EXAMPLE
    .\build.ps1
    .\build.ps1 -Flavor host -PatchesDir C:\itkj\patches -Version 1.5.3-itkj.1 -SourceUrl https://example.com/it-kajigger
    .\build.ps1 -Flavor viewer -PatchesDir C:\itkj\patches -Version 1.5.3-itkj.1 -SourceUrl https://example.com/it-kajigger
    .\build.ps1 -Flavor support -PatchesDir C:\itkj\patches -Version 1.5.3-itkj.1 -SourceUrl https://example.com/it-kajigger
#>
[CmdletBinding()]
param(
    [string]$Commit = '104ef2a86505ba4988dd7dca040aa92de49ab139',
    [ValidateSet('upstream', 'host', 'viewer', 'support')]
    [string]$Flavor = 'upstream',
    [string]$PatchesDir = '',
    # Shown as the source link on the About page of a patched build (ITKJ_SOURCE_URL).
    [string]$SourceUrl = '',
    [string]$Version = '',
    [string]$PinRendezvous = '',
    [string]$PinKey = '',
    [string]$SourceDir = 'C:\src\rustdesk',
    # Finished program folder. Default: C:\itkj\out\<executable name without .exe>.
    # The installer and <name>.build-info.json are written next to it.
    [string]$OutputDir = '',
    [string]$CacheDir = 'C:\itkj\cache',
    [string]$RepoUrl = 'https://github.com/rustdesk/rustdesk',
    [string]$VcpkgTriplet = 'x64-windows-static',
    # Upstream: python3 .\build.py --portable --flutter --skip-portable-pack --hwcodec --vram
    [string[]]$BuildArgs = @('--portable', '--flutter', '--skip-portable-pack', '--hwcodec', '--vram'),
    # With "powershell -File", pass several stages as one comma-separated value: -Stages source,vcpkg
    [string[]]$Stages = @('source', 'flutterpatch', 'vcpkg', 'bridge', 'build', 'package', 'installer'),
    # Throw away target/ and flutter/build first (a full clean build).
    [switch]$Clean,
    # Reset the source tree and apply the patches again even if nothing changed.
    [switch]$ForceSource,
    # Regenerate the bridge files even if the sources did not change.
    [switch]$ForceBridge,
    # Leave out the virtual display and printer drivers upstream downloads into the output folder.
    # The viewer never gets them: both are for the controlled side.
    [switch]$SkipDrivers
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

# Python buffers output when it is not a console; unbuffered keeps the log current during long steps.
$env:PYTHONUNBUFFERED = '1'

$AllStages = @('source', 'flutterpatch', 'vcpkg', 'bridge', 'build', 'package', 'installer')
$Stages = @($Stages | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
foreach ($stage in $Stages) {
    if ($AllStages -notcontains $stage) { throw "Unknown stage '$stage'. Stages: $($AllStages -join ', ')" }
}

$Timings = New-Object System.Collections.ArrayList
$Info = [ordered]@{}

function Write-Step([string]$Message) {
    Write-Host ''
    Write-Host "=== $Message ($(Get-Date -Format 'HH:mm:ss'))"
}

function Invoke-Stage([string]$Name, [scriptblock]$Body) {
    if ($Stages -notcontains $Name) { return }
    Write-Step "Stage: $Name"
    $sw = [Diagnostics.Stopwatch]::StartNew()
    & $Body
    $sw.Stop()
    [void]$Timings.Add([pscustomobject]@{ Stage = $Name; Seconds = [int]$sw.Elapsed.TotalSeconds })
    Write-Host "--- $Name took $([int]$sw.Elapsed.TotalSeconds) s"
}

# Runs a native command and fails on a nonzero exit code. Native stderr must not become a
# terminating error (Windows PowerShell 5.1 wraps it in ErrorRecords), so relax the preference here.
function Invoke-Native {
    param([string]$File, [string[]]$Arguments, [int[]]$OkExitCodes = @(0))
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        & $File @Arguments 2>&1 | ForEach-Object {
            # Stderr lines arrive as ErrorRecords; TargetObject holds the original text.
            if ($_ -is [System.Management.Automation.ErrorRecord]) { "$($_.TargetObject)" } else { "$_" }
        } | Out-Host
    } finally {
        $ErrorActionPreference = $previous
    }
    if ($OkExitCodes -notcontains $LASTEXITCODE) {
        throw "$File $($Arguments -join ' ') exited with code $LASTEXITCODE"
    }
}

function Test-Native([string]$File, [string[]]$Arguments) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { & $File @Arguments 2>&1 | Out-Null } finally { $ErrorActionPreference = $previous }
    return ($LASTEXITCODE -eq 0)
}

function Get-NativeOutput([string]$File, [string[]]$Arguments) {
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { $out = & $File @Arguments 2>$null } finally { $ErrorActionPreference = $previous }
    if ($LASTEXITCODE -ne 0) { throw "$File $($Arguments -join ' ') exited with code $LASTEXITCODE" }
    return (($out | ForEach-Object { "$_" }) -join "`n").Trim()
}

# Files the build downloads, checked before use (taken on 2026-11-28; the printer driver values are
# also the ones upstream publishes in its sha256sums file). A mismatch stops the build.
$PinnedSha256 = @{
    'usbmmidd_v2.zip'                    = '629b51e9944762bae73948171c65d09a79595cf4c771a82ebc003fbba5b24f51'
    'rustdesk_printer_driver_v4-1.4.zip' = 'c4cf4d3b48c4d9079b243edc43bb1db03b076282bc259c9f49883e9db20fa8b5'
    'printer_driver_adapter.zip'         = 'e90e5d52c8807b4c6293c78a52479338715e0bf396b1b34802777b8c452e6781'
}

# Downloads $Url to $OutFile unless a copy is cached, and checks it against its pinned SHA-256. A
# file that does not match is deleted and the build stops.
function Get-Download([string]$Url, [string]$OutFile) {
    $name = Split-Path $OutFile -Leaf
    $expected = $PinnedSha256[$name]
    if (-not $expected) { throw "$name has no pinned SHA-256 in build.ps1. Check the file and add its hash first." }
    if (-not (Test-Path $OutFile)) {
        $partial = "$OutFile.partial"
        Invoke-Native curl.exe @('-fL', '--retry', '5', '--retry-delay', '5', '-sS', '-o', $partial, $Url)
        Move-Item -Force $partial $OutFile
    }
    $actual = (Get-FileHash -Algorithm SHA256 $OutFile).Hash.ToLower()
    if ($actual -ne $expected) {
        Remove-Item -Force $OutFile
        throw "$Url does not match its pinned SHA-256 (expected $expected, got $actual). It was deleted."
    }
}

function Get-Sha256Text([string]$Text) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))) -replace '-', '').ToLower()
    } finally { $sha.Dispose() }
}

# Pick up machine-level variables set by setup-toolchain.ps1 even in a shell opened before it ran.
foreach ($name in 'CARGO_HOME', 'RUSTUP_HOME', 'VCPKG_ROOT', 'VCPKG_DEFAULT_BINARY_CACHE', 'VCPKG_DISABLE_METRICS',
    'LIBCLANG_PATH', 'LLVM_PATH', 'PUB_CACHE', 'FLUTTER_SUPPRESS_ANALYTICS', 'ITKJ_BRIDGE_FLUTTER_ROOT') {
    $value = [Environment]::GetEnvironmentVariable($name, 'Machine')
    if ($value) { Set-Item -Path "Env:$name" -Value $value }
}
$env:Path = (@([Environment]::GetEnvironmentVariable('Path', 'Machine'), [Environment]::GetEnvironmentVariable('Path', 'User')) | Where-Object { $_ }) -join ';'

foreach ($tool in 'git', 'python', 'cargo', 'flutter', 'clang') {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { throw "$tool is not on PATH; run setup-toolchain.ps1 first." }
}
if (-not $env:VCPKG_ROOT -or -not (Test-Path (Join-Path $env:VCPKG_ROOT 'vcpkg.exe'))) { throw 'VCPKG_ROOT is not set up; run setup-toolchain.ps1 first.' }

# The flavor decides the executable name. The patched tree reads ITKJ_FLAVOR in cargo (option_env!),
# in CMake, and in build.py; SourceUrl is compiled in the same way.
$ExeNames = @{ upstream = 'rustdesk.exe'; host = 'ITKJ-Remote.exe'; viewer = 'ITKJ-Remote-Viewer.exe'; support = 'ITKJ-Remote-Support.exe' }
$ExeName = $ExeNames[$Flavor]
$AppName = [IO.Path]::GetFileNameWithoutExtension($ExeName)
if ($Flavor -eq 'upstream') {
    if ($PatchesDir) { throw 'Flavor upstream is the unpatched build; pass -Flavor host, viewer, or support together with -PatchesDir.' }
    Remove-Item Env:ITKJ_FLAVOR, Env:ITKJ_SOURCE_URL, Env:ITKJ_VERSION, Env:ITKJ_PIN_RENDEZVOUS, Env:ITKJ_PIN_KEY -ErrorAction SilentlyContinue
} else {
    if (-not $PatchesDir) { throw "Flavor $Flavor needs -PatchesDir (the ITKJ Remote patch series)." }
    # AGPL-3.0: whoever installs this build must be able to point to its source.
    if ($SourceUrl -notmatch '^https?://[^\s,"]+$') {
        throw "Flavor $Flavor needs -SourceUrl: the http(s) address where the source of this build (the upstream commit and the patch series) can be had."
    }
    $env:ITKJ_FLAVOR = $Flavor
    $env:ITKJ_SOURCE_URL = $SourceUrl
    if ([bool]$PinRendezvous -ne [bool]$PinKey) { throw '-PinRendezvous and -PinKey go together.' }
    if ($PinRendezvous -and ($Flavor -ne 'viewer')) { throw '-PinRendezvous and -PinKey are for the viewer only.' }
    if ($PinRendezvous -and (($PinRendezvous -notmatch '^[A-Za-z0-9.-]+(:[0-9]{1,5})?$') -or ($PinKey -notmatch '^[A-Za-z0-9+/]{43}=$'))) {
        throw '-PinRendezvous must be a host or host:port, and -PinKey the rendezvous server''s public key (44 base64 characters).'
    }
    if ($PinRendezvous) {
        $env:ITKJ_PIN_RENDEZVOUS = $PinRendezvous
        $env:ITKJ_PIN_KEY = $PinKey
    } else {
        Remove-Item Env:ITKJ_PIN_RENDEZVOUS, Env:ITKJ_PIN_KEY -ErrorAction SilentlyContinue
    }
    # Compiled in as the version the program shows (--version, About, the uninstall entry).
    if ($Version -and $Version -notmatch '^[A-Za-z0-9.+_-]+$') { throw "-Version may only contain letters, digits, '.', '-', '+', and '_'." }
    if ($Version) { $env:ITKJ_VERSION = $Version } else { Remove-Item Env:ITKJ_VERSION -ErrorAction SilentlyContinue }
}
if (-not $OutputDir) { $OutputDir = Join-Path 'C:\itkj\out' $AppName }
$OutputRoot = Split-Path $OutputDir
# The viewer and ITKJ Remote Support never get the drivers: the viewer is not the controlled side,
# and ITKJ Remote Support runs as the person, unpacked from its download, and installs nothing.
if ($Flavor -in 'viewer', 'support') { $SkipDrivers = $true }

$FlutterRoot = Split-Path (Split-Path (Get-Command flutter).Source)
$FlutterVersion = (Get-Content (Join-Path $FlutterRoot 'version') -Raw).Trim()
$VcpkgExe = Join-Path $env:VCPKG_ROOT 'vcpkg.exe'
$StampDir = Join-Path $CacheDir 'stamps'
New-Item -ItemType Directory -Force -Path $CacheDir, $StampDir | Out-Null

# The patch set, hashed, so an unchanged tree is left alone and incremental builds stay incremental.
$rootPatches = @()
$commonPatches = @()
if ($PatchesDir) {
    if (-not (Test-Path $PatchesDir)) { throw "Patches folder not found: $PatchesDir" }
    $PatchesDir = (Resolve-Path $PatchesDir).Path
    $rootPatches = @(Get-ChildItem -Path $PatchesDir -Filter '*.patch' -File | Sort-Object Name)
    $commonDir = Join-Path $PatchesDir 'hbb_common'
    if (Test-Path $commonDir) { $commonPatches = @(Get-ChildItem -Path $commonDir -Filter '*.patch' -File | Sort-Object Name) }
}
$patchIdentity = (@($rootPatches + $commonPatches) | ForEach-Object { "$($_.Directory.Name)/$($_.Name):$((Get-FileHash -Algorithm SHA256 $_.FullName).Hash)" }) -join '|'
$sourceIdentity = Get-Sha256Text "$Commit|$patchIdentity"
$sourceStamp = Join-Path $StampDir 'source.txt'
$bridgeStamp = Join-Path $StampDir 'bridge.txt'
$flavorStamp = Join-Path $StampDir 'flavor.txt'

$Info.flavor = $Flavor
$Info.executable = $ExeName
$Info.commit = $Commit
$Info.repo = $RepoUrl
$Info.patches = @($rootPatches | ForEach-Object { $_.Name }) + @($commonPatches | ForEach-Object { "hbb_common/$($_.Name)" })
$Info.source_url = $SourceUrl
if ($PinRendezvous) { $Info.pinned_rendezvous = $PinRendezvous }
$Info.build_args = $BuildArgs
$Info.flutter = $FlutterVersion
$Info.started = (Get-Date).ToString('s')

Write-Host "Flavor:   $Flavor ($ExeName)"
Write-Host "Commit:   $Commit"
Write-Host "Patches:  $(if ($Info.patches.Count) { $Info.patches -join ', ' } else { '(none)' })"
Write-Host "Source:   $SourceDir"
Write-Host "Output:   $OutputDir"
Write-Host "Flutter:  $FlutterVersion in $FlutterRoot"

Invoke-Stage 'source' {
    if (-not (Test-Path (Join-Path $SourceDir '.git'))) {
        New-Item -ItemType Directory -Force -Path (Split-Path $SourceDir) | Out-Null
        Invoke-Native git @('clone', $RepoUrl, $SourceDir)
    }
    $current = ''
    if (Test-Path $sourceStamp) { $current = (Get-Content $sourceStamp -Raw).Trim() }
    if (($current -eq $sourceIdentity) -and -not $ForceSource -and -not $Clean) {
        Write-Host 'Source tree already at this commit with this patch set; leaving it alone.'
        return
    }
    Remove-Item -Force $sourceStamp -ErrorAction SilentlyContinue
    if (-not (Test-Native git @('-C', $SourceDir, 'cat-file', '-e', "$Commit^{commit}"))) {
        Invoke-Native git @('-C', $SourceDir, 'fetch', 'origin')
    }
    Invoke-Native git @('-C', $SourceDir, 'checkout', '--force', '--detach', $Commit)
    Invoke-Native git @('-C', $SourceDir, 'submodule', 'update', '--init', '--recursive', '--force')
    Invoke-Native git @('-C', $SourceDir, 'reset', '--hard', $Commit)
    Invoke-Native git @('-C', $SourceDir, 'submodule', 'foreach', '--recursive', 'git reset --hard && git clean -fd')
    # -fd without -x keeps ignored build output (target/, flutter/build) for incremental builds.
    Invoke-Native git @('-C', $SourceDir, 'clean', '-fd')

    foreach ($patch in $rootPatches) {
        Write-Host "Applying $($patch.Name)"
        Invoke-Native git @('-C', $SourceDir, 'apply', '--whitespace=nowarn', $patch.FullName)
    }
    $commonSource = Join-Path $SourceDir 'libs\hbb_common'
    foreach ($patch in $commonPatches) {
        Write-Host "Applying hbb_common/$($patch.Name)"
        Invoke-Native git @('-C', $commonSource, 'apply', '--whitespace=nowarn', $patch.FullName)
    }
    Set-Content -Path $sourceStamp -Value $sourceIdentity -Encoding ASCII
}

if ($Clean -and ($Stages -contains 'build')) {
    Write-Step 'Clean: removing target and flutter\build'
    foreach ($dir in 'target', 'flutter\build', 'libs\virtual_display\dylib\target') {
        $path = Join-Path $SourceDir $dir
        if (Test-Path $path) { Remove-Item -Recurse -Force $path }
    }
    Remove-Item -Force $bridgeStamp, $flavorStamp -ErrorAction SilentlyContinue
}

Invoke-Stage 'flutterpatch' {
    # Upstream applies this only to Flutter 3.24.5 (the x64 job).
    $patch = Join-Path $SourceDir '.github\patches\flutter_3.24.4_dropdown_menu_enableFilter.diff'
    if ($FlutterVersion -ne '3.24.5') {
        Write-Host "Flutter is $FlutterVersion, not 3.24.5; upstream does not patch it."
    } elseif (-not (Test-Path $patch)) {
        Write-Host 'This commit carries no Flutter dropdown patch.'
    } elseif (Test-Native git @('-C', $FlutterRoot, 'apply', '--reverse', '--check', $patch)) {
        Write-Host 'Flutter dropdown patch already applied.'
    } else {
        Invoke-Native git @('-C', $FlutterRoot, 'apply', $patch)
        Write-Host 'Applied the Flutter dropdown patch.'
    }
}

Invoke-Stage 'vcpkg' {
    # Manifest mode: reads vcpkg.json (and the overlay ports in res/vcpkg) from the source tree.
    $env:VCPKG_DEFAULT_HOST_TRIPLET = $VcpkgTriplet
    Push-Location $SourceDir
    try {
        Invoke-Native $VcpkgExe @('install', '--triplet', $VcpkgTriplet, "--x-install-root=$(Join-Path $env:VCPKG_ROOT 'installed')")
    } finally { Pop-Location }
}

Invoke-Stage 'bridge' {
    $outputs = @('src\bridge_generated.rs', 'src\bridge_generated.io.rs', 'flutter\lib\generated_bridge.dart', 'flutter\lib\generated_bridge.freezed.dart')
    $missing = @($outputs | Where-Object { -not (Test-Path (Join-Path $SourceDir $_)) })
    $current = ''
    if (Test-Path $bridgeStamp) { $current = (Get-Content $bridgeStamp -Raw).Trim() }
    if (($current -eq $sourceIdentity) -and ($missing.Count -eq 0) -and -not $ForceBridge) {
        Write-Host 'Bridge files are current.'
        return
    }
    if (-not $env:ITKJ_BRIDGE_FLUTTER_ROOT -or -not (Test-Path (Join-Path $env:ITKJ_BRIDGE_FLUTTER_ROOT 'bin\flutter.bat'))) {
        throw 'The bridge Flutter SDK is missing; run setup-toolchain.ps1 without -SkipBridgeTools.'
    }
    # Same as upstream's bridge.yml: an older Flutter, extended_text pinned down for it, and the
    # pubspec files put back afterwards so the real build resolves the committed versions.
    $pubspec = Join-Path $SourceDir 'flutter\pubspec.yaml'
    $lock = Join-Path $SourceDir 'flutter\pubspec.lock'
    $backup = Join-Path $CacheDir 'bridge-backup'
    New-Item -ItemType Directory -Force -Path $backup | Out-Null
    Copy-Item -Force $pubspec, $lock $backup
    $savedPath = $env:Path
    try {
        $env:Path = "$(Join-Path $env:ITKJ_BRIDGE_FLUTTER_ROOT 'bin');$savedPath"
        $text = [IO.File]::ReadAllText($pubspec)
        [IO.File]::WriteAllText($pubspec, $text.Replace('extended_text: 14.0.0', 'extended_text: 13.0.0'))
        Push-Location (Join-Path $SourceDir 'flutter')
        try { Invoke-Native flutter @('pub', 'get') } finally { Pop-Location }
        Push-Location $SourceDir
        try {
            $bridgeArgs = @('--rust-input', './src/flutter_ffi.rs',
                '--dart-output', './flutter/lib/generated_bridge.dart',
                '--c-output', './flutter/macos/Runner/bridge_generated.h')
            # ffigen looks for libclang only in LLVM's default folder; setup-toolchain.ps1 -LlvmRoot puts it elsewhere.
            if ($env:LLVM_PATH) { $bridgeArgs += @('--llvm-path', $env:LLVM_PATH) }
            Invoke-Native flutter_rust_bridge_codegen $bridgeArgs
            Copy-Item -Force 'flutter\macos\Runner\bridge_generated.h' 'flutter\ios\Runner\bridge_generated.h'
        } finally { Pop-Location }
    } finally {
        $env:Path = $savedPath
        Copy-Item -Force (Join-Path $backup 'pubspec.yaml') $pubspec
        Copy-Item -Force (Join-Path $backup 'pubspec.lock') $lock
    }
    $missing = @($outputs | Where-Object { -not (Test-Path (Join-Path $SourceDir $_)) })
    if ($missing.Count) { throw "Bridge generation did not produce: $($missing -join ', ')" }
    Set-Content -Path $bridgeStamp -Value $sourceIdentity -Encoding ASCII
}

Invoke-Stage 'build' {
    $env:VCPKG_DEFAULT_HOST_TRIPLET = $VcpkgTriplet
    # Nothing from the other flavor may leak into this build. Cargo rebuilds what depends on
    # ITKJ_FLAVOR by itself; CMake reads it only when it configures, and the Release folder keeps
    # old files, so the Flutter build folder is dropped whenever the flavor or patch set changes.
    $flavorIdentity = "$Flavor|$sourceIdentity"
    $previousFlavor = ''
    if (Test-Path $flavorStamp) { $previousFlavor = (Get-Content $flavorStamp -Raw).Trim() }
    if ($previousFlavor -ne $flavorIdentity) {
        $flutterBuild = Join-Path $SourceDir 'flutter\build'
        if (Test-Path $flutterBuild) {
            Write-Host "Flavor or source changed since the last build; removing $flutterBuild"
            Remove-Item -Recurse -Force $flutterBuild
        }
        Remove-Item -Force $flavorStamp -ErrorAction SilentlyContinue
    }
    Push-Location $SourceDir
    try {
        Invoke-Native python (@('build.py') + $BuildArgs)
    } finally { Pop-Location }
    $release = Join-Path $SourceDir 'flutter\build\windows\x64\runner\Release'
    if (-not (Test-Path (Join-Path $release $ExeName))) { throw "Build finished without producing $(Join-Path $release $ExeName)" }
    foreach ($other in $ExeNames.Values) {
        if (($other -ne $ExeName) -and (Test-Path (Join-Path $release $other))) { throw "$other from another flavor is in $release" }
    }
    Set-Content -Path $flavorStamp -Value $flavorIdentity -Encoding ASCII
}

Invoke-Stage 'package' {
    $release = Join-Path $SourceDir 'flutter\build\windows\x64\runner\Release'
    if (-not (Test-Path (Join-Path $release $ExeName))) { throw "No $ExeName in $release; run the build stage for this flavor first." }
    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
    # Copy instead of upstream's move, so the next incremental Flutter build still finds its output.
    Invoke-Native robocopy.exe @($release, $OutputDir, '/MIR', '/NFL', '/NDL', '/NJH', '/NP', '/R:2', '/W:2') @(0, 1, 2, 3)

    if (-not $SkipDrivers) {
        $downloads = Join-Path $CacheDir 'downloads'
        New-Item -ItemType Directory -Force -Path $downloads | Out-Null

        # Virtual display driver, as in upstream's "Build rustdesk" step.
        $usbZip = Join-Path $downloads 'usbmmidd_v2.zip'
        if (-not (Test-Path $usbZip)) { Get-Download 'https://github.com/rustdesk-org/rdev/releases/download/usbmmidd_v2/usbmmidd_v2.zip' $usbZip }
        $Info.usbmmidd_sha256 = (Get-FileHash -Algorithm SHA256 $usbZip).Hash.ToLower()
        $staging = Join-Path $CacheDir 'staging'
        if (Test-Path $staging) { Remove-Item -Recurse -Force $staging }
        Expand-Archive -Path $usbZip -DestinationPath $staging
        Remove-Item -Recurse -Force (Join-Path $staging 'usbmmidd_v2\Win32')
        foreach ($file in 'deviceinstaller64.exe', 'deviceinstaller.exe', 'usbmmidd.bat') {
            Remove-Item -Force (Join-Path $staging "usbmmidd_v2\$file")
        }
        Copy-Item -Recurse -Force (Join-Path $staging 'usbmmidd_v2') $OutputDir

        # Printer driver, checked against its pinned SHA-256 like everything else (a mismatch stops the build).
        $base = 'https://github.com/rustdesk/hbb_common/releases/download/driver'
        foreach ($file in 'rustdesk_printer_driver_v4-1.4.zip', 'printer_driver_adapter.zip') {
            Get-Download "$base/$file" (Join-Path $downloads $file)
        }
        Expand-Archive -Path (Join-Path $downloads 'rustdesk_printer_driver_v4-1.4.zip') -DestinationPath $staging
        New-Item -ItemType Directory -Force -Path (Join-Path $OutputDir 'drivers') | Out-Null
        Copy-Item -Recurse -Force (Join-Path $staging 'rustdesk_printer_driver_v4-1.4') (Join-Path $OutputDir 'drivers\RustDeskPrinterDriver')
        Expand-Archive -Path (Join-Path $downloads 'printer_driver_adapter.zip') -DestinationPath $staging
        Copy-Item -Force (Join-Path $staging 'printer_driver_adapter.dll') $OutputDir
        Write-Host 'Added the printer driver.'
        Remove-Item -Recurse -Force $staging -ErrorAction SilentlyContinue
    }

    # AGPL-3.0: the license and a dated statement of what was changed travel with the program. The
    # installer copies the whole folder, so both end up next to the installed program too.
    if ($Flavor -ne 'upstream') {
        $licence = @('LICENCE', 'LICENSE') | ForEach-Object { Join-Path $SourceDir $_ } | Where-Object { Test-Path $_ } | Select-Object -First 1
        if (-not $licence) { throw "The source tree has no LICENCE or LICENSE file to ship." }
        Copy-Item -Force $licence (Join-Path $OutputDir 'LICENSE.txt')
        $lines = New-Object System.Collections.ArrayList
        $productName = @{ host = 'ITKJ Remote'; viewer = 'ITKJ Remote Viewer'; support = 'ITKJ Remote Support' }[$Flavor]
        $label = if ($Version) { $Version } else { '(no release label)' }
        [void]$lines.Add("$productName $label")
        [void]$lines.Add('')
        [void]$lines.Add("This program is a modified version of RustDesk (https://github.com/rustdesk/rustdesk), commit")
        [void]$lines.Add("$Commit. RustDesk is licensed under the GNU Affero General Public License, version 3")
        [void]$lines.Add('(AGPL-3.0); so is this modified version. The license text is in LICENSE.txt beside this file.')
        [void]$lines.Add('ITKJ Remote is not made or endorsed by the RustDesk authors.')
        [void]$lines.Add('')
        [void]$lines.Add("Built on $((Get-Date).ToString('yyyy-MM-dd')) from that commit with the changes listed below. Each line names")
        [void]$lines.Add('a patch file, the date of the change, and what it does.')
        [void]$lines.Add('')
        foreach ($patch in @($rootPatches + $commonPatches)) {
            $head = Get-Content $patch.FullName -TotalCount 40
            $date = ($head | Where-Object { $_ -match '^Date: ' } | Select-Object -First 1) -replace '^Date: ', ''
            # A long subject continues on lines that start with a space.
            $subject = ''
            $at = [array]::FindIndex([string[]]$head, [Predicate[string]] { param($l) $l -match '^Subject: ' })
            if ($at -ge 0) {
                $subject = $head[$at]
                for ($i = $at + 1; ($i -lt $head.Count) -and ($head[$i] -match '^ '); $i++) { $subject += $head[$i] }
            }
            $subject = $subject -replace '^Subject: (\[PATCH[^\]]*\] )?', ''
            $when = $date
            try { $when = ([DateTimeOffset]::Parse($date)).ToString('yyyy-MM-dd') } catch { }
            [void]$lines.Add("  $($patch.Name)  ($when)  $subject")
        }
        [void]$lines.Add('')
        [void]$lines.Add("Source code of this build (the upstream commit and the patches): $SourceUrl")
        [IO.File]::WriteAllLines((Join-Path $OutputDir 'NOTICE.txt'), [string[]]$lines)
    }

    # Privacy mode's injection helper is never part of an ITKJ Remote build.
    foreach ($unwanted in 'WindowInjection.dll', 'RuntimeBroker_rustdesk.exe') {
        if (($Flavor -ne 'upstream') -and (Test-Path (Join-Path $OutputDir $unwanted))) { throw "$unwanted must not be in an ITKJ Remote build." }
    }

    $exe = Join-Path $OutputDir $ExeName
    $Info.exe_sha256 = (Get-FileHash -Algorithm SHA256 $exe).Hash.ToLower()
    $Info.exe_file_version = (Get-Item $exe).VersionInfo.FileVersion
    $Info.exe_product_name = (Get-Item $exe).VersionInfo.ProductName
    $size = (Get-ChildItem -Recurse -File $OutputDir | Measure-Object Length -Sum).Sum
    $Info.output_mb = [math]::Round($size / 1MB, 1)
}

Invoke-Stage 'installer' {
    # Upstream's "Build self-extracted executable" step: the portable packer embeds the output
    # folder (brotli-compressed) in one executable, which unpacks itself and starts the program
    # with the arguments it was given (--silent-install, for example).
    if (-not (Test-Path (Join-Path $OutputDir $ExeName))) { throw "No $ExeName in $OutputDir; run the package stage first." }
    $label = $Version
    if (-not $label) {
        $line = Get-Content (Join-Path $SourceDir 'Cargo.toml') | Where-Object { $_ -match '^version\s*=' } | Select-Object -First 1
        $label = ($line -replace '^version\s*=\s*', '').Trim().Trim('"')
    }
    $portable = Join-Path $SourceDir 'libs\portable'
    $manifest = Join-Path $SourceDir 'res\manifest.xml'
    $manifestBytes = [IO.File]::ReadAllBytes($manifest)
    $manifestTime = (Get-Item $manifest).LastWriteTimeUtc
    $packer = Join-Path $SourceDir 'target\release\rustdesk-portable-packer.exe'
    $payload = Join-Path $OutputRoot "$AppName.payload.bin"
    New-Item -ItemType Directory -Force -Path $OutputRoot | Out-Null
    Remove-Item -Force -ErrorAction SilentlyContinue $payload
    try {
        # Upstream: sed -i '/dpiAware/d' res/manifest.xml, for the packer only. Put back afterwards.
        $kept = Get-Content $manifest | Where-Object { $_ -notmatch 'dpiAware' }
        [IO.File]::WriteAllLines($manifest, [string[]]$kept)
        Push-Location $portable
        try {
            Invoke-Native python @('-m', 'pip', 'install', '--disable-pip-version-check', '-q', '-r', 'requirements.txt')
            $generate = @('generate.py', '-f', $OutputDir, '-o', '.', '-e', (Join-Path $OutputDir $ExeName))
            # Client patch 0024: the payload follows the packer instead of being compiled in, so the
            # IT-Kajigger server can sign the programs in it before it signs the whole file.
            if ($Flavor -ne 'upstream') { $generate += @('--appended', $payload) }
            Invoke-Native python $generate
        } finally { Pop-Location }
    } finally {
        [IO.File]::WriteAllBytes($manifest, $manifestBytes)
        (Get-Item $manifest).LastWriteTimeUtc = $manifestTime
    }
    if (-not (Test-Path $packer)) { throw "The packer build did not produce $packer" }
    # The name must keep ending in "install.exe": that ending makes a double-click open the install page.
    # ITKJ Remote Support is never installed, so its file is only the program's name and version.
    $installer = Join-Path $OutputRoot "$AppName-$label-install.exe"
    if ($Flavor -eq 'support') { $installer = Join-Path $OutputRoot "$AppName-$label.exe" }
    if ($Flavor -eq 'upstream') {
        Copy-Item -Force $packer $installer
    } else {
        if (-not (Test-Path $payload)) { throw "generate.py did not write $payload" }
        $out = [IO.File]::Create($installer)
        try {
            foreach ($part in $packer, $payload) {
                $in = [IO.File]::OpenRead($part)
                try { $in.CopyTo($out) } finally { $in.Dispose() }
            }
        } finally { $out.Dispose() }
        Remove-Item -Force $payload
    }
    $Info.version_label = $label
    $Info.installer = $installer
    $Info.installer_sha256 = (Get-FileHash -Algorithm SHA256 $installer).Hash.ToLower()
    $Info.installer_bytes = (Get-Item $installer).Length
    Write-Host "Installer: $installer ($($Info.installer_bytes) bytes, SHA-256 $($Info.installer_sha256))"
}

$Info.finished = (Get-Date).ToString('s')
$Info.timings = @($Timings | ForEach-Object { [ordered]@{ stage = $_.Stage; seconds = $_.Seconds } })
$infoPath = Join-Path $OutputRoot "$AppName.build-info.json"
New-Item -ItemType Directory -Force -Path $OutputRoot | Out-Null
($Info | ConvertTo-Json -Depth 4) | Set-Content -Path $infoPath -Encoding ASCII

Write-Step 'Summary'
$Timings | Format-Table -AutoSize | Out-String | Write-Host
Write-Host "Output folder: $OutputDir"
Write-Host "Build info:    $infoPath"
Write-Host 'BUILD-OK'
