<#
.SYNOPSIS
    Installs the toolchain needed to build ITKJ Remote (a RustDesk fork) on a fresh Windows 11 x64 machine.

.DESCRIPTION
    Mirrors the Windows x64 Flutter job in upstream's .github/workflows/flutter-build.yml (and the
    bridge job in bridge.yml) at the pinned commit. Every step checks what is already present, so the
    script is safe to run again.

    Installs: Git, Python 3 (with the brotli package), Visual Studio 2022 Build Tools (C++ workload, Windows SDK, ATL),
    Rust (rustup), LLVM, vcpkg, Flutter (with RustDesk's custom engine), and the flutter_rust_bridge
    code generator with the second Flutter SDK upstream uses to run it.

    Run from an elevated Windows PowerShell 5.1 prompt. Needs about 25 GB for the tools alone.

.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\setup-toolchain.ps1
#>
[CmdletBinding()]
param(
    [string]$ToolsRoot = 'C:\tools',
    [string]$VcpkgRoot = 'C:\vcpkg',
    # Versions pinned by upstream's workflow env block.
    [string]$RustVersion = '1.75',
    [string]$LlvmVersion = '15.0.6',
    [string]$FlutterVersion = '3.24.5',
    [string]$VcpkgCommit = '9e593bb18ea69cc5095e012465dcd675a822ed0d',
    # Versions pinned by upstream's bridge.yml.
    [string]$BridgeFlutterVersion = '3.22.3',
    [string]$CargoExpandVersion = '1.0.95',
    [string]$FrbCodegenVersion = '1.80.1',
    # Upstream replaces the stock Windows engine with its own build (flutter/flutter#155685).
    # This URL is a moving release asset, so the archive is checked against the SHA-256 below and
    # setup stops when it differs. After checking a new archive, pass its hash with -EngineSha256.
    [string]$EngineUrl = 'https://github.com/rustdesk/engine/releases/download/main/windows-x64-release.zip',
    [string]$EngineSha256 = 'ec8cabf36ee4ff24c8d98de25b00e70781eb03876265aee84d0fe554a110036e',
    # rustup-init from the versioned archive (the unversioned address changes with every release).
    [string]$RustupVersion = '1.28.2',
    [string]$PythonWingetId = 'Python.Python.3.12',
    # Where LLVM goes. A machine that already has another LLVM version there (GitHub's Windows runners do) gets
    # this one in a folder of its own, for example C:\tools\llvm.
    [string]$LlvmRoot = (Join-Path $env:ProgramFiles 'LLVM'),
    [switch]$SkipBridgeTools
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

# Every file this script downloads is checked before it is used, and setup stops on a mismatch.
# The values were taken on 2026-11-28; the Flutter ones match the hashes Flutter publishes in
# releases_windows.json, rustup's the .sha256 file published beside it. To move to a new version,
# check the new file and add its hash here.
$PinnedSha256 = @{
    'flutter_windows_3.24.5-stable.zip' = 'b8a7485acd3c6fb23a76b7ac09f89e8d93d62fbff7147c6f5f8c5686d949eeac'
    'flutter_windows_3.22.3-stable.zip' = 'fd7e3e4f4484a8608866bdb12d82051d34f525f80710e87ecae84f5104fc264d'
    'LLVM-15.0.6-win64.exe'             = '22e2f2c38be4c44db7a1e9da5e67de2a453c5b4be9cf91e139592a63877ac0a2'
    'rustup-init-1.28.2.exe'            = '88d8258dcf6ae4f7a80c7d1088e1f36fa7025a1cfd1343731b4ee6f385121fc0'
}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script from an elevated PowerShell prompt.'
}

$Downloads = Join-Path $ToolsRoot 'downloads'
$BinDir = Join-Path $ToolsRoot 'bin'
$CargoHome = Join-Path $ToolsRoot 'cargo'
$RustupHome = Join-Path $ToolsRoot 'rustup'
$PubCache = Join-Path $ToolsRoot 'pub-cache'
$VcpkgCache = Join-Path $ToolsRoot 'vcpkg-cache'
$FlutterRoot = Join-Path $ToolsRoot 'flutter'
$BridgeFlutterRoot = Join-Path $ToolsRoot "flutter-$BridgeFlutterVersion"
$Timings = New-Object System.Collections.ArrayList

function Write-Step([string]$Message) {
    Write-Host ''
    Write-Host "=== $Message ($(Get-Date -Format 'HH:mm:ss'))"
}

function Invoke-Timed([string]$Name, [scriptblock]$Body) {
    Write-Step $Name
    $sw = [Diagnostics.Stopwatch]::StartNew()
    & $Body
    $sw.Stop()
    [void]$Timings.Add([pscustomobject]@{ Step = $Name; Seconds = [int]$sw.Elapsed.TotalSeconds })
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

# Downloads $Url to $OutFile (unless it is there already) and checks it against $Sha256. A file that
# does not match is deleted and setup stops.
function Get-Download([string]$Url, [string]$OutFile, [string]$Sha256) {
    if (-not $Sha256) { throw "No pinned SHA-256 for $Url; add one before downloading it." }
    if (-not (Test-Path $OutFile)) {
        $partial = "$OutFile.partial"
        Invoke-Native curl.exe @('-fL', '--retry', '5', '--retry-delay', '5', '-sS', '-o', $partial, $Url)
        Move-Item -Force $partial $OutFile
    }
    $actual = (Get-FileHash -Algorithm SHA256 $OutFile).Hash.ToLower()
    if ($actual -ne $Sha256.ToLower()) {
        Remove-Item -Force $OutFile
        throw "$Url does not match its pinned SHA-256 (expected $Sha256, got $actual). It was deleted; nothing was installed from it."
    }
}

# The name of a pinned file, or a clear stop when a version has no pinned hash yet.
function Get-PinnedSha256([string]$Name) {
    $value = $PinnedSha256[$Name]
    if (-not $value) { throw "$Name has no pinned SHA-256 in setup-toolchain.ps1. Check the file and add its hash first." }
    return $value
}

function Update-SessionPath {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    $env:Path = (@($machine, $user) | Where-Object { $_ }) -join ';'
}

# Puts Dir first on the machine PATH, so the pinned tools win over other versions already installed (GitHub's Windows
# runners come with their own Rust and LLVM).
function Add-MachinePath([string]$Dir) {
    $current = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $parts = @($current -split ';' | Where-Object { $_ })
    if (($parts.Count -eq 0) -or ($parts[0] -ne $Dir)) {
        $rest = @($parts | Where-Object { $_ -ne $Dir })
        [Environment]::SetEnvironmentVariable('Path', ((@($Dir) + $rest) -join ';'), 'Machine')
    }
    Update-SessionPath
}

function Set-MachineEnv([string]$Name, [string]$Value) {
    if ([Environment]::GetEnvironmentVariable($Name, 'Machine') -ne $Value) {
        [Environment]::SetEnvironmentVariable($Name, $Value, 'Machine')
    }
    Set-Item -Path "Env:$Name" -Value $Value
}

function Test-Command([string]$Name) {
    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
}

function Install-WingetPackage([string]$Id, [string[]]$Extra = @()) {
    if (-not (Test-Command 'winget')) {
        throw "winget is not available; install App Installer from the Microsoft Store, or install $Id by hand."
    }
    $wingetArgs = @('install', '--id', $Id, '--exact', '--source', 'winget', '--silent',
        '--accept-package-agreements', '--accept-source-agreements', '--disable-interactivity') + $Extra
    # -1978335189 = no applicable upgrade found (already installed and current).
    Invoke-Native winget $wingetArgs @(0, -1978335189)
    Update-SessionPath
}

function Add-SafeDirectory([string]$Dir) {
    # Git refuses to work in a repository owned by another account unless it is listed here.
    $value = $Dir -replace '\\', '/'
    $existing = @(& git config --system --get-all safe.directory 2>$null)
    if ($existing -notcontains $value) {
        Invoke-Native git @('config', '--system', '--add', 'safe.directory', $value)
    }
}

function Expand-Zip([string]$Zip, [string]$Destination) {
    # bsdtar ships with Windows 10 and later, and is far faster than Expand-Archive on large archives.
    New-Item -ItemType Directory -Force -Path $Destination | Out-Null
    Invoke-Native (Join-Path $env:SystemRoot 'System32\tar.exe') @('-xf', $Zip, '-C', $Destination)
}

function Install-FlutterSdk([string]$Version, [string]$Root) {
    $flutterBat = Join-Path $Root 'bin\flutter.bat'
    $versionFile = Join-Path $Root 'version'
    if ((Test-Path $flutterBat) -and (Test-Path $versionFile) -and ((Get-Content $versionFile -Raw).Trim() -eq $Version)) {
        Write-Host "Flutter $Version already present in $Root"
    } else {
        if (Test-Path $Root) { throw "$Root exists but is not Flutter $Version; remove it and run again." }
        $zip = Join-Path $Downloads "flutter_windows_$Version-stable.zip"
        Get-Download "https://storage.googleapis.com/flutter_infra_release/releases/stable/windows/flutter_windows_$Version-stable.zip" $zip (Get-PinnedSha256 "flutter_windows_$Version-stable.zip")
        $staging = Join-Path $ToolsRoot "flutter-extract-$Version"
        if (Test-Path $staging) { Remove-Item -Recurse -Force $staging }
        Expand-Zip $zip $staging
        Move-Item (Join-Path $staging 'flutter') $Root
        Remove-Item -Recurse -Force $staging
        Remove-Item -Force $zip
    }
    Add-SafeDirectory $Root
    Invoke-Native $flutterBat @('--suppress-analytics', '--version')
}

New-Item -ItemType Directory -Force -Path $ToolsRoot, $Downloads, $BinDir, $PubCache, $VcpkgCache | Out-Null
Update-SessionPath

Invoke-Timed 'Git for Windows' {
    if (-not (Test-Command 'git')) {
        Install-WingetPackage 'Git.Git'
        $gitCmd = Join-Path $env:ProgramFiles 'Git\cmd'
        if (Test-Path $gitCmd) { Add-MachinePath $gitCmd }
    }
    Invoke-Native git @('--version')
    Invoke-Native git @('config', '--system', 'core.longpaths', 'true')
    Invoke-Native git @('config', '--system', 'core.autocrlf', 'false')
}

Invoke-Timed 'Python 3' {
    $python = Get-Command python -ErrorAction SilentlyContinue
    # The stub in WindowsApps only opens the Microsoft Store; it does not count.
    if ((-not $python) -or ($python.Source -like '*\WindowsApps\*')) {
        Install-WingetPackage $PythonWingetId @('--scope', 'machine', '--override',
            '/quiet InstallAllUsers=1 PrependPath=1 Include_test=0 Include_launcher=0')
    }
    Invoke-Native python @('--version')
    # Upstream's scripts call "python3"; the python.org installer only provides python.exe.
    Set-Content -Path (Join-Path $BinDir 'python3.cmd') -Value "@python %*" -Encoding ASCII
    Set-Content -Path (Join-Path $BinDir 'pip3.cmd') -Value "@python -m pip %*" -Encoding ASCII
    Add-MachinePath $BinDir
    # The installer packer (libs/portable/generate.py) compresses the program folder with brotli.
    Invoke-Native python @('-m', 'pip', 'install', '--disable-pip-version-check', '-q', 'brotli')
}

Invoke-Timed 'Visual Studio 2022 Build Tools (C++ workload, Windows SDK, ATL)' {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
    $installPath = $null
    if (Test-Path $vswhere) {
        $installPath = & $vswhere -products * -version '[17.0,18.0)' `
            -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 Microsoft.VisualStudio.Component.VC.CMake.Project Microsoft.VisualStudio.Component.VC.ATL `
            -property installationPath | Select-Object -First 1
    }
    if ($installPath) {
        Write-Host "Visual Studio C++ tools already present in $installPath"
    } else {
        $bootstrapper = Join-Path $Downloads 'vs_BuildTools.exe'
        if (Test-Path $bootstrapper) { Remove-Item -Force $bootstrapper }
        # The bootstrapper's address always serves the current one, so it cannot be pinned by hash.
        # It is accepted only with a valid Authenticode signature by Microsoft; it then downloads
        # the components itself and checks them.
        Invoke-Native curl.exe @('-fL', '--retry', '5', '--retry-delay', '5', '-sS', '-o', $bootstrapper, 'https://aka.ms/vs/17/release/vs_BuildTools.exe')
        $signature = Get-AuthenticodeSignature $bootstrapper
        if (($signature.Status -ne 'Valid') -or ($signature.SignerCertificate.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)')) {
            Remove-Item -Force $bootstrapper
            throw "The Visual Studio bootstrapper is not validly signed by Microsoft ($($signature.Status)); it was deleted."
        }
        $vsArgs = @('--quiet', '--wait', '--norestart', '--nocache',
            '--add', 'Microsoft.VisualStudio.Workload.VCTools', '--includeRecommended',
            '--add', 'Microsoft.VisualStudio.Component.VC.ATL')
        $process = Start-Process -FilePath $bootstrapper -ArgumentList $vsArgs -Wait -PassThru
        # 3010 = success, restart required.
        if (@(0, 3010) -notcontains $process.ExitCode) {
            throw "Visual Studio Build Tools setup exited with code $($process.ExitCode); see %TEMP%\dd_*.log"
        }
        if ($process.ExitCode -eq 3010) { Write-Warning 'Visual Studio setup asks for a restart; restart before building.' }
        $installPath = & $vswhere -products * -version '[17.0,18.0)' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1
        if (-not $installPath) { throw 'Visual Studio Build Tools were not detected after setup.' }
    }
    & $vswhere -products * -version '[17.0,18.0)' -format value -property catalog_productDisplayVersion | ForEach-Object { Write-Host "Visual Studio version $_" }
}

Invoke-Timed "Rust $RustVersion (rustup)" {
    Set-MachineEnv 'CARGO_HOME' $CargoHome
    Set-MachineEnv 'RUSTUP_HOME' $RustupHome
    Add-MachinePath (Join-Path $CargoHome 'bin')
    $rustup = Join-Path $CargoHome 'bin\rustup.exe'
    if (-not (Test-Path $rustup)) {
        $init = Join-Path $Downloads "rustup-init-$RustupVersion.exe"
        Get-Download "https://static.rust-lang.org/rustup/archive/$RustupVersion/x86_64-pc-windows-msvc/rustup-init.exe" $init (Get-PinnedSha256 "rustup-init-$RustupVersion.exe")
        Invoke-Native $init @('-y', '--no-modify-path', '--profile', 'minimal', '--default-toolchain', $RustVersion, '--component', 'rustfmt')
    }
    Invoke-Native $rustup @('toolchain', 'install', $RustVersion, '--profile', 'minimal', '--component', 'rustfmt', '--no-self-update')
    Invoke-Native $rustup @('default', $RustVersion)
    Invoke-Native (Join-Path $CargoHome 'bin\rustc.exe') @('--version')
    Invoke-Native (Join-Path $CargoHome 'bin\cargo.exe') @('--version')
}

Invoke-Timed "LLVM $LlvmVersion" {
    $clang = Join-Path $LlvmRoot 'bin\clang.exe'
    $have = $null
    if (Test-Path $clang) { $have = (& $clang --version | Select-Object -First 1) }
    if ($have -notmatch [regex]::Escape("version $LlvmVersion")) {
        $installer = Join-Path $Downloads "LLVM-$LlvmVersion-win64.exe"
        Get-Download "https://github.com/llvm/llvm-project/releases/download/llvmorg-$LlvmVersion/LLVM-$LlvmVersion-win64.exe" $installer (Get-PinnedSha256 "LLVM-$LlvmVersion-win64.exe")
        # /D (the installer's target folder) must come last and is not quoted, even with spaces.
        $process = Start-Process -FilePath $installer -ArgumentList "/S /D=$LlvmRoot" -Wait -PassThru
        if ($process.ExitCode -ne 0) { throw "LLVM installer exited with code $($process.ExitCode)" }
        Remove-Item -Force $installer
    }
    # Same variables KyleMayes/install-llvm-action exports; bindgen reads LIBCLANG_PATH.
    Set-MachineEnv 'LLVM_PATH' $LlvmRoot
    Set-MachineEnv 'LIBCLANG_PATH' (Join-Path $LlvmRoot 'bin')
    Add-MachinePath (Join-Path $LlvmRoot 'bin')
    Invoke-Native $clang @('--version')
}

Invoke-Timed "vcpkg at $VcpkgCommit" {
    Set-MachineEnv 'VCPKG_ROOT' $VcpkgRoot
    Set-MachineEnv 'VCPKG_DEFAULT_BINARY_CACHE' $VcpkgCache
    Set-MachineEnv 'VCPKG_DISABLE_METRICS' '1'
    if (-not (Test-Path (Join-Path $VcpkgRoot '.git'))) {
        Invoke-Native git @('clone', 'https://github.com/microsoft/vcpkg', $VcpkgRoot)
    }
    Add-SafeDirectory $VcpkgRoot
    $head = (& git -C $VcpkgRoot rev-parse HEAD).Trim()
    if ($head -ne $VcpkgCommit) {
        Invoke-Native git @('-C', $VcpkgRoot, 'fetch', 'origin')
        Invoke-Native git @('-C', $VcpkgRoot, 'checkout', '--force', $VcpkgCommit)
        Remove-Item -Force (Join-Path $VcpkgRoot 'vcpkg.exe') -ErrorAction SilentlyContinue
    }
    if (-not (Test-Path (Join-Path $VcpkgRoot 'vcpkg.exe'))) {
        Invoke-Native cmd.exe @('/c', (Join-Path $VcpkgRoot 'bootstrap-vcpkg.bat'), '-disableMetrics')
    }
    Invoke-Native (Join-Path $VcpkgRoot 'vcpkg.exe') @('version')
}

Invoke-Timed "Flutter $FlutterVersion with the RustDesk engine" {
    Set-MachineEnv 'PUB_CACHE' $PubCache
    Set-MachineEnv 'FLUTTER_SUPPRESS_ANALYTICS' 'true'
    Install-FlutterSdk $FlutterVersion $FlutterRoot
    Add-MachinePath (Join-Path $FlutterRoot 'bin')
    $flutterBat = Join-Path $FlutterRoot 'bin\flutter.bat'
    Invoke-Native $flutterBat @('config', '--no-analytics', '--enable-windows-desktop')
    Invoke-Native $flutterBat @('precache', '--windows')

    $engineDir = Join-Path $FlutterRoot 'bin\cache\artifacts\engine\windows-x64-release'
    $marker = Join-Path $FlutterRoot 'itkj-engine.sha256'
    if (-not (Test-Path $engineDir)) { throw "Flutter precache did not create $engineDir" }
    if (Test-Path $marker) {
        Write-Host "RustDesk engine already installed (SHA-256 $((Get-Content $marker -Raw).Trim()))"
    } else {
        $zip = Join-Path $Downloads 'windows-x64-release.zip'
        if (Test-Path $zip) { Remove-Item -Force $zip }
        Get-Download $EngineUrl $zip $EngineSha256
        $hash = (Get-FileHash -Algorithm SHA256 $zip).Hash.ToLower()
        $staging = Join-Path $ToolsRoot 'engine-extract'
        if (Test-Path $staging) { Remove-Item -Recurse -Force $staging }
        Expand-Zip $zip $staging
        Get-ChildItem $staging | ForEach-Object {
            Copy-Item -Recurse -Force $_.FullName $engineDir
        }
        Remove-Item -Recurse -Force $staging
        Remove-Item -Force $zip
        Set-Content -Path $marker -Value $hash -Encoding ASCII
        Write-Host "Installed RustDesk engine, SHA-256 $hash"
    }
    Invoke-Native $flutterBat @('doctor', '-v') @(0, 1)
}

if (-not $SkipBridgeTools) {
    Invoke-Timed "Bridge tools (Flutter $BridgeFlutterVersion, cargo-expand $CargoExpandVersion, flutter_rust_bridge_codegen $FrbCodegenVersion)" {
        # Upstream generates the bridge with this older SDK; it is kept off PATH and used only for codegen.
        Install-FlutterSdk $BridgeFlutterVersion $BridgeFlutterRoot
        Set-MachineEnv 'ITKJ_BRIDGE_FLUTTER_ROOT' $BridgeFlutterRoot
        $cargo = Join-Path $CargoHome 'bin\cargo.exe'
        $installed = (& $cargo install --list) -join "`n"
        if ($installed -notmatch [regex]::Escape("cargo-expand v$CargoExpandVersion")) {
            Invoke-Native $cargo @('install', 'cargo-expand', '--version', $CargoExpandVersion, '--locked')
        }
        if ($installed -notmatch [regex]::Escape("flutter_rust_bridge_codegen v$FrbCodegenVersion")) {
            Invoke-Native $cargo @('install', 'flutter_rust_bridge_codegen', '--version', $FrbCodegenVersion, '--features', 'uuid', '--locked')
        }
    }
}

Write-Step 'Summary'
$Timings | Format-Table -AutoSize | Out-String | Write-Host
Write-Host "Tools root:  $ToolsRoot"
Write-Host "vcpkg root:  $VcpkgRoot"
Write-Host 'Open a new shell (or sign out and in) so the updated PATH and environment variables apply.'
Write-Host 'SETUP-TOOLCHAIN-OK'
