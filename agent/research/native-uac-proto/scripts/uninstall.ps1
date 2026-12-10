<#
.SYNOPSIS
    Removes everything install.ps1 added: the three tasks and their processes, every prototype account (itkjp_*), the
    provider registration (provider key first, then the CLSID), the switches key, the program folder and, unless
    -KeepEvidence, the evidence folder. A DLL a host process still holds is deleted at the next restart.
#>
param([switch]$KeepEvidence)
$ErrorActionPreference = 'Stop'
$Clsid = '{4f205f72-bc2e-402f-ac5f-cc013e33a5ec}'
$Dir = Join-Path $env:ProgramFiles 'ITKJ-NativeUacProto'
$Data = Join-Path $env:ProgramData 'ITKJ-NativeUacProto'
$Exe = Join-Path $Dir 'native-uac-proto.exe'

if (Test-Path $Exe) { & $Exe call ctl '{"cmd":"cleanup"}' }
foreach ($t in 'ITKJ-NativeUacProto-Broker', 'ITKJ-NativeUacProto-Lab', 'ITKJ-NativeUacProto-User') {
    if (Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $t -Confirm:$false
    }
}
Get-Process -Name 'native-uac-proto', 'proto-target' -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-Item -Recurse -Force "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$Clsid" -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force "HKLM:\SOFTWARE\Classes\CLSID\$Clsid" -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force 'HKLM:\SOFTWARE\ITKJ-NativeUacProto' -ErrorAction SilentlyContinue
Get-LocalUser | Where-Object { $_.Name -match '^itkjp_[0-9a-f]{8}$' } | ForEach-Object { "account left: $($_.Name)" }

Add-Type -Namespace NativeUacProto -Name Native -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern bool MoveFileEx(string from, string to, int flags);'
foreach ($f in Get-ChildItem -File $Dir -ErrorAction SilentlyContinue) {
    try { Remove-Item -Force $f.FullName } catch { [void][NativeUacProto.Native]::MoveFileEx($f.FullName, $null, 4); "in use, deleted at restart: $($f.FullName)" }
}
Remove-Item -Force $Dir -ErrorAction SilentlyContinue
if (-not $KeepEvidence) { Remove-Item -Recurse -Force $Data -ErrorAction SilentlyContinue }
"removed $Clsid"
