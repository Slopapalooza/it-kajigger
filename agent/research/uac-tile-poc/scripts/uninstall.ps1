<#
.SYNOPSIS
    Removes everything install.ps1 added: the stub broker task, the provider registration (provider key first, then
    the CLSID), the switches key, the program folder and, unless -KeepEvidence, the evidence folder.
    A DLL a host process still holds loaded is deleted at the next restart.
#>
param([switch]$KeepEvidence)
$ErrorActionPreference = 'Stop'
$Clsid = '{d401b973-e803-4a16-8824-296da978f965}'
$Dir = Join-Path $env:ProgramFiles 'ITKJ-UacTilePoc'
$Data = Join-Path $env:ProgramData 'ITKJ-UacTilePoc'
$Task = 'ITKJ-UacTilePoc-Server'

if (Get-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue) {
    Stop-ScheduledTask -TaskName $Task -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $Task -Confirm:$false
}
Get-Process -Name 'uac-tile-poc' -ErrorAction SilentlyContinue | Stop-Process -Force
Remove-Item -Recurse -Force "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$Clsid" -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force "HKLM:\SOFTWARE\Classes\CLSID\$Clsid" -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force 'HKLM:\SOFTWARE\ITKJ-UacTilePoc' -ErrorAction SilentlyContinue

Add-Type -Namespace UacTilePoc -Name Native -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern bool MoveFileEx(string from, string to, int flags);'
foreach ($f in Get-ChildItem -File $Dir -ErrorAction SilentlyContinue) {
    try { Remove-Item -Force $f.FullName } catch { [void][UacTilePoc.Native]::MoveFileEx($f.FullName, $null, 4); "in use, deleted at restart: $($f.FullName)" }
}
Remove-Item -Force $Dir -ErrorAction SilentlyContinue
if (-not $KeepEvidence) { Remove-Item -Recurse -Force $Data -ErrorAction SilentlyContinue }
"removed $Clsid"
