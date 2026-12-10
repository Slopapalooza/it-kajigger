<#
.SYNOPSIS
    Installs the native UAC prototype on a THROWAWAY test machine (research only, never on a customer device).
.DESCRIPTION
    Run elevated from a folder holding itkj_native_uac_proto.dll, native-uac-proto.exe and proto-target.exe. It:
      - copies the files to C:\Program Files\ITKJ-NativeUacProto;
      - creates the evidence folder C:\ProgramData\ITKJ-NativeUacProto (standard users may append: in P2 runs their own
        credential dialogs load the tile too);
      - registers the credential provider under its own CLSID (skip with -NoProvider; toggle later with provider.ps1);
      - registers and starts the stub broker as a SYSTEM task (ITKJ-NativeUacProto-Broker);
      - registers the lab hand (ITKJ-NativeUacProto-Lab, SYSTEM, starts the lab agent on the console's secure desktop)
        and the requester (ITKJ-NativeUacProto-User, runs as -User in their session at sign-in), and starts both.
    Remove everything with uninstall.ps1.
#>
param([string]$Source = $PSScriptRoot, [string]$User = 'uacstd', [switch]$NoProvider)
$ErrorActionPreference = 'Stop'
$Clsid = '{4f205f72-bc2e-402f-ac5f-cc013e33a5ec}'
$Name = 'ITKJ native UAC prototype'
$Dir = Join-Path $env:ProgramFiles 'ITKJ-NativeUacProto'
$Data = Join-Path $env:ProgramData 'ITKJ-NativeUacProto'
$Exe = Join-Path $Dir 'native-uac-proto.exe'

New-Item -ItemType Directory -Force $Dir | Out-Null
foreach ($f in 'itkj_native_uac_proto.dll', 'native-uac-proto.exe', 'proto-target.exe') { Copy-Item -Force (Join-Path $Source $f) $Dir }

New-Item -ItemType Directory -Force $Data, (Join-Path $Data 'obs') | Out-Null
& icacls.exe $Data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)M' | Out-Null
& icacls.exe (Join-Path $Data 'obs') /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null

$ClsidKey = "HKLM:\SOFTWARE\Classes\CLSID\$Clsid"
New-Item -Force -Path $ClsidKey -Value $Name | Out-Null
New-Item -Force -Path "$ClsidKey\InprocServer32" -Value (Join-Path $Dir 'itkj_native_uac_proto.dll') | Out-Null
Set-ItemProperty -Path "$ClsidKey\InprocServer32" -Name ThreadingModel -Value 'Apartment'
if (-not $NoProvider) {
    New-Item -Force -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$Clsid" -Value $Name | Out-Null
}
if (-not (Test-Path 'HKLM:\SOFTWARE\ITKJ-NativeUacProto')) { New-Item -Path 'HKLM:\SOFTWARE\ITKJ-NativeUacProto' | Out-Null }

$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
$system = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName 'ITKJ-NativeUacProto-Broker' -Action (New-ScheduledTaskAction -Execute $Exe -Argument 'serve') -Principal $system -Settings $settings -Trigger (New-ScheduledTaskTrigger -AtStartup) -Force | Out-Null
Register-ScheduledTask -TaskName 'ITKJ-NativeUacProto-Lab' -Action (New-ScheduledTaskAction -Execute $Exe -Argument 'spawn-lab') -Principal $system -Settings $settings -Force | Out-Null
$userPrincipal = New-ScheduledTaskPrincipal -UserId $User -LogonType Interactive -RunLevel Limited
Register-ScheduledTask -TaskName 'ITKJ-NativeUacProto-User' -Action (New-ScheduledTaskAction -Execute $Exe -Argument 'user-agent') -Principal $userPrincipal -Settings $settings -Trigger (New-ScheduledTaskTrigger -AtLogOn -User $User) -Force | Out-Null
Start-ScheduledTask -TaskName 'ITKJ-NativeUacProto-Broker'
Start-ScheduledTask -TaskName 'ITKJ-NativeUacProto-Lab'
Start-ScheduledTask -TaskName 'ITKJ-NativeUacProto-User'
Start-Sleep 2
Get-CimInstance Win32_Process -Filter "Name='native-uac-proto.exe'" | ForEach-Object { '{0} {1} session {2}' -f $_.ProcessId, $_.CommandLine.Split(' ')[-1], $_.SessionId }
"installed $Clsid (provider registered: $(-not $NoProvider))"
