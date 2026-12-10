<#
.SYNOPSIS
    Installs the UAC tile proof of concept on a TEST machine (research only, never on a customer device).
.DESCRIPTION
    Run elevated, from a folder holding itkj_uac_tile_poc.dll and uac-tile-poc.exe. It:
      - copies both files to C:\Program Files\ITKJ-UacTilePoc;
      - creates the evidence folder C:\ProgramData\ITKJ-UacTilePoc (standard users may append: their own credential
        dialogs load the tile too, and its log is the evidence);
      - registers the Credential Provider under its own CLSID (the JIT module's provider is not touched);
      - registers and starts the stub broker as a SYSTEM scheduled task (pipe \\.\pipe\itkj-uac-tile-poc).
    Experiment switches (DWORD) live in HKLM\SOFTWARE\ITKJ-UacTilePoc: PreferDefault (default 0) asks to be the
    default tile; SubmitResult picks the "no credential" answer to a submit: 0 CPGSR_NO_CREDENTIAL_NOT_FINISHED,
    1 CPGSR_NO_CREDENTIAL_FINISHED (default), 2 CPGSR_RETURN_NO_CREDENTIAL_FINISHED.
    Remove everything with uninstall.ps1.
#>
param([string]$Source = $PSScriptRoot)
$ErrorActionPreference = 'Stop'
$Clsid = '{d401b973-e803-4a16-8824-296da978f965}'
$Name = 'ITKJ UAC tile proof of concept'
$Dir = Join-Path $env:ProgramFiles 'ITKJ-UacTilePoc'
$Data = Join-Path $env:ProgramData 'ITKJ-UacTilePoc'
$Task = 'ITKJ-UacTilePoc-Server'

New-Item -ItemType Directory -Force $Dir | Out-Null
Copy-Item -Force (Join-Path $Source 'itkj_uac_tile_poc.dll'), (Join-Path $Source 'uac-tile-poc.exe') $Dir

New-Item -ItemType Directory -Force $Data | Out-Null
# SYSTEM and Administrators full control, Users modify (S-1-5-32-545), no inherited entries.
& icacls.exe $Data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)M' | Out-Null

$ClsidKey = "HKLM:\SOFTWARE\Classes\CLSID\$Clsid"
New-Item -Force -Path $ClsidKey -Value $Name | Out-Null
New-Item -Force -Path "$ClsidKey\InprocServer32" -Value (Join-Path $Dir 'itkj_uac_tile_poc.dll') | Out-Null
Set-ItemProperty -Path "$ClsidKey\InprocServer32" -Name ThreadingModel -Value 'Apartment'
New-Item -Force -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\$Clsid" -Value $Name | Out-Null
if (-not (Test-Path 'HKLM:\SOFTWARE\ITKJ-UacTilePoc')) { New-Item -Path 'HKLM:\SOFTWARE\ITKJ-UacTilePoc' | Out-Null }

$action = New-ScheduledTaskAction -Execute (Join-Path $Dir 'uac-tile-poc.exe') -Argument 'serve'
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName $Task -Action $action -Principal $principal -Settings $settings -Trigger (New-ScheduledTaskTrigger -AtStartup) -Force | Out-Null
Start-ScheduledTask -TaskName $Task
"installed $Clsid; stub broker task $Task started"
