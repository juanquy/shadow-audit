<#
.SYNOPSIS
    ShadowAudit Silent Installer for Microsoft Intune (Win32 App).
.DESCRIPTION
    Installs ShadowAudit standalone binary into C:\Program Files\ShadowAudit,
    registers a daily Windows Scheduled Task, and configures automated HTTP drop
    reporting to the central ShadowAudit Appliance Console.
#>

param (
    [string]$ConsoleUrl   = "http://security-console.internal:8080",
    [string]$ConsoleToken = "",
    [string]$InstallDir   = "C:\Program Files\ShadowAudit",
    [string]$DataDir      = "C:\ProgramData\ShadowAudit"
)

$ErrorActionPreference = "Stop"

Write-Output "=== Installing ShadowAudit Endpoint Governance Agent ==="

# 1. Create target program and data directories
if (-not (Test-Path $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}
if (-not (Test-Path $DataDir)) {
    New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
}

# 2. Locate payload binary in installer package folder
$PSScriptRootFolder = Split-Path -Parent $MyInvocation.MyCommand.Path
$SourceExe = Join-Path $PSScriptRootFolder "shadow-audit-windows-x64.exe"
if (-not (Test-Path $SourceExe)) {
    $SourceExe = Join-Path $PSScriptRootFolder "shadow-audit.exe"
}

if (-not (Test-Path $SourceExe)) {
    Write-Error "Source executable 'shadow-audit-windows-x64.exe' not found in package directory."
    exit 1
}

$TargetExe = Join-Path $InstallDir "shadow-audit.exe"
Copy-Item -Path $SourceExe -Destination $TargetExe -Force
Write-Output "Copied executable to $TargetExe"

# 3. Create execution wrapper script
$RunnerScript = Join-Path $InstallDir "run_audit.ps1"
$RunnerContent = @"
`$ErrorActionPreference = "SilentlyContinue"
`$Exe = "$TargetExe"
`$OutJson = "$DataDir\audit_results.json"
`$Console = "$ConsoleUrl"
`$Token = "$ConsoleToken"

# Run passive read-only scan (0.34s)
& `$Exe audit --output-file "`$OutJson"

# Upload results packet to central consolidation appliance
if (Test-Path `$OutJson) {
    try {
        `$Body = Get-Content -Path `$OutJson -Raw -Encoding UTF8
        `$Headers = @{ "Content-Type" = "application/json" }
        if (`$Token) {
            `$Headers["Authorization"] = "Bearer `$Token"
        }
        Invoke-RestMethod -Uri "`$Console/api/drop" -Method Post -Body `$Body -Headers `$Headers -TimeoutSec 15 | Out-Null
    } catch {
        # Silent failure on offline laptops
    }
}
"@
Set-Content -Path $RunnerScript -Value $RunnerContent -Encoding UTF8 -Force

# 4. Copy uninstall script into place
$SourceUninstall = Join-Path $PSScriptRootFolder "uninstall.ps1"
if (Test-Path $SourceUninstall) {
    Copy-Item -Path $SourceUninstall -Destination (Join-Path $InstallDir "uninstall.ps1") -Force
}

# 5. Create Daily Windows Scheduled Task (Runs at 9:00 AM daily)
$TaskName = "ShadowAudit-DailyScan"
$Action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-ExecutionPolicy Bypass -WindowStyle Hidden -File `"$RunnerScript`""
$Trigger = New-ScheduledTaskTrigger -Daily -At 9:00AM
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 5)

# Register task under SYSTEM
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -User "NT AUTHORITY\SYSTEM" | Out-Null
Write-Output "Registered scheduled task '$TaskName'"

# 6. Register Windows Add/Remove Programs entry for Intune detection
$RegPath = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ShadowAudit"
if (-not (Test-Path $RegPath)) {
    New-Item -Path $RegPath -Force | Out-Null
}
New-ItemProperty -Path $RegPath -Name "DisplayName" -Value "ShadowAudit Endpoint AI Governance" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $RegPath -Name "DisplayVersion" -Value "2.0.0" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $RegPath -Name "Publisher" -Value "Virgee LLC" -PropertyType String -Force | Out-Null
New-ItemProperty -Path $RegPath -Name "InstallLocation" -Value $InstallDir -PropertyType String -Force | Out-Null
New-ItemProperty -Path $RegPath -Name "UninstallString" -Value "powershell.exe -ExecutionPolicy Bypass -File `"$InstallDir\uninstall.ps1`"" -PropertyType String -Force | Out-Null

# 7. Trigger initial baseline scan immediately
Start-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Write-Output "Initial baseline audit triggered successfully."
exit 0
