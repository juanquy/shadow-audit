<#
.SYNOPSIS
    ShadowAudit Silent Uninstaller for Microsoft Intune.
#>

$ErrorActionPreference = "SilentlyContinue"

Write-Output "=== Uninstalling ShadowAudit Endpoint Governance Agent ==="

# 1. Unregister Scheduled Task
$TaskName = "ShadowAudit-DailyScan"
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false | Out-Null
Write-Output "Removed scheduled task '$TaskName'"

# 2. Remove Registry entries
$RegPath = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ShadowAudit"
if (Test-Path $RegPath) {
    Remove-Item -Path $RegPath -Recurse -Force
}

# 3. Remove Program Files directory
$InstallDir = "C:\Program Files\ShadowAudit"
if (Test-Path $InstallDir) {
    Remove-Item -Path $InstallDir -Recurse -Force
}

# 4. Remove temporary audit data directory
$DataDir = "C:\ProgramData\ShadowAudit"
if (Test-Path $DataDir) {
    Remove-Item -Path $DataDir -Recurse -Force
}

Write-Output "ShadowAudit uninstalled cleanly."
exit 0
