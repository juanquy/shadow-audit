# ==============================================================================
# ShadowAudit Central Appliance Server Installer (Windows Server)
# Runs in an elevated PowerShell session to install and run ShadowAudit as a service/task.
# ==============================================================================

# Requires Administrator privileges
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "[ERROR] This installer must be run in an Administrator PowerShell prompt."
    exit 1
}

$InstallDir = "C:\ProgramData\ShadowAudit-Server"
$BinDir = "C:\Program Files\ShadowAudit-Server"
$BinPath = Join-Path $BinDir "shadow-audit-server.exe"
$Port = 8080
$GitHubRepo = "juanquy/shadow-audit"
$Version = "v2.0.0"

Write-Host "=== Installing ShadowAudit Central Appliance Server for Windows ===" -ForegroundColor Cyan

# 1. Create directories
New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $InstallDir "fleet_audits") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $InstallDir "appliance_state") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $InstallDir "audit_output") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $InstallDir "dashboard") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $InstallDir "dist") -Force | Out-Null
New-Item -ItemType Directory -Path $BinDir -Force | Out-Null

# 2. Copy or Download Server Binary (prefer extracted bundle binary first)
$BundleBin = Join-Path $PSScriptRoot "shadow-audit-server.exe"
$BundleWinBin = Join-Path $PSScriptRoot "shadow-audit-windows-x64.exe"
$LocalBin = Join-Path $PSScriptRoot "..\..\dist\shadow-audit-windows-x64.exe"
if (Test-Path $BundleBin) {
    Write-Host "Installing binary from server bundle ($BundleBin)..." -ForegroundColor Green
    Copy-Item -Path $BundleBin -Destination $BinPath -Force
    Copy-Item -Path $BundleBin -Destination (Join-Path $InstallDir "dist\shadow-audit-windows-x64.exe") -Force
} elseif (Test-Path $BundleWinBin) {
    Write-Host "Installing binary from bundle ($BundleWinBin)..." -ForegroundColor Green
    Copy-Item -Path $BundleWinBin -Destination $BinPath -Force
    Copy-Item -Path $BundleWinBin -Destination (Join-Path $InstallDir "dist\shadow-audit-windows-x64.exe") -Force
} elseif (Test-Path $LocalBin) {
    Write-Host "Copying binary from local repository build..." -ForegroundColor Green
    Copy-Item -Path $LocalBin -Destination $BinPath -Force
} else {
    Write-Host "Downloading server executable from GitHub Releases ($GitHubRepo $Version)..." -ForegroundColor Yellow
    $DownloadUrl = "https://github.com/$GitHubRepo/releases/download/$Version/shadow-audit-windows-x64.exe"
    Invoke-WebRequest -Uri $DownloadUrl -OutFile $BinPath -UseBasicParsing
}

# Copy dashboard assets (prefer bundle directory, then repo checkout)
$BundleDashboard = Join-Path $PSScriptRoot "dashboard"
$RepoDashboard = Join-Path $PSScriptRoot "..\..\dashboard"
if (Test-Path $BundleDashboard) {
    Copy-Item -Path "$BundleDashboard\*" -Destination (Join-Path $InstallDir "dashboard") -Recurse -Force
} elseif (Test-Path $RepoDashboard) {
    Copy-Item -Path "$RepoDashboard\*" -Destination (Join-Path $InstallDir "dashboard") -Recurse -Force
}

# Stage client downloads if available locally
$DistSource = Join-Path $PSScriptRoot "..\..\dist"
if (Test-Path $DistSource) {
    Copy-Item -Path "$DistSource\*" -Destination (Join-Path $InstallDir "dist") -Force
}

# 3. Create Windows Scheduled Task to run at system startup
$TaskName = "ShadowAudit-Appliance-Server"
$Action = New-ScheduledTaskAction -Execute $BinPath -Argument "serve --host 0.0.0.0 --port $Port --drop-dir `"$InstallDir\fleet_audits`"" -WorkingDirectory $InstallDir
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
$Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Days 365)

Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings | Out-Null
Start-ScheduledTask -TaskName $TaskName

# 4. Open Windows Firewall Port
netsh advfirewall firewall add rule name="ShadowAudit Server (Port $Port)" dir=in action=allow protocol=TCP localport=$Port profile=any | Out-Null

Write-Host ""
Write-Host "==================================================================" -ForegroundColor Green
Write-Host "  ShadowAudit Windows Server Successfully Installed!" -ForegroundColor Green
Write-Host "==================================================================" -ForegroundColor Green
Write-Host "  - Scheduled Task:      $TaskName (Running as SYSTEM)"
Write-Host "  - Console Web UI:      http://localhost:$Port/"
Write-Host "  - Ingest Directory:    $InstallDir\fleet_audits"
Write-Host "  - Firewall Rule:       TCP Port $Port Allowed"
Write-Host "=================================================================="
