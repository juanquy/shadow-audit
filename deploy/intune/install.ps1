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
$ConsoleUrl = $ConsoleUrl.TrimEnd("/")

Write-Output "=== Installing ShadowAudit Endpoint Governance Agent ==="

# 1. Create target program and data directories
if (-not (Test-Path $InstallDir)) {
    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
}
if (-not (Test-Path $DataDir)) {
    New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
}

# 2. Locate payload binary beside script (Intune package) or download from Console (irm | iex)
$TargetExe = Join-Path $InstallDir "shadow-audit.exe"
$PSScriptRootFolder = ""
if ($MyInvocation.MyCommand -and $MyInvocation.MyCommand.Path) {
    $PSScriptRootFolder = Split-Path -Parent $MyInvocation.MyCommand.Path
}

$SourceExe = ""
if ($PSScriptRootFolder) {
    $Cand1 = Join-Path $PSScriptRootFolder "shadow-audit-windows-x64.exe"
    $Cand2 = Join-Path $PSScriptRootFolder "shadow-audit.exe"
    if (Test-Path $Cand1) { $SourceExe = $Cand1 }
    elseif (Test-Path $Cand2) { $SourceExe = $Cand2 }
}

if ($SourceExe) {
    Copy-Item -Path $SourceExe -Destination $TargetExe -Force
    Write-Output "Copied bundled executable to $TargetExe"
} elseif ($ConsoleUrl) {
    $DownloadUrl = "$ConsoleUrl/api/deploy/windows/exe"
    Write-Output "Downloading executable from $DownloadUrl..."
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13
    Invoke-WebRequest -Uri $DownloadUrl -OutFile $TargetExe -UseBasicParsing -TimeoutSec 60
    if (-not (Test-Path $TargetExe) -or ((Get-Item $TargetExe).Length -lt 1024)) {
        Write-Error "Downloaded executable from $DownloadUrl appears invalid or empty."
        exit 1
    }
    Write-Output "Downloaded executable to $TargetExe"
} else {
    Write-Error "Source executable 'shadow-audit-windows-x64.exe' not found and no ConsoleUrl provided."
    exit 1
}

# 3. Create execution wrapper script with retries & upload logging
$RunnerScript = Join-Path $InstallDir "run_audit.ps1"
$RunnerContent = @"
`$ErrorActionPreference = "Continue"
`$Exe = "$TargetExe"
`$OutJson = "$DataDir\audit_results.json"
`$LogFile = "$DataDir\agent.log"
`$Console = "$ConsoleUrl".TrimEnd("/")
`$Token = "$ConsoleToken"

function Write-AgentLog([string]`$Msg) {
    `$Ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    Add-Content -Path `$LogFile -Value "[`$Ts] `$Msg" -ErrorAction SilentlyContinue
}

# Run passive read-only scan
& `$Exe audit --output-file "`$OutJson"

# Upload results packet to central consolidation appliance with retries
if ((Test-Path `$OutJson) -and `$Console) {
    `$Body = Get-Content -Path `$OutJson -Raw -Encoding UTF8
    `$Headers = @{ "Content-Type" = "application/json" }
    if (`$Token) {
        `$Headers["Authorization"] = "Bearer `$Token"
    }
    `$Uploaded = `$false
    for (`$Attempt = 1; `$Attempt -le 3; `$Attempt++) {
        try {
            Invoke-RestMethod -Uri "`$Console/api/drop" -Method Post -Body `$Body -Headers `$Headers -TimeoutSec 15 | Out-Null
            Write-AgentLog "Upload succeeded to `$Console/api/drop (attempt `$Attempt)"
            `$Uploaded = `$true
            break
        } catch {
            Write-AgentLog "Upload attempt `$Attempt failed to `$Console/api/drop: `$(`$_.Exception.Message)"
            if (`$Attempt -lt 3) { Start-Sleep -Seconds (`$Attempt * 2) }
        }
    }
    if (-not `$Uploaded) {
        Write-AgentLog "All upload attempts failed; local report preserved at `$OutJson"
    }
}
"@
Set-Content -Path $RunnerScript -Value $RunnerContent -Encoding UTF8 -Force

# 4. Copy uninstall script into place
if ($PSScriptRootFolder) {
    $SourceUninstall = Join-Path $PSScriptRootFolder "uninstall.ps1"
    if (Test-Path $SourceUninstall) {
        Copy-Item -Path $SourceUninstall -Destination (Join-Path $InstallDir "uninstall.ps1") -Force
    }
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
