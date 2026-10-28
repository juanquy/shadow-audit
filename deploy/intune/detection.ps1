<#
.SYNOPSIS
    ShadowAudit Intune Custom Detection Script.
.DESCRIPTION
    Returns 0 and outputs detected version if installed; otherwise exits with 1.
#>

$TargetExe = "C:\Program Files\ShadowAudit\shadow-audit.exe"
$RegPath   = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\ShadowAudit"

if ((Test-Path $TargetExe) -and (Test-Path $RegPath)) {
    $version = (Get-ItemProperty -Path $RegPath -Name "DisplayVersion" -ErrorAction SilentlyContinue).DisplayVersion
    if ($version) {
        Write-Output "ShadowAudit version $version detected at $TargetExe"
        exit 0
    }
}

Write-Output "ShadowAudit is not installed."
exit 1
