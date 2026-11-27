#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# ShadowAudit Central Appliance Server Installer (Linux Systemd)
# Installs and configures ShadowAudit as a persistent system service.
# ==============================================================================

if [ "$(id -u)" -ne 0 ]; then
    echo "[ERROR] This installer must be run as root (or with sudo)." >&2
    exit 1
fi

APP_DIR="/var/lib/shadow-audit"
BIN_TARGET="/usr/local/bin/shadow-audit"
SERVICE_FILE="/etc/systemd/system/shadow-audit.service"
GITHUB_REPO="juanquy/shadow-audit"
VERSION="v2.0.0"

echo "=== Installing ShadowAudit Central Appliance Server ==="

# 1. Create dedicated system user
if ! id "shadowaudit" >/dev/null 2>&1; then
    echo "Creating system user 'shadowaudit'..."
    useradd --system --no-create-home --shell /usr/sbin/nologin shadowaudit
fi

# 2. Set up directories
echo "Creating application directory: $APP_DIR..."
mkdir -p "$APP_DIR/fleet_audits"
mkdir -p "$APP_DIR/appliance_state"
mkdir -p "$APP_DIR/audit_output"
mkdir -p "$APP_DIR/dashboard"
mkdir -p "$APP_DIR/dist"

# Copy dashboard files (prefer extracted server bundle dir, then repo checkout)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
if [ -d "$SCRIPT_DIR/dashboard" ]; then
    echo "Syncing web dashboard assets from bundle..."
    cp -r "$SCRIPT_DIR/dashboard/"* "$APP_DIR/dashboard/"
elif [ -d "$REPO_ROOT/dashboard" ]; then
    echo "Syncing web dashboard assets from repository..."
    cp -r "$REPO_ROOT/dashboard/"* "$APP_DIR/dashboard/"
fi

# 3. Install binary (prefer bundled server binary, then local dist build, then GitHub Releases)
if [ -f "$SCRIPT_DIR/shadow-audit-server" ]; then
    echo "Installing binary from server bundle ($SCRIPT_DIR/shadow-audit-server)..."
    install -m 755 "$SCRIPT_DIR/shadow-audit-server" "$BIN_TARGET"
    cp "$BIN_TARGET" "$APP_DIR/dist/shadow-audit-linux-x86_64" || true
elif [ -f "$SCRIPT_DIR/shadow-audit-linux-x86_64" ]; then
    echo "Installing binary from bundle ($SCRIPT_DIR/shadow-audit-linux-x86_64)..."
    install -m 755 "$SCRIPT_DIR/shadow-audit-linux-x86_64" "$BIN_TARGET"
    cp "$BIN_TARGET" "$APP_DIR/dist/shadow-audit-linux-x86_64" || true
elif [ -f "$REPO_ROOT/dist/shadow-audit-linux-x86_64" ]; then
    echo "Installing binary from local repository build..."
    install -m 755 "$REPO_ROOT/dist/shadow-audit-linux-x86_64" "$BIN_TARGET"
    # Stage local binaries into dist for endpoint downloads
    cp "$REPO_ROOT/dist/"* "$APP_DIR/dist/" 2>/dev/null || true
else
    echo "Downloading binary from GitHub Releases ($GITHUB_REPO $VERSION)..."
    curl -fsSL "https://github.com/$GITHUB_REPO/releases/download/$VERSION/shadow-audit-linux-x86_64" -o "$BIN_TARGET"
    chmod 755 "$BIN_TARGET"
    # Also fetch client agent binaries for central download hosting
    echo "Caching multi-platform client agents for workstation distribution..."
    curl -fsSL "https://github.com/$GITHUB_REPO/releases/download/$VERSION/shadow-audit-windows-x64.exe" -o "$APP_DIR/dist/shadow-audit-windows-x64.exe" || true
    curl -fsSL "https://github.com/$GITHUB_REPO/releases/download/$VERSION/shadow-audit.intunewin" -o "$APP_DIR/dist/shadow-audit.intunewin" || true
    curl -fsSL "https://github.com/$GITHUB_REPO/releases/download/$VERSION/shadow-audit-darwin-arm64" -o "$APP_DIR/dist/shadow-audit-darwin-arm64" || true
    curl -fsSL "https://github.com/$GITHUB_REPO/releases/download/$VERSION/shadow-audit-darwin-x86_64" -o "$APP_DIR/dist/shadow-audit-darwin-x86_64" || true
    cp "$BIN_TARGET" "$APP_DIR/dist/shadow-audit-linux-x86_64" || true
fi

# 4. Set directory permissions
chown -R shadowaudit:shadowaudit "$APP_DIR"
chmod 750 "$APP_DIR"

# 5. Install systemd service
echo "Configuring systemd service..."
cp "$SCRIPT_DIR/shadow-audit.service" "$SERVICE_FILE"
systemctl daemon-reload
systemctl enable shadow-audit.service
systemctl restart shadow-audit.service

echo ""
echo "=================================================================="
echo "  ✅ ShadowAudit Server Successfully Installed & Started!"
echo "=================================================================="
echo "  • Service Status:      systemctl status shadow-audit"
echo "  • Console Web UI:      http://$(hostname -I | awk '{print $1}'):8080/"
echo "  • Ingestion Directory: $APP_DIR/fleet_audits"
echo "  • Client Download UI:  http://$(hostname -I | awk '{print $1}'):8080/ (Click 'Fleet Deployment')"
echo ""
echo "To view your Administrator and Agent Ingest tokens, run:"
echo "  cat $APP_DIR/fleet_audits/.console_token"
echo "=================================================================="
