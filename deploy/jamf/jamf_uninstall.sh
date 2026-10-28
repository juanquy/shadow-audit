#!/bin/bash
# ==============================================================================
# ShadowAudit Endpoint Governance Agent - Jamf Pro Uninstallation Script
# ==============================================================================

set -o errexit
set -o nounset
set -o pipefail

if [[ $EUID -ne 0 ]]; then
   echo "[ERROR] This script must be executed as root." >&2
   exit 1
fi

echo "=== Uninstalling ShadowAudit from macOS ==="

PLIST_PATH="/Library/LaunchDaemons/com.virgee.shadowaudit.plist"
APP_DIR="/Library/Application Support/ShadowAudit"
BIN_PATH="/usr/local/bin/shadow-audit"
LOG_FILE="/var/log/shadow-audit.log"

# 1. Unload and remove LaunchDaemon
if [[ -f "${PLIST_PATH}" ]]; then
    launchctl bootout system/com.virgee.shadowaudit 2>/dev/null || launchctl unload "${PLIST_PATH}" 2>/dev/null || true
    rm -f "${PLIST_PATH}"
    echo "Removed LaunchDaemon: ${PLIST_PATH}"
fi

# 2. Remove executable binary
if [[ -f "${BIN_PATH}" ]]; then
    rm -f "${BIN_PATH}"
    echo "Removed binary: ${BIN_PATH}"
fi

# 3. Clean application data and runner script
if [[ -d "${APP_DIR}" ]]; then
    rm -rf "${APP_DIR}"
    echo "Removed application directory: ${APP_DIR}"
fi

# 4. Remove logs
if [[ -f "${LOG_FILE}" ]]; then
    rm -f "${LOG_FILE}"
    echo "Removed log file: ${LOG_FILE}"
fi

echo "=== ShadowAudit successfully uninstalled ==="
exit 0
