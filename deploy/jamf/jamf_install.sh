#!/bin/bash
# ==============================================================================
# ShadowAudit Endpoint Governance Agent - Jamf Pro Installation Script
# ==============================================================================
# Jamf Pro Script Parameters:
#   $1 - Mount point (passed by Jamf)
#   $2 - Computer name (passed by Jamf)
#   $3 - Current username (passed by Jamf)
#   $4 - Console Appliance URL (e.g. http://security-console.internal:8080)
#   $5 - Console Enrollment Token (e.g. sat_live_...)
#   $6 - Daily Scan Hour (0-23, default: 9)
#   $7 - Optional: Download URL base for standalone binary
# ==============================================================================

set -o errexit
set -o nounset
set -o pipefail

# 1. Root verification
if [[ $EUID -ne 0 ]]; then
   echo "[ERROR] This installer must be executed as root (Jamf Pro execution context)." >&2
   exit 1
fi

# 2. Read Jamf parameters with safe defaults
TARGET_MOUNT="${1:-/}"
COMPUTER_NAME="${2:-localhost}"
CURRENT_USER="${3:-root}"
CONSOLE_URL="${4:-http://security-console.internal:8080}"
CONSOLE_URL="${CONSOLE_URL%/}"
CONSOLE_TOKEN="${5:-}"
SCHEDULE_HOUR="${6:-9}"
DOWNLOAD_BASE_URL="${7:-}"
SCHEDULE_MINUTE="0"

INSTALL_BIN_DIR="/usr/local/bin"
TARGET_BIN="${INSTALL_BIN_DIR}/shadow-audit"
APP_SUPPORT_DIR="/Library/Application Support/ShadowAudit"
RUNNER_SCRIPT="${APP_SUPPORT_DIR}/run_audit.sh"
PLIST_PATH="/Library/LaunchDaemons/com.virgee.shadowaudit.plist"
LOG_FILE="/var/log/shadow-audit.log"

echo "=== ShadowAudit macOS Jamf Pro Deployment ==="
echo "Target Host: ${COMPUTER_NAME}"
echo "Console URL: ${CONSOLE_URL}"
echo "Scan Schedule: Daily at ${SCHEDULE_HOUR}:${SCHEDULE_MINUTE}"

# 3. Detect architecture
ARCH=$(uname -m)
if [[ "${ARCH}" == "arm64" ]]; then
    EXPECTED_BIN_NAME="shadow-audit-darwin-arm64"
    CONSOLE_BIN_PATH="arm64"
else
    EXPECTED_BIN_NAME="shadow-audit-darwin-x86_64"
    CONSOLE_BIN_PATH="x86_64"
fi
echo "Detected architecture: ${ARCH} (Target: ${EXPECTED_BIN_NAME})"

mkdir -p "${INSTALL_BIN_DIR}"
mkdir -p "${APP_SUPPORT_DIR}"
touch "${LOG_FILE}"
chmod 644 "${LOG_FILE}"

# 4. Locate or download binary
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
SOURCE_BIN=""

if [[ -f "${SCRIPT_DIR}/${EXPECTED_BIN_NAME}" ]]; then
    SOURCE_BIN="${SCRIPT_DIR}/${EXPECTED_BIN_NAME}"
elif [[ -f "${SCRIPT_DIR}/shadow-audit" ]]; then
    SOURCE_BIN="${SCRIPT_DIR}/shadow-audit"
elif [[ -n "${DOWNLOAD_BASE_URL}" ]]; then
    echo "Downloading ${EXPECTED_BIN_NAME} from ${DOWNLOAD_BASE_URL}..."
    SOURCE_BIN="$(mktemp /tmp/shadow-audit-bin.XXXXXX)"
    curl -fsSL --retry 3 --retry-delay 2 "${DOWNLOAD_BASE_URL%/}/${EXPECTED_BIN_NAME}" -o "${SOURCE_BIN}"
elif [[ -n "${CONSOLE_URL}" ]]; then
    echo "Downloading ${EXPECTED_BIN_NAME} from console (${CONSOLE_URL}/api/deploy/macos/${CONSOLE_BIN_PATH})..."
    SOURCE_BIN="$(mktemp /tmp/shadow-audit-bin.XXXXXX)"
    curl -fsSL --retry 3 --retry-delay 2 "${CONSOLE_URL}/api/deploy/macos/${CONSOLE_BIN_PATH}" -o "${SOURCE_BIN}"
fi

if [[ -n "${SOURCE_BIN}" && -f "${SOURCE_BIN}" ]]; then
    cp -f "${SOURCE_BIN}" "${TARGET_BIN}"
    chmod 755 "${TARGET_BIN}"
    chown root:wheel "${TARGET_BIN}"
    echo "Installed binary to ${TARGET_BIN}"
elif [[ -f "${TARGET_BIN}" ]]; then
    echo "Using existing binary already present at ${TARGET_BIN}"
else
    echo "[ERROR] Binary ${EXPECTED_BIN_NAME} not found locally or via download URL." >&2
    exit 1
fi

# 5. Write execution wrapper script
cat <<EOF > "${RUNNER_SCRIPT}"
#!/bin/bash
# ShadowAudit Scheduled Runner
export PATH="/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
APP_DIR="/Library/Application Support/ShadowAudit"
OUT_JSON="\${APP_DIR}/audit_results.json"
CONSOLE="${CONSOLE_URL}"
CONSOLE_TOKEN="${CONSOLE_TOKEN}"

# Run passive, read-only audit
/usr/local/bin/shadow-audit audit --output-file "\${OUT_JSON}" 2>&1 | tee -a /var/log/shadow-audit.log

# Upload results packet if console is configured
if [[ -f "\${OUT_JSON}" && -n "\${CONSOLE}" ]]; then
    CONSOLE="\${CONSOLE%/}"
    AUTH_HEADER=""
    if [[ -n "\${CONSOLE_TOKEN}" ]]; then
        AUTH_HEADER="Authorization: Bearer \${CONSOLE_TOKEN}"
    fi
    RESP_TMP="\$(mktemp /tmp/sa_drop_resp.XXXXXX)"
    HTTP_CODE=\$(curl -sS --retry 3 --retry-delay 2 -m 15 -o "\${RESP_TMP}" -w "%{http_code}" \\
         -X POST "\${CONSOLE}/api/drop" \\
         -H "Content-Type: application/json" \\
         \${AUTH_HEADER:+-H "\$AUTH_HEADER"} \\
         -d @"\${OUT_JSON}") || HTTP_CODE="000"
    if [[ "\${HTTP_CODE}" == "200" || "\${HTTP_CODE}" == "201" ]]; then
        echo "[\$(date -u +%Y-%m-%dT%H:%M:%SZ)] Uploaded audit drop to \${CONSOLE}/api/drop (HTTP \${HTTP_CODE})" >> /var/log/shadow-audit.log
    else
        echo "[\$(date -u +%Y-%m-%dT%H:%M:%SZ)] ERROR uploading audit drop to \${CONSOLE}/api/drop (HTTP \${HTTP_CODE}): \$(cat "\${RESP_TMP}" 2>/dev/null)" >> /var/log/shadow-audit.log
    fi
    rm -f "\${RESP_TMP}"
fi
EOF

chmod 750 "${RUNNER_SCRIPT}"
chown root:wheel "${RUNNER_SCRIPT}"
echo "Configured runner script at ${RUNNER_SCRIPT}"

# 6. Install LaunchDaemon Plist
cat <<EOF > "${PLIST_PATH}"
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.virgee.shadowaudit</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/bash</string>
        <string>${RUNNER_SCRIPT}</string>
    </array>
    <key>StartCalendarInterval</key>
    <dict>
        <key>Hour</key>
        <integer>${SCHEDULE_HOUR}</integer>
        <key>Minute</key>
        <integer>${SCHEDULE_MINUTE}</integer>
    </dict>
    <key>RunAtLoad</key>
    <false/>
    <key>StandardOutPath</key>
    <string>${LOG_FILE}</string>
    <key>StandardErrorPath</key>
    <string>${LOG_FILE}</string>
    <key>AbandonProcessGroup</key>
    <true/>
</dict>
</plist>
EOF

chmod 644 "${PLIST_PATH}"
chown root:wheel "${PLIST_PATH}"

# 7. Register / Bootstrap LaunchDaemon
# Unload previous instance if present
launchctl bootout system/com.virgee.shadowaudit 2>/dev/null || launchctl unload "${PLIST_PATH}" 2>/dev/null || true

# Bootstrap modern launchd daemon
if launchctl bootstrap system "${PLIST_PATH}" 2>/dev/null; then
    echo "Registered LaunchDaemon com.virgee.shadowaudit (bootstrap)"
else
    launchctl load "${PLIST_PATH}" 2>/dev/null || true
    echo "Registered LaunchDaemon com.virgee.shadowaudit (load)"
fi

# 8. Trigger initial background baseline scan
nohup /bin/bash "${RUNNER_SCRIPT}" >/dev/null 2>&1 &
echo "Initial baseline audit launched in background."
echo "=== Deployment Completed Successfully ==="
exit 0
