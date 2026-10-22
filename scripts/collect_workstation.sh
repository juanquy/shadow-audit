#!/usr/bin/env bash
# ==============================================================================
# ShadowAudit — Zero-Install Silent Collector for MDM / IT (Jamf, Intune, Kandji)
# ==============================================================================
# Usage in Jamf / Intune / Kandji as a Run Script:
#   curl -sL https://internal.company.com/shadow-audit/collect.sh | bash
# Or execute locally:
#   ./scripts/collect_workstation.sh
# ==============================================================================
set -euo pipefail

DEST_DIR="${1:-./fleet_audits}"
mkdir -p "$DEST_DIR"

HOSTNAME=$(hostname -s 2>/dev/null || hostname || echo "unknown-host")
TIMESTAMP=$(date -u +"%Y%m%d_%H%M%SZ")
OUT_FILE="${DEST_DIR}/audit_${HOSTNAME}_${TIMESTAMP}.json"

echo "[ShadowAudit] Running endpoint AI and MCP audit on host: ${HOSTNAME}..."

if command -v python3 >/dev/null 2>&1; then
    # Run ShadowAudit audit command and pipe JSON output
    python3 -m shadow_audit audit >/dev/null 2>&1 || true
    
    # Package host findings and AI-BOM into fleet packet
    if [ -f "audit_output/audit_results.json" ] && [ -f "audit_output/ai_bom.json" ]; then
        python3 -c "
import json
res = json.load(open('audit_output/audit_results.json'))
bom = json.load(open('audit_output/ai_bom.json'))
packet = {
    'host': '${HOSTNAME}',
    'timestamp': '${TIMESTAMP}',
    'company': res.get('company', 'Acme Corp'),
    'summary': res.get('summary', {}),
    'findings': res.get('findings', []),
    'aibom': bom
}
with open('${OUT_FILE}', 'w') as fh:
    json.dump(packet, fh, indent=2)
"
        echo "[ShadowAudit] Successfully recorded audit to: ${OUT_FILE}"
        exit 0
    fi
fi

echo "[ShadowAudit] Error: Python 3 and ShadowAudit must be available on the path." >&2
exit 1
