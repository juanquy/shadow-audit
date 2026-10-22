# ShadowAudit — Endpoint AI & MCP Auditor + ISO 42001 Compliance Evidence

**ShadowAudit** bridges the gap between what developers actually run on their workstations (MCP servers, local LLM runtimes, AI IDEs, CLI agents, browser extensions) and the audit-ready compliance evidence required by enterprise customers, GRC platforms (Vanta, Drata), and security frameworks (**ISO/IEC 42001**, **NIST AI RMF**, **SOC 2 Type II**).

---

## Capabilities

### 🔍 Pivot A: Developer Endpoint Footprint Discovery
- **Model Context Protocol (MCP) Auditor**:
  - Automatically discovers configurations for Cursor (`~/.cursor/mcp.json`), Claude Desktop (`claude_desktop_config.json`), Windsurf (`mcp_config.json`), and project workspaces (`.mcp.json`, `.vscode/mcp.json`).
  - Audits servers for:
    - **Unpinned package execution** (`npx -y @modelcontextprotocol/...@latest` or unpinned package runners prone to tool poisoning)
    - **High-privilege tool exposure** (`bash`, `sh`, `powershell`, database CLIs, `docker`, `kubectl`)
    - **Plaintext credentials & secrets** in environment variables
    - **Unapproved custom servers** outside IT policy
- **Local AI Models & Agent CLI Scanner**:
  - Detects active local inference server ports: Ollama (`11434`), LM Studio (`1234`), LocalAI (`8080`), vLLM (`8000`).
  - Discovers installed autonomous and pair-programming CLI agents (`claude`, `aider`, `goose`, `openclaw`, `codex`).
  - Maps local model cache directories (`~/.ollama/models`, `~/.cache/lm-studio`, etc.).
- **Browser Extension & Key Leakage Auditor**:
  - Scans Chrome, Edge, and Brave extension profiles for known Shadow AI extensions without requiring an in-browser plugin.
  - Flags unmanaged developer provider keys (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, etc.).
- **Process Scanner**:
  - Scans active process command-lines cross-referencing company policy metadata.

---

### 🛡️ Pivot B: AI-BOM & ISO 42001 Compliance Evidence Pack
- **CycloneDX ML-BOM Generator**:
  - Exports a standardized `ai_bom.json` conforming to CycloneDX v1.5 specification listing every model, tool, and MCP server.
- **ISO 42001 & NIST AI RMF Attestation**:
  - Maps every finding to:
    - **ISO/IEC 42001:2023** (Annex A.4.2 AI System Inventory, A.6.2.6 Data Governance, A.7 Third-Party AI Risk, A.9 Operational Security)
    - **NIST AI RMF 1.0** (MAP 1.1, MAP 1.5, GOVERN 1.2)
    - **SOC 2 Type II** (CC6.1, CC6.6)
  - Signs the evidence with a **cryptographic SHA-256 seal** to guarantee tamper-evidence for auditors.

---

## Quickstart

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run local endpoint audit (Processes + MCP + Local AI + Extensions)
python -m shadow_audit audit

# 3. Export standalone CycloneDX AI-BOM
python -m shadow_audit aibom --out audit_output/ai_bom.json

# 4. Generate signed ISO 42001 / NIST AI RMF compliance evidence
python -m shadow_audit compliance

# 5. Fleet / MDM Deployment (Option A - Zero-Cloud Small Business Packaging)
# Run on employee laptops via Jamf / Intune / Kandji / Run Script:
./scripts/collect_workstation.sh ./fleet_audits

# 6. Consolidate entire fleet into Master Company Compliance Certificate:
python -m shadow_audit consolidate --dir ./fleet_audits --license "<YOUR_OFFLINE_LICENSE_KEY>"

# 7. Generate or verify offline license keys (Airgapped / Zero Call-Home):
python -m shadow_audit license create --company "Acme Corp" --tier growth --seats 50
python -m shadow_audit license verify --key "<KEY>"
```

---

## Output Artifacts

When you run `python -m shadow_audit audit`, the following artifacts are generated:

| File | Purpose |
| :--- | :--- |
| `audit_output/iso42001_evidence.md` | Executive auditor-ready compliance report with SHA-256 seal. |
| `audit_output/iso42001_evidence.json` | Machine-readable compliance evidence pack with framework control mappings. |
| `audit_output/ai_bom.json` | CycloneDX v1.5 machine-readable AI Bill of Materials. |
| `audit_output/audit_results.json` | Unified JSON risk register of all findings. |
| `audit_output/audit_results.csv` | Spreadsheet export for security reviews. |
| `dashboard/index.html` | Zero-dependency live dashboard with AI-BOM & findings table. |

---

## Testing

Run unit tests across all monitors, AI-BOM generator, and cryptographic attestation:

```bash
python -m pytest tests -q
```
