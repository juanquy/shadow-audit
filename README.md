# ShadowAudit — Endpoint AI & MCP Auditor + ISO 42001 Compliance Evidence

[![CI](https://github.com/virgee-llc/shadow-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/virgee-llc/shadow-audit/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CycloneDX 1.5](https://img.shields.io/badge/CycloneDX-v1.5_ML--BOM-7c3aed.svg)](https://cyclonedx.org)
[![ISO/IEC 42001](https://img.shields.io/badge/ISO%2FIEC_42001-Compliant_Attestation-0284c7.svg)](https://www.iso.org/standard/81230.html)
[![NIST AI RMF](https://img.shields.io/badge/NIST_AI_RMF-MAP_%26_GOVERN-059669.svg)](https://www.nist.gov/itl/ai-risk-management-framework)

**ShadowAudit** bridges the gap between what developers actually run on their workstations (MCP servers, local LLM runtimes, AI IDEs, CLI agents, browser extensions) and the audit-ready compliance evidence required by enterprise customers, GRC platforms (Vanta, Drata), and security frameworks (**ISO/IEC 42001:2023**, **NIST AI RMF 1.0**, **SOC 2 Type II**).

Designed around **four inviolable architectural invariants**:
1. **Zero Data Egress (Strict Airgap)**: Local execution only; no telemetry or data ever leaves the endpoint.
2. **Read-Only Inspection**: Zero process killing, code injection, or configuration tampering.
3. **Canonical Determinism**: Content-addressed AI-BOM schemas and immutable SHA-256 evidence seals (`seal_version: 2`).
4. **Decoupled Architecture**: Workstation discovery is completely independent of aggregation.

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
  - Maps local model cache directories (`~/.ollama/models`, `~/.cache/lm-studio`, `~/.cache/huggingface/hub`).
- **Browser Extension & Key Leakage Auditor**:
  - Scans Chrome, Edge, and Brave extension profiles for known Shadow AI extensions without requiring an in-browser plugin.
  - Flags unmanaged developer provider keys (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, etc.).
- **Process Scanner**:
  - Scans active process command-lines cross-referencing company policy metadata.

---

### 🛡️ Pivot B: AI-BOM & ISO 42001 Compliance Evidence Pack
- **CycloneDX ML-BOM Generator**:
  - Exports a standardized `ai_bom.json` conforming to CycloneDX v1.5 specification with deterministic content-addressed serial numbers (`urn:uuid:...`).
- **ISO 42001 & NIST AI RMF Attestation**:
  - Maps every finding to:
    - **ISO/IEC 42001:2023** (Annex A.4.2 AI System Inventory, A.6.2.6 Data Governance, A.7 Third-Party AI Risk, A.9 Operational Security)
    - **NIST AI RMF 1.0** (MAP 1.1, MAP 1.5, GOVERN 1.2)
    - **SOC 2 Type II** (CC6.1, CC6.6)
  - Signs the evidence with an immutable **SHA-256 seal (v2)** to guarantee tamper-evidence and reproducible period-over-period auditing.

---

## Standalone Zero-Python Quickstart

ShadowAudit compiles into a standalone, single-binary executable (< 15 MB) that requires **zero Python runtime** or virtual environment:

```bash
# Run local multi-surface audit
./dist/shadow-audit-linux-x86_64 audit

# Export CycloneDX AI-BOM
./dist/shadow-audit-linux-x86_64 aibom --out audit_output/ai_bom.json

# Generate ISO 42001 / NIST AI RMF compliance evidence pack
./dist/shadow-audit-linux-x86_64 compliance

# Build the binary locally on any OS
./scripts/build_binaries.sh
```

---

## Python Quickstart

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

# 7. Generate or verify offline license keys (Airgapped Ed25519):
python -m shadow_audit license create --company "Acme Corp" --tier growth --seats 50 --format SA2
python -m shadow_audit license verify --key "<KEY>"
```

---

## Output Artifacts

When you run `shadow_audit audit`, the following artifacts are generated:

| File | Purpose |
| :--- | :--- |
| `audit_output/iso42001_evidence.md` | Executive auditor-ready compliance report with SHA-256 seal (v2). |
| `audit_output/iso42001_evidence.json` | Machine-readable compliance evidence pack with framework control mappings. |
| `audit_output/ai_bom.json` | CycloneDX v1.5 machine-readable AI Bill of Materials. |
| `audit_output/audit_results.json` | Unified JSON risk register of all findings. |
| `audit_output/audit_results.csv` | Spreadsheet export for security reviews. |
| `dashboard/index.html` | Zero-dependency live dashboard with AI-BOM, findings, and live seal verification. |

To inspect your local compliance dashboard:
```bash
# Open in your default browser
xdg-open dashboard/index.html   # Linux
open dashboard/index.html       # macOS
```

---

## Commercial Licensing Architecture

ShadowAudit uses **offline asymmetric Ed25519 cryptographic tokens (`SA2`)** with zero network call-home:
- The public verification key is embedded in client binaries; private signing keys reside strictly in airgapped vendor key custody.
- Distributed binaries can be executed in airgapped environments without any reverse-engineering risk of licensing secrets.
- Full backwards compatibility with legacy symmetric tokens (`SA1`).

| Tier | Capacity | Intended Audience |
| :--- | :--- | :--- |
| **Startup** | Up to 25 seats | High-growth startups needing ISO 42001/SOC 2 readiness. |
| **Growth** | Up to 100 seats | Mid-market tech teams deploying developer agents at scale. |
| **Partner** | Unlimited clients | vCISOs, MSPs, and ISO 42001 audit consultants. |
| **Community** | Up to 5 seats | Unlicensed open-source development use. |

---

## Testing & Verification

Run the full automated test suite (49 unit, integration, seal determinism, and binary execution tests):

```bash
python -m pytest tests -v
```
