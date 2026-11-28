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
- **Read-Only CVE & Runtime Version Auditor**:
  - Captures installed versions of AI runtimes (`ollama`, `vllm`, `llama.cpp`), MCP npm/uvx packages, Python ML libraries, and key OS packages alongside local listening port context — matched 100% offline against the bundled CISA KEV catalog.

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

### 🧠 All Tiers: AXIOM Dual-Model Triage (Shadow AI + Endpoint CVE)
- **Available Across All Tiers (Day 1)**:
  - Pre-trained AXIOM dual-model inference is unlocked across **Community**, **Startup**, **Growth**, **Enterprise**, and **Partner** installations from the very first endpoint.
- **Two Dedicated Multi-Stream Models (Never Merged Into Shared Weights)**:
  - **`shadow_audit` (4-Stream Shadow AI & MCP)**: Fuses `mcp`, `local_ai`, `extensions`, and `processes` into `analyst_queue.json`.
  - **`cve_triage` (3-Stream Active CVE Exploitation)**: Fuses `asset_manifest`, `advisory` (offline CISA KEV), and `telemetry` into `cve_triage_queue.json`.
- **Air-Gapped Local ONNX Sidecar + Zero-Dependency CPU Fallback**:
  - Connects over loopback (`AXIOM_SERVER_URL=http://127.0.0.1:8000`, stdlib `urllib.request`) to `axiom-engine serve --backend onnx` (`~2.2 ms`/req on CPU) so workstation binaries stay `< 15 MB` with zero PyTorch/ONNX bloat, falling back automatically to embedded `neural-slot-simd` when no sidecar is running.
- **Calibrated Confidence, Conformal Abstention & OOD Drift Detection**:
  - Surfaces calibrated probabilities, finite-sample split-conformal abstentions (`abstain`), and slot-space Out-of-Distribution drift flags (`is_ood`) directly in the Console UI so borderline or novel telemetry is routed to human review rather than silently dismissed.
- **Custom BYOD Retraining Gate**:
  - Enforces statistical thresholds ($\ge 500$ endpoints, $\ge 2,000$ labeled human dispositions, $\ge 15\%$ class balance, $\ge 14$ days collection) exclusively before triggering custom on-premise weight fine-tuning (`shadow_audit triage train`).
- **Strict Compliance Decoupling (Invariant 3)**:
  - Triage outputs write strictly to `analyst_queue.json` and `cve_triage_queue.json`; ISO 42001 evidence seals (`seal_version: 2`) remain 100% deterministic and untouched by ML.

---

### 👥 Enterprise Access Control, Passwords & MFA
- **Multi-Administrator Identity & RBAC**:
  - Provision and manage administrator accounts with Role-Based Access Control (`Super Administrator`, `Security Analyst`, `Compliance Auditor`).
  - Passwords hashed using salted **PBKDF2-HMAC-SHA256 with 100,000 iterations** (100% native standard library; zero external runtime or C-dependencies).
- **Standard Multi-Factor Authentication (RFC 6238 TOTP)**:
  - Supports **Google Authenticator**, **Microsoft Authenticator**, **Apple Passwords**, **1Password**, and **Authy**.
  - Provides scannable Base32 secret setup and **8 one-time emergency backup recovery codes**.
- **Administrator Management Portal**:
  - Super Admin console to **invite new administrators via email** with secure 48-hour onboarding links.
  - 1-click **Password Reset** and **MFA Reset** (clears lost authenticator devices).
  - 1-click **Account Revocation** that instantly terminates all active sessions.
  - **Tamper-evident Security Audit Log** recording all administrative actions.
- **Asymmetric Credential Separation**:
  - Ephemeral user session tokens (`sat_sess_*`).
  - Master Service Key (`sat_live_*`) for headless automation and CI/CD.
  - Separate **write-only agent drop token** (`sat_drop_*`) distributed to workstations—workstation agents can never view reports or access management settings.

---

## 🏛️ System Architecture: Server / Agent Model

ShadowAudit operates on a **Dual-Mode Single Binary Architecture**. The same lightweight binary (`< 15 MB`, zero external dependencies) or Python package can run in **Server Mode** or **Agent Mode**:

```
                       ┌────────────────────────────────────────┐
                       │     Central Governance Appliance       │
                       │       (Linux or Windows Server)        │
                       │                                        │
                       │ • Console Web UI: http://host:8080/    │
                       │ • Direct Agent Download Center         │
                       │ • Silent Ingestion: POST /api/drop     │
                       │ • AXIOM Neural Triage & ISO 42001 Seal │
                       └───────────────────▲────────────────────┘
                                           │
                    HTTPS / HTTP Drop Transmission (Bearer Token)
                                           │
             ┌─────────────────────────────┼─────────────────────────────┐
             │                             │                             │
  ┌──────────┴──────────┐       ┌──────────┴──────────┐       ┌──────────┴──────────┐
  │ Windows Workstation │       │  macOS Workstation  │       │  Linux Workstation  │
  │ • Standalone .exe   │       │ • Standalone binary │       │ • Standalone binary │
  │ • Intune .intunewin │       │ • Jamf Pro LaunchD  │       │ • Ansible / systemd │
  └─────────────────────┘       └─────────────────────┘       └─────────────────────┘
```

> 💡 **Important for Administrators:** You only need to download the **Server Appliance Package** (`shadow-audit-server-linux-x86_64.tar.gz` or `shadow-audit-server-windows-x64.zip`). You do **not** need to manually download all individual client agent packages from GitHub. Once the server is running, it hosts the Web Console and serves all agent binaries directly to your fleet.

---

## 🚀 Administrator Guide: 3-Step Fleet Deployment

### Step 1: Deploy the Central Server Appliance (Only Done Once)

Download the Server Appliance Package from the latest [GitHub Release](https://github.com/virgee-llc/shadow-audit/releases/latest):

#### On Linux Server / VM (Ubuntu, Debian, RHEL, Rocky):
```bash
# 1. Extract the server appliance package
tar -xzf shadow-audit-server-linux-x86_64.tar.gz
cd shadow-audit-server-linux-x86_64

# 2. Run the automated 1-step systemd installer
sudo ./install-server.sh
```
*This creates the `shadowaudit` system user, installs the binary to `/usr/local/bin/shadow-audit`, configures `/etc/systemd/system/shadow-audit.service`, starts the web console on port `8080`, and pre-caches client agent packages.*

#### On Windows Server:
Extract `shadow-audit-server-windows-x64.zip` and run in an Administrator PowerShell prompt:
```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force
.\install-server.ps1
```
*This configures an automated Windows startup task, creates the data directories, and opens Windows Firewall port 8080.*

---

### Step 2: Open the Server Console in Your Browser

Navigate to **`http://<server-ip>:8080/`** in any web browser:
1. **Sign In**: Log in using the initial Super Admin account (`admin@shadowaudit.local` and initial password printed in the terminal startup banner, or pre-configured via `SHADOW_AUDIT_INITIAL_ADMIN_EMAIL`/`SHADOW_AUDIT_INITIAL_ADMIN_PASSWORD`). You can also authenticate using the Master Service Key found in `fleet_audits/.console_token`.
2. **Enable MFA**: Click **"🔐 Enable MFA"** in the top header to pair your authenticator app (Google Authenticator, Microsoft Authenticator, 1Password, Authy) and save your 8 backup recovery codes.
3. **Manage Admins**: Go to the **"👥 Administrator Security & MFA"** tab to invite colleagues, assign roles (`Super Administrator`, `Security Analyst`, `Compliance Auditor`), or manage credentials.
4. **Deploy Fleet**: Click the **"🚀 Fleet Deployment"** tab to view direct agent download packages and copy 1-line enrollment commands pre-populated with your server's IP and write-only drop token.

---

### Step 3: Deploy Agents to Workstations (Choose Your Method)

#### Method A: Small Business / Manual 1-Click Install (.exe)
1. In the web console, click **Download Windows .exe** (`shadow-audit-windows-x64.exe`).
2. Run it on the employee laptop to enroll:
   ```cmd
   shadow-audit-windows-x64.exe install-agent --console-url "http://<server-ip>:8080" --token "<INGEST_TOKEN>"
   ```

#### Method B: 1-Line Quick Command (Zero File Copying)
Open PowerShell or Terminal on the employee laptop and execute the command copied directly from your server console:

- **Windows Workstations (PowerShell)**:
  ```powershell
  irm "http://<server-ip>:8080/api/deploy/windows/install.ps1?token=<INGEST_TOKEN>" | iex
  ```
- **macOS / Linux Workstations (Bash)**:
  ```bash
  curl -fsSL "http://<server-ip>:8080/api/deploy/linux/install.sh?token=<INGEST_TOKEN>" | sh
  ```
*The endpoint downloads the agent binary directly from your server, executes the $< 1\text{ ms}$ read-only audit, silently transmits the report back to your server (`POST /api/drop`), and cleans up.*

#### Method C: Enterprise Fleet Deployment (Microsoft Intune or Jamf Pro)
- **Microsoft Intune**: In the server web UI, click **Download shadow-audit.intunewin**. Upload it to the Microsoft Intune Admin Center as a Win32 App, and paste the install command provided in the UI.
- **Jamf Pro (macOS)**: In the server web UI, copy the Jamf deployment script and LaunchDaemon plist to schedule automated daily audits across all Macs.
- **Ansible (Linux)**: Run `ansible-playbook -i inventory.ini playbook.yml -e "console_url=http://<server-ip>:8080 console_token=<INGEST_TOKEN>"` to audit all Linux servers or developer machines.

---

## 🛠️ Direct Binary & CLI Quickstart (Local Workstation Scan)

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

# 7. Consolidate fleet with AXIOM Multi-Stream Triage:
python -m shadow_audit consolidate --dir ./fleet_audits --triage

# 8. Inspect AXIOM Training Readiness Meter or View Prioritized Queue:
python -m shadow_audit triage status
python -m shadow_audit triage queue

# 9. Activate or verify an offline license key (Airgapped Ed25519):
python -m shadow_audit license activate "<KEY>"
python -m shadow_audit license verify --key "<KEY>"
# (Licenses are issued by the vendor only -- see scripts/issue_license.py; the CLI cannot mint them.)
```

---

## Output Artifacts

When you run `shadow_audit audit` or `shadow_audit consolidate`, the following artifacts are generated:

| File | Purpose |
| :--- | :--- |
| `audit_output/iso42001_evidence.md` | Executive auditor-ready compliance report with SHA-256 seal (v2). |
| `audit_output/iso42001_evidence.json` | Machine-readable compliance evidence pack with framework control mappings. |
| `audit_output/ai_bom.json` | CycloneDX v1.5 machine-readable AI Bill of Materials. |
| `audit_output/analyst_queue.json` | Prioritized Shadow AI & MCP triage queue generated by AXIOM (`shadow_audit`) with stream attention, conformal abstention, and OOD flags. |
| `audit_output/cve_triage_queue.json` | Prioritized Endpoint CVE active-exploitation triage queue generated by AXIOM (`cve_triage`) + offline CISA KEV matching. |
| `audit_output/audit_results.json` | Unified JSON risk register of all findings. |
| `audit_output/audit_results.csv` | Spreadsheet export for security reviews. |
| `dashboard/index.html` | Zero-dependency live dashboard with AI-BOM, findings, live seal, and AXIOM stream visualizer. |

To inspect your local compliance dashboard:
```bash
# Open in your default browser
xdg-open dashboard/index.html   # Linux
open dashboard/index.html       # macOS
```

---

## Commercial Licensing Architecture

ShadowAudit uses **offline asymmetric Ed25519 cryptographic tokens (`SA2`)** with zero network call-home:
- The public verification key is embedded in client binaries; the private signing key exists only as a Cloudflare Worker secret and in offline vendor custody. There is no fallback key in the codebase, and the CLI has no `license create` command.
- Distributed binaries can be executed in airgapped environments without any reverse-engineering risk of licensing secrets.
- Legacy symmetric `SA1` tokens are retired and rejected (their shared secret had to ship in every client).

| Tier | Capacity | Intended Audience |
| :--- | :--- | :--- |
| **Community** | Up to 5 seats | Free evaluation and developer workstation scanning. |
| **Startup** | Up to 25 seats | High-growth startups needing ISO 42001/SOC 2 readiness. |
| **Growth** | Up to 100 seats | Mid-market tech teams deploying developer agents at scale. |
| **Enterprise** | Custom (100+ seats) | Large organizations requiring custom seat governance and SLA guarantees. |
| **Partner** | Unlimited clients | vCISOs, MSPs, and ISO 42001 audit consultants. |

Instant checkout and license issuance available at **[`sai.freshbeats.ai`](https://sai.freshbeats.ai)**.

---

## Testing & Verification

Run the full automated test suite (81 unit, integration, seal determinism, triage, licensing, MDM packager, server security, and binary execution tests):

```bash
python -m pytest tests -v
```

---

## License

ShadowAudit is distributed under a dual open-core model (see [`LICENSE`](./LICENSE)):
- **MIT License**: Core local workstation scanner, multi-surface discovery, and CycloneDX AI-BOM generator.
- **Virgee Commercial License**: Central Appliance Console, Multi-Workstation Fleet Consolidation, AXIOM Neural Triage & Retraining, and MDM Packaging.
