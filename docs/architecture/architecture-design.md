# Architecture Design Document: ShadowAudit
*Local-First Endpoint AI & MCP Governance Engine*

**Version:** 1.0.0  
**Status:** Approved  
**Author:** Winston (BMad System Architect) & Juan  
**Date:** 2026-10-22  
**Target:** macOS (Darwin ARM64/x86_64), Linux (x86_64), Windows 10/11  

---

## 1. System Overview & Architectural Invariants

ShadowAudit is designed around **four inviolable architectural invariants**:
1. **Zero Data Egress (Strict Airgap)**: The core audit engine never initiates outbound network connections to any third party or vendor server. All processing, parsing, threat analysis, and cryptographic sealing occur on local memory and disk.
2. **Read-Only Inspection**: The scanner interacts with the host operating system strictly through passive file reads, read-only process iterations, and ephemeral loopback socket connections (`connect_ex`). It never alters, kills, or injects into customer processes or configuration files.
3. **Canonical Determinism**: Identical host states and finding inputs must produce bit-for-bit identical CycloneDX AI-BOM schemas and SHA-256 seal digests, enabling reliable compliance auditing over time.
4. **Decoupled Architecture**: Workstation discovery is completely independent of aggregation. Individual audit packets can be collected asynchronously and consolidated on an airgapped central workstation without shared infrastructure.

```
+-----------------------------------------------------------------------------------------+
|                                 SHADOWAUDIT ARCHITECTURE                                |
+-----------------------------------------------------------------------------------------+

           [ WORKSTATION LAYER ]                              [ CONSOLIDATION LAYER ]

  +---------------------------------------+
  | scripts/collect_workstation.sh (MDM)  |
  +---------------------------------------+
                     |
                     v
  +---------------------------------------+
  |        shadow_audit audit CLI         |
  +---------------------------------------+
                     |
         +-----------+-----------+
         |                       |
         v                       v
  +--------------+       +---------------+
  |   Pivot A    |       |    Pivot B    |
  | (Monitors)   |       |  (Compliance) |
  +--------------+       +---------------+
  | • MCP Config |       | • CycloneDX   |
  | • Local Port |       |   AI-BOM v1.5 |
  | • Agent CLI  |       | • ISO 42001   |
  | • Extension  |       |   Control Map |
  | • Process    |       | • SHA-256 Seal|
  +--------------+       +---------------+
         |                       |
         +-----------+-----------+
                     |
                     v
  +---------------------------------------+             +---------------------------------+
  |        Local Workstation Packet       |             |   Offline Cryptographic Token   |
  |     (audit_output/audit_results.json) |             |  (HMAC-SHA256 / Ed25519 Token)  |
  +---------------------------------------+             +---------------------------------+
                     \                                                  /
                      \                                                /
                       v                                              v
           +--------------------------------------------------------------+
           |                 shadow_audit consolidate                     |
           |             (Master Company Fleet Aggregator)                |
           +--------------------------------------------------------------+
                                          |
                         +----------------+----------------+
                         |                                 |
                         v                                 v
           +----------------------------+    +----------------------------+
           |   Company-Wide AI-BOM      |    | Master Fleet Compliance    |
           | (company_ai_bom.json v1.5) |    | Certificate (.md & .json)  |
           +----------------------------+    +----------------------------+
```

---

## 2. Core Subsystems & Component Specifications

### 2.1 Subsystem 1: Endpoint Discovery Engine (Pivot A)
Located in `shadow_audit/monitors/`:

1. **`MCPMonitor` (`mcp_monitor.py`)**:
   - **Target Paths**: `~/.cursor/mcp.json`, `~/.codeium/windsurf/mcp_config.json`, `claude_desktop_config.json` (macOS Library, Linux `.config`, Windows `%APPDATA%`), `.mcp.json`, `.vscode/mcp.json`.
   - **Parser**: Safe JSON deserializer with fault tolerance (`FR-CORE-ERR`).
   - **Audit Pipeline**:
     - *Supply Chain Rule*: Flags unpinned package invocations (`npx`, `uvx`, `bunx` with missing `@<semver>` or `@latest`).
     - *Privilege Escalation Rule*: Flags high-risk binaries (`bash`, `sh`, `zsh`, `powershell`, `docker`, `kubectl`, `psql`, `sqlite3`).
     - *Secret Inspection Rule*: Regex matches for plaintext provider API keys in `env` blocks.
     - *Policy Crosswalk*: Flags unapproved custom servers against `config/policy.yaml`.
2. **`LocalAIMonitor` (`local_ai_monitor.py`)**:
   - **Port Scanner**: Performs non-blocking, ephemeral loopback TCP socket connection checks (`connect_ex`) against `11434` (Ollama), `1234` (LM Studio), `8080` (LocalAI), `8000` (vLLM) with a 200ms timeout.
   - **Binary Resolver**: `shutil.which` verification for known CLI coding tools (`claude`, `aider`, `goose`, `openclaw`, `codex`).
   - **Model Repository Scanner**: Passive filesystem checks for model weight storage (`~/.ollama/models`, `~/.cache/lm-studio`, `~/.cache/huggingface/hub`).
3. **`ExtensionAndEnvMonitor` (`extension_monitor.py`)**:
   - **Profile Inspector**: Resolves standard browser extension storage paths across Chrome, Chromium, Brave, and Edge.
   - **Zero-Plugin Manifest Extraction**: Reads installed `manifest.json` files on disk, comparing extension IDs and descriptions against the Shadow AI catalog. Implements graceful degradation when macOS TCC blocks profile reads.
   - **Environment Auditor**: Inspects active process `os.environ` for unmanaged API tokens (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`).
4. **`ProcessMonitor` (`process_monitor.py`)**:
   - **Process Table Reader**: Cross-platform snapshot using `psutil.process_iter(["name", "cmdline"])` with fallback to native `ps axo comm=` / `tasklist`.
   - **Policy Metadata Linker**: Maps matched process tokens back to exact `Policy` names, notes, and severity levels.

---

### 2.2 Subsystem 2: Compliance, AI-BOM & Attestation Engine (Pivot B)
Located in `shadow_audit/aibom.py` and `shadow_audit/compliance.py`:

1. **`aibom.py`**:
   - **Standard**: CycloneDX v1.5 JSON specification (Machine Learning Bill of Materials).
   - **Component Taxonomy**:
     - `machine-learning-model`: Local inference servers (`port`) and weights on disk (`cache`).
     - `application`: MCP servers, agent CLIs, IDEs, browser extensions, active process commands.
   - **Properties**: Stores configuration path, approval status, privilege parameters, and environment references.
2. **`compliance.py`**:
   - **Control Crosswalk**: Maps findings deterministically to regulatory standards:
     - *ISO/IEC 42001:2023*: Controls A.4.2 (Inventory), A.6.2.6 (Data & Key Governance), A.7 (Supply Chain), A.9 (Agentic Operational Security).
     - *NIST AI RMF 1.0*: MAP 1.1, MAP 1.5, GOVERN 1.2.
     - *SOC 2 Type II*: CC6.1 (Logical Access), CC6.6 (Endpoint Software Authorization).
   - **Cryptographic Seal**: Computes a canonical SHA-256 digest over the sorted JSON representation of the audit metadata, AI-BOM serial, and findings list:
     $$\text{Seal} = \text{SHA256}(\text{CanonicalJSON}(\text{Metadata} + \text{Findings}))$$

---

### 2.3 Subsystem 3: Fleet Aggregation & Airgapped Licensing
Located in `shadow_audit/consolidator.py` and `shadow_audit/licensing.py`:

1. **`consolidator.py`**:
   - **Batch Ingestion**: Reads all `audit_*.json` files deposited by the silent collector script (`scripts/collect_workstation.sh`).
   - **Deduplication Engine**: Merges identical MCP servers, model runtimes, and extensions across hosts into a unified company AI-BOM while maintaining per-host attribution tags.
   - **Master Fleet Certificate**: Emits `fleet_compliance_certificate.md` and `fleet_compliance_certificate.json` sealed with a master fleet SHA-256 digest.
2. **`licensing.py`**:
   - **Cryptographic Offline Verification**: Validates license tokens formatted as `SA1.<payload_b64>.<signature>`.
   - **Airgapped Assurance**: Completely self-contained; no network call-home is ever made. Enforces company identity, expiration timestamp, and seat thresholds (`startup`: 25, `growth`: 100, `partner`: unlimited).

---

## 3. Data Flow Architecture

```
[Developer Laptop]
   │
   ├─► MCPMonitor ──────────┐
   ├─► LocalAIMonitor ──────┼─► Unified Risk Register (audit_results.json)
   ├─► ExtensionMonitor ────┤
   └─► ProcessMonitor ──────┘
                                    │
                                    ├─► aibom.py ─────────► ai_bom.json (CycloneDX v1.5)
                                    │
                                    └─► compliance.py ────► iso42001_evidence.md & .json
                                                               (SHA-256 Sealed)
                                                                    │
                                                                    ▼
                                                       [MDM Collector: collect.sh]
                                                                    │
                                                                    ▼
                                                         ./fleet_audits/ directory
                                                                    │
                                                                    ▼
                                                       [shadow_audit consolidate]
                                                                    │
                                    ┌───────────────────────────────┴──────────────────────────────┐
                                    ▼                                                              ▼
                        Master Company AI-BOM                                    Master Fleet Compliance Certificate
                       (company_ai_bom.json)                                    (fleet_compliance_certificate.md/json)
```

---

## 4. Security Architecture & Threat Model

| Threat | Impact | Mitigation Strategy |
| :--- | :--- | :--- |
| **Data Exfiltration** | Exposure of customer source code or tokens. | Architectural invariant: zero network egress. Scanner operates 100% locally. |
| **Credential Leakage in Logs** | Plaintext API keys logged to audit files. | In-memory token masking (`sk-12...34`) prior to writing any report or JSON artifact. |
| **System Interference** | Accidental termination of developer processes. | Strict read-only interaction. Scanner never kills processes or modifies config files. |
| **License Forgery** | Unauthorized activation of software. | HMAC-SHA256 signature verification over base64-encoded JSON payload with expiry checking. |
| **Audit Log Tampering** | Manipulating findings to fool compliance auditors. | Deterministic SHA-256 seal computed over canonical JSON payload. Any file modification breaks verification. |

---

## 5. Technology Stack & Dependencies

- **Language**: Python 3.9+ (cross-platform standard)
- **Core Dependencies**:
  - `PyYAML >= 6.0`: Configuration and policy parsing
  - `psutil >= 5.9`: Cross-platform process and system inspection
  - Standard Library: `hashlib`, `hmac`, `socket`, `json`, `pathlib`, `argparse`, `shutil`
- **Distribution Modes**:
  - Python Package (`pip install` / `python -m shadow_audit`)
  - Standalone Compiled Binaries (PyInstaller / single executable for zero-Python workstations)
  - MDM Shell Runner (`scripts/collect_workstation.sh`)
