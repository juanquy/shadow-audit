---
title: "ShadowAudit: Local-First Endpoint AI & MCP Governance Engine"
version: "2.0.0"
status: "approved"
created: "2026-10-22"
updated: "2026-10-29"
author: "Juan & Antigravity (BMad PRD Specialist)"
stakes: "Commercial Launch / Investment-Ready"
target_market: "B2B SMB / Mid-Market Engineering Teams (10-250 devs) & vCISO/GRC Advisory Firms"
---

# PRD: ShadowAudit
*Local-First Endpoint AI & MCP Auditor + Signed ISO/IEC 42001 & NIST AI RMF Evidence Pack*

---

## 0. Document Purpose & Scope

This Product Requirements Document (PRD) establishes the commercial, architectural, and functional specifications for **ShadowAudit**. Designed for commercial launch and investor evaluation (including technical due diligence by partners like Ariel), it formalizes the transition of ShadowAudit from an internal process-scanner prototype into an airgapped, local-first enterprise software product.

The vocabulary and requirements in this document are anchored to established industry frameworks:
- **ISO/IEC 42001:2023** (Artificial Intelligence Management System — AIMS)
- **NIST AI Risk Management Framework 1.0 (AI RMF)**
- **AICPA SOC 2 Type II** (Trust Services Criteria CC6.1, CC6.6)
- **CycloneDX v1.5 / SPDX 3.0 ML-BOM** (Machine Learning Bill of Materials)
- **Model Context Protocol (MCP)** specification (Anthropic / Open Standard)

---

## 1. Executive Summary & Vision

### 1.1 The Market Paradox
Modern software development has fundamentally shifted to the local workstation. Engineering teams rely heavily on agentic AI IDEs (Cursor, Windsurf), terminal pairing agents (Claude Code, Aider, Codex), local inference daemons (Ollama, LM Studio), and autonomous toolchains utilizing the **Model Context Protocol (MCP)**. 

However, cloud security, Secure Web Gateways (SWG), and SaaS posture tools (SSPM) suffer from **"Endpoint AI Blindness"**:
1. They cannot inspect local configuration files (`~/.cursor/mcp.json`, `claude_desktop_config.json`) where developers expose raw bash execution, database write privileges, or plaintext tokens to AI agents.
2. They cannot detect local localhost model runtimes (`http://127.0.0.1:11434`) running proprietary code through unvetted models.
3. They cannot distinguish between personal vs. enterprise AI licenses running under standard browser processes.

Simultaneously, enterprise procurement teams, cyber-insurers, and compliance auditors now mandate compliance with **ISO/IEC 42001** and **SOC 2 AI Controls**. Today, 90%+ of small and mid-sized businesses (SMBs) answer these questionnaires with manual, unverified spreadsheets.

### 1.2 The ShadowAudit Vision
**ShadowAudit is the industry's first zero-cloud, local-first AI asset auditor and cryptographically attested compliance generator.** 

ShadowAudit audits developer workstations directly, synthesizes a standardized CycloneDX AI Bill of Materials (AI-BOM), diffs findings against corporate AI policies, and generates tamper-evident, SHA-256 sealed ISO 42001 & NIST AI RMF audit packets that import directly into GRC platforms (Vanta, Drata) or enterprise procurement packages—**without a single byte of customer code or credentials leaving the customer's network.**

---

## 2. Target Market & Personas

### 2.1 Target Customer Segments

| Segment | Profile | Core Pain Point | Willingness to Pay |
| :--- | :--- | :--- | :--- |
| **Primary: B2B Tech Startups / Scaleups** | 15–200 employees, selling to enterprise customers (Fintech, Healthtech, B2B SaaS). | Stalled enterprise deals due to vendor AI security questionnaires; upcoming SOC 2 or ISO 42001 audit. | High ($1,500 – $3,500/year flat license). Compliance is an immediate revenue-unblocker. |
| **Channel Partner: vCISOs & MSPs** | Fractional CISOs and IT compliance consultants serving 10–30 client companies. | Conducting manual "AI Readiness Assessments" using static spreadsheets; lacks automated tooling. | High ($4,500/year partner license for unlimited client scans). |
| **Secondary: Regulated Mid-Market** | 100–500 employees (Defense, Legal, Financial Services, Biotech). | Strict airgap or zero-data-retention policies; forbidden from using cloud-hosted shadow AI SaaS. | High ($5,000 – $15,000/year enterprise license). |

### 2.2 Jobs To Be Done (JTBD)

- **Functional JTBD 1**: *"When our enterprise prospect sends us a 50-question AI risk assessment, I want to run a 1-command fleet audit so that I can provide certified, technical proof of our AI tool and MCP inventory in under 10 minutes."*
- **Functional JTBD 2**: *"When developers configure custom MCP tools in Cursor or Claude Desktop, I want to automatically detect unpinned supply-chain packages (`@latest`) and plaintext tokens before they lead to tool-poisoning or credential theft."*
- **Emotional / Social JTBD**: *"I want to give our executive team and investors confidence that our team is leveraging cutting-edge AI coding agents responsibly, without being perceived as reckless or non-compliant."*

### 2.3 Explicit Non-Users (v1 Boundary)
- **Non-User 1: Pure Cloud Consumer Users**: Individual freelancers looking for personal prompt management.
- **Non-User 2: Real-Time Network Packet Inspection**: Enterprise SecOps teams wanting continuous inline packet SSL-decryption proxies (e.g., Netskope, Zscaler). ShadowAudit is focused on endpoint discovery and compliance attestations, not real-time network proxying.

---

## 3. Key User Journeys (UJ)

### UJ-1: The Fast Enterprise Deal Unblocker (CTO / Head of Engineering)
- **Protagonist**: Alex, CTO of a 35-person fintech startup.
- **Context**: A Fortune 500 bank is conducting vendor due diligence on Alex's company. Deal size: $180,000 ARR. The bank’s procurement team halts the process: *"Provide an ISO 42001-aligned inventory of all AI models, agentic tooling, and MCP connections used by your developers."*
- **The Path**:
  1. Alex purchases a ShadowAudit Startup License online ($1,500) and receives an offline license token `SA1.eyJ...`.
  2. Alex distributes the zero-dependency collector script via their MDM (Kandji) to all 28 engineering MacBooks: `./scripts/collect_workstation.sh /Volumes/Shared/fleet_audits`.
  3. Within 15 minutes, the workstation packets arrive in the shared folder.
  4. Alex runs: `python -m shadow_audit consolidate --dir /Volumes/Shared/fleet_audits --license "SA1..."`.
- **Climax**: In 4 seconds, ShadowAudit aggregates 28 hosts, builds a unified CycloneDX AI-BOM (cataloging 14 Cursor instances, 3 Ollama daemons, 11 Claude Code CLIs, and 2 unpinned MCP packages), and issues a master `fleet_compliance_certificate.md` sealed with a SHA-256 cryptographic digest.
- **Resolution**: Alex attaches the certificate and JSON AI-BOM to the security portal. The bank's CISO approves the vendor review 24 hours later. Deal closed.

### UJ-2: The Fractional CISO Multi-Client Audit (Consultant Partner)
- **Protagonist**: Sarah, Partner at an information security consultancy advising 18 client startups.
- **Context**: Sarah is conducting quarterly SOC 2 and ISO 42001 readiness reviews across her client roster.
- **The Path**:
  1. Sarah uses her ShadowAudit Partner License.
  2. On client kickoff day, she runs `shadow_audit audit` during the engineering workstation walkthrough.
  3. She detects a developer whose `~/.cursor/mcp.json` contains a raw `bash` tool execution capability and a plaintext production AWS key in an `env` block.
- **Climax**: ShadowAudit flags rule `MCP-HIGH-PRIVILEGE-TOOL` and `MCP-PLAINTEXT-SECRET-ENV` with specific file line evidence and framework violation references (ISO 42001 A.9.2, SOC 2 CC6.1).
- **Resolution**: The engineering lead remediates the finding before the official external auditor begins fieldwork. Sarah includes the before/after signed ShadowAudit attestation in her client deliverable, justifying her advisory fees.

---

## 4. Product Requirements: Pivot A (Endpoint Discovery Engine)

### 4.1 Model Context Protocol (MCP) Auditor (FR-MCP)
- **FR-MCP-01 [Config Discovery]**: The engine MUST search and parse all standard MCP configuration files on macOS, Linux, and Windows:
  - Cursor (`~/.cursor/mcp.json`)
  - Windsurf (`~/.codeium/windsurf/mcp_config.json`)
  - Claude Desktop (`claude_desktop_config.json` across `~/Library/Application Support/Claude`, `~/.config/Claude`, and `%APPDATA%\Claude`)
  - Project Workspaces (`.mcp.json`, `.vscode/mcp.json`)
- **FR-MCP-02 [Unpinned Package Detection]**: The engine MUST flag any MCP server invoking package runners (`npx`, `uvx`, `bunx`) that lack strict semantic version pinning (e.g., bare names or `@latest` tags), generating finding `MCP-UNPINNED-PACKAGE` (Risk: HIGH).
- **FR-MCP-03 [Privileged Command Exposure]**: The engine MUST flag any MCP server configuring direct access to system shells (`bash`, `sh`, `zsh`, `powershell`, `cmd`), container daemons (`docker`, `kubectl`), or database binaries (`psql`, `sqlite3`, `mysql`), generating finding `MCP-HIGH-PRIVILEGE-TOOL` (Risk: HIGH).
- **FR-MCP-04 [Credential & Secret Inspection]**: The engine MUST inspect the `env` blocks of all discovered MCP configurations against high-entropy API key regexes (OpenAI `sk-`, Anthropic `sk-ant-`, GitHub PAT `ghp_`, Slack tokens, JWTs), generating finding `MCP-PLAINTEXT-SECRET-ENV` (Risk: HIGH).
- **FR-MCP-05 [Policy Whitelisting]**: The engine MUST cross-reference server names against the organization's approved policy (`config/policy.yaml`). Unregistered servers MUST trigger finding `MCP-UNAPPROVED-SERVER` (Risk: MEDIUM).

### 4.2 Local AI & CLI Agent Scanner (FR-LOCAL)
- **FR-LOCAL-01 [Local Port Probing]**: The engine MUST check for active listening TCP sockets on standard local inference ports:
  - `11434` (Ollama Server)
  - `1234` (LM Studio Server)
  - `8080` (LocalAI / llama.cpp)
  - `8000` (vLLM / Text-Gen Endpoint)
  Any unapproved active listener MUST generate finding `LOCAL-AI-PORT` (Risk: HIGH).
- **FR-LOCAL-02 [CLI Agent Discovery]**: The engine MUST check system PATH for known agentic pairing binaries: `claude` (Claude Code), `aider`, `goose`, `openclaw`, `codex`, `ollama`. Unapproved tools MUST generate finding `LOCAL-AI-CLI` (Risk: MEDIUM).
- **FR-LOCAL-03 [Model Cache Detection]**: The engine MUST inspect user home directories for downloaded model weights repositories (`~/.ollama/models`, `~/.cache/lm-studio`, `~/.cache/huggingface/hub`), generating finding `LOCAL-AI-CACHE` (Risk: LOW/MEDIUM).

### 4.3 Browser Extension & Environment Key Auditor (FR-EXT)
- **FR-EXT-01 [Zero-Plugin Browser Inspection]**: The engine MUST inspect local user profiles on disk for Google Chrome, Chromium, Brave, and Microsoft Edge. It MUST parse `manifest.json` files and match extension IDs/metadata against a curated catalog of Shadow AI extensions (Monica, ChatGPT for Google, MaxAI, Perplexity, Harpa AI, Merlin) without requiring an in-browser plugin. If OS-level privacy protections (such as macOS TCC without Full Disk Access) prevent reading specific profile directories, the engine MUST degrade gracefully, logging a non-fatal warning without halting the audit pass.
- **FR-EXT-02 [Exposed API Key Scan]**: The engine MUST audit active system environment variables for unprotected provider keys (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, etc.), generating finding `ENV-AI-API-KEY` (Risk: HIGH).

### 4.4 Process Table Scanner & Fault Tolerance (FR-PROC)
- **FR-PROC-01 [Metadata-Aware Process Matching]**: The engine MUST inspect running processes (using `psutil` with native fallback) and match against unapproved AI tools, pulling severity and rationale directly from `Policy` definitions.
- **FR-CORE-ERR [Fault Tolerant Execution]**: The engine MUST emit non-fatal diagnostic warnings when encountering unparseable JSON files, locked socket ports, or restricted directories, guaranteeing that the audit pass completes and processes all readable surfaces.

---

## 5. Product Requirements: Pivot B (Compliance & AI-BOM Engine)

### 5.1 CycloneDX AI Bill of Materials (FR-BOM)
- **FR-BOM-01 [CycloneDX v1.5 Schema]**: The engine MUST generate a machine-readable JSON file (`ai_bom.json`) compliant with the CycloneDX v1.5 specification.
- **FR-BOM-02 [Component Categorization]**: Discovered assets MUST be classified with appropriate CycloneDX component types:
  - Local inference daemons & weight caches: `machine-learning-model`
  - MCP servers, CLI agents, IDEs: `application`
  - Browser extensions: `application` (grouped by browser)
- **FR-BOM-03 [Component Properties]**: Every component MUST contain structured property tags: config paths, approval state (`governance:approved`), risk tier, and environment variable references.

### 5.2 Regulatory Framework Mapping & Cryptographic Attestation (FR-COMP)
- **FR-COMP-01 [Compliance Control Crosswalk]**: The engine MUST automatically map all findings to specific clauses in leading frameworks:
  - **ISO/IEC 42001:2023**: Annex A.4.2 (AI System Inventory), A.6.2.6 (AI Data & Credential Governance), A.7 (Third-Party AI & Supply Chain), A.9 (Operational Security)
  - **NIST AI RMF 1.0**: MAP 1.1 (AI System Identification), MAP 1.5 (Component Evaluation), GOVERN 1.2 (Agentic Boundaries)
  - **SOC 2 Type II**: CC6.1 (Logical Access & Credentials), CC6.6 (Endpoint Software Authorization)
- **FR-COMP-02 [Cryptographic Evidence Seal]**: The engine MUST serialize a canonical JSON payload of the audit metadata, AI-BOM serial reference, and findings summary, and compute an immutable **SHA-256 cryptographic digest**.
- **FR-COMP-03 [Dual Artifact Generation]**: The engine MUST output:
  - `iso42001_evidence.json` (machine-readable for Vanta, Drata, or programmatic ingestion)
  - `iso42001_evidence.md` (executive, human-readable report suitable for PDF conversion and auditor review)

---

## 6. Product Requirements: Packaging & Fleet Consolidation

### 6.1 Fleet Collector & Consolidator (FR-FLEET)
- **FR-FLEET-01 [Lightweight Workstation Collector]**: A zero-dependency script (`scripts/collect_workstation.sh`) MUST execute the audit in <5 seconds and deposit a self-contained JSON packet (`audit_<host>_<timestamp>.json`) into a target directory.
- **FR-FLEET-02 [Master Fleet Consolidator]**: The CLI command `shadow_audit consolidate` MUST ingest an arbitrary directory of workstation audit packets and output:
  - A deduplicated **Master Company AI-BOM** (`company_ai_bom.json`)
  - A consolidated **Master Fleet Compliance Certificate** (`fleet_compliance_certificate.md` & `.json`) with an overarching Master SHA-256 seal.
- **FR-FLEET-03 [Workstation Deduplication]**: The consolidator MUST merge identical MCP servers across multiple developers while preserving distinct workstation attribution (which host runs what).

### 6.2 Offline Cryptographic Licensing (FR-LIC)
- **FR-LIC-01 [Zero Call-Home Requirement]**: License verification MUST execute 100% locally with zero internet dependency, supporting airgapped, high-security enterprise environments.
- **FR-LIC-02 [Cryptographic License Tokens]**: Licenses MUST be formatted as signed tokens (`SA1.<payload_b64>.<signature>`) authenticated via HMAC-SHA256 with expiration dates and seat limits.
- **FR-LIC-03 [Commercial Tier Enforcement]**:
  - `startup`: Up to 25 seats
  - `growth`: Up to 100 seats
  - `partner`: Unlimited client audits (for vCISOs/MSPs)
  - `community`: Unlicensed fallback (up to 5 seats)

---

## 7. Non-Functional Requirements (NFR)

### 7.1 Security & Privacy (NFR-SEC)
- **NFR-SEC-01 [Zero Data Egress]**: No telemetry, customer source code, file paths, or credentials shall ever be transmitted over the internet by the core audit engine.
- **NFR-SEC-02 [Secret Redaction]**: Discovered API keys and tokens MUST be masked immediately in memory (`sk-12...34`) before being written to any log or JSON artifact.
- **NFR-SEC-03 [Read-Only Operation]**: The scanner MUST operate strictly in read-only mode across the filesystem. It shall never modify, delete, or terminate customer processes or configuration files.

### 7.2 Performance & Resource Footprint (NFR-PERF)
- **NFR-PERF-01 [Scan Latency]**: A complete workstation audit (processes, MCP configs, ports, extensions) MUST complete in **under 3.0 seconds** on standard developer hardware (M1/M2/M3 Mac, modern x86 Linux/Windows).
- **NFR-PERF-02 [Memory & CPU]**: The collector MUST consume less than **60 MB of RAM** during peak execution and release all system resources immediately upon completion.

### 7.3 Compatibility & Portability (NFR-COMPAT)
- **NFR-COMPAT-01 [Operating Systems]**: Full support for macOS (Darwin ARM64 / x86_64), Linux (Ubuntu, Debian, Fedora, RHEL), and Windows 10/11.
- **NFR-COMPAT-02 [Packaging Options]**: Supports running directly via Python module (`python -m shadow_audit`) and via standalone compiled single-binary executables (PyInstaller / Go).

---

## 8. Commercial Model & Pricing Strategy

```
                          SHADOWAUDIT PRICING TIERS
 ┌───────────────────────┬───────────────────────┬───────────────────────┐
 │    STARTUP LICENSE    │    GROWTH LICENSE     │    PARTNER LICENSE    │
 │    $1,500 / year      │    $3,500 / year      │    $4,500 / year      │
 ├───────────────────────┼───────────────────────┼───────────────────────┤
 │ • Up to 25 developers │ • Up to 100 developers│ • Unlimited clients   │
 │ • Point-in-time audits│ • MDM silent script   │ • Multi-tenant report │
 │ • CycloneDX AI-BOM    │ • Master consolidator │ • vCISO co-branding   │
 │ • Signed ISO 42001 doc│ • Multi-team policies │ • Advisory pack       │
 └───────────────────────┴───────────────────────┴───────────────────────┘
```

- **Renewal Driver**: Compliance audits recur annually (SOC 2 Type II renewals, ISO 42001 surveillance audits). Customers renew their annual license to receive updated threat signatures (new MCP vulnerabilities, newly launched consumer AI extensions).
- **Go-To-Market Channel**: Direct-to-CTO via open-source CLI hook + strategic channel distribution through **vCISOs, MSPs, and ISO 42001 consulting firms**.

---

## 9. Implementation Status & Traceability

As of version `1.0.0-draft`, the underlying codebase has already achieved 100% operational prototype completion:

| Functional Requirement | Implementation Module | Automated Test Status |
| :--- | :--- | :--- |
| **FR-MCP (MCP Configs & Exploits)** | [`shadow_audit/monitors/mcp_monitor.py`](file:///media/juanquy/Dev/dev/shadow-audit/shadow_audit/monitors/mcp_monitor.py) | Verified (`test_ab_evolution.py`) |
| **FR-LOCAL (Local Models & CLIs)** | [`shadow_audit/monitors/local_ai_monitor.py`](file:///media/juanquy/Dev/dev/shadow-audit/shadow_audit/monitors/local_ai_monitor.py) | Verified (`test_ab_evolution.py`) |
| **FR-EXT (Browser & Secrets)** | [`shadow_audit/monitors/extension_monitor.py`](file:///media/juanquy/Dev/dev/shadow-audit/shadow_audit/monitors/extension_monitor.py) | Verified (`test_ab_evolution.py`) |
| **FR-PROC (Process Policy Matching)** | [`shadow_audit/monitors/process_monitor.py`](file:///media/juanquy/Dev/dev/shadow-audit/shadow_audit/monitors/process_monitor.py) | Verified (`test_policy.py`) |
| **FR-BOM (CycloneDX AI-BOM)** | [`shadow_audit/aibom.py`](file:///media/juanquy/Dev/dev/shadow-audit/shadow_audit/aibom.py) | Verified (`test_ab_evolution.py`) |
| **FR-COMP (ISO 42001 & Seals)** | [`shadow_audit/compliance.py`](file:///media/juanquy/Dev/dev/shadow-audit/shadow_audit/compliance.py) | Verified (`test_ab_evolution.py`) |
| **FR-FLEET (Consolidator)** | [`shadow_audit/consolidator.py`](file:///media/juanquy/Dev/dev/shadow-audit/shadow_audit/consolidator.py) | Verified (`test_fleet_and_licensing.py`) |
| **FR-LIC (Offline Cryptographic)** | [`shadow_audit/licensing.py`](file:///media/juanquy/Dev/dev/shadow-audit/shadow_audit/licensing.py) | Verified (`test_fleet_and_licensing.py`) |

---

## 10. Open Questions & Assumptions Index

1. `[ASSUMPTION-01]` **MDM Execution Privileges**: Assumes that standard enterprise MDMs (Jamf/Intune) can run workstation runners with local read permissions across user home directories without triggering restrictive OS privacy prompts (TCC on macOS for non-protected folders).
2. `[ASSUMPTION-02]` **Direct Vanta/Drata API Ingestion**: For v1/v2, evidence delivery is accomplished via standard JSON/Markdown file upload into customer GRC compliance document repositories. Direct REST API pushing into Vanta/Drata can be delivered based on customer demand.
3. `[RESOLVED-01]` **Windows & macOS Code Signing Pipeline**: Windows Authenticode (`signtool.exe`) and Apple Developer ID codesign & `notarytool` submission are integrated into `.github/workflows/release.yml`, packaging signed binaries into canonical Microsoft Intune `.intunewin` and macOS Jamf Pro distribution packages.
