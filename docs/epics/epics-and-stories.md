# Epics & User Stories: ShadowAudit

**Document:** Sprint Backlog & Epics Decomposition  
**Author:** Amelia (BMad Senior Developer) & Juan  
**Source PRD:** [`docs/prds/prd-shadow-audit.md`](../prds/prd-shadow-audit.md)  
**Source Architecture:** [`docs/architecture/architecture-design.md`](../architecture/architecture-design.md)  
**Status:** All Sprints Complete (Sprints 1–4 Complete, Release v2.0.0 Ready)  

---

## Epic Overview

```
┌────────────────────────────────────────────────────────────────────────┐
│                        SHADOWAUDIT SPRINT EPICS                        │
├────────────────────────────────┬───────────────────────────────────────┤
│ EPIC-1: Endpoint AI Discovery  │ Advanced multi-surface workstation    │
│         Engine (Pivot A)       │ discovery (MCP, Local AI, Extensions) │
├────────────────────────────────┼───────────────────────────────────────┤
│ EPIC-2: Compliance Evidence &  │ CycloneDX v1.5 AI-BOM and signed      │
│         AI-BOM (Pivot B)       │ ISO 42001 / NIST AI RMF attestation   │
├────────────────────────────────┼───────────────────────────────────────┤
│ EPIC-3: Fleet Aggregation &    │ Zero-install MDM collector, fleet     │
│         Licensing              │ consolidator, and offline token engine│
├────────────────────────────────┼───────────────────────────────────────┤
│ EPIC-4: Distribution & Single- │ PyInstaller standalone packaging and  │
│         Binary Packaging       │ cross-platform release pipeline       │
├────────────────────────────────┼───────────────────────────────────────┤
│ EPIC-5: AXIOM Enterprise Multi-│ Continuous Thought Machine (CTM)      │
│         Stream Fleet Triage    │ Slot-Attention neural core & train    │
├────────────────────────────────┼───────────────────────────────────────┤
│ EPIC-6: Enterprise Appliance & │ Central console server, token auth,   │
│         MDM Distribution       │ Intune, Jamf, Ansible & Edge Issuer   │
└────────────────────────────────┴───────────────────────────────────────┘
```

---

## EPIC-1: Endpoint AI Discovery Engine (Pivot A)
**Goal:** Equip the workstation agent with passive, high-fidelity scanners that uncover local developer AI tools, over-privileged MCP servers, and exposed tokens.

### Story 1.1: Multi-Platform MCP Config & Vulnerability Scanner
- **Description:** Implement `MCPMonitor` to parse configurations across Cursor, Windsurf, Claude Desktop, and VS Code workspaces.
- **Acceptance Criteria:**
  - [x] Automatically resolves default config paths on macOS, Linux, and Windows.
  - [x] Detects unpinned package runners (`npx`, `uvx`, `bunx`) lacking semver tags (`MCP-UNPINNED-PACKAGE`).
  - [x] Detects exposed shell, database, and container command endpoints (`MCP-HIGH-PRIVILEGE-TOOL`).
  - [x] Detects high-entropy plaintext API keys in `env` blocks (`MCP-PLAINTEXT-SECRET-ENV`).
  - [x] Flags unapproved custom servers against policy (`MCP-UNAPPROVED-SERVER`).
  - [x] Handles malformed JSON gracefully with non-fatal warnings (`FR-CORE-ERR`).
- **Traceability:** `FR-MCP-01` through `FR-MCP-05`.

### Story 1.2: Local LLM Listener & Agent CLI Scanner
- **Description:** Implement `LocalAIMonitor` to inspect loopback ports, local model weights, and agent CLI binaries.
- **Acceptance Criteria:**
  - [x] Checks listening TCP sockets for ports `11434` (Ollama), `1234` (LM Studio), `8080` (LocalAI), `8000` (vLLM) with 200ms non-blocking timeout.
  - [x] Resolves presence of CLI agents (`claude`, `aider`, `goose`, `openclaw`, `codex`) via `shutil.which`.
  - [x] Identifies local model cache directories (`.ollama/models`, `.cache/lm-studio`, etc.).
  - [x] Correctly flags unapproved services with standardized finding rules.
- **Traceability:** `FR-LOCAL-01` through `FR-LOCAL-03`.

### Story 1.3: Zero-Plugin Browser Extension & Key Auditor
- **Description:** Implement `ExtensionAndEnvMonitor` to inspect Chrome, Chromium, Brave, and Edge extension manifests without requiring in-browser plugins.
- **Acceptance Criteria:**
  - [x] Traverses extension directories on disk across Linux, macOS, and Windows.
  - [x] Matches extension IDs and manifest metadata against the curated Shadow AI catalog.
  - [x] Degrades gracefully with non-fatal logging if macOS TCC restricts profile access.
  - [x] Scans environment variables for exposed provider keys (`OPENAI_API_KEY`, etc.) and masks them.
- **Traceability:** `FR-EXT-01`, `FR-EXT-02`.

---

## EPIC-2: Compliance Evidence & AI-BOM (Pivot B)
**Goal:** Transform raw endpoint findings into standardized CycloneDX v1.5 ML-BOMs and cryptographically sealed ISO 42001 / NIST AI RMF compliance reports.

### Story 2.1: CycloneDX v1.5 AI-BOM Generator
- **Description:** Implement `aibom.py` to synthesize a standardized Machine Learning Bill of Materials.
- **Acceptance Criteria:**
  - [x] Emits valid CycloneDX v1.5 JSON with unique `serialNumber` (`urn:uuid:...`).
  - [x] Classifies components as `machine-learning-model` (ports, weights) or `application` (MCP servers, IDEs, extensions).
  - [x] Includes governance properties (approval status, risk tier, configuration file paths).
- **Traceability:** `FR-BOM-01` through `FR-BOM-03`.

### Story 2.2: Regulatory Mapping & Cryptographic Attestation
- **Description:** Implement `compliance.py` to map findings to compliance controls and generate verifiable SHA-256 evidence seals.
- **Acceptance Criteria:**
  - [x] Maps finding rule IDs to ISO/IEC 42001 (A.4.2, A.6.2.6, A.7, A.9), NIST AI RMF (MAP 1.1, MAP 1.5, GOVERN 1.2), and SOC 2 Type II (CC6.1, CC6.6).
  - [x] Computes deterministic SHA-256 seal over canonical sorted JSON payload.
  - [x] Generates both machine-readable `iso42001_evidence.json` and executive `iso42001_evidence.md`.
- **Traceability:** `FR-COMP-01` through `FR-COMP-03`.

---

## EPIC-3: Fleet Aggregation & Licensing
**Goal:** Enable seamless small business adoption via zero-install MDM deployment, offline cryptographic licensing, and fleet-wide consolidation.

### Story 3.1: Silent MDM Workstation Collector Script
- **Description:** Implement `scripts/collect_workstation.sh` for distribution via Jamf, Microsoft Intune, Kandji, or automated run scripts.
- **Acceptance Criteria:**
  - [x] Runs non-interactively in <5 seconds.
  - [x] Collects workstation findings and AI-BOM into a self-contained JSON packet (`audit_<host>_<timestamp>.json`).
  - [x] Safe, non-zero exit codes with clean error handling.
- **Traceability:** `FR-FLEET-01`.

### Story 3.2: Master Fleet Consolidator
- **Description:** Implement `shadow_audit consolidate` CLI command and `consolidator.py`.
- **Acceptance Criteria:**
  - [x] Ingests a directory of workstation JSON audit packets.
  - [x] Deduplicates identical MCP servers and tools across developers while maintaining host attribution.
  - [x] Emits master `company_ai_bom.json` and master `fleet_compliance_certificate.md` / `.json`.
  - [x] Computes overarching master fleet SHA-256 cryptographic seal.
- **Traceability:** `FR-FLEET-02`, `FR-FLEET-03`.

### Story 3.3: Offline Cryptographic Licensing Engine
- **Description:** Implement `licensing.py` and `shadow_audit license` CLI command for airgapped token verification.
- **Acceptance Criteria:**
  - [x] Verifies tokens formatted as `SA1.<payload_b64>.<signature>` using HMAC-SHA256 without network calls.
  - [x] Enforces expiration timestamps and commercial seat tiers (`startup`, `growth`, `partner`).
  - [x] Rejects tampered, malformed, or expired keys cleanly.
  - [x] Provides CLI command `license verify` (issuance is vendor-only via `scripts/issue_license.py`; SA1 retired 2026-11-06).
- **Traceability:** `FR-LIC-01` through `FR-LIC-03`.

---

## EPIC-4: Distribution & Single-Binary Packaging (Sprint Next)
**Goal:** Package ShadowAudit into standalone, zero-dependency executable binaries for macOS, Linux, and Windows so developers don't even need Python installed.

### Story 4.1: Standalone Single-Binary Compilation
- **Description:** Configure PyInstaller / binary build pipeline to produce single standalone executables:
  - `shadow-audit-darwin-arm64` (Apple Silicon)
  - `shadow-audit-darwin-x86_64` (Intel Mac)
  - `shadow-audit-linux-x86_64` (Linux)
  - `shadow-audit-windows-x64.exe` (Windows)
- **Acceptance Criteria:**
  - [x] Binary runs `shadow_audit audit` standalone with zero external runtime dependencies.
  - [x] Binary size is under 35 MB (achieved: 14.0 MB).
  - [x] Executes within the 3.0-second performance SLA (achieved: 0.34s).

### Story 4.2: Asymmetric License Key Architecture Upgrade (Ed25519)
- **Description:** Transition the licensing engine from symmetric HMAC to asymmetric Ed25519 public-key verification to prevent reverse-engineering of signing keys in distributed binaries.
- **Acceptance Criteria:**
  - [x] Public key embedded in client binary; private key held strictly in private vendor key repository.
  - [x] Full backwards-compatibility with existing license format strings.

---

## EPIC-5: AXIOM Enterprise Multi-Stream Fleet Triage (Sprint 3)
**Goal:** Deploy Continuous Thought Machine (CTM) slot-attention neural inference to synthesize findings across all 4 observation streams into prioritized analyst queues.

### Story 5.1: Four-Stream Feature Harvester & Readiness Gate
- **Description:** Harvest normalized 32-dimensional feature tensors and evaluate gatekeeper math (500 endpoints, 2k dispositions, 15% class balance, 14-day history).
- **Acceptance Criteria:**
  - [x] Maps MCP, local AI, extensions, and process findings into 4 normalized vectors.
  - [x] Mathematical readiness meter calculates progress [0.0, 1.0] and enforces training thresholds.

### Story 5.2: Portable Slot-Attention Neural Engine & Retraining
- **Description:** Provide self-contained slot-attention architecture with dynamic salience and local gradient optimization.
- **Acceptance Criteria:**
  - [x] Runs natively with NumPy / SIMD without requiring external model repositories.
  - [x] Dynamic, input-dependent slot salience vector replacing fixed heuristics.
  - [x] Local retraining CLI (`shadow-audit triage train`) learning from human dispositions without data egress.

---

## EPIC-6: Enterprise Appliance, MDM Distribution & Commercial Licensing (Sprint 4)
**Goal:** Provide an on-premise governance console appliance, silent MDM deployment bundles, and commercial seat enforcement.

### Story 6.1: Central Appliance Server & Secure Ingestion
- **Description:** Deploy self-hosted HTTP console server with token-based authentication and restricted CORS.
- **Acceptance Criteria:**
  - [x] Pre-shared enrollment token (`sat_live_*`) authenticates `POST /api/drop` and `POST /api/consolidate`.
  - [x] Restricts CORS headers to origin/host matching.
  - [x] Auto-injects authentication tokens into generated deployment scripts.

### Story 6.2: MDM Packaging & Enrolment Portal
- **Description:** Deliver Microsoft Intune (.intunewin canonical layout), macOS Jamf Pro, and Linux Ansible deployment assets.
- **Acceptance Criteria:**
  - [x] `.intunewin` uses official Content Prep Tool archive layout (`Contents/{setup_file}.intunewin`).
  - [x] Web dashboard features interactive "Fleet Deployment & MDM Enrolment" tab with one-click download/copy.

### Story 6.3: Commercial Seat Limit Enforcement
- **Description:** Enforce license authorized seat allocations during fleet consolidation.
- **Acceptance Criteria:**
  - [x] Soft mode: Injects `LIC-001` finding and flags `NON-COMPLIANT (EXCEEDED LICENSE SEAT LIMIT)`.
  - [x] Strict mode (`--strict-license`): Raises `PermissionError` rejecting consolidation when `hosts_count > seat_limit`.
  - [x] Edge-native license issuance via Cloudflare Worker (`sai.freshbeats.ai`).
