# BMad Sprint Planning: Sprint 2 (Distribution & Packaging)

**Document:** Sprint 2 Plan & Implementation Readiness Review  
**Project:** ShadowAudit  
**Sprint Dates:** 2026-10-27 to 2026-11-03  
**Status:** **ACTIVE / READY TO IMPLEMENT**  
**Tracking File:** [`docs/sprints/sprint-status.yaml`](sprint-status.yaml)  

---

## 1. Executive Summary & Sprint 1 Retrospective

In **Sprint 1**, the engineering team successfully implemented and verified the core detection, compliance, and aggregation subsystems:
- **Pivot A (Monitors):** MCP configurations, loopback LLM listeners (`11434`, `1234`, `8080`, `8000`), agent CLIs (`claude`, `aider`, `goose`, `openclaw`, `codex`), browser extensions, and process tables.
- **Pivot B (Compliance & BOM):** CycloneDX v1.5 Machine Learning Bill of Materials generator and ISO/IEC 42001 / NIST AI RMF regulatory attestation engine.
- **Fleet & Licensing:** Silent MDM workstation collector (`scripts/collect_workstation.sh`), fleet deduplication consolidator (`shadow_audit consolidate`), and offline token verification.
- **Quality Hardening:** Resolved Work Order 01, establishing **Canonical Determinism** (UUIDv5 content-addressed BOM serials, volatile timestamp isolation, and canonical findings sorting). Full suite: **43/43 tests passing**.

**Sprint 2 Target:** Prepare ShadowAudit for commercial distribution by removing Python runtime friction and hardening offline license verification against binary reverse-engineering.

---

## 2. Sprint 2 Scope & Story Breakdown

```
┌────────────────────────────────────────────────────────────────────────┐
│                         SPRINT 2 ACTIVE STORIES                        │
├───────────┬─────────────────────────────────────────────────┬──────────┤
│ STORY-4.1 │ Standalone Single-Binary Compilation (5 pts)   │ High     │
├───────────┼─────────────────────────────────────────────────┼──────────┤
│ STORY-4.2 │ Asymmetric License Upgrade: Ed25519 (3 pts)     │ Medium   │
└───────────┴─────────────────────────────────────────────────┴──────────┘
Total Sprint Points: 8
```

---

### Story 4.1: Standalone Single-Binary Compilation (PyInstaller)
- **Goal:** Package ShadowAudit into a single executable binary that runs on developer laptops with zero Python dependency or virtual environment setup.
- **Target Platforms:**
  - `shadow-audit-linux-x86_64` (Linux ELF)
  - `shadow-audit-darwin-arm64` (macOS Apple Silicon)
  - `shadow-audit-darwin-x86_64` (macOS Intel)
  - `shadow-audit-windows-x64.exe` (Windows PE)
- **Technical Tasks:**
  1. Create `shadow_audit.spec` configuring PyInstaller with `--onefile`, stripped symbols, and explicit data bundling (`config/policy.yaml`, `scripts/`).
  2. Implement `scripts/build_binaries.sh` with build verification checks.
  3. Optimize binary size via UPX compression or selective import exclusion to guarantee binary size is **< 35 MB**.
  4. Ensure bundled paths (`config/policy.yaml`) correctly resolve using `sys._MEIPASS` when executed from the compiled bundle.
- **Acceptance Criteria:**
  - [ ] Binary executes `shadow_audit audit`, `shadow_audit aibom`, and `shadow_audit compliance` without system Python.
  - [ ] Binary file size is under 35 MB.
  - [ ] Binary audit completes within **< 3.0 seconds** on target hardware.

---

### Story 4.2: Asymmetric License Key Architecture Upgrade (Ed25519)
- **Goal:** Upgrade the offline licensing engine from symmetric HMAC-SHA256 to asymmetric public-key cryptography (Ed25519) so distributed binaries cannot be reverse-engineered to forge license keys.
- **Technical Tasks:**
  1. Implement Ed25519 digital signature verification in `shadow_audit/licensing.py`.
  2. Embed vendor public verification key inside `licensing.py`.
  3. Introduce token format `SA2.<payload_b64>.<ed25519_signature>`.
  4. Maintain full backwards compatibility for `SA1` HMAC tokens so existing licenses continue to work.
  5. Add unit tests asserting signature validation, tampering rejection, and expiry enforcement.
- **Acceptance Criteria:**
  - [ ] Client binary contains only the public verification key (zero private signing material).
  - [ ] CLI command `shadow_audit license verify <token>` verifies `SA2` and `SA1` tokens cleanly.
  - [ ] Rejects invalid signatures, expired dates, and altered payloads.
  - [ ] Airgapped requirement maintained (zero network egress).

---

## 3. Implementation Readiness Assessment (Definition of Ready)

| Readiness Dimension | Status | Notes |
| :--- | :---: | :--- |
| **Requirements Traceability** | PASS | Stories directly fulfill `NFR-COMPAT-02` and `FR-LIC-02`. |
| **Architectural Invariants** | PASS | Zero Data Egress and Canonical Determinism strictly preserved. |
| **Test Baseline** | PASS | 43 existing tests pass cleanly; regression test suite in place. |
| **Dependencies & Tooling** | PASS | PyInstaller and cryptography / nacl evaluated for minimal bundle size. |

---

## 4. Execution Plan & Next Steps

1. **Step 1:** Implement Story 4.2 (`licensing.py` Ed25519 upgrade + tests) to ensure the cryptography layer is in place before bundling.
2. **Step 2:** Configure `shadow_audit.spec` and path resolution (`sys._MEIPASS`) in `shadow_audit/policy.py`.
3. **Step 3:** Implement `scripts/build_binaries.sh` and compile the Linux binary.
4. **Step 4:** Validate binary size (<35MB) and run end-to-end audit with the compiled executable.
