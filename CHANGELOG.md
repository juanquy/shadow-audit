# Changelog

All notable changes to ShadowAudit will be documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Enterprise Administrator Authentication & Multi-Factor Access (RFC 6238 TOTP)**:
  - Multi-administrator account system (`shadow_audit/auth.py`) with salted PBKDF2-HMAC-SHA256 password hashing (100,000 rounds, zero third-party C-dependencies).
  - Native standard library RFC 6238 Time-based One-Time Password (TOTP) engine compatible with Google Authenticator, Microsoft Authenticator, 1Password, and Authy.
  - 8 one-time emergency backup recovery codes per administrator.
  - Automatic initial Super Administrator bootstrapping (`admin@shadowaudit.local` with cryptographically random password printed on first startup banner, or configurable via `SHADOW_AUDIT_INITIAL_ADMIN_EMAIL`/`SHADOW_AUDIT_INITIAL_ADMIN_PASSWORD`).
  - Web UI **"👥 Administrator Security & MFA"** tab (`dashboard/index.html`) supporting:
    - Administrator invitation via email with 48-hour onboarding links and role assignment (`Super Administrator`, `Security Analyst`, `Compliance Auditor`).
    - 1-click **Password Reset** and **MFA Reset** (clears lost authenticator devices).
    - 1-click **Account Revocation** with immediate session termination.
    - Tamper-evident **Security Audit Log** tracking all administrative logins, invitations, and privilege modifications.
  - Ephemeral user session tokens (`sat_sess_*`) with sliding 8-hour expiration.
  - Backward compatibility with Master Service Key (`sat_live_*`) for automated headless CI/CD operations.

### Security
- **Rotated the Ed25519 license signing keypair.** The previous private key was committed to
  source control and embedded in the Worker as a fallback, allowing anyone to mint valid licenses.
  Licenses signed with the old key are now rejected as "revoked".
- Removed `license create` from the customer CLI; issuance moved to vendor-only
  `scripts/issue_license.py` (not bundled into binaries).
- Removed every built-in/default private key. Signing now requires `SHADOW_AUDIT_LICENSE_PRIVKEY`
  (vendor tooling) or the `VENDOR_ED25519_PRIVKEY` Worker secret.
- Verification key can no longer be overridden via `SHADOW_AUDIT_LICENSE_PUBKEY`.
- Retired SA1 (HMAC) licenses; they are rejected because the shared secret shipped in every client.
- Worker now fails closed if the signing key or Stripe webhook secret is missing, uses a
  constant-time signature comparison, and no longer logs license keys.
- PyInstaller spec no longer bundles `scripts/` and explicitly excludes the optional torch/CUDA
  triage backend (which had inflated the build to >4 GB and broke packaging).
- **Console Server Hardening (`shadow_audit/server.py`)**:
  - Fixed `/dist/` and static path traversal so requests cannot escape `dist/` or `dashboard/`.
  - Separated administrator `console_token` (`sat_live_*`) from write-only workstation `ingest_token` (`sat_drop_*`) so enrolled endpoints can only `POST /api/drop` and cannot trigger consolidation or read fleet queues.
  - Required token authentication on `/api/deploy/*` endpoints and capped `POST /api/drop` body size at 2 MB.
- **Agent Telemetry & Fleet Consolidation Fixes**:
  - Added `--output-file` (`-o`) and `--out-dir` to `shadow-audit audit` and included top-level `host` and `aibom` fields in `audit_results.json` so multi-host drops do not collide on company name.
  - Fixed Windows Intune `install.ps1` runner to pass `--output-file "$OutJson"`.
  - Added `shadow-audit license activate "<KEY>"` to persist activated offline licenses for automatic use during `consolidate` and `serve`.
  - Updated `.github/workflows/release.yml` to replace retired `macos-13` runner with `macos-15-intel` and move signing secrets to job-level `env`.

## [2.0.0] - 2026-10-29

### Added
- **Central Governance Appliance Server**: Added `shadow-audit serve` self-hosted HTTP appliance with token-based enrollment (`sat_live_*`), Bearer/X-Console-Token header validation, and host-scoped CORS protection.
- **Enterprise Fleet Deployment & MDM Portal**:
  - Microsoft Intune Win32 App packaging (`Contents/{setup_file}.intunewin` canonical layout) and PowerShell silent deployment.
  - macOS Jamf Pro distribution script with LaunchDaemon scheduling and parameter injection.
  - Linux Ansible playbook and systemd timer integration.
  - Live interactive enrollment portal on Central Console (`/` navigation tabs).
- **AXIOM Neural Core & Retraining Pipeline**:
  - Embedded pure-NumPy / Python SIMD 4-Stream Slot-Attention neural engine (`SlotAttentionTriageModel`).
  - Input-dependent dynamic slot salience calculation (replacing static heuristic salience).
  - Continuous local training pipeline (`shadow-audit triage train`) learning from human analyst dispositions without data egress.
  - CLI commands `shadow-audit triage enable` and `shadow-audit triage disable`.
- **Commercial License Seat Enforcement**:
  - Soft enforcement: flags `NON-COMPLIANT (EXCEEDED LICENSE SEAT LIMIT)` and injects `LIC-001` finding.
  - Strict mode (`--strict-license`): raises `PermissionError` when `hosts_count > seat_limit`.
  - Added `enterprise` tier support to keygen and offline verifier.
- **Edge License Delivery**:
  - Cloudflare Worker license issuer deployed at `https://sai.freshbeats.ai` with Stripe webhook verification.
- **Packaging & Compliance**:
  - Standard PEP 517 / PEP 621 `pyproject.toml`.
  - Comprehensive Dual Open-Core `LICENSE` (MIT for local workstation scanner; Virgee Commercial for central appliance and fleet consolidation).
  - Assertion of peak memory usage SLA (`NFR-PERF-02`: < 60 MB RAM).

### Changed
- Removed hardcoded local developer machine paths from AXIOM candidate search path.
- Hardened `POST /api/drop` and `POST /api/consolidate` against unauthenticated packet injection.
- Replaced wildcard CORS (`*`) with origin and host validation.

## [1.1.0] - 2026-10-25

### Added
- Asymmetric Ed25519 digital license verification (`SA2`) with embedded public key.
- Fleet consolidation engine merging multiple workstation drops into master compliance certificate.
- Human analyst disposition recording and tracking (`shadow-audit disposition`).
- CycloneDX AI-BOM fleet aggregation.

## [1.0.0] - 2026-10-20

### Added
- Read-only workstation scanner inspecting active processes, MCP servers, local AI inference ports, and browser extensions.
- CycloneDX 1.5 AI-BOM output.
- ISO/IEC 42001 and NIST AI RMF controls mapping with canonical SHA-256 evidence seal.
- Standalone single-binary packaging under 35 MB with sub-second execution.
