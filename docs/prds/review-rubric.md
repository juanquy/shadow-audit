# BMad PRD Quality Rubric Review: ShadowAudit

**Document Under Review**: `/media/juanquy/Dev/dev/shadow-audit/docs/prds/prd-shadow-audit.md`  
**Reviewer**: BMad PRD Specialist / Reviewer  
**Date**: 2026-10-22  
**Gate Verdict**: **PASS**

---

### Overall Verdict
The ShadowAudit PRD is exceptionally well-conceived, technically rigorous, and strategically cohesive. It provides an airtight bridge between developer endpoint discovery (MCP configurations, local LLM listeners, CLI agents) and enterprise compliance obligations (ISO/IEC 42001, NIST AI RMF, SOC 2), backed by a realistic zero-cloud commercial model. With fully traceable functional requirements and concrete non-functional thresholds, this document is immediately actionable for downstream technical architecture and sprint epic decomposition.

---

### Dimension Evaluations

#### 1. Decision-Readiness: **STRONG**
- **Evaluation**: The document resolves virtually all technical ambiguities before implementation. It specifies exact configuration locations across macOS, Linux, and Windows, exact TCP ports (`11434`, `1234`, `8080`, `8000`), token formats (`SA1.<payload_b64>.<signature>`), and precise risk tiers. Downstream engineers do not need to guess what constitutes an asset or an exploit.
- **Findings**:
  - `[severity: medium] [section: 6.2 FR-LIC-02]` **Problem**: Specifying HMAC-SHA256 for offline licensing requires symmetric key verification; client binaries would embed the shared secret, creating vulnerability to reverse engineering. **Fix**: Transition to an asymmetric public-key signature scheme (e.g., Ed25519) where the public key is embedded in the binary and the signing key is held strictly by the vendor.
  - `[severity: low] [section: 6.1 FR-FLEET-03]` **Problem**: Workstation deduplication requires merging identical MCP servers across developers, but does not explicitly specify the deduplication key. **Fix**: Explicitly define the MCP server deduplication identity as `(server_name, command, args_hash)`.

#### 2. Substance Over Theater: **STRONG**
- **Evaluation**: Avoids vague marketing rhetoric. Every requirement defines concrete detection logic, specific data outputs, and framework control mappings. Grounding evidence generation in CycloneDX v1.5 JSON schemas and SHA-256 canonical hashing ensures tangible compliance utility.
- **Findings**:
  - `[severity: low] [section: 5.2 FR-COMP-02]` **Problem**: Using the term "cryptographic evidence seal" when only a SHA-256 canonical digest is computed. Without a digital signature, a hash proves integrity against corruption, but not non-repudiation against intentional local alteration. **Fix**: Clarify that v1 computes a SHA-256 integrity checksum, or document roadmap plans for local asymmetric signing for third-party non-repudiation.

#### 3. Strategic Coherence: **STRONG**
- **Evaluation**: Flawless alignment between the identified market paradox ("Endpoint AI Blindness"), customer segments (fintech/healthtech startups unblocking enterprise procurement deals, fractional CISOs running readiness reviews), functional scope (Pivot A discovery + Pivot B attestation), and pricing tiers ($1,500, $3,500, $4,500).
- **Findings**:
  - `[severity: low] [section: 8 vs 6.2]` **Problem**: FR-LIC-03 defines a `community` tier (up to 5 seats), but the Section 8 pricing table only highlights Startup, Growth, and Partner. **Fix**: Explicitly add the Free/Community tier (free for up to 5 developers / open-source contributors) into the Section 8 pricing comparison table.

#### 4. Done-ness Clarity: **STRONG**
- **Evaluation**: All requirements have explicit, testable completion conditions. Latency is bounded (<3.0s), peak RAM is constrained (<60MB), network egress is strictly zero, and finding codes are standardized (`MCP-HIGH-PRIVILEGE-TOOL`, `ENV-AI-API-KEY`, etc.). Section 9 directly ties every functional block to working modules and automated test suites.
- **Findings**:
  - `[severity: low] [section: 4.3 FR-EXT-01]` **Problem**: Mentions a "curated catalog of Shadow AI extensions" without specifying how this catalog is maintained or stored. **Fix**: Specify whether the extension definition list resides in `config/signatures.yaml` or within the policy definition.

#### 5. Scope Honesty: **STRONG**
- **Evaluation**: Explicitly documents non-goals (no consumer prompt management, no real-time inline SSL proxying). Read-only guarantees (NFR-SEC-03) and zero-cloud airgap execution (NFR-SEC-01) clearly define operational boundaries.
- **Findings**:
  - `[severity: medium] [section: 4.3 FR-EXT-01 & 10 ASSUMPTION-01]` **Problem**: Inspecting Chrome/Edge user profiles across macOS workstations frequently hits macOS Transparency, Consent, and Control (TCC) restrictions if executed by non-terminal MDM daemons without Full Disk Access. **Fix**: Explicitly document under FR-EXT-01 and Assumption-01 that silent MDM execution requires Full Disk Access configuration for the collector binary, or graceful degradation when browser directories are permission-locked.

#### 6. Downstream Usability (Architecture & Epics): **STRONG**
- **Evaluation**: The division between Pivot A (Discovery) and Pivot B (Compliance/BOM) provides an immediate decomposition into architecture layers and sprint epics. Requirements use standardized, unique identifiers (`FR-MCP-*`, `FR-LOCAL-*`, `FR-EXT-*`, `FR-PROC-*`, `FR-BOM-*`, `FR-COMP-*`, `FR-FLEET-*`, `FR-LIC-*`).
- **Findings**:
  - `[severity: low] [section: 4.1 & 4.2]` **Problem**: Edge-case failure modes (malformed JSON in config files, inaccessible network sockets, unreadable directories) are not explicitly codified into error-handling acceptance criteria. **Fix**: Include an explicit error handling requirement (e.g., `FR-CORE-ERR: Engine MUST emit non-fatal warnings for unparseable files without aborting the audit pass`).

#### 7. Shape Fit: **STRONG**
- **Evaluation**: Strictly adheres to BMad PRD standards. Contains complete metadata, Problem/Vision, Target Market/JTBD, User Journeys with dramatic tension and technical resolution, Pivot A/B Functional Requirements, NFRs with SLAs, Commercial Strategy, Traceability Matrix, and Assumptions/Open Questions.

---

### Mechanical Notes
- **ID Continuity**: Flawless. Functional requirements follow standard namespace patterns (`FR-MCP-01..05`, `FR-LOCAL-01..03`, `FR-EXT-01..02`, `FR-PROC-01`, `FR-BOM-01..03`, `FR-COMP-01..03`, `FR-FLEET-01..03`, `FR-LIC-01..03`) and NFRs follow (`NFR-SEC-01..03`, `NFR-PERF-01..02`, `NFR-COMPAT-01..02`).
- **Cross-References**: Regulatory framework citations (ISO 42001 Annex A, NIST AI RMF, SOC 2 CC6) are accurate and industry-standard.
- **Assumptions Index**: Assumptions and open questions are properly cataloged (`ASSUMPTION-01`, `ASSUMPTION-02`, `OPEN-QUESTION-01`).
