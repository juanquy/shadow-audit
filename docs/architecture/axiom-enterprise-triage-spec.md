# AXIOM Enterprise Multi-Stream Fleet Triage Layer
## Technical Specification & Implementation Plan

**Document ID:** `SPEC-AXIOM-01`  
**Target Milestone:** Enterprise Tier (ShadowAudit Enterprise v2.0)  
**Parent Architecture:** [`docs/architecture/architecture-design.md`](file:///media/juanquy/Dev/dev/shadow-audit/docs/architecture/architecture-design.md)  
**Origin Proposal:** [`docs/architecture/axiom-triage-layer-proposal.md`](file:///media/juanquy/Dev/dev/shadow-audit/docs/architecture/axiom-triage-layer-proposal.md)  
**Status:** Approved Architecture Specification  

---

## 1. System Vision & Business Context

While **Pivot A (Monitors)** and **Pivot B (AI-BOM & ISO 42001 Compliance)** solve the point-in-time discovery and mathematical compliance audit problem for any organization, enterprise fleets with 500+ endpoints face a different operational challenge: **Alert Fatigue & Triaging Bottlenecks**.

In an enterprise environment (across engineering, finance, operations, sales, and marketing), deterministic rules can generate thousands of findings per month. Security teams cannot manually inspect every medium-risk extension or unapproved local model. 

The **AXIOM Enterprise Triage Layer** provides:
1. **Multi-Stream Corroboration**: Fuses evidence from the 4 workstation monitors to prioritize endpoints where multiple independent indicators corroborate real security risk.
2. **Forensic Explainability**: Emits slot-attention attribution weights that explain *why* an endpoint was escalated (e.g., *"MCP and Extension streams corroborate unmanaged secret execution"*).
3. **Local & Airgapped Execution**: Runs 100% locally on CPU in <0.1 ms with **Zero Data Egress**.
4. **Complete Separation from Compliance**: The SHA-256 compliance seal remains 100% deterministic and unaffected by model predictions.

---

## 2. Architectural Boundaries & Invariants

```mermaid
flowchart TD
    subgraph WorkstationLayer ["Workstation Layer (Unchanged & Read-Only)"]
        W1["Workstation 1<br/>(audit_w1.json)"]
        W2["Workstation 2<br/>(audit_w2.json)"]
        WN["Workstation 500+<br/>(audit_wN.json)"]
    end

    subgraph ConsolidationServer ["Central Consolidation Server (shadow_audit consolidate)"]
        Collector["Fleet Consolidator Engine"]
        
        subgraph PivotB ["Pivot B (Compliance Attestation)"]
            BOM["Master AI-BOM<br/>(CycloneDX v1.5)"]
            Seal["Deterministic SHA-256 Seal<br/>(seal_version: 2)"]
        end
        
        subgraph EnterpriseTriage ["AXIOM Enterprise Triage Layer"]
            Harvester["Feature Harvester<br/>(4 Streams)"]
            Gate["Readiness Gate<br/>(>=500 hosts, >=2k labels)"]
            AxiomEngine["AXIOM Model Engine<br/>(CPU / Slot-Attention)"]
            Queue["Prioritized Analyst Queue<br/>(analyst_queue.json)"]
        end
    end

    W1 --> Collector
    W2 --> Collector
    WN --> Collector

    Collector --> PivotB
    Collector --> Harvester
    
    Harvester --> Gate
    Gate -->|Admin Opt-In| AxiomEngine
    AxiomEngine --> Queue

    style PivotB fill:#1e293b,stroke:#38bdf8,stroke-width:2px
    style EnterpriseTriage fill:#1e1e2e,stroke:#a78bfa,stroke-width:2px
    style Seal fill:#064e3b,stroke:#34d399,stroke-width:2px
    style Queue fill:#4c1d95,stroke:#c084fc,stroke-width:2px
```

### Inviolable Invariant Rules:
1. **No ML on Developer Laptops**: The workstation agent (`collect_workstation.sh` or standalone binary) never imports or executes ML code. It remains 14 MB with zero idle overhead.
2. **Untouched Compliance Seals**: Model outputs (`analyst_queue.json`) are strictly operational artifacts and **never** enter `canonical_payload` or the ISO 42001 cryptographic seal.
3. **Zero Data Egress**: All model weights, training data, and inference run on the customer's central machine without outbound network calls.
4. **Explicit Admin Opt-In**: The engine never silently re-orders queues; it displays a readiness status and requires an explicit admin toggle.

---

## 3. Subsystem Architecture

### 3.1 Subsystem 1: Four-Stream Feature Harvester (`shadow_audit/triage/features.py`)
Extracts a normalized, fixed-dimension tensor from the 4 monitor streams in `audit_results.json`:

| Stream ID | Monitor Source | Extracted Feature Dimensions (Total: 32 floats) | Forensic Signal |
| :--- | :--- | :--- | :--- |
| **Stream 1: `mcp`** | `mcp_monitor` | `[unpinned_count, high_priv_count, plaintext_secret_count, unapproved_server_count, root_tool_ratio, custom_server_count, total_servers, env_token_entropy]` | Uncontrolled execution privileges & supply-chain tampering. |
| **Stream 2: `local_ai`** | `local_ai_monitor` | `[active_ports_count, standard_port_ollama, standard_port_vllm, custom_port_listeners, cli_agent_count, model_cache_gbs, downloaded_weight_dirs, unapproved_runtimes]` | Shadow local inference, offline compute exfiltration. |
| **Stream 3: `extensions`**| `extension_monitor`| `[shadow_ext_count, high_risk_ext_count, key_scan_openai, key_scan_anthropic, key_scan_gemini, total_ext_count, browser_profiles_audited, permissions_risk_score]` | Consumer AI interfaces reading browser DOM / SaaS data. |
| **Stream 4: `processes`** | `process_monitor` | `[stoplist_match_count, high_sev_process_count, active_daemon_count, duration_score, background_agent_active, memory_rss_mb, network_connection_count, policy_exception_flag]` | Live unapproved agentic processes running in background. |

Each stream produces an 8-dimensional normalized embedding vector $E_i \in \mathbb{R}^8$, yielding an input shape of `(batch_size, 4, 8)`.

---

## 3.2 Subsystem 2: The Training Readiness Engine & Gate (`shadow_audit/triage/gate.py`)
To prevent poorly-trained models from making random recommendations, the system enforces a strict mathematical readiness criteria:

$$\text{ReadinessScore} = \min\left(1.0, \frac{N_{\text{endpoints}}}{500} \times 0.4 + \frac{N_{\text{dispositions}}}{2000} \times 0.4 + \frac{\text{ClassBalanceRatio}}{0.5} \times 0.2\right)$$

#### The Gate Rules:
1. **Host Minimum:** $\ge 500$ unique workstations consolidated.
2. **Disposition Minimum:** $\ge 2,000$ human analyst verdicts in `shadow_audit/disposition.py` store (`true_violation` vs `false_positive` / `accepted_risk`).
3. **Class Balance:** Minority class must represent at least $15\%$ of total labels (prevents trivial all-zero classifier).
4. **Data Timespan:** At least 14 days of historical collection.

When `ReadinessScore < 1.0`, the UI displays a **Progress Meter** showing remaining requirements. When `ReadinessScore == 1.0`, the system unlocks the **`[ Enable AXIOM Fleet Triage ]`** admin control.

---

## 3.3 Subsystem 3: Local AXIOM Engine (`shadow_audit/triage/engine.py`)
A specialized Slot-Attention neural architecture with **Hardware-Agnostic Dual Execution (GPU Acceleration with CPU SIMD Fallback)**:

```
Stream 1 (MCP)        ──► [Encoder 1] ──┐
Stream 2 (Local AI)   ──► [Encoder 2] ──┼─► [Cross-Stream Slot Attention] ──► [Classification Head]
Stream 3 (Extensions) ──► [Encoder 3] ──┤        (Adjudication)                      │
Stream 4 (Processes)  ──► [Encoder 4] ──┘                                            ├──► Escalation Score (0.0 to 1.0)
                                                                                     ├──► Attention Weights (α_1, α_2, α_3, α_4)
                                                                                     └──► Forensic Explanation String
```

#### Hardware Execution Strategy:
1. **Auto-Detecting Hardware Providers:**
   - **Tier 1 (GPU Accelerated):** When deployed on an enterprise consolidation node with an NVIDIA/AMD/Apple GPU (CUDA, ROCm, or MPS), AXIOM leverages tensor parallelism for massive batch throughput.
   - **Tier 2 (CPU SIMD Fallback):** When running in airgapped environments or lightweight central VMs without dedicated GPUs, the engine falls back to CPU SIMD instructions (AVX-512/AVX2 via NumPy / ONNX Runtime CPU) with zero crashes or missing CUDA library errors.
2. **Batch & Training Scaling:**
   - **Fleet Inference (1,000 hosts):** $\approx 100\text{ ms}$ on CPU; $\approx 8\text{ ms}$ on GPU.
   - **Enterprise Fleet Inference (50,000+ hosts):** GPU batching processes an entire multinational fleet in $< 350\text{ ms}$.
   - **Periodic Local Retraining:** Local fine-tuning on 10,000+ historical human dispositions finishes in seconds on GPU vs. minutes on CPU.

#### Key Technical Parameters:
- **Model Size:** 13.57 Million parameters (pure float32/int8 weights $\approx 28$ MB).
- **Execution Target:** Auto (`CUDA` $\rightarrow$ `MPS` $\rightarrow$ `CPU Fallback`).
- **Latency SLA:** $< 0.15\text{ ms}$ per endpoint on CPU; $< 0.01\text{ ms}$ per endpoint batched on GPU.
- **Model Provenance:** Every emitted `analyst_queue.json` embeds `model_sha256`, `execution_provider` (`"cuda"`, `"mps"`, or `"cpu"`), and `training_timestamp`.

---

## 3.4 Subsystem 4: Explainable Stream Attention & Dashboard UI

The enterprise section of [`dashboard/index.html`](file:///media/juanquy/Dev/dev/shadow-audit/dashboard/index.html) features:

1. **Readiness Meter (Pre-Activation):**
   - Displays real-time counts: *Workstations Consolidated*, *Dispositions Harvested*, *Data Span (Days)*, and *Provenance Hash*.
2. **Interactive Stream Attention Flow (Post-Activation):**
   - Renders SVG/Canvas animation showing 4 glowing streams converging into the triage hub.
   - For escalated endpoints, expands an **Attribution Breakdown**:
     - *MCP Stream Weight:* `48%` (High-risk bash tool exposed)
     - *Extension Stream Weight:* `36%` (Exposed API token discovered in browser)
     - *Process Stream Weight:* `16%` (No active matching daemon)
     - *Verdict:* `ESCALATED: Dormant High-Risk MCP Exploit`

---

## 4. Phased Implementation Plan

```mermaid
flowchart LR
    P1["Phase 1<br/>Feature Extraction<br/>& Readiness Gate"] --> P2["Phase 2<br/>Model Architecture<br/>& Local Inference"]
    P2 --> P3["Phase 3<br/>Fleet Consolidator<br/>Integration"]
    P3 --> P4["Phase 4<br/>Enterprise Dashboard<br/>Stream Flow UI"]
    P4 --> P5["Phase 5<br/>E2E Test Suite &<br/>Performance Benchmarks"]
```

### Phase 1: Feature Harvester & Readiness Gate (2 Days)
- [x] Create `shadow_audit/triage/__init__.py`.
- [x] Implement `shadow_audit/triage/features.py`: Maps `audit_results.json` findings to normalized 32-dim vector.
- [x] Implement `shadow_audit/triage/gate.py`: Evaluates fleet size, disposition counts, class balance, and emits readiness telemetry.
- [x] Unit tests for feature extraction and gate math.

### Phase 2: AXIOM Adjudication Core & CPU Engine (3 Days)
- [x] Implement `shadow_audit/triage/model.py`: 4-stream slot-attention architecture.
- [x] Implement `shadow_audit/triage/engine.py`: CPU-optimized inference runner with zero cloud dependencies.
- [x] Implement forensic string generator linking highest attention weights to human-readable explanations.
- [x] Unit tests asserting model determinism, parameter freezing, and hash verification.

### Phase 3: Consolidator Integration & CLI Gating (2 Days)
- [x] Update `shadow_audit/consolidator.py` to optionally execute triage if enabled in policy/license.
- [x] Emit `analyst_queue.json` alongside `company_ai_bom.json` without modifying Pivot B compliance seals.
- [x] Add CLI commands: `shadow_audit triage status`, `shadow_audit triage enable`, `shadow_audit triage queue`, `shadow_audit triage train`.

### Phase 4: Enterprise Dashboard & Stream Visualizer (2 Days)
- [x] Update [`dashboard/index.html`](file:///media/juanquy/Dev/dev/shadow-audit/dashboard/index.html) with an **Enterprise Triage** panel.
- [x] Add SVG/CSS stream attention flow showing the 4 data pipes converging.
- [x] Add click-to-expand forensic detail for prioritized endpoints.

### Phase 5: Verification, SLAs & Documentation (1 Day)
- [x] Create `tests/test_triage_engine.py` (asserting <0.15ms latency, memory <40MB, zero egress).
- [x] Add Enterprise Tier commercial licensing validation in `shadow_audit/licensing.py`.
- [x] Update product documentation and architecture spine.

---

## 5. Risk Assessment & Mitigations

| Risk | Impact | Mitigation |
| :--- | :--- | :--- |
| **Model alters compliance evidence** | High (deal-breaking for auditors) | Architectural separation: Triage outputs are saved strictly to `analyst_queue.json`. Unit tests assert compliance SHA-256 seal is byte-identical with or without AXIOM running. |
| **Admin distrusts black-box risk scores** | Medium (low adoption) | AXIOM emits slot-attention weights and explicit natural-language justifications, not opaque scalar scores. |
| **Cold start / no historical labels** | Medium (feature unavailable) | The Readiness Meter prevents premature enablement until 2,000 human dispositions are recorded. |
| **Excessive binary size expansion** | Medium (violates <35MB SLA) | Triage engine is kept strictly on the central consolidation server / admin install; endpoint single binary remains 14.0 MB. |
