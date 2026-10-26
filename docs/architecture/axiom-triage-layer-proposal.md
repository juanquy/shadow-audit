# Proposal: An AXIOM-Based Triage Layer for ShadowAudit

**Author:** Audit Agent (verifier role on the AXIOM-Engine project)
**Date:** 2026-10-26
**Status:** Proposal for discussion. Nothing in ShadowAudit has been modified.
**Context read before writing:** `README.md`, `docs/architecture/architecture-design.md`
§1–§2, `docs/prds/prd-shadow-audit.md` §0–§5, `shadow_audit/` package layout,
`shadow_audit/policy.py`.

---

## 0. The headline recommendation, before anything else

**AXIOM must not touch Pivot B.**

The compliance evidence path — AI-BOM generation, ISO 42001 / NIST AI RMF control mapping,
the SHA-256 seal — derives its entire value from Architectural Invariant 3, *Canonical
Determinism*. An ISO 42001 auditor will accept "an unpinned `npx` invocation was found at
this path in this config file." The same auditor will be considerably less comfortable
with "a neural network scored this endpoint 0.87," and rightly so.

Putting a model anywhere near the sealed evidence trades the product's strongest property
for a weaker one. Do not do it.

**Where AXIOM does fit is a layer ShadowAudit does not currently have: fleet-level triage.**
Not *what was found* — the scanners already answer that deterministically and well — but
*which endpoints a human should look at first*, which is a different question and one the
current severity model cannot answer well.

---

## 1. Why the shape fits without re-architecting anything

AXIOM's one validated capability is narrow and specific:

> Several independent sources describe one entity. Decide whether they corroborate or
> conflict.

ShadowAudit already produces exactly this structure, and did so before anyone considered
using a model. Per endpoint, there are four independent monitors:

| Monitor | Evidence about the endpoint |
| :--- | :--- |
| `mcp_monitor` | Unpinned package execution, high-privilege tool exposure, plaintext secrets, unapproved servers |
| `local_ai_monitor` | Ollama/LM Studio/vLLM ports, agent CLIs, model cache directories |
| `extension_monitor` | Shadow AI browser extensions, unmanaged provider keys |
| `process_monitor` | Live process command lines cross-referenced against policy |

Four streams, one entity, one verdict. That is AXIOM's input format, not an analogy to it.
The engine takes `num_parallel_encoders` as a configuration value, so four streams needs
no architectural change.

This matters because it means the integration cost is a feature extractor and a label
store — not a redesign.

---

## 2. The question AXIOM would actually answer

The current product answers *"what is on this machine, and which control does it map to?"*
Deterministically, reproducibly, and with a cryptographic seal. That is correct and should
not change.

What it does not answer:

> Across 500 workstations producing thousands of findings, which 30 should a human open
> first — and which are normal for a developer in that role?

This is hard for deterministic severity because the answer is contextual and conjunctive
in a *fuzzy* way. An unpinned MCP package on a QA laptop with a `bash` tool exposed and an
unmanaged `OPENAI_API_KEY` is a different risk from the same three findings on a machine
belonging to the developer who maintains the company's MCP servers. Severity rubrics
express this badly; they either over-fire or need endless exception lists.

That contextual weighing across several partially-agreeing sources is precisely — and
only — what AXIOM has evidence for.

---

## 3. Proposed placement

```
  [ WORKSTATION LAYER ]                      [ CONSOLIDATION LAYER ]

  Pivot A monitors                           shadow_audit consolidate
  (MCP / LocalAI / Ext / Proc)                        |
          |                                          |
          v                                          +--> Pivot B  (UNCHANGED)
  audit_results.json  ------------------------------>|    AI-BOM + ISO 42001 + SHA-256
          |                                          |    deterministic, sealed, auditable
          |                                          |
          |                                          +--> NEW: Triage Layer
          |                                               AXIOM adjudication
          |                                               + confidence gate
          |                                                     |
          |                                                     v
          |                                          analyst_queue.json
          |                                          (ranked, NOT part of the seal)
```

Four properties of this placement are deliberate:

1. **Pivot B is untouched.** The sealed evidence pack is byte-identical with or without
   the triage layer present.
2. **Triage runs at consolidation, not on the endpoint.** Fleet context is what makes the
   judgement possible — "normal for this role" requires seeing the fleet. It also keeps
   the workstation agent as light and as read-only as it is today.
3. **Triage output is a separate artifact.** `analyst_queue.json` is operational output,
   not compliance evidence. It never enters the AI-BOM or the seal.
4. **The product works with the layer removed.** If a customer's policy forbids ML
   entirely — a real scenario in this market — they disable triage and lose nothing they
   are paying for today.

---

## 4. Invariant-by-invariant check

| Invariant | Verdict | Notes |
| :--- | :--- | :--- |
| **1. Zero Data Egress** | **Satisfied, and reinforced** | AXIOM is 13.57M parameters with **0.09 ms** CPU inference. It runs locally with no network call. A cloud LLM could not satisfy this invariant at all; AXIOM is one of the few model options that can. |
| **2. Read-Only Inspection** | **Satisfied** | The triage layer consumes `audit_results.json`. It never touches the host. |
| **3. Canonical Determinism** | **Satisfied only with explicit discipline — see below** | This is the one that constrains the design. |
| **4. Decoupled Architecture** | **Satisfied** | Triage is a consolidation-side consumer of audit packets. Workstation collection is unchanged and remains asynchronous. |

### Invariant 3 in detail, because it is the load-bearing one

A neural network *is* deterministic at inference — fixed weights and fixed input produce
fixed output. But that holds only under conditions that must be stated and enforced:

- **Pin the weights and record the hash.** Every `analyst_queue.json` must carry the
  SHA-256 of the model file that produced it. A score without a model hash is not
  reproducible and therefore not defensible.
- **CPU inference with deterministic kernels.** No GPU reductions, no non-deterministic
  atomics. At 13.57M parameters and 0.09 ms there is no performance reason to use a GPU
  here anyway.
- **Never let a model output enter the seal.** If model v2 scores an endpoint differently
  from v1 on identical host state, and that score is inside the sealed AI-BOM, then the
  seal changes without the host changing. That breaks Invariant 3 outright and would be
  discovered by the first auditor who compares two quarters.
- **Version the triage output separately**, with its own hash chain, so that triage
  decisions remain reproducible without coupling them to the compliance artifact.

Stated simply: *the evidence is deterministic; the prioritisation is reproducible.* Those
are different guarantees and should be presented to auditors as different guarantees.

---

## 5. What AXIOM must not be used for here

These are not hypothetical cautions. Each is a measured negative result from the
AXIOM project, carried over because they bear directly on this domain.

**Policy evaluation. Keep this in `policy.py`.**
AXIOM was tested on conjunctive rules — "A AND B" — and **did not beat a majority
baseline at arity ≥ 2**. Compliance logic is overwhelmingly conjunctive: *flag if unpinned
AND high-privilege AND unapproved*. The engine is the wrong tool for that, and a
deterministic rule is better on every axis that matters here: auditable, explainable, free,
and reproducible. Rules decide policy. AXIOM only ranks what rules have already flagged.

**Content inspection.** AXIOM does not read prompts, judge whether data is sensitive, or
understand code. It classifies structured evidence. Prompt and payload inspection is a
different model and a different problem.

**Discovery of novel tooling.** AXIOM is a classifier, not an anomaly detector. It will
not surface an AI tool nobody has labelled. The existing scanners plus signature updates
remain the discovery mechanism; AXIOM never substitutes for them.

**Anything on the deterministic path.** Restating §0 because it is the single most
important line in this document.

---

## 6. Where the training labels come from

The honest obstacle to any ML in this product is labelled data, and ShadowAudit is
unusually well placed because **the triage loop generates its own.**

1. Rules fire. Analyst reviews. Analyst dispositions the finding: *true violation*,
   *accepted risk*, or *false positive*.
2. That disposition is the label. The four monitor outputs for that endpoint are the four
   input streams.
3. After roughly **2,000 dispositioned endpoints**, there is enough to train.

Two things make this cheaper than it sounds:

- **2,000 is the real number, not a placeholder.** AXIOM's measured data efficiency is
  roughly **8× a recurrent baseline** — 2,000 examples where a GRU needed 16,000. That is
  the difference between "achievable from one mid-sized customer over a quarter" and
  "needs a data vendor."
- **Training takes minutes.** The comparable AXIOM task trains in about **25 seconds per
  seed**; ten seeds is under five minutes on one consumer GPU. Per-customer models are
  therefore economically sensible — which matters, because every organisation's definition
  of "sanctioned" is different, and a global model would fit none of them.

You do not need labels on day one. You need the disposition field captured from day one.
**That is the single highest-value thing to add to the product now, and it is worth doing
even if the triage layer is never built.**

---

## 7. The honest gate: do not build this yet

Measure first. The decision rule:

> Instrument the analyst workflow and record how often a human's disposition disagrees
> with the rule-based severity ranking.

- **Disagreement is rare (< ~10%).** The rules are already right. Do not build the triage
  layer. Improve the rubric instead, keep the product fully deterministic, and spend the
  effort on scanner coverage, which is where the customer value demonstrably is.
- **Disagreement is common (> ~25%), and inconsistent across analysts.** There is real
  signal that rules are not capturing. That is when a trained model earns its place —
  and the disposition log from §6 is already the training set.

This gate costs one database column and a month of normal operation. It is strictly
cheaper than building a model and discovering it matched the rules.

My expectation, stated so it can be held against me: in a product this deterministic and
this well-specified, I would guess rules get you further than most people assume, and the
model becomes worthwhile only at fleet scale — somewhere past a few hundred endpoints,
where alert volume rather than alert accuracy is the binding constraint.

---

## 8. What AXIOM would contribute that a score alone does not

If the layer is built, one property is worth preserving through the integration rather
than discarding at the API boundary.

AXIOM's slot attention exposes **which stream drove the decision**. For this product that
is not a nice-to-have — it is the difference between

> `risk_score: 0.87`

and

> `escalate: the MCP stream and the process stream disagree — an unapproved server is
> configured with a bash tool, but no corresponding process was observed running`

The second is defensible to an analyst, reviewable by a customer, and far closer in spirit
to the evidence-pack philosophy the rest of ShadowAudit is built on. Design the interface
to carry the attention trace, not just the scalar.

---

## 9. Summary

- **Do not** put AXIOM, or any model, on the Pivot B compliance path. Determinism is the
  product.
- **Do** capture analyst dispositions now. It costs almost nothing and it is the only
  gating input to every ML decision that follows.
- **Measure** analyst-versus-rules disagreement before building anything. If rules win,
  that is a good outcome and a cheaper product.
- **If the gate opens**, AXIOM fits as a consolidation-side triage layer: four monitors
  are already four evidence streams about one endpoint, inference is 0.09 ms on CPU with
  zero egress, and per-customer retraining is a coffee break.
- **Keep policy in rules.** The engine is measurably poor at conjunctions, which is what
  compliance policy is made of.

The strongest version of this product is deterministic evidence plus a reproducible,
removable, clearly-labelled prioritisation aid — never a model wearing an auditor's badge.
