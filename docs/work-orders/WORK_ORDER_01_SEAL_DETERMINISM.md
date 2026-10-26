# Work Order 01 — The evidence seal is not reproducible

**From:** Audit Agent
**To:** Dev Agent
**Date:** 2026-10-26
**Severity:** High. This breaks a guarantee already made to customers.
**Found:** incidentally, while proving the new disposition store could not affect the seal.

---

## The defect

Two consecutive `shadow_audit compliance` runs on an **unchanged host** produce different
digests:

```
run 1: 772ec7d08dc0badd4520182741f8c98c2f12483e07e4505f198da29f82deaf60
run 2: a836f3e7e49a6bbba465a17143893dfb0ce46722d0f699dc162b3801c68df8fe
```

`docs/architecture/architecture-design.md` §1, Invariant 3 states:

> **Canonical Determinism**: Identical host states and finding inputs must produce
> bit-for-bit identical CycloneDX AI-BOM schemas and SHA-256 seal digests, enabling
> reliable compliance auditing over time.

That is currently false for **both** artifacts named in the invariant.

**Why it matters commercially.** The seal's purpose is letting an auditor compare
reporting periods and detect change. Today the digest changes every run regardless, so an
auditor comparing Q1 to Q2 cannot distinguish *the host changed* from *time passed*. The
seal proves tamper-evidence of a single file; it does not provide the across-time property
the architecture claims. A GRC reviewer at Vanta or Drata will find this, and it is the
kind of finding that stalls a deal.

## Root causes — there are three, fix all of them

### 1. `shadow_audit/compliance.py:111` — wall-clock time inside the signed payload

```python
canonical_payload = json.dumps({
    "company": company,
    "host": host,
    "timestamp": now,                  # <-- changes every run
    "total_findings": len(all_findings),
    "aibom_serial": aibom_data.get("serialNumber"),
    "findings_summary": [(f["tool"], f["risk"], f["rule_id"]) for f in mapped_findings],
}, sort_keys=True)
```

### 2. `shadow_audit/aibom.py:23` — a random UUID per run

```python
serial_number = f"urn:uuid:{uuid.uuid4()}"
```

This breaks the AI-BOM's own determinism **and** feeds the seal through `aibom_serial`,
so it is two failures from one line.

### 3. `findings_summary` is not order-canonical

It is built by iterating `all_findings` (`compliance.py:83`) with no sort. Any change in
monitor ordering or filesystem iteration order changes the digest without the host
changing. It happens to be stable today; it is not *guaranteed* stable, and a seal must
not rest on incidental ordering.

**Verified unaffected:** AI-BOM `components` are already byte-identical across runs. The
underlying content is deterministic — only the envelope is not. That is good news: this is
an envelope fix, not a rework.

## Required fix

**Principle: the seal covers content. Observation time lives outside it.**

### 3.1 Remove volatile fields from the signed payload

`timestamp` and the random `aibom_serial` come out of `canonical_payload`. Keep both in
the emitted evidence document — auditors need to know when a scan ran — but in the
**unsigned envelope**, not the signed body.

### 3.2 Make the AI-BOM serial content-addressed

Replace `uuid.uuid4()` with a deterministic UUIDv5 derived from the BOM content:

```python
NAMESPACE = uuid.UUID("<pick one fixed namespace UUID and hard-code it>")
canonical_components = json.dumps(components, sort_keys=True)
serial_number = f"urn:uuid:{uuid.uuid5(NAMESPACE, canonical_components)}"
```

UUIDv5 is a valid UUID and CycloneDX accepts it, so this stays spec-compliant. Identical
component sets now yield an identical serial, which is the property the invariant wants.

### 3.3 Sort `findings_summary` canonically

Sort by `(rule_id, tool, risk)` before signing. Deterministic regardless of monitor order.

### 3.4 Version the change

Add `seal_version: 2` to the attestation. Seals issued before this fix are **not**
comparable with seals issued after, and that must be visible in the artifact rather than
inferred. Do not silently reissue.

## What this changes about the product's claim — read before implementing

After the fix, two audits of an unchanged host at different times produce the **same**
digest. That is the invariant working as designed, and it is what enables period-over-period
comparison.

It also means **the seal no longer proves when a scan ran.** It proves *what was found*.
If proof-of-time is a requirement for any customer or framework, that is a separate
mechanism — an RFC 3161 timestamp authority or a signed envelope — and it is explicitly
**not** in scope here. Flag it to the PI rather than solving it by leaving the timestamp
in the payload, which is what produces today's defect.

## Acceptance criteria

1. Two consecutive `shadow_audit compliance` runs on an unchanged host produce an
   **identical** `sha256_evidence_seal`.
2. Two consecutive `shadow_audit aibom` runs produce **byte-identical** JSON.
3. `generated_at` / `metadata.timestamp` still appear in the emitted documents.
4. `seal_version: 2` present in the attestation.
5. A regression test asserts 1 and 2 by running each generator twice and comparing. This
   must be a test, not a manual check — the defect returns the moment someone adds another
   volatile field, and only a test will catch it.
6. A deliberate change to host state (add a finding fixture) **does** change both the
   serial and the seal. Determinism must not be achieved by accidentally ignoring content.
7. Full suite still passes (currently 38 tests).

## Out of scope

- Do not change which findings are produced, their severity, or the control mappings.
- Do not alter the disposition store (`shadow_audit/disposition.py`). It is already
  provably outside the seal and a regression test enforces that.
- Do not add proof-of-time. See above.
