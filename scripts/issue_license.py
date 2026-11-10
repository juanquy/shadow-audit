#!/usr/bin/env python3
"""Vendor-only ShadowAudit license issuance tool.

NOT part of the customer CLI and never bundled into release binaries.
Production licenses are normally issued automatically by the Cloudflare Worker
(deploy/cloudflare/worker.js) after Stripe checkout; use this for manual / partner deals.

The private signing key is read from the SHADOW_AUDIT_LICENSE_PRIVKEY environment
variable or from --private-key-file. It must never be committed.

Usage:
    SHADOW_AUDIT_LICENSE_PRIVKEY=... python scripts/issue_license.py \
        --company "Acme Corp" --tier growth --seats 100 --expires 2027-12-31T23:59:59Z
"""
from __future__ import annotations

import argparse
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from shadow_audit.licensing import (  # noqa: E402
    PRIVATE_KEY_ENV_VAR,
    generate_license_key,
    verify_license_key,
)


def _load_privkey_from_keep_local() -> str | None:
    keep_local = Path(__file__).resolve().parent.parent / "keep-local.txt"
    if not keep_local.exists():
        return None
    for line in keep_local.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if s.startswith(f"{PRIVATE_KEY_ENV_VAR}="):
            return s.split("=", 1)[1].strip().strip("\"'")
    return None


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Issue signed SA2 ShadowAudit license(s) (vendor only)")
    p.add_argument("--company", default="FreshBeats Beta Tester", help="Company or tester name")
    p.add_argument("--tier", default="startup", choices=["startup", "growth", "enterprise", "partner"])
    p.add_argument("--seats", type=int, default=25, help="Authorized endpoint seats per license")
    p.add_argument("--days", type=int, help="Expiry in N days from today (overrides --expires)")
    p.add_argument("--expires", default="2027-12-31T23:59:59Z", help="Expiry ISO-8601 timestamp")
    p.add_argument("--batch", type=int, default=0, help="Generate N numbered Beta licenses (e.g. --batch 25)")
    p.add_argument("--out-csv", help="Optional CSV file path to save batch licenses")
    p.add_argument("--use-keep-local", action="store_true", help="Read SHADOW_AUDIT_LICENSE_PRIVKEY from keep-local.txt")
    p.add_argument("--private-key-file", help=f"File containing the base64 seed (else ${PRIVATE_KEY_ENV_VAR})")
    args = p.parse_args(argv)

    priv = None
    if args.private_key_file:
        priv = Path(args.private_key_file).read_text(encoding="utf-8").strip()
    priv = priv or os.environ.get(PRIVATE_KEY_ENV_VAR)
    if not priv and getattr(args, "use_keep_local", False):
        priv = _load_privkey_from_keep_local()
    if not priv:
        print(f"error: provide --private-key-file or set {PRIVATE_KEY_ENV_VAR}", file=sys.stderr)
        return 2

    expires_iso = args.expires
    if args.days:
        exp_dt = datetime.now(timezone.utc) + timedelta(days=args.days)
        expires_iso = exp_dt.strftime("%Y-%m-%dT23:59:59Z")

    if args.batch and args.batch > 0:
        rows = []
        for idx in range(1, args.batch + 1):
            org_name = f"{args.company} #{idx:02d}"
            key = generate_license_key(org_name, args.tier, args.seats, expires_iso, private_key=priv)
            info = verify_license_key(key)
            if not info.is_valid:
                print(f"error: key #{idx} failed verification: {info.status_message}", file=sys.stderr)
                return 1
            rows.append((idx, org_name, args.tier, args.seats, expires_iso, key))
            print(f"[{idx:02d}/{args.batch:02d}] {org_name}: {key}")

        if args.out_csv:
            out_path = Path(args.out_csv)
            lines = ["index,company,tier,seats,expires_at,license_key"]
            for idx, org, tier, seats, exp, k in rows:
                lines.append(f'{idx},"{org}",{tier},{seats},{exp},{k}')
            out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            print(f"\nSaved {len(rows)} licenses to {out_path}", file=sys.stderr)
        return 0

    key = generate_license_key(args.company, args.tier, args.seats, expires_iso, private_key=priv)

    # Self-check against the public key embedded in client binaries.
    info = verify_license_key(key)
    if not info.is_valid:
        print(f"error: issued key does not verify against embedded public key: {info.status_message}",
              file=sys.stderr)
        return 1

    print(key)
    print(f"\n# {args.company} | tier={args.tier} | seats={args.seats} | expires={expires_iso}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
