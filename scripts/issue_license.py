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
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from shadow_audit.licensing import (  # noqa: E402
    PRIVATE_KEY_ENV_VAR,
    generate_license_key,
    verify_license_key,
)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Issue a signed SA2 ShadowAudit license (vendor only)")
    p.add_argument("--company", required=True)
    p.add_argument("--tier", default="startup", choices=["startup", "growth", "enterprise", "partner"])
    p.add_argument("--seats", type=int, default=25)
    p.add_argument("--expires", default="2027-12-31T23:59:59Z", help="Expiry ISO-8601 timestamp")
    p.add_argument("--private-key-file", help=f"File containing the base64 seed (else ${PRIVATE_KEY_ENV_VAR})")
    args = p.parse_args(argv)

    priv = None
    if args.private_key_file:
        priv = Path(args.private_key_file).read_text(encoding="utf-8").strip()
    priv = priv or os.environ.get(PRIVATE_KEY_ENV_VAR)
    if not priv:
        print(f"error: provide --private-key-file or set {PRIVATE_KEY_ENV_VAR}", file=sys.stderr)
        return 2

    key = generate_license_key(args.company, args.tier, args.seats, args.expires, private_key=priv)

    # Self-check against the public key embedded in client binaries.
    info = verify_license_key(key)
    if not info.is_valid:
        print(f"error: issued key does not verify against embedded public key: {info.status_message}",
              file=sys.stderr)
        return 1

    print(key)
    print(f"\n# {args.company} | tier={args.tier} | seats={args.seats} | expires={args.expires}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
