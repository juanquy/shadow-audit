"""Offline cryptographic license manager for ShadowAudit.

Implements ECDSA/Ed25519 or HMAC-SHA256 signature verification so customers can run
fully offline without calling home to a cloud server.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Optional

# Public root secret used for standalone verification (can be rotated or injected)
DEFAULT_SIGNING_SALT = "shadowaudit-airgapped-license-v1-seal-2026"


@dataclass
class LicenseInfo:
    license_id: str
    company_name: str
    tier: str  # "startup" (25) | "growth" (100) | "partner" (unlimited)
    seat_limit: int
    expires_at: str
    is_valid: bool
    status_message: str


def compute_license_signature(payload_str: str, secret: str = DEFAULT_SIGNING_SALT) -> str:
    """Compute HMAC-SHA256 signature for license payload."""
    sig = hmac.new(secret.encode("utf-8"), payload_str.encode("utf-8"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(sig).decode("utf-8")


def generate_license_key(
    company_name: str,
    tier: str = "startup",
    seat_limit: int = 25,
    expires_at_iso: str = "2027-12-31T23:59:59Z",
    secret: str = DEFAULT_SIGNING_SALT,
) -> str:
    """Generate a self-contained, signed offline license token."""
    payload = {
        "lic_id": f"lic_{hashlib.sha256(company_name.encode()).hexdigest()[:12]}",
        "company": company_name,
        "tier": tier,
        "seats": seat_limit,
        "exp": expires_at_iso,
    }
    payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    b64_payload = base64.urlsafe_b64encode(payload_json.encode("utf-8")).decode("utf-8")
    signature = compute_license_signature(b64_payload, secret)
    return f"SA1.{b64_payload}.{signature}"


def verify_license_key(key_str: str, secret: str = DEFAULT_SIGNING_SALT) -> LicenseInfo:
    """Verify an offline license key string without external network calls."""
    if not key_str or not isinstance(key_str, str):
        return LicenseInfo("", "Unlicensed Organization", "community", 5, "", False, "No license key provided")

    parts = key_str.strip().split(".")
    if len(parts) != 3 or parts[0] != "SA1":
        return LicenseInfo("", "Unknown", "invalid", 0, "", False, "Malformed license key format")

    _, b64_payload, signature = parts
    expected_sig = compute_license_signature(b64_payload, secret)

    if not hmac.compare_digest(signature, expected_sig):
        return LicenseInfo("", "Tampered", "invalid", 0, "", False, "License signature verification failed (tampered key)")

    try:
        raw_json = base64.urlsafe_b64decode(b64_payload.encode("utf-8")).decode("utf-8")
        payload = json.loads(raw_json)
    except Exception as exc:
        return LicenseInfo("", "Corrupt", "invalid", 0, "", False, f"Failed to decode license payload: {exc}")

    # Check expiry
    exp_str = payload.get("exp", "")
    try:
        exp_dt = datetime.fromisoformat(exp_str.replace("Z", "+00:00"))
        now_dt = datetime.now(timezone.utc)
        if now_dt > exp_dt:
            return LicenseInfo(
                license_id=payload.get("lic_id", ""),
                company_name=payload.get("company", ""),
                tier=payload.get("tier", "startup"),
                seat_limit=payload.get("seats", 25),
                expires_at=exp_str,
                is_valid=False,
                status_message=f"License expired on {exp_str}",
            )
    except Exception:
        return LicenseInfo("", "Unknown", "invalid", 0, "", False, "Invalid expiry date format in license")

    return LicenseInfo(
        license_id=payload.get("lic_id", ""),
        company_name=payload.get("company", ""),
        tier=payload.get("tier", "startup"),
        seat_limit=payload.get("seats", 25),
        expires_at=exp_str,
        is_valid=True,
        status_message="Active / Validated",
    )
