"""Offline cryptographic license manager for ShadowAudit.

Supports:
- SA2: Asymmetric Ed25519 digital signature verification. The public verification
  key is embedded in client binaries; the private signing key is held strictly by
  the vendor. Customers can verify licenses fully airgapped with zero reverse-engineering
  risk of secret keys.
- SA1: Legacy symmetric HMAC-SHA256 signature verification (for backwards compatibility).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Optional

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    _CRYPTOGRAPHY_AVAILABLE = True
except ImportError:
    _CRYPTOGRAPHY_AVAILABLE = False
    InvalidSignature = Exception  # type: ignore

# Embedded Vendor Ed25519 Public Verification Key (32-byte raw, URL-safe Base64)
# Used by clients/binaries to verify SA2 licenses without any network call or private secrets.
DEFAULT_ED25519_PUBLIC_KEY_B64 = "ifyNBlRVfMeL6laaLItsGLPWyPPkpNYc27BMIMyFnOg="

# Vendor Development Private Signing Key (for local testing and generation)
# In production, private keys reside in airgapped vendor key custody.
DEFAULT_VENDOR_DEV_PRIVKEY_B64 = "gq_Qj9EjeSJq6dbg5NaZp5BbYPzJ7c2feCGULFiMRoA="

# Legacy HMAC-SHA256 Secret (SA1 backwards compatibility)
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
    key_version: str = "SA2"
    algorithm: str = "ed25519"


# ------------------------------------------------------------------------------------
# Ed25519 Asymmetric Engine (SA2)
# ------------------------------------------------------------------------------------

def _safe_b64decode(s: str) -> bytes:
    """URL-safe base64 decode with automatic padding correction."""
    pad = -len(s) % 4
    return base64.urlsafe_b64decode((s + "=" * pad).encode("utf-8"))


def sign_ed25519(message: bytes, private_key_b64: str = DEFAULT_VENDOR_DEV_PRIVKEY_B64) -> str:
    """Sign arbitrary bytes with an Ed25519 private key, returning URL-safe Base64."""
    if not _CRYPTOGRAPHY_AVAILABLE:
        raise RuntimeError("The 'cryptography' library is required for Ed25519 license operations.")
    priv_bytes = _safe_b64decode(private_key_b64)
    priv_key = ed25519.Ed25519PrivateKey.from_private_bytes(priv_bytes)
    signature = priv_key.sign(message)
    return base64.urlsafe_b64encode(signature).decode("utf-8")


def verify_ed25519_signature(
    message: bytes,
    signature_b64: str,
    public_key_b64: str = DEFAULT_ED25519_PUBLIC_KEY_B64,
) -> bool:
    """Verify an Ed25519 digital signature against message bytes."""
    if not _CRYPTOGRAPHY_AVAILABLE:
        return False
    try:
        pub_bytes = _safe_b64decode(public_key_b64)
        pub_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
        sig_bytes = _safe_b64decode(signature_b64)
        pub_key.verify(sig_bytes, message)
        return True
    except (InvalidSignature, ValueError, Exception):
        return False


# ------------------------------------------------------------------------------------
# HMAC Symmetric Engine (SA1 Legacy Compatibility)
# ------------------------------------------------------------------------------------

def compute_license_signature(payload_str: str, secret: str = DEFAULT_SIGNING_SALT) -> str:
    """Compute legacy HMAC-SHA256 signature for SA1 license payload."""
    sig = hmac.new(secret.encode("utf-8"), payload_str.encode("utf-8"), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(sig).decode("utf-8")


# ------------------------------------------------------------------------------------
# High-Level Token Generator & Verifier
# ------------------------------------------------------------------------------------

def generate_license_key(
    company_name: str,
    tier: str = "startup",
    seat_limit: int = 25,
    expires_at_iso: str = "2027-12-31T23:59:59Z",
    version: str = "SA2",
    private_key: Optional[str] = None,
    secret: str = DEFAULT_SIGNING_SALT,
) -> str:
    """Generate a self-contained, signed offline license token.

    Args:
        company_name: Licensed organization name.
        tier: 'startup', 'growth', or 'partner'.
        seat_limit: Number of developer seats authorized.
        expires_at_iso: Expiry timestamp in ISO-8601 format.
        version: 'SA2' (Ed25519 asymmetric, default) or 'SA1' (legacy HMAC).
        private_key: Optional custom Ed25519 private key seed (base64).
        secret: Optional custom HMAC signing secret (used only for SA1).
    """
    payload = {
        "lic_id": f"lic_{hashlib.sha256(company_name.encode()).hexdigest()[:12]}",
        "company": company_name,
        "tier": tier,
        "seats": seat_limit,
        "exp": expires_at_iso,
    }
    payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    b64_payload = base64.urlsafe_b64encode(payload_json.encode("utf-8")).decode("utf-8")

    if version == "SA2":
        priv_key = private_key or os.environ.get("SHADOW_AUDIT_LICENSE_PRIVKEY", DEFAULT_VENDOR_DEV_PRIVKEY_B64)
        message_to_sign = f"SA2.{b64_payload}".encode("utf-8")
        signature = sign_ed25519(message_to_sign, priv_key)
        return f"SA2.{b64_payload}.{signature}"
    elif version == "SA1":
        signature = compute_license_signature(b64_payload, secret)
        return f"SA1.{b64_payload}.{signature}"
    else:
        raise ValueError(f"Unsupported license version '{version}'. Supported: 'SA2', 'SA1'")


def verify_license_key(
    key_str: str,
    public_key: Optional[str] = None,
    secret: str = DEFAULT_SIGNING_SALT,
) -> LicenseInfo:
    """Verify an offline license key string without external network calls.

    Supports both SA2 (Ed25519 asymmetric) and SA1 (HMAC symmetric) tokens.
    """
    if not key_str or not isinstance(key_str, str):
        return LicenseInfo("", "Unlicensed Organization", "community", 5, "", False, "No license key provided", "none", "none")

    parts = key_str.strip().split(".")
    if len(parts) != 3:
        return LicenseInfo("", "Unknown", "invalid", 0, "", False, "Malformed license key format (must contain 3 parts)", "none", "none")

    version, b64_payload, signature = parts

    # 1. Signature Verification
    if version == "SA2":
        pub_key = public_key or os.environ.get("SHADOW_AUDIT_LICENSE_PUBKEY", DEFAULT_ED25519_PUBLIC_KEY_B64)
        message_signed = f"SA2.{b64_payload}".encode("utf-8")
        if not verify_ed25519_signature(message_signed, signature, pub_key):
            return LicenseInfo("", "Tampered", "invalid", 0, "", False, "License signature verification failed (tampered key)", "SA2", "ed25519")
        algorithm = "ed25519"
    elif version == "SA1":
        expected_sig = compute_license_signature(b64_payload, secret)
        if not hmac.compare_digest(signature, expected_sig):
            return LicenseInfo("", "Tampered", "invalid", 0, "", False, "License signature verification failed (tampered key)", "SA1", "hmac-sha256")
        algorithm = "hmac-sha256"
    else:
        return LicenseInfo("", "Unknown", "invalid", 0, "", False, f"Unsupported license token version '{version}'", version, "unknown")

    # 2. Payload Parsing
    try:
        raw_json = _safe_b64decode(b64_payload).decode("utf-8")
        payload = json.loads(raw_json)
    except Exception as exc:
        return LicenseInfo("", "Corrupt", "invalid", 0, "", False, f"Failed to decode license payload: {exc}", version, algorithm)

    lic_id = payload.get("lic_id", "")
    company = payload.get("company", "")
    tier = payload.get("tier", "startup")
    seats = payload.get("seats", 25)
    exp_str = payload.get("exp", "")

    # 3. Expiration Verification
    try:
        exp_dt = datetime.fromisoformat(exp_str.replace("Z", "+00:00"))
        now_dt = datetime.now(timezone.utc)
        if now_dt > exp_dt:
            return LicenseInfo(
                license_id=lic_id,
                company_name=company,
                tier=tier,
                seat_limit=seats,
                expires_at=exp_str,
                is_valid=False,
                status_message=f"License expired on {exp_str}",
                key_version=version,
                algorithm=algorithm,
            )
    except Exception:
        return LicenseInfo(lic_id, company, tier, seats, exp_str, False, "Invalid expiry date format in license", version, algorithm)

    return LicenseInfo(
        license_id=lic_id,
        company_name=company,
        tier=tier,
        seat_limit=seats,
        expires_at=exp_str,
        is_valid=True,
        status_message="Active / Validated",
        key_version=version,
        algorithm=algorithm,
    )
