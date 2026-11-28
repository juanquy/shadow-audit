"""Offline cryptographic license verification for ShadowAudit.

Security model (SA2 / Ed25519):
- Client binaries embed ONLY the vendor public verification key. They can verify a
  license fully airgapped but can never mint one.
- The private signing key exists only in vendor custody (Cloudflare Worker secret
  `VENDOR_ED25519_PRIVKEY` and offline backup). It is never committed, never bundled,
  and there is no default/fallback private key anywhere in the codebase.
- The verification key cannot be overridden via environment variables; doing so would
  let anyone sign licenses with their own keypair.

The legacy SA1 (symmetric HMAC) format is retired and rejected: its shared secret had to
ship inside every client, which made SA1 licenses trivially forgeable.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ed25519
    _CRYPTOGRAPHY_AVAILABLE = True
except ImportError:
    _CRYPTOGRAPHY_AVAILABLE = False
    InvalidSignature = Exception  # type: ignore

# Embedded Vendor Ed25519 Public Verification Key (32-byte raw, URL-safe Base64).
# Rotated 2026-11-06: the previous keypair's private half had been committed to source
# control, so every license signed with it is now rejected.
DEFAULT_ED25519_PUBLIC_KEY_B64 = "-metnIk2_GlWNC0bwx-y5SU-wN0mzxW0DsJklTg53Rw="

# Public key of the retired, compromised keypair. Kept only so we can give a clear error.
_REVOKED_PUBLIC_KEYS_B64 = frozenset({"ifyNBlRVfMeL6laaLItsGLPWyPPkpNYc27BMIMyFnOg="})

# Environment variable read ONLY by vendor-side issuance tooling (never by verification).
PRIVATE_KEY_ENV_VAR = "SHADOW_AUDIT_LICENSE_PRIVKEY"

# Default path where activated offline license key is persisted on the console/workstation
DEFAULT_LICENSE_FILE = os.environ.get("SHADOW_AUDIT_LICENSE_FILE", ".shadow_audit_license")


def save_activated_license(key_str: str, path: Optional[str] = None) -> LicenseInfo:
    """Verify and save an offline license key to disk for automatic use during consolidation."""
    info = verify_license_key(key_str)
    if not info.is_valid:
        return info
    target = path or DEFAULT_LICENSE_FILE
    with open(target, "w", encoding="utf-8") as fh:
        fh.write(key_str.strip() + "\n")
    try:
        os.chmod(target, 0o600)
    except Exception:
        pass
    return info


def load_activated_license(path: Optional[str] = None) -> Optional[LicenseInfo]:
    """Load and verify a previously activated offline license key from disk or env."""
    env_key = os.environ.get("SHADOW_AUDIT_LICENSE_KEY")
    if env_key:
        return verify_license_key(env_key.strip())
    target = path or DEFAULT_LICENSE_FILE
    if os.path.exists(target):
        try:
            with open(target, "r", encoding="utf-8") as fh:
                key_str = fh.read().strip()
            if key_str:
                return verify_license_key(key_str)
        except Exception:
            pass
    return None


@dataclass
class LicenseInfo:
    license_id: str
    company_name: str
    tier: str  # "community" (5) | "startup" (25) | "growth" (100) | "enterprise" | "partner"
    seat_limit: int
    expires_at: str
    is_valid: bool
    status_message: str
    key_version: str = "SA2"
    algorithm: str = "ed25519"

    @property
    def allows_axiom_triage(self) -> bool:
        """Pre-trained AXIOM Dual-Model Triage (Shadow AI + CVE) is unlocked across all tiers."""
        return self.tier != "invalid"

    @property
    def allows_custom_retraining(self) -> bool:
        """On-premise custom AXIOM retraining is unlocked for valid commercial licenses or evaluation."""
        return self.tier in ("community", "startup", "growth", "enterprise", "partner")


# ------------------------------------------------------------------------------------
# Ed25519 primitives
# ------------------------------------------------------------------------------------

def _safe_b64decode(s: str) -> bytes:
    """URL-safe base64 decode with automatic padding correction."""
    pad = -len(s) % 4
    return base64.urlsafe_b64decode((s + "=" * pad).encode("utf-8"))


def sign_ed25519(message: bytes, private_key_b64: str) -> str:
    """Sign bytes with an Ed25519 private key seed, returning URL-safe Base64.

    There is intentionally no default key: callers must supply vendor key material.
    """
    if not _CRYPTOGRAPHY_AVAILABLE:
        raise RuntimeError("The 'cryptography' library is required for Ed25519 license operations.")
    if not private_key_b64:
        raise RuntimeError("An Ed25519 private signing key is required to sign licenses.")
    priv_key = ed25519.Ed25519PrivateKey.from_private_bytes(_safe_b64decode(private_key_b64))
    return base64.urlsafe_b64encode(priv_key.sign(message)).decode("utf-8")


def verify_ed25519_signature(message: bytes, signature_b64: str, public_key_b64: str) -> bool:
    """Verify an Ed25519 digital signature against message bytes."""
    if not _CRYPTOGRAPHY_AVAILABLE:
        return False
    try:
        pub_key = ed25519.Ed25519PublicKey.from_public_bytes(_safe_b64decode(public_key_b64))
        pub_key.verify(_safe_b64decode(signature_b64), message)
        return True
    except (InvalidSignature, ValueError, Exception):
        return False


# ------------------------------------------------------------------------------------
# Vendor-side issuance (requires private key material; not usable from client binaries)
# ------------------------------------------------------------------------------------

def generate_license_key(
    company_name: str,
    tier: str = "startup",
    seat_limit: int = 25,
    expires_at_iso: str = "2027-12-31T23:59:59Z",
    private_key: Optional[str] = None,
) -> str:
    """Generate a signed SA2 license token. Vendor-side only.

    Args:
        company_name: Licensed organization name.
        tier: 'startup', 'growth', 'enterprise', or 'partner'.
        seat_limit: Number of endpoint seats authorized.
        expires_at_iso: Expiry timestamp in ISO-8601 format.
        private_key: Ed25519 private key seed (base64). Falls back to the
            SHADOW_AUDIT_LICENSE_PRIVKEY environment variable. Raises if neither is set.
    """
    priv_key = private_key or os.environ.get(PRIVATE_KEY_ENV_VAR)
    if not priv_key:
        raise RuntimeError(
            f"No license signing key available. Set {PRIVATE_KEY_ENV_VAR} (vendor custody only)."
        )

    payload = {
        "lic_id": f"lic_{hashlib.sha256(company_name.encode()).hexdigest()[:12]}",
        "company": company_name,
        "tier": tier,
        "seats": seat_limit,
        "exp": expires_at_iso,
    }
    payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    b64_payload = base64.urlsafe_b64encode(payload_json.encode("utf-8")).decode("utf-8")
    signature = sign_ed25519(f"SA2.{b64_payload}".encode("utf-8"), priv_key)
    return f"SA2.{b64_payload}.{signature}"


# ------------------------------------------------------------------------------------
# Client-side verification
# ------------------------------------------------------------------------------------

def _invalid(company: str, message: str, version: str = "none", algorithm: str = "none") -> LicenseInfo:
    return LicenseInfo("", company, "invalid", 0, "", False, message, version, algorithm)


def verify_license_key(key_str: str, public_key: Optional[str] = None) -> LicenseInfo:
    """Verify an offline license key string without external network calls.

    Args:
        key_str: The license token.
        public_key: Programmatic override of the verification key (tests / vendor tooling).
            Deliberately NOT configurable via environment variables.
    """
    if not key_str or not isinstance(key_str, str):
        return LicenseInfo("", "Unlicensed Organization", "community", 5, "", False,
                           "No license key provided", "none", "none")

    parts = key_str.strip().split(".")
    if len(parts) != 3:
        return _invalid("Unknown", "Malformed license key format (must contain 3 parts)")

    version, b64_payload, signature = parts

    if version == "SA1":
        return _invalid("Retired", "SA1 (HMAC) licenses are no longer accepted. Request a new SA2 license.",
                        "SA1", "hmac-sha256")
    if version != "SA2":
        return _invalid("Unknown", f"Unsupported license token version '{version}'", version, "unknown")

    message_signed = f"SA2.{b64_payload}".encode("utf-8")
    pub_key = public_key or DEFAULT_ED25519_PUBLIC_KEY_B64
    if not verify_ed25519_signature(message_signed, signature, pub_key):
        if public_key is None and any(
            verify_ed25519_signature(message_signed, signature, k) for k in _REVOKED_PUBLIC_KEYS_B64
        ):
            return _invalid("Revoked", "License was signed with a revoked vendor key. Request a reissued license.",
                            "SA2", "ed25519")
        return _invalid("Tampered", "License signature verification failed (tampered key)", "SA2", "ed25519")

    try:
        payload = json.loads(_safe_b64decode(b64_payload).decode("utf-8"))
    except Exception as exc:
        return _invalid("Corrupt", f"Failed to decode license payload: {exc}", "SA2", "ed25519")

    lic_id = payload.get("lic_id", "")
    company = payload.get("company", "")
    tier = payload.get("tier", "startup")
    seats = payload.get("seats", 25)
    exp_str = payload.get("exp", "")

    try:
        exp_dt = datetime.fromisoformat(exp_str.replace("Z", "+00:00"))
    except Exception:
        return LicenseInfo(lic_id, company, tier, seats, exp_str, False,
                           "Invalid expiry date format in license", "SA2", "ed25519")

    if datetime.now(timezone.utc) > exp_dt:
        return LicenseInfo(lic_id, company, tier, seats, exp_str, False,
                           f"License expired on {exp_str}", "SA2", "ed25519")

    return LicenseInfo(lic_id, company, tier, seats, exp_str, True, "Active / Validated", "SA2", "ed25519")
