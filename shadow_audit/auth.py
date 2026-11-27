"""Enterprise Administrator Authentication & Management Engine for ShadowAudit.

Provides zero-dependency enterprise access control:
- Multi-admin accounts with salted PBKDF2-HMAC-SHA256 password hashing.
- Standard RFC 6238 Time-based One-Time Passwords (TOTP) for MFA.
  (Compatible with Google Authenticator, Microsoft Authenticator, 1Password, Authy).
- 8-code hashed one-time emergency backup recovery codes.
- Ephemeral cryptographic session tokens (sat_sess_*) with expiration.
- Administrator management: Invite, Revoke, Password Reset, MFA Reset.
- Immutable security audit log recording all administrative actions.
- Role-Based Access Control (RBAC): super_admin, security_analyst, auditor.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import logging
import os
import secrets
import struct
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger("shadow_audit_auth")

DEFAULT_STATE_DIR = Path("appliance_state")
DEFAULT_ADMINS_FILE = DEFAULT_STATE_DIR / "admins.json"
PBKDF2_ITERATIONS = 100_000
SESSION_TTL_SECONDS = 8 * 3600  # 8 hours
TEMP_MFA_TTL_SECONDS = 5 * 60    # 5 minutes
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_SECONDS = 15 * 60        # 15 minutes
TOTP_INTERVAL = 30
TOTP_DIGITS = 6

ROLES = ["super_admin", "security_analyst", "auditor"]


def _hash_password(password: str, salt: Optional[bytes] = None) -> str:
    """Hash password using PBKDF2-HMAC-SHA256 with 100,000 iterations."""
    if salt is None:
        salt = secrets.token_bytes(32)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}"


def _verify_password(password: str, stored_hash: str) -> bool:
    """Verify password against stored PBKDF2 hash using constant-time comparison."""
    try:
        parts = stored_hash.split("$")
        if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
            return False
        iterations = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected_dk = bytes.fromhex(parts[3])
        actual_dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(actual_dk, expected_dk)
    except Exception:
        return False


def generate_totp_secret() -> str:
    """Generate cryptographically secure 20-byte Base32 secret for TOTP authenticator apps."""
    raw_bytes = secrets.token_bytes(20)
    return base64.b32encode(raw_bytes).decode("ascii").rstrip("=")


def compute_totp(secret_b32: str, t: Optional[int] = None, interval: int = TOTP_INTERVAL, digits: int = TOTP_DIGITS) -> str:
    """Compute standard RFC 6238 TOTP code (SHA-1) for a given timestamp."""
    if t is None:
        t = int(time.time())
    counter = t // interval
    # Pad base32 string to multiple of 8
    pad = (8 - len(secret_b32) % 8) % 8
    padded_secret = secret_b32.upper() + ("=" * pad)
    key = base64.b32decode(padded_secret, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset+4])[0] & 0x7FFFFFFF
    code = code % (10 ** digits)
    return f"{code:0{digits}d}"


def verify_totp(secret_b32: str, code: str, window: int = 1) -> bool:
    """Verify TOTP code within a drift window (+/- 1 time step = +/- 30s)."""
    cleaned_code = code.strip()
    if not cleaned_code.isdigit() or len(cleaned_code) != TOTP_DIGITS:
        return False
    now = int(time.time())
    for offset in range(-window, window + 1):
        candidate = compute_totp(secret_b32, t=now + (offset * TOTP_INTERVAL))
        if hmac.compare_digest(candidate, cleaned_code):
            return True
    return False


def get_totp_uri(secret_b32: str, email: str, issuer: str = "ShadowAudit") -> str:
    """Format standard otpauth:// URI for QR code scanning in Google Authenticator or 1Password."""
    from urllib.parse import quote
    return f"otpauth://totp/{quote(issuer)}:{quote(email)}?secret={secret_b32}&issuer={quote(issuer)}&algorithm=SHA1&digits={TOTP_DIGITS}&period={TOTP_INTERVAL}"


def generate_backup_codes(count: int = 8) -> Tuple[List[str], List[str]]:
    """Generate plain-text emergency backup codes and their SHA-256 hashes."""
    plain_codes = [secrets.token_hex(4).upper() for _ in range(count)]
    hashed_codes = [hashlib.sha256(c.encode("utf-8")).hexdigest() for c in plain_codes]
    return plain_codes, hashed_codes


class AdminStore:
    """Thread-safe persistent storage engine for administrators, sessions, and security audit log."""

    def __init__(self, filepath: Optional[Path] = None):
        self.filepath = filepath or DEFAULT_ADMINS_FILE
        self._lock = threading.RLock()
        self.admins: Dict[str, Dict[str, Any]] = {}
        self.invites: Dict[str, Dict[str, Any]] = {}
        self.sessions: Dict[str, Dict[str, Any]] = {}
        self.audit_log: List[Dict[str, Any]] = []
        # In-memory brute-force tracking: normalized_email -> list of failed unix timestamps
        self._failed_attempts: Dict[str, List[float]] = {}
        self._load()

    def _load(self) -> None:
        with self._lock:
            if self.filepath.exists():
                try:
                    data = json.loads(self.filepath.read_text(encoding="utf-8"))
                    self.admins = data.get("admins", {})
                    self.invites = data.get("invites", {})
                    self.sessions = data.get("sessions", {})
                    self.audit_log = data.get("audit_log", [])
                except Exception as e:
                    logger.error("Failed to load admins file: %s", e)

    def _prune_expired(self) -> None:
        """Remove expired sessions and invitations to prevent unbounded state growth."""
        now_ts = time.time()
        expired_sessions = [tok for tok, s in self.sessions.items() if now_ts > s.get("expires_at", 0)]
        for tok in expired_sessions:
            self.sessions.pop(tok, None)

        now_dt = datetime.datetime.now(datetime.timezone.utc)
        expired_invites = []
        for code, inv in self.invites.items():
            try:
                if now_dt > datetime.datetime.fromisoformat(inv["expires_at"]):
                    expired_invites.append(code)
            except Exception:
                continue
        for code in expired_invites:
            self.invites.pop(code, None)

    def save(self) -> None:
        """Thread-safe atomic write to prevent file corruption."""
        with self._lock:
            self._prune_expired()
            self.filepath.parent.mkdir(parents=True, exist_ok=True)
            data = {
                "version": "1.0",
                "updated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "admins": self.admins,
                "invites": self.invites,
                "sessions": self.sessions,
                "audit_log": self.audit_log[-500:],  # Retain last 500 audit events
            }
            tmp_file = self.filepath.with_suffix(f".{secrets.token_hex(4)}.tmp")
            tmp_file.write_text(json.dumps(data, indent=2), encoding="utf-8")
            tmp_file.replace(self.filepath)
            try:
                self.filepath.chmod(0o600)
            except Exception:
                pass

    def _is_rate_limited(self, key: str) -> bool:
        now = time.time()
        window_start = now - LOCKOUT_SECONDS
        attempts = [ts for ts in self._failed_attempts.get(key, []) if ts >= window_start]
        self._failed_attempts[key] = attempts
        return len(attempts) >= MAX_FAILED_ATTEMPTS

    def _record_failure(self, key: str) -> None:
        now = time.time()
        window_start = now - LOCKOUT_SECONDS
        attempts = [ts for ts in self._failed_attempts.get(key, []) if ts >= window_start]
        attempts.append(now)
        self._failed_attempts[key] = attempts

    def _clear_failures(self, key: str) -> None:
        self._failed_attempts.pop(key, None)

    def log_event(self, action: str, actor: str, target: str = "", details: str = "") -> None:
        """Record an immutable security event into the audit trail."""
        with self._lock:
            event = {
                "id": f"log_{secrets.token_hex(6)}",
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "action": action,
                "actor": actor,
                "target": target,
                "details": details,
            }
            self.audit_log.append(event)
            self.save()

    def get_by_email(self, email: str) -> Optional[Dict[str, Any]]:
        norm_email = email.strip().lower()
        with self._lock:
            for adm in self.admins.values():
                if adm["email"].lower() == norm_email:
                    return adm
            return None

    def get_by_id(self, admin_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            return self.admins.get(admin_id)

    def bootstrap_default_admin_if_empty(self, console_token: str) -> Tuple[Optional[str], Optional[str]]:
        """If no admins exist, create the initial Super Admin account."""
        with self._lock:
            if not self.admins:
                admin_id = f"adm_{secrets.token_hex(6)}"
                initial_email = os.environ.get("SHADOW_AUDIT_INITIAL_ADMIN_EMAIL", "admin@shadowaudit.local")
                initial_password = os.environ.get("SHADOW_AUDIT_INITIAL_ADMIN_PASSWORD") or f"Admin_{secrets.token_hex(6)}!"

                self.admins[admin_id] = {
                    "id": admin_id,
                    "email": initial_email,
                    "name": "Initial Super Administrator",
                    "role": "super_admin",
                    "password_hash": _hash_password(initial_password),
                    "mfa_enabled": False,
                    "mfa_secret": None,
                    "mfa_backup_codes": [],
                    "status": "active",
                    "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    "last_login": None,
                    "must_change_password": True,
                }
                self.log_event("SYSTEM_BOOTSTRAP", "system", initial_email, "Initial super admin provisioned")
                return initial_email, initial_password
            return None, None

    def authenticate_credentials(self, email: str, password: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Verify email and password with brute-force lockout protection. Returns (admin, error_message)."""
        norm_email = email.strip().lower()
        with self._lock:
            if self._is_rate_limited(norm_email):
                self.log_event("LOGIN_LOCKED", norm_email, "", "Rate limit exceeded (15m lockout)")
                return None, "Too many failed login attempts. Please wait 15 minutes before trying again."

            admin = self.get_by_email(norm_email)
            if not admin:
                self._record_failure(norm_email)
                self.log_event("LOGIN_FAILED", norm_email, "", "Account does not exist")
                return None, "Invalid email or password"
            if admin.get("status") != "active":
                self.log_event("LOGIN_FAILED", norm_email, "", f"Account is {admin.get('status')}")
                return None, "Account is disabled or suspended"

            if not _verify_password(password, admin["password_hash"]):
                self._record_failure(norm_email)
                self.log_event("LOGIN_FAILED", norm_email, "", "Incorrect password")
                return None, "Invalid email or password"

            self._clear_failures(norm_email)
            return admin, None

    def create_temp_mfa_token(self, admin_id: str) -> str:
        """Create a short-lived token for two-step MFA completion."""
        with self._lock:
            token = f"sat_temp_{secrets.token_hex(16)}"
            expires_at = time.time() + TEMP_MFA_TTL_SECONDS
            self.sessions[token] = {
                "token": token,
                "admin_id": admin_id,
                "expires_at": expires_at,
                "is_temp_mfa": True,
            }
            self.save()
            return token

    def verify_mfa_token_and_code(self, temp_token: str, code: str) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Validate temp MFA session and TOTP code or backup code."""
        with self._lock:
            sess = self.sessions.get(temp_token)
            if not sess or not sess.get("is_temp_mfa"):
                return None, "Invalid or expired MFA session"
            if time.time() > sess.get("expires_at", 0):
                self.sessions.pop(temp_token, None)
                self.save()
                return None, "MFA session timed out. Please log in again."

            admin = self.get_by_id(sess["admin_id"])
            if not admin:
                return None, "User not found"

            mfa_rate_key = f"mfa:{admin['email'].lower()}"
            if self._is_rate_limited(mfa_rate_key):
                self.sessions.pop(temp_token, None)
                self.log_event("MFA_LOCKED", admin["email"], "", "Too many failed MFA attempts")
                return None, "Too many failed MFA attempts. Please wait 15 minutes."

            secret = admin.get("mfa_secret")
            if not secret:
                return None, "MFA not configured on this account"

            # 1. Try TOTP code
            if verify_totp(secret, code):
                self.sessions.pop(temp_token, None)
                self._clear_failures(mfa_rate_key)
                self.save()
                return admin, None

            # 2. Try Emergency Backup Code
            hashed_input = hashlib.sha256(code.strip().upper().encode("utf-8")).hexdigest()
            backup_codes = admin.get("mfa_backup_codes", [])
            if hashed_input in backup_codes:
                backup_codes.remove(hashed_input)
                admin["mfa_backup_codes"] = backup_codes
                self.sessions.pop(temp_token, None)
                self._clear_failures(mfa_rate_key)
                self.log_event("MFA_BACKUP_CODE_USED", admin["email"], "", "Emergency backup code consumed")
                return admin, None

            self._record_failure(mfa_rate_key)
            self.log_event("MFA_FAILED", admin["email"], "", "Invalid 6-digit TOTP or backup code")
            return None, "Invalid verification code"

    def create_session(self, admin: Dict[str, Any]) -> str:
        """Create fully authenticated administrator session token."""
        with self._lock:
            token = f"sat_sess_{secrets.token_hex(20)}"
            expires_at = time.time() + SESSION_TTL_SECONDS
            self.sessions[token] = {
                "token": token,
                "admin_id": admin["id"],
                "email": admin["email"],
                "role": admin["role"],
                "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "expires_at": expires_at,
                "is_temp_mfa": False,
            }
            admin["last_login"] = datetime.datetime.now(datetime.timezone.utc).isoformat()
            self.log_event("LOGIN_SUCCESS", admin["email"], "", f"Role: {admin['role']}")
            return token

    def validate_session(self, token: str) -> Optional[Dict[str, Any]]:
        """Validate session token and return admin record if active."""
        with self._lock:
            sess = self.sessions.get(token)
            if not sess or sess.get("is_temp_mfa"):
                return None
            if time.time() > sess.get("expires_at", 0):
                self.sessions.pop(token, None)
                self.save()
                return None
            admin = self.get_by_id(sess["admin_id"])
            if not admin or admin.get("status") != "active":
                self.sessions.pop(token, None)
                self.save()
                return None
            return admin

    def terminate_session(self, token: str) -> None:
        """Log out / invalidate a session token."""
        with self._lock:
            if token in self.sessions:
                sess = self.sessions.pop(token)
                self.log_event("LOGOUT", sess.get("email", "unknown"), "", "Session terminated")

    def invalidate_all_user_sessions(self, admin_id: str) -> None:
        """Revoke all active sessions for a user (on password change or revocation)."""
        with self._lock:
            to_del = [tok for tok, s in self.sessions.items() if s.get("admin_id") == admin_id]
            for tok in to_del:
                self.sessions.pop(tok, None)
            self.save()

    def invite_admin(self, email: str, role: str, actor_email: str) -> Dict[str, Any]:
        """Generate an onboarding invitation for a new administrator."""
        norm_email = email.strip().lower()
        with self._lock:
            if self.get_by_email(norm_email):
                raise ValueError(f"Administrator with email {norm_email} already exists.")
            if role not in ROLES:
                raise ValueError(f"Invalid role '{role}'. Must be one of {ROLES}.")

            invite_code = f"inv_{secrets.token_urlsafe(16)}"
            expires_at = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=48)).isoformat()
            invite_data = {
                "code": invite_code,
                "email": norm_email,
                "role": role,
                "created_by": actor_email,
                "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "expires_at": expires_at,
            }
            self.invites[invite_code] = invite_data
            self.log_event("ADMIN_INVITED", actor_email, norm_email, f"Invited as {role}")
            return invite_data

    def accept_invite(self, invite_code: str, password: str, name: Optional[str] = None) -> Dict[str, Any]:
        """Accept an invitation, set password, and create the admin record."""
        with self._lock:
            invite = self.invites.get(invite_code)
            if not invite:
                raise ValueError("Invitation code is invalid or has already been used.")

            exp = datetime.datetime.fromisoformat(invite["expires_at"])
            if datetime.datetime.now(datetime.timezone.utc) > exp:
                self.invites.pop(invite_code, None)
                self.save()
                raise ValueError("Invitation has expired.")

            if len(password) < 8:
                raise ValueError("Password must be at least 8 characters long.")

            admin_id = f"adm_{secrets.token_hex(6)}"
            admin = {
                "id": admin_id,
                "email": invite["email"],
                "name": name or invite["email"].split("@")[0].capitalize(),
                "role": invite["role"],
                "password_hash": _hash_password(password),
                "mfa_enabled": False,
                "mfa_secret": None,
                "mfa_backup_codes": [],
                "status": "active",
                "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "last_login": None,
                "must_change_password": False,
            }
            self.admins[admin_id] = admin
            self.invites.pop(invite_code, None)
            self.log_event("INVITE_ACCEPTED", invite["email"], "", f"Registered as {invite['role']}")
            return admin

    def revoke_admin(self, admin_id: str, actor_email: str) -> None:
        """Revoke administrator access and kill all sessions."""
        with self._lock:
            admin = self.get_by_id(admin_id)
            if not admin:
                raise ValueError("Administrator not found.")
            if admin["email"] == actor_email:
                raise ValueError("You cannot revoke your own account.")

            admin["status"] = "revoked"
            self.invalidate_all_user_sessions(admin_id)
            self.log_event("ADMIN_REVOKED", actor_email, admin["email"], "Account status set to revoked")

    def reset_password(self, admin_id: str, new_password: str, actor_email: str) -> None:
        """Reset administrator password and terminate their active sessions."""
        with self._lock:
            admin = self.get_by_id(admin_id)
            if not admin:
                raise ValueError("Administrator not found.")
            if len(new_password) < 8:
                raise ValueError("Password must be at least 8 characters.")

            admin["password_hash"] = _hash_password(new_password)
            admin["must_change_password"] = False
            self.invalidate_all_user_sessions(admin_id)
            self.log_event("PASSWORD_RESET", actor_email, admin["email"], "Password reset by administrator")

    def reset_mfa(self, admin_id: str, actor_email: str) -> None:
        """Reset/Clear MFA for an administrator locked out of their device."""
        with self._lock:
            admin = self.get_by_id(admin_id)
            if not admin:
                raise ValueError("Administrator not found.")

            admin["mfa_enabled"] = False
            admin["mfa_secret"] = None
            admin["mfa_backup_codes"] = []
            self.log_event("MFA_RESET", actor_email, admin["email"], "MFA configuration cleared")

    def list_admins_sanitized(self) -> List[Dict[str, Any]]:
        """Return admin list with secret credentials redacted for UI rendering."""
        with self._lock:
            res = []
            for adm in self.admins.values():
                res.append({
                    "id": adm["id"],
                    "email": adm["email"],
                    "name": adm.get("name", ""),
                    "role": adm.get("role", "security_analyst"),
                    "status": adm.get("status", "active"),
                    "mfa_enabled": adm.get("mfa_enabled", False),
                    "created_at": adm.get("created_at"),
                    "last_login": adm.get("last_login"),
                })
            return res
