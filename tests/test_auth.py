"""Tests for ShadowAudit enterprise administrator authentication & management."""
import time
from pathlib import Path

from shadow_audit.auth import (
    AdminStore,
    _hash_password,
    _verify_password,
    compute_totp,
    generate_backup_codes,
    generate_totp_secret,
    get_totp_uri,
    verify_totp,
)


def test_password_hashing():
    pwd = "CorrectHorseBatteryStaple123!"
    hashed = _hash_password(pwd)
    assert hashed.startswith("pbkdf2_sha256$100000$")
    assert _verify_password(pwd, hashed) is True
    assert _verify_password("WrongPassword!", hashed) is False
    assert _verify_password("", hashed) is False


def test_rfc6238_totp():
    secret = generate_totp_secret()
    assert len(secret) >= 26
    
    # Generate TOTP code
    code = compute_totp(secret)
    assert len(code) == 6
    assert code.isdigit()
    
    # Verify TOTP code
    assert verify_totp(secret, code) is True
    assert verify_totp(secret, "000000") is False
    assert verify_totp(secret, "invalid") is False

    # URI generation
    uri = get_totp_uri(secret, "ciso@acme.com")
    assert "otpauth://totp/ShadowAudit" in uri
    assert f"secret={secret}" in uri


def test_emergency_backup_codes():
    plain, hashed = generate_backup_codes(count=8)
    assert len(plain) == 8
    assert len(hashed) == 8
    assert all(len(c) == 8 for c in plain)


def test_admin_store_lifecycle(tmp_path: Path):
    store_file = tmp_path / "admins.json"
    store = AdminStore(store_file)

    # 1. Bootstrap initial admin
    email, pwd = store.bootstrap_default_admin_if_empty("sat_live_test_token")
    assert email == "admin@shadowaudit.local"
    assert pwd is not None

    # Authenticate initial admin
    admin, err = store.authenticate_credentials(email, pwd)
    assert err is None
    assert admin["role"] == "super_admin"

    # 2. Session management
    session_token = store.create_session(admin)
    assert session_token.startswith("sat_sess_")
    validated = store.validate_session(session_token)
    assert validated["id"] == admin["id"]

    # 3. Invite a new analyst
    invite = store.invite_admin("analyst@acme.com", "security_analyst", actor_email=email)
    code = invite["code"]
    assert code.startswith("inv_")

    # Accept invite
    new_admin = store.accept_invite(code, "AnalystPassword123!", name="Security Analyst")
    assert new_admin["email"] == "analyst@acme.com"
    assert new_admin["role"] == "security_analyst"

    # 4. MFA Flow for new admin
    secret = generate_totp_secret()
    new_admin["mfa_enabled"] = True
    new_admin["mfa_secret"] = secret
    plain_backups, hash_backups = generate_backup_codes(4)
    new_admin["mfa_backup_codes"] = hash_backups
    store.save()

    # Authenticate should now require MFA
    adm2, err2 = store.authenticate_credentials("analyst@acme.com", "AnalystPassword123!")
    assert err2 is None
    temp_mfa_token = store.create_temp_mfa_token(adm2["id"])

    # Valid TOTP code
    totp_val = compute_totp(secret)
    mfa_verified, mfa_err = store.verify_mfa_token_and_code(temp_mfa_token, totp_val)
    assert mfa_err is None
    assert mfa_verified["id"] == adm2["id"]

    # 5. Revoke Admin
    store.revoke_admin(adm2["id"], actor_email=email)
    assert store.get_by_id(adm2["id"])["status"] == "revoked"

    # Revoked admin cannot login
    _, rev_err = store.authenticate_credentials("analyst@acme.com", "AnalystPassword123!")
    assert "disabled or suspended" in rev_err

    # 6. Reset MFA
    store.reset_mfa(adm2["id"], actor_email=email)
    assert store.get_by_id(adm2["id"])["mfa_enabled"] is False

    # Check Audit Log
    assert len(store.audit_log) >= 5
    sanitized = store.list_admins_sanitized()
    assert len(sanitized) == 2
    assert "password_hash" not in sanitized[0]
