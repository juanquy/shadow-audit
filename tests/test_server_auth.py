"""Tests for ShadowAudit Central Server Administrator Authentication & Management API."""
from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import shadow_audit.server as srv
from shadow_audit.auth import AdminStore, compute_totp, generate_totp_secret, verify_totp
from shadow_audit.server import ShadowAuditServerHandler, derive_ingest_token


def _post_json(url: str, data: dict, headers: dict | None = None) -> tuple[int, dict]:
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=json.dumps(data).encode("utf-8"), headers=req_headers, method="POST")
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8")
        try:
            return e.code, json.loads(body)
        except Exception:
            return e.code, {"error": body}


def _get_json(url: str, headers: dict | None = None) -> tuple[int, dict]:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8")
        try:
            return e.code, json.loads(body)
        except Exception:
            return e.code, {"error": body}


def test_server_auth_and_admin_management_lifecycle(tmp_path: Path):
    drop_dir = tmp_path / "fleet_audits"
    drop_dir.mkdir(parents=True, exist_ok=True)

    srv.AUDIT_DROPS_DIR = drop_dir
    srv.OUTPUT_DIR = tmp_path / "audit_output"
    srv.DASHBOARD_DIR = tmp_path / "dashboard"
    srv.DIST_DIR = tmp_path / "dist"
    srv.OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    srv.DASHBOARD_DIR.mkdir(parents=True, exist_ok=True)
    srv.DIST_DIR.mkdir(parents=True, exist_ok=True)

    srv.ADMIN_STORE = AdminStore(drop_dir / "admins.json")
    test_token = "sat_live_master_test_token_123456"
    init_email, init_pwd = srv.ADMIN_STORE.bootstrap_default_admin_if_empty(test_token)

    server = ThreadingHTTPServer(("127.0.0.1", 0), ShadowAuditServerHandler)
    server.console_token = test_token
    server.ingest_token = derive_ingest_token(test_token)
    port = server.server_port

    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    time.sleep(0.1)

    base = f"http://127.0.0.1:{port}"

    try:
        # 1. Test unauthenticated /api/auth/me returns 401
        status, body = _get_json(f"{base}/api/auth/me")
        assert status == 401
        assert body["authenticated"] is False

        # 2. Test login with wrong password returns 401
        status, body = _post_json(f"{base}/api/auth/login", {"email": init_email, "password": "WrongPassword!"})
        assert status == 401
        assert "Invalid" in body["error"]

        # 3. Test login with correct password returns session_token
        status, body = _post_json(f"{base}/api/auth/login", {"email": init_email, "password": init_pwd})
        assert status == 200
        assert "session_token" in body
        session_token = body["session_token"]
        assert session_token.startswith("sat_sess_")
        assert body["user"]["email"] == init_email
        assert body["user"]["role"] == "super_admin"

        auth_headers = {"Authorization": f"Bearer {session_token}"}

        # 4. Test /api/auth/me with session_token
        status, body = _get_json(f"{base}/api/auth/me", headers=auth_headers)
        assert status == 200
        assert body["authenticated"] is True
        assert body["user"]["email"] == init_email

        # 5. Test MFA Setup
        status, body = _post_json(f"{base}/api/auth/mfa/setup", {}, headers=auth_headers)
        assert status == 200
        assert "secret" in body
        assert "uri" in body
        assert len(body["backup_codes"]) == 8
        mfa_secret = body["secret"]
        backup_hashes = body["backup_hashes"]

        # 6. Test Confirm MFA with valid code
        valid_totp = compute_totp(mfa_secret)
        status, body = _post_json(
            f"{base}/api/auth/mfa/confirm",
            {"secret": mfa_secret, "code": valid_totp, "backup_hashes": backup_hashes},
            headers=auth_headers,
        )
        assert status == 200
        assert body["status"] == "MFA_ENABLED"

        # 7. Test Login with MFA Active -> Requires 2nd step
        status, body = _post_json(f"{base}/api/auth/login", {"email": init_email, "password": init_pwd})
        assert status == 200
        assert body.get("mfa_required") is True
        temp_token = body["temp_token"]

        # Test verify with wrong code
        status, body = _post_json(f"{base}/api/auth/mfa/verify", {"temp_token": temp_token, "code": "999999"})
        assert status == 401

        # Test verify with correct TOTP code
        correct_totp = compute_totp(mfa_secret)
        status, body = _post_json(f"{base}/api/auth/mfa/verify", {"temp_token": temp_token, "code": correct_totp})
        assert status == 200
        new_session = body["session_token"]
        new_auth_headers = {"Authorization": f"Bearer {new_session}"}

        # 8. Test Invite New Administrator
        status, body = _post_json(
            f"{base}/api/admins/invite",
            {"email": "new.analyst@acme.com", "role": "security_analyst"},
            headers=new_auth_headers,
        )
        assert status == 201
        invite_code = body["invite"]["code"]

        # 9. Test Accept Invite
        status, body = _post_json(
            f"{base}/api/admins/accept-invite",
            {"code": invite_code, "password": "AnalystSecurePassword123!", "name": "Sarah Analyst"},
        )
        assert status == 200
        assert body["status"] == "REGISTERED"

        # 10. Test List Admins (Super Admin only)
        status, body = _get_json(f"{base}/api/admins", headers=new_auth_headers)
        assert status == 200
        admin_emails = [a["email"] for a in body["admins"]]
        assert init_email in admin_emails
        assert "new.analyst@acme.com" in admin_emails

        # 11. Test Reset Password for New Admin
        analyst_record = next(a for a in body["admins"] if a["email"] == "new.analyst@acme.com")
        status, body = _post_json(
            f"{base}/api/admins/reset-password",
            {"admin_id": analyst_record["id"], "new_password": "BrandNewPassword123!"},
            headers=new_auth_headers,
        )
        assert status == 200
        assert body["status"] == "PASSWORD_RESET"

        # 12. Test Revoke Admin
        status, body = _post_json(
            f"{base}/api/admins/revoke",
            {"admin_id": analyst_record["id"]},
            headers=new_auth_headers,
        )
        assert status == 200
        assert body["status"] == "REVOKED"

        # 13. Test Security Audit Log
        status, body = _get_json(f"{base}/api/admins/audit-log", headers=new_auth_headers)
        assert status == 200
        assert len(body["audit_log"]) >= 4

        # 14. Test Logout
        status, body = _post_json(f"{base}/api/auth/logout", {}, headers=new_auth_headers)
        assert status == 200
        assert body["status"] == "LOGGED_OUT"

    finally:
        server.shutdown()
        server.server_close()
