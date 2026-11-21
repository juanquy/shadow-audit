# ShadowAudit Central Appliance Server Deployment Guide

ShadowAudit uses a **Dual-Mode Single Binary Architecture**. The exact same lightweight binary (`shadow-audit` on Linux/macOS or `shadow-audit.exe` on Windows) can operate as either:
1. **The Central Appliance Server**: Runs persistently on your internal security/infrastructure VM or server, serves the web management console, ingests audit drops from the fleet, runs AXIOM neural triage, and hosts agent download packages.
2. **The Workstation Agent**: Runs silently on employee endpoints (via manual `.exe`, Microsoft Intune, Jamf Pro, or Ansible), performs passive read-only discovery, and transmits compliance drops back to the Central Appliance.

> 💡 **Important for Administrators:** You only need to download the **Server Appliance Package** (`shadow-audit-server-linux-x86_64.tar.gz` or `shadow-audit-server-windows-x64.zip`). You do **not** need to manually download all individual client agent packages from GitHub. Once the server is running, it hosts the Web Console and serves all agent binaries directly to your fleet.

---

## 🏗️ Architecture Overview

```
                      ┌────────────────────────────────────────┐
                      │    ShadowAudit Central Server VM       │
                      │       (Linux or Windows Server)        │
                      │                                        │
                      │  • Port 8080: Web UI & REST API        │
                      │  • /api/drop: Ingest audit reports     │
                      │  • /api/deploy/*: Host agent downloads │
                      │  • AXIOM Neural Triage & ISO 42001 Seal│
                      └───────────────────▲────────────────────┘
                                          │
                   HTTPS / HTTP REST Ingestion (Token Authenticated)
                                          │
            ┌─────────────────────────────┼─────────────────────────────┐
            │                             │                             │
 ┌──────────┴──────────┐       ┌──────────┴──────────┐       ┌──────────┴──────────┐
 │ Windows Workstation │       │  macOS Workstation  │       │  Linux Workstation  │
 │ • Standalone .exe   │       │ • Standalone binary │       │ • Standalone binary │
 │ • Intune .intunewin │       │ • Jamf Pro LaunchD  │       │ • Ansible / systemd │
 └─────────────────────┘       └─────────────────────┘       └─────────────────────┘
```

---

## 🚀 Quick Deployment: Linux Server (Systemd)

ShadowAudit runs natively on Ubuntu, Debian, RHEL, Rocky Linux, or Amazon Linux with zero external dependencies.

### Option 1: Automated 1-Step Installer
Run on your Linux server:
```bash
sudo ./deploy/server/install-server.sh
```
This script will:
1. Create a dedicated `shadowaudit` system user.
2. Install the binary to `/usr/local/bin/shadow-audit`.
3. Configure `/var/lib/shadow-audit` for audit drops and dashboard assets.
4. Stage client download packages (`.exe`, `.intunewin`, macOS, Linux) for workstation distribution.
5. Install, enable, and start the `shadow-audit.service` systemd unit.

### Option 2: Manual Systemd Setup
1. Download or copy the Linux binary:
   ```bash
   sudo install -m 755 dist/shadow-audit-linux-x86_64 /usr/local/bin/shadow-audit
   ```
2. Create the data directory:
   ```bash
   sudo mkdir -p /var/lib/shadow-audit/fleet_audits
   ```
3. Copy the systemd service file:
   ```bash
   sudo cp deploy/server/shadow-audit.service /etc/systemd/system/shadow-audit.service
   sudo systemctl daemon-reload
   sudo systemctl enable --now shadow-audit.service
   ```
4. Verify status:
   ```bash
   sudo systemctl status shadow-audit.service
   ```

---

## 🪟 Quick Deployment: Windows Server

To run the central server appliance on a Windows Server VM:

### Automated PowerShell Setup
Open an elevated Administrator PowerShell prompt:
```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force
.\deploy\server\install-server.ps1
```
This creates a persistent Windows Scheduled Task (`ShadowAudit-Appliance-Server`) that launches at system boot, configures the data directory at `C:\ProgramData\ShadowAudit-Server`, and opens Windows Firewall port 8080.

---

## 📦 How the Server Distributes Client Agents

Once the server is running, administrators can download agents directly from the web browser or via automated scripts:

### 1. Web Console Download Center
Navigate to `http://<server-ip>:8080/` and click the **"🚀 Fleet Deployment"** tab:
- **Windows**: Download standalone `shadow-audit-windows-x64.exe` or pre-packaged Microsoft Intune `shadow-audit.intunewin`.
- **macOS**: Download native `shadow-audit-darwin-arm64` (Apple Silicon) or `shadow-audit-darwin-x86_64` (Intel).
- **Linux**: Download standalone `shadow-audit-linux-x86_64`.

### 2. Direct Download REST Endpoints
IT administrators can curl or fetch client packages directly:
```bash
# Windows Standalone Executable (.exe)
curl -O http://<server-ip>:8080/api/deploy/windows/exe

# Microsoft Intune Package (.intunewin)
curl -O http://<server-ip>:8080/api/deploy/windows/intunewin

# macOS Universal Binaries
curl -O http://<server-ip>:8080/api/deploy/macos/arm64
curl -O http://<server-ip>:8080/api/deploy/macos/x86_64

# Linux Binary
curl -O http://<server-ip>:8080/api/deploy/linux/binary
```

### 3. One-Liner Quick-Enrollment Commands
Sysadmins can run these 1-line commands directly on test endpoints:
- **macOS / Linux**:
  ```bash
  curl -fsSL 'http://<server-ip>:8080/api/deploy/linux/install.sh?token=<INGEST_TOKEN>' | sh
  ```
- **Windows (PowerShell)**:
  ```powershell
  irm 'http://<server-ip>:8080/api/deploy/windows/install.ps1?token=<INGEST_TOKEN>' | iex
  ```

---

## 🔐 Authentication, Multi-Admin Management & MFA

ShadowAudit provides enterprise-grade access control and identity governance out of the box with zero external identity provider dependencies.

### 1. Initial Super Administrator Account
When the server starts up for the first time, it automatically bootstraps an initial Super Administrator account:
* **Default Email:** `admin@shadowaudit.local` (or configured via `SHADOW_AUDIT_INITIAL_ADMIN_EMAIL`)
* **Default Password:** A random secure password (e.g., `Admin_2129747e02e6!`) generated and printed directly to the terminal banner on first boot (or configured via `SHADOW_AUDIT_INITIAL_ADMIN_PASSWORD`).

```bash
# Optional: Pre-set credentials before launching the server
export SHADOW_AUDIT_INITIAL_ADMIN_EMAIL="ciso@yourcompany.com"
export SHADOW_AUDIT_INITIAL_ADMIN_PASSWORD="MyCustomSuperSecurePassword123!"

shadow-audit serve --port 8080
```

### 2. Multi-Factor Authentication (RFC 6238 TOTP)
Administrators can enable two-factor authentication from the console header (**"🔐 Enable MFA"**):
* Compatible with **Google Authenticator**, **Microsoft Authenticator**, **Apple Passwords**, **1Password**, and **Authy**.
* Generates a standard Base32 secret key with copyable URI.
* Issues **8 one-time emergency backup recovery codes** for account recovery if an authenticator device is lost.
* All passwords use salted **PBKDF2-HMAC-SHA256 with 100,000 iterations**.

### 3. Administrator Management Console (Web UI)
Super Administrators have access to the dedicated **"👥 Administrator Security & MFA"** tab:
* **Invite Administrators via Email:** Generate secure 48-hour onboarding invite links with assigned roles:
  * `Super Administrator`: Full system access, administrator management, license activation, and policy configuration.
  * `Security Analyst`: Operational access to AXIOM neural triage, finding dispositions, and audit views.
  * `Compliance Auditor`: Read-only access to ISO 42001 & NIST AI RMF compliance certificates and AI-BOMs.
* **1-Click Password Reset:** Immediately resets an administrator's credentials and terminates all their active sessions.
* **1-Click MFA Reset:** Clears TOTP configuration if an administrator loses their phone so they can re-enroll.
* **1-Click Revocation:** Instantly revokes an administrator's account and invalidates all session tokens.
* **Tamper-Evident Security Audit Log:** Immutable chronological audit trail recording all logins, invitations, privilege changes, and security resets.

### 4. Credential & Token Architecture

| Credential Type | Format | Scope & Capabilities |
| :--- | :--- | :--- |
| **Admin Session Token** | `sat_sess_*` | Issued upon successful password + MFA verification. 8-hour sliding expiration. |
| **Master Service Key** | `sat_live_*` | Root break-glass API token stored in `fleet_audits/.console_token`. Used for CI/CD, automation, and headless admin CLI operations. |
| **Agent Drop Token** | `sat_drop_*` | **Write-only** token derived via SHA-256 from the master key. Embedded in workstation deployment scripts. **Can only `POST /api/drop`**; cannot view reports or access console data. |

To inspect your server tokens on the host:
```bash
# Linux
cat /var/lib/shadow-audit/fleet_audits/.console_token

# Windows
Get-Content C:\ProgramData\ShadowAudit-Server\fleet_audits\.console_token
```

---

## 🛡️ Production Hardening: Reverse Proxy & HTTPS

For production enterprise deployment, place ShadowAudit behind Nginx or Caddy with TLS:

### Example Nginx Configuration (`/etc/nginx/sites-available/shadow-audit.conf`)
```nginx
server {
    listen 443 ssl http2;
    server_name shadow-audit.internal.yourcompany.com;

    ssl_certificate     /etc/ssl/certs/shadow-audit.crt;
    ssl_certificate_key /etc/ssl/private/shadow-audit.key;

    client_max_body_size 5M;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
    }
}
```
