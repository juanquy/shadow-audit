# Microsoft Intune Deployment Guide for ShadowAudit

Deploy **ShadowAudit** across your enterprise Windows 10/11 fleet in under 5 minutes using Microsoft Intune (Endpoint Manager).

---

## ⚡ Option 1: 1-Click Upload Using Pre-Built `.intunewin` (Recommended)

ShadowAudit releases include a pre-packaged **`shadow-audit.intunewin`** file ready for direct upload into the Microsoft Intune Admin Center.

### Step 1: Add Win32 App in Microsoft Intune
1. Sign in to the **[Microsoft Intune Admin Center](https://intune.microsoft.com)**.
2. Navigate to **Apps** > **Windows** > **Add**.
3. In the App type dropdown, select **Windows app (Win32)** and click **Select**.
4. In the App package file pane, upload:
   ```
   shadow-audit.intunewin
   ```

---

### Step 2: Configure App Information
* **Name:** `ShadowAudit Endpoint AI Governance`
* **Description:** `Automated read-only discovery of unmanaged MCP servers, local LLM listeners, and shadow AI extensions.`
* **Publisher:** `Virgee LLC`
* **Category:** `Computer Management` or `Security`

---

### Step 3: Configure Program Commands
Fill in the exact execution commands:

* **Install Command:**
  ```powershell
  powershell.exe -ExecutionPolicy Bypass -File install.ps1 -ConsoleUrl "http://security-console.internal:8080"
  ```
  *(Replace `http://security-console.internal:8080` with your central console server address or S3 drop path).*
* **Uninstall Command:**
  ```powershell
  powershell.exe -ExecutionPolicy Bypass -File uninstall.ps1
  ```
* **Install Behavior:** Select **System** (installs silently in the background).
* **Device Restart Behavior:** Select **No specific action**.

---

### Step 4: Configure Requirements
* **Operating System Architecture:** `64-bit`
* **Minimum Operating System:** `Windows 10 1909` (or newer)

---

### Step 5: Configure Detection Rules
Intune requires a rule to know the app is successfully installed. You can choose either:

#### Method A: File Detection (Easiest)
* **Rule format:** `Manually configure detection rules`
* **Rule type:** `File`
* **Path:** `C:\Program Files\ShadowAudit`
* **File or folder:** `shadow-audit.exe`
* **Detection method:** `File or folder exists`

#### Method B: Custom Detection Script (More Rigorous)
* **Rule format:** `Use a custom detection script`
* **Script file:** Upload [`detection.ps1`](./detection.ps1)

---

### Step 6: Assignments
* Under **Required**, add your target device or user groups (e.g. `All Corporate Laptops` or `Engineering Workstations`).
* Click **Create** to deploy.

---

## 🛠️ How to Rebuild `.intunewin` Locally

If you customized `install.ps1` or need to re-bundle your custom binary, you can run our zero-dependency Python packager on any OS (Linux, macOS, or Windows):

```bash
# 1. Place your target binary into deploy/intune/
cp dist/shadow-audit-windows-x64.exe deploy/intune/

# 2. Package into .intunewin directly:
python3 deploy/intune/package_intunewin.py --source-dir deploy/intune --setup-file install.ps1 --output dist/shadow-audit.intunewin
```
