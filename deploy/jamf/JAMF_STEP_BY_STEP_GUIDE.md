# ShadowAudit macOS Deployment via Jamf Pro

This step-by-step guide explains how to package, configure, and mass-deploy the **ShadowAudit** endpoint governance agent across macOS fleets using **Jamf Pro**.

---

## Architecture Overview

- **Binary Location**: `/usr/local/bin/shadow-audit` (Root owned, `0755`)
- **Config & Cache**: `/Library/Application Support/ShadowAudit/`
- **Scheduler**: `/Library/LaunchDaemons/com.virgee.shadowaudit.plist` (Runs daily at 09:00 AM)
- **Data Ingestion**: Automates an HTTP `POST /api/drop` packet to the central ShadowAudit Appliance Console (`shadow-audit serve`).
- **Endpoint Overhead**: Zero-process termination, read-only inspection, runtime $< 0.35\text{s}$, memory $< 35\text{ MB}$.

---

## Step 1: Upload the Installation Script to Jamf Pro

1. Log into your **Jamf Pro Server** (`https://yourcompany.jamfcloud.com`).
2. Navigate to **Settings** (gear icon) > **Computer Management** > **Scripts**.
3. Click **+ New**.
4. On the **General** tab:
   - **Display Name**: `ShadowAudit - Install & Schedule`
   - **Category**: `Security`
5. On the **Script** tab:
   - Paste the contents of [`deploy/jamf/jamf_install.sh`](./jamf_install.sh).
6. On the **Options** tab (Parameter Labels):
   - **Parameter 4 Label**: `Central Console URL (e.g. http://security-console.internal:8080)`
   - **Parameter 5 Label**: `Download Base URL (Optional, e.g. https://github.com/virgee/shadow-audit/releases/latest/download)`
   - **Parameter 6 Label**: `Daily Scan Hour (0-23, default: 9)`
7. Click **Save**.

---

## Step 2: Package the Binaries (Optional / Recommended)

If you prefer deploying pre-packaged binaries rather than letting endpoints download from your internal Artifactory or GitHub:

1. Open **Jamf Composer** on a Mac.
2. Drag `deploy/jamf/com.virgee.shadowaudit.plist` into `/Library/LaunchDaemons/`.
3. Create a universal binary or drop `shadow-audit` into `/usr/local/bin/shadow-audit`:
   ```bash
   lipo -create -output shadow-audit shadow-audit-darwin-arm64 shadow-audit-darwin-x86_64
   chmod 755 shadow-audit
   ```
4. Build as a `.pkg` (e.g. `ShadowAudit-2.0.0.pkg`) and upload to **Jamf Pro** > **Computer Management** > **Packages**.

*Note: If using the standalone script with Parameter 5 configured, this packaging step is optional.*

---

## Step 3: Create the Jamf Pro Deployment Policy

1. Go to **Computers** > **Policies** > **+ New**.
2. **General** payload:
   - **Display Name**: `Deploy ShadowAudit AI Governance Agent`
   - **Enabled**: `Checked`
   - **Trigger**: `Check-in` or `Enrollment Complete`
   - **Execution Frequency**: `Once per computer` (or `Ongoing` if reinstalling on missing files)
3. **Scripts** payload:
   - Click **Configure** and add `ShadowAudit - Install & Schedule`.
   - Set **Parameter 4** to your central appliance server:
     `http://security-console.internal:8080`
   - Set **Parameter 5** (if using dynamic binary download):
     `https://internal-artifactory.corp/shadow-audit/binaries`
   - Set **Parameter 6**: `9`
4. **Scope** tab:
   - Assign to target Smart Computer Group (e.g., `All macOS Workstations` or `Engineering Laptops`).
5. Click **Save**.

---

## Step 4: Verification & Auditing

### On the macOS Endpoint:
Check the LaunchDaemon status and log file:
```bash
sudo launchctl list | grep virgee
tail -f /var/log/shadow-audit.log
```

Expected log output:
```text
=== ShadowAudit macOS Jamf Pro Deployment ===
Target Host: MacBook-Pro-16.local
Console URL: http://security-console.internal:8080
Scan Schedule: Daily at 9:00
Detected architecture: arm64 (Target: shadow-audit-darwin-arm64)
Installed binary to /usr/local/bin/shadow-audit
Configured runner script at /Library/Application Support/ShadowAudit/run_audit.sh
Registered LaunchDaemon com.virgee.shadowaudit (bootstrap)
Initial baseline audit launched in background.
=== Deployment Completed Successfully ===
```

### On the Central Appliance Console:
1. Open the ShadowAudit Console dashboard at `http://security-console.internal:8080`.
2. Inspect the **Fleet Telemetry** view.
3. The newly enrolled Mac workstation will immediately appear in the **Host Inventory** table with its CycloneDX AI-BOM components, MCP servers, and ISO 42001 compliance seal.

---

## Step 5: Uninstallation (Offboarding)

To decommission or remove the agent from managed endpoints:
1. In **Jamf Pro** > **Settings** > **Scripts**, create `ShadowAudit - Uninstall` with [`deploy/jamf/jamf_uninstall.sh`](./jamf_uninstall.sh).
2. Create an uninstallation policy scoped to departed machines or groups.
