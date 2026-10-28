# ShadowAudit Linux Fleet Deployment via Ansible

This playbook automates the mass-deployment and scheduling of the **ShadowAudit** endpoint governance agent across Linux workstations, GPU servers, and compute clusters.

---

## What This Playbook Configures

1. Installs the standalone, self-contained binary to `/usr/local/bin/shadow-audit` (`0755 root:root`).
2. Configures `/etc/shadow-audit/shadow-audit.env` with your organization's central appliance console URL.
3. Deploys `/usr/local/bin/shadow-audit-runner.sh` with automatic HTTP POSTing of scan results to `/api/drop`.
4. Deploys a **systemd service** (`shadow-audit.service`) set to lowest CPU priority (`Nice=19`, `CPUSchedulingPolicy=idle`).
5. Activates a persistent **systemd timer** (`shadow-audit.timer`) running daily at 09:00 AM (or your preferred schedule).
6. Executes an initial baseline scan immediately upon enrollment.

---

## Prerequisites

- Target machines: Any systemd-based Linux distribution (Ubuntu 20.04/22.04/24.04, Debian 11/12, RHEL 8/9, Rocky/Alma Linux, Fedora).
- Ansible 2.12+ on the control node.
- SSH access with `sudo` privileges to target endpoints.

---

## Deployment Steps

### Step 1: Prepare Inventory
Copy the example inventory and configure your target hosts:
```bash
cp deploy/ansible/inventory.example.ini deploy/ansible/inventory.ini
vim deploy/ansible/inventory.ini
```

### Step 2: Ensure Binary is Present
Either place the pre-compiled binary in `dist/`:
```bash
ls -lh dist/shadow-audit-linux-x86_64
```
Or provide a remote download URL via `-e binary_remote_url="https://.../shadow-audit-linux-x86_64"`.

### Step 3: Run the Playbook
Execute the deployment across your fleet:
```bash
ansible-playbook -i deploy/ansible/inventory.ini deploy/ansible/playbook.yml \
  -e "console_url=http://security-console.internal:8080"
```

To customize the scan schedule (e.g. run at 02:00 AM daily):
```bash
ansible-playbook -i deploy/ansible/inventory.ini deploy/ansible/playbook.yml \
  -e "console_url=http://security-console.internal:8080" \
  -e "scan_schedule=*-*-* 02:00:00"
```

---

## Verifying Deployment

### On Target Endpoints:
```bash
# Check timer status
systemctl status shadow-audit.timer

# View next scheduled run
systemctl list-timers shadow-audit.timer

# View execution logs from initial scan
journalctl -u shadow-audit.service --no-pager
```

### On Central Appliance Console:
Navigate to `http://security-console.internal:8080` to verify newly enrolled Linux nodes appearing in the live telemetry dashboard.
