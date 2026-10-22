"""ShadowAudit command-line interface.

Provides:
- audit: Multi-surface endpoint audit (Processes, MCP configs, Local LLMs, Extensions, API Keys)
- aibom: Generates CycloneDX ML-BOM machine-readable inventory
- compliance: Generates cryptographically attested ISO/IEC 42001 & NIST AI RMF evidence pack
- run: Fast process-only scan (legacy MVP compatibility)
- watch: Live periodic watcher daemon
- notify: Dispatch alerts for previous findings
- report: Render human-readable summary
- generate: Produce tailored watcher module
"""
from __future__ import annotations

import argparse
import json
import socket
import sys
from pathlib import Path
from typing import Any, Dict, List

from .aibom import generate_aibom
from .compliance import build_compliance_evidence, render_compliance_markdown
from .generator import generate_watcher
from .monitors.extension_monitor import ExtensionAndEnvMonitor
from .monitors.local_ai_monitor import LocalAIMonitor
from .monitors.mcp_monitor import MCPMonitor
from .monitors.process_monitor import ProcessMonitor
from .policy import Policy, default_stoplist, load_inventory
from .reporting import build_results, render_report, write_csv, write_json

OUT_DIR = Path("audit_output")
DASH_DIR = Path("dashboard")


def execute_full_audit(policy: Policy, inventory: Dict[str, Any]) -> tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    """Execute multi-surface audit across processes, MCP configs, local LLMs, and browser extensions."""
    host = socket.gethostname()
    company = inventory.get("company", "Unnamed org")

    # 1. Process scan with policy lookup
    stoplist = default_stoplist(policy, inventory)
    proc_mon = ProcessMonitor(stoplist=stoplist, policy=policy)
    proc_findings = proc_mon.scan()

    # 2. MCP servers scan
    approved_names = [a.get("name", "") for a in policy.approved]
    mcp_mon = MCPMonitor(approved_servers=approved_names)
    mcp_servers, mcp_findings = mcp_mon.scan()

    # 3. Local AI / CLI agents scan
    local_mon = LocalAIMonitor(approved_tools=approved_names)
    local_services, local_findings = local_mon.scan()

    # 4. Browser extensions and API keys scan
    ext_mon = ExtensionAndEnvMonitor(approved_extensions=approved_names)
    extensions, ext_findings = ext_mon.scan()

    # Aggregate all findings
    all_findings = proc_findings + mcp_findings + local_findings + ext_findings
    audit_results = build_results(all_findings, company=company)

    # Generate CycloneDX AI-BOM
    aibom_data = generate_aibom(
        company=company,
        host=host,
        mcp_servers=mcp_servers,
        local_services=local_services,
        browser_extensions=extensions,
        process_findings=proc_findings,
    )

    # Generate ISO 42001 / NIST AI RMF compliance attestation
    compliance_data = build_compliance_evidence(
        company=company,
        host=host,
        all_findings=all_findings,
        aibom_data=aibom_data,
    )

    return audit_results, aibom_data, compliance_data


def cmd_audit(args: argparse.Namespace) -> None:
    """Run full A+B audit and generate all artifacts."""
    policy = Policy.load()
    inventory = load_inventory()
    results, aibom_data, compliance_data = execute_full_audit(policy, inventory)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    DASH_DIR.mkdir(parents=True, exist_ok=True)

    # Write core audit files
    json_path = write_json(results, OUT_DIR / "audit_results.json")
    csv_path = write_csv(results, OUT_DIR / "audit_results.csv")
    write_json(results, DASH_DIR / "audit_results.json")

    # Write AI-BOM and Compliance artifacts
    aibom_path = write_json(aibom_data, OUT_DIR / "ai_bom.json")
    write_json(aibom_data, DASH_DIR / "ai_bom.json")

    comp_json = write_json(compliance_data, OUT_DIR / "iso42001_evidence.json")
    comp_md_path = OUT_DIR / "iso42001_evidence.md"
    comp_md_path.write_text(render_compliance_markdown(compliance_data), encoding="utf-8")

    s = results["summary"]
    att = compliance_data["attestation"]
    print(f"=== ShadowAudit Multi-Surface Audit Finished ===")
    print(f"Host: {att['audited_host']} | Organization: {att['company']}")
    print(f"Posture: {att['status']}")
    print(f"Findings: {s['total_findings']} (high={s['high']}, medium={s['medium']}, low={s['low']})")
    print(f"AI-BOM Components Identified: {len(aibom_data.get('components', []))}")
    print(f"Cryptographic Evidence Seal (SHA-256): {att['sha256_evidence_seal']}")
    print(f"\nArtifacts generated:")
    print(f"  - {json_path}")
    print(f"  - {csv_path}")
    print(f"  - {aibom_path}")
    print(f"  - {comp_json}")
    print(f"  - {comp_md_path}")


def cmd_aibom(args: argparse.Namespace) -> None:
    """Generate CycloneDX AI-BOM."""
    policy = Policy.load()
    inventory = load_inventory()
    _, aibom_data, _ = execute_full_audit(policy, inventory)
    out = Path(args.out) if args.out else OUT_DIR / "ai_bom.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    write_json(aibom_data, out)
    print(f"Wrote CycloneDX AI-BOM ({len(aibom_data.get('components', []))} components) -> {out}")


def cmd_compliance(args: argparse.Namespace) -> None:
    """Generate ISO 42001 & NIST AI RMF signed compliance report."""
    policy = Policy.load()
    inventory = load_inventory()
    _, _, compliance_data = execute_full_audit(policy, inventory)
    out_dir = Path(args.out_dir) if args.out_dir else OUT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = write_json(compliance_data, out_dir / "iso42001_evidence.json")
    md_path = out_dir / "iso42001_evidence.md"
    md_path.write_text(render_compliance_markdown(compliance_data), encoding="utf-8")

    print(render_compliance_markdown(compliance_data))
    print(f"\nWrote compliance evidence -> {json_path} and {md_path}")


def cmd_run(args: argparse.Namespace) -> None:
    """Legacy process scan."""
    policy = Policy.load()
    inventory = load_inventory()
    monitor = ProcessMonitor(stoplist=default_stoplist(policy, inventory), policy=policy)
    findings = monitor.scan()
    results = build_results(findings, company=inventory.get("company", "Unnamed org"))

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    DASH_DIR.mkdir(parents=True, exist_ok=True)

    json_path = write_json(results, OUT_DIR / "audit_results.json")
    csv_path = write_csv(results, OUT_DIR / "audit_results.csv")
    write_json(results, DASH_DIR / "audit_results.json")

    if args.verbose:
        print(render_report(results))
    s = results["summary"]
    print(f"Findings: {s['total_findings']} "
          f"(high={s['high']}, medium={s['medium']}, low={s['low']})")
    print(f"Wrote {json_path} and {csv_path}")


def cmd_report(args: argparse.Namespace) -> None:
    path = Path(args.path) if args.path else OUT_DIR / "audit_results.json"
    results = json.loads(path.read_text(encoding="utf-8"))
    print(render_report(results))


def cmd_generate(args: argparse.Namespace) -> None:
    policy = Policy.load()
    inventory = load_inventory()
    out = Path(args.out) if args.out else OUT_DIR / "generated_watcher.py"
    generate_watcher(policy, inventory, out)
    print(f"Wrote tuned watcher -> {out}")


def cmd_watch(args: argparse.Namespace) -> None:
    from .alerts import AlertConfig
    from .monitors.live_watcher import LiveWatcher

    cfg_path = Path(args.alerts_config) if args.alerts_config else None
    alert_cfg = AlertConfig.load(cfg_path)
    watcher = LiveWatcher(
        interval_seconds=args.interval,
        alert_config=alert_cfg,
    )
    if args.once:
        results = watcher.scan_once()
        s = results.get("summary", {})
        print(f"Findings: {s['total_findings']} "
              f"(high={s['high']}, medium={s['medium']}, low={s['low']})")
    else:
        watcher.run_forever()


def cmd_notify(args: argparse.Namespace) -> None:
    from .alerts import AlertConfig, AlertEngine

    path = Path(args.path) if args.path else Path("audit_output/audit_results.json")
    results = json.loads(path.read_text(encoding="utf-8"))
    findings = results.get("findings", [])

    cfg_path = Path(args.alerts_config) if args.alerts_config else None
    cfg = AlertConfig.load(cfg_path)
    engine = AlertEngine(cfg)
    counts = engine.fire(findings, source_host=args.host)
    if counts:
        print(f"Alerted: {counts}")
    else:
        print("No alerts sent (cooldown active or no channels configured).")


from .consolidator import consolidate_fleet_audits, render_fleet_compliance_markdown
from .licensing import generate_license_key, verify_license_key


def cmd_consolidate(args: argparse.Namespace) -> None:
    """Consolidate multiple workstation audit packets into master fleet report."""
    in_dir = Path(args.dir)
    if not in_dir.exists():
        print(f"Error: directory {in_dir} does not exist.")
        sys.exit(1)

    audit_files = sorted(list(in_dir.glob("*.json")))
    if not audit_files:
        print(f"No JSON audit files found in {in_dir}")
        sys.exit(1)

    lic_info = verify_license_key(args.license) if args.license else None
    company = args.company or (lic_info.company_name if lic_info and lic_info.company_name != "Unlicensed Organization" else "Acme Studio")

    fleet_data = consolidate_fleet_audits(audit_files, company_name=company, license_info=lic_info)

    out_dir = Path(args.out_dir) if args.out_dir else OUT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)

    json_path = write_json(fleet_data, out_dir / "fleet_compliance_certificate.json")
    aibom_path = write_json(fleet_data["aibom"], out_dir / "company_ai_bom.json")
    md_path = out_dir / "fleet_compliance_certificate.md"
    md_path.write_text(render_fleet_compliance_markdown(fleet_data), encoding="utf-8")

    att = fleet_data["fleet_attestation"]
    s = fleet_data["summary"]
    print("=== Master Fleet ISO 42001 & AI-BOM Consolidation Finished ===")
    print(f"Company: {att['company']} | Workstations Covered: {att['hosts_count']}")
    print(f"License: {att['license']['tier'].upper()} ({att['license']['status']})")
    print(f"Status: {att['status']}")
    print(f"Fleet Findings: {s['total_findings']} (High: {s['high']}, Medium: {s['medium']}, Low: {s['low']})")
    print(f"Company AI-BOM Components: {s['total_components']}")
    print(f"Master Cryptographic Seal (SHA-256): {att['sha256_fleet_seal']}")
    print("\nGenerated Fleet Artifacts:")
    print(f"  - {json_path}")
    print(f"  - {aibom_path}")
    print(f"  - {md_path}")


def cmd_license(args: argparse.Namespace) -> None:
    """Generate or inspect an offline license key."""
    if args.action == "create":
        key = generate_license_key(
            company_name=args.company,
            tier=args.tier,
            seat_limit=args.seats,
            expires_at_iso=args.expires,
        )
        print(f"Generated Offline License Key for '{args.company}':\n")
        print(key)
        print(f"\nTier: {args.tier} | Seats: {args.seats} | Expires: {args.expires}")
    elif args.action == "verify":
        info = verify_license_key(args.key)
        print(f"Company:     {info.company_name}")
        print(f"License ID:  {info.license_id}")
        print(f"Tier:        {info.tier}")
        print(f"Seat Limit:  {info.seat_limit}")
        print(f"Expires:     {info.expires_at}")
        print(f"Status:      {'VALID' if info.is_valid else 'INVALID'} ({info.status_message})")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shadow_audit", description="ShadowAudit: Endpoint AI & MCP Auditor + ISO 42001 Compliance Evidence"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # audit (combined A+B)
    a = sub.add_parser("audit", help="Run multi-surface endpoint audit (Processes, MCP, Local LLMs, Extensions)")
    a.set_defaults(func=cmd_audit)

    # consolidate (fleet consolidation)
    c = sub.add_parser("consolidate", help="Consolidate multiple workstation audits into master company certificate")
    c.add_argument("--dir", default="./fleet_audits", help="Directory containing workstation JSON audit packets")
    c.add_argument("--company", help="Company name (defaults to license or config)")
    c.add_argument("--license", help="Offline license key string")
    c.add_argument("--out-dir", help="Output directory for master certificate")
    c.set_defaults(func=cmd_consolidate)

    # license (keygen and verifier)
    lic = sub.add_parser("license", help="Create or verify offline airgapped license keys")
    lic_sub = lic.add_subparsers(dest="action", required=True)
    
    lic_create = lic_sub.add_parser("create", help="Generate a new signed offline license key")
    lic_create.add_argument("--company", required=True, help="Company name")
    lic_create.add_argument("--tier", default="startup", choices=["startup", "growth", "partner"], help="License tier")
    lic_create.add_argument("--seats", type=int, default=25, help="Maximum seats")
    lic_create.add_argument("--expires", default="2027-12-31T23:59:59Z", help="Expiry ISO timestamp")
    lic_create.set_defaults(func=cmd_license)

    lic_verify = lic_sub.add_parser("verify", help="Inspect and verify an offline license key")
    lic_verify.add_argument("--key", required=True, help="License key string to verify")
    lic_verify.set_defaults(func=cmd_license)

    # aibom
    ab = sub.add_parser("aibom", help="Export machine-readable CycloneDX AI-BOM")
    ab.add_argument("--out", help="Output path for ai_bom.json")
    ab.set_defaults(func=cmd_aibom)

    # compliance
    comp = sub.add_parser("compliance", help="Generate ISO 42001 & NIST AI RMF signed evidence pack")
    comp.add_argument("--out-dir", help="Output directory for compliance evidence")
    comp.set_defaults(func=cmd_compliance)

    # run (legacy)
    r = sub.add_parser("run", help="Scan host processes for unapproved AI tools")
    r.add_argument("-v", "--verbose", action="store_true")
    r.set_defaults(func=cmd_run)

    # report
    rep = sub.add_parser("report", help="Print a human-readable report from the last audit")
    rep.add_argument("--path", help="Path to audit_results.json")
    rep.set_defaults(func=cmd_report)

    # watch
    w = sub.add_parser("watch", help="Run live watcher daemon with alerts")
    w.add_argument("-i", "--interval", type=int, default=300, help="Seconds between scans (default: 300)")
    w.add_argument("--once", action="store_true", help="Scan once and exit")
    w.add_argument("--alerts-config", help="Path to alerts.yaml")
    w.set_defaults(func=cmd_watch)

    # notify
    n = sub.add_parser("notify", help="Send alerts from a previous audit result")
    n.add_argument("--path", help="Path to audit_results.json")
    n.add_argument("--host", default="unknown", help="Hostname for alert context")
    n.add_argument("--alerts-config", help="Path to alerts.yaml")
    n.set_defaults(func=cmd_notify)

    # generate
    g = sub.add_parser("generate", help="Write a watcher tuned to your tech stack")
    g.add_argument("--out", help="Output path for the generated watcher")
    g.set_defaults(func=cmd_generate)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
