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
- disposition: Record and review analyst verdicts on findings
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
from .consolidator import consolidate_fleet_audits, render_fleet_compliance_markdown
from .generator import generate_watcher
from .licensing import load_activated_license, save_activated_license, verify_license_key
from .monitors.cve_monitor import CVEMonitor
from .monitors.extension_monitor import ExtensionAndEnvMonitor
from .monitors.local_ai_monitor import LocalAIMonitor
from .monitors.mcp_monitor import MCPMonitor
from .monitors.process_monitor import ProcessMonitor
from .policy import Policy, default_stoplist, load_inventory, set_triage_policy
from .disposition import (
    DEFAULT_STORE,
    VERDICTS,
    Disposition,
    DispositionStore,
    finding_fingerprint,
)
from .reporting import build_results, render_report, upload_audit_drop, write_csv, write_json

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

    # 5. Read-only CVE / runtime software version inventory
    cve_mon = CVEMonitor()
    cve_assets = cve_mon.scan(mcp_servers=mcp_servers)

    # Aggregate all findings
    all_findings = proc_findings + mcp_findings + local_findings + ext_findings
    audit_results = build_results(all_findings, company=company, host=host)
    audit_results["cve_inventory"] = [a.to_dict() for a in cve_assets]

    # Generate CycloneDX AI-BOM
    aibom_data = generate_aibom(
        company=company,
        host=host,
        mcp_servers=mcp_servers,
        local_services=local_services,
        browser_extensions=extensions,
        process_findings=proc_findings,
        software_assets=cve_assets,
    )
    audit_results["aibom"] = aibom_data

    # Generate ISO 42001 / NIST AI RMF compliance attestation
    compliance_data = build_compliance_evidence(
        company=company,
        host=host,
        all_findings=all_findings,
        aibom_data=aibom_data,
    )

    return audit_results, aibom_data, compliance_data


def cmd_serve(args: argparse.Namespace) -> None:
    """Launch ShadowAudit central console web appliance and ingestion server."""
    from .server import run_server
    host = getattr(args, "host", "0.0.0.0")
    port = getattr(args, "port", 8080)
    drop_dir = Path(args.drop_dir) if getattr(args, "drop_dir", None) else None
    token = getattr(args, "token", None)
    run_server(host=host, port=port, drop_dir=drop_dir, token=token)


def cmd_audit(args: argparse.Namespace) -> None:
    """Run full A+B audit and generate all artifacts."""
    policy = Policy.load()
    inventory = load_inventory()
    results, aibom_data, compliance_data = execute_full_audit(policy, inventory)

    output_file_arg = getattr(args, "output_file", None)
    out_dir_arg = getattr(args, "out_dir", None)

    # When invoked by MDM/scheduled agents with `--output-file` (and no explicit `--out-dir`),
    # write ONLY the requested packet file so read-only working directories (e.g. macOS LaunchDaemon `/`)
    # never fail with PermissionError and CWD is never polluted with ./audit_output or ./dashboard.
    if output_file_arg and not out_dir_arg:
        target_json = Path(output_file_arg)
        target_json.parent.mkdir(parents=True, exist_ok=True)
        json_path = write_json(results, target_json)
        s = results["summary"]
        att = compliance_data["attestation"]
        print(f"=== ShadowAudit Multi-Surface Audit Finished ===")
        print(f"Host: {att['audited_host']} | Organization: {att['company']}")
        print(f"Posture: {att['status']}")
        print(f"Findings: {s['total_findings']} (high={s['high']}, medium={s['medium']}, low={s['low']})")
        print(f"Report written -> {json_path}")
    else:
        out_dir = Path(out_dir_arg) if out_dir_arg else OUT_DIR
        out_dir.mkdir(parents=True, exist_ok=True)
        DASH_DIR.mkdir(parents=True, exist_ok=True)

        # Write core audit files
        target_json = Path(output_file_arg) if output_file_arg else (out_dir / "audit_results.json")
        target_json.parent.mkdir(parents=True, exist_ok=True)
        json_path = write_json(results, target_json)
        if target_json != (out_dir / "audit_results.json"):
            write_json(results, out_dir / "audit_results.json")
        csv_path = write_csv(results, out_dir / "audit_results.csv")
        write_json(results, DASH_DIR / "audit_results.json")

        # Write AI-BOM and Compliance artifacts
        aibom_path = write_json(aibom_data, out_dir / "ai_bom.json")
        write_json(aibom_data, DASH_DIR / "ai_bom.json")

        comp_json = write_json(compliance_data, out_dir / "iso42001_evidence.json")
        write_json(compliance_data, DASH_DIR / "iso42001_evidence.json")
        comp_md_path = out_dir / "iso42001_evidence.md"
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

    # Optional direct upload to central console
    console_url = (getattr(args, "console_url", None) or "").strip()
    if console_url:
        token = (getattr(args, "token", None) or "").strip()
        try:
            status_code, parsed = upload_audit_drop(console_url, results, token=token)
            print(f"[OK] Audit drop uploaded to {console_url.rstrip('/')}/api/drop (HTTP {status_code}, host={parsed.get('host', results.get('host'))})")
        except Exception as exc:
            print(f"Error uploading audit drop to {console_url}: {exc}", file=sys.stderr)
            sys.exit(1)

    if getattr(args, "open_dashboard", False):
        dash_index = (DASH_DIR / "index.html").resolve()
        if dash_index.exists():
            try:
                import webbrowser
                webbrowser.open(dash_index.as_uri())
            except Exception:
                pass


def cmd_install_agent(args: argparse.Namespace) -> None:
    """Run an immediate endpoint audit and enroll/upload directly to a Central Console (no MDM required)."""
    import urllib.error

    console_url = (getattr(args, "console_url", "") or "").strip().rstrip("/")
    token = (getattr(args, "token", "") or "").strip()
    if not console_url:
        print("Error: --console-url is required (e.g. http://192.168.1.50:8080)", file=sys.stderr)
        sys.exit(2)

    policy = Policy.load()
    inventory = load_inventory()
    if getattr(args, "company", None):
        inventory["company"] = args.company

    print("=== ShadowAudit Standalone Agent Enrollment ===")
    print(f"Target Console: {console_url}")
    results, aibom_data, compliance_data = execute_full_audit(policy, inventory)

    out_dir = Path(args.out_dir) if getattr(args, "out_dir", None) else OUT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = write_json(results, out_dir / "audit_results.json")
    write_json(aibom_data, out_dir / "ai_bom.json")
    write_json(compliance_data, out_dir / "iso42001_evidence.json")

    drop_endpoint = f"{console_url}/api/drop"
    try:
        status_code, parsed = upload_audit_drop(console_url, results, token=token)
        print(f"[OK] Baseline audit transmitted to {drop_endpoint} (HTTP {status_code})")
        print(f"  Host Enrolled:     {parsed.get('host', results.get('host'))}")
        print(f"  Findings Recorded: {parsed.get('findings_recorded', len(results.get('findings', [])))}")
    except urllib.error.HTTPError as e:
        err_msg = e.read().decode("utf-8", errors="replace")
        print(f"Error transmitting audit drop to {drop_endpoint}: HTTP {e.code} - {err_msg}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Error connecting to console at {drop_endpoint}: {e}", file=sys.stderr)
        print(f"Local audit artifacts were still saved to: {json_path}", file=sys.stderr)
        sys.exit(1)

    if getattr(args, "watch", False):
        from .alerts import AlertConfig
        from .monitors.live_watcher import LiveWatcher

        interval = getattr(args, "interval", 300)
        watcher = LiveWatcher(
            interval_seconds=interval,
            alert_config=AlertConfig.load(None),
            output_dir=out_dir,
            console_url=console_url,
            console_token=token,
            write_dashboard=False,
        )
        watcher.run_forever()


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
    rendered_md = render_compliance_markdown(compliance_data)
    md_path.write_text(rendered_md, encoding="utf-8")

    print(rendered_md)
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
        console_url=getattr(args, "console_url", None),
        console_token=getattr(args, "token", None),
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


def cmd_consolidate(args: argparse.Namespace) -> None:
    """Consolidate multiple workstation audit packets into master fleet report."""
    in_dir = Path(args.dir)
    if not in_dir.exists():
        print(f"Error: directory {in_dir} does not exist.")
        sys.exit(1)

    audit_files = sorted(
        p for p in in_dir.glob("*.json")
        if p.is_file() and not p.name.startswith(".") and p.name != "admins.json"
    )
    if not audit_files:
        print(f"No JSON audit files found in {in_dir}")
        sys.exit(1)

    lic_info = verify_license_key(args.license) if args.license else load_activated_license()
    company = args.company or (lic_info.company_name if lic_info and lic_info.company_name != "Unlicensed Organization" else "Acme Studio")

    out_dir = Path(args.out_dir) if args.out_dir else OUT_DIR
    out_dir.mkdir(parents=True, exist_ok=True)

    strict = getattr(args, "strict_license", False)
    fleet_data = consolidate_fleet_audits(
        audit_files,
        company_name=company,
        license_info=lic_info,
        strict_licensing=strict,
    )

    policy = Policy.load()
    do_triage = getattr(args, "triage", False) or getattr(args, "force_triage", False) or policy.triage_enabled

    if do_triage:
        from .triage import consolidate_fleet_triage
        # Pre-trained AXIOM dual-model inference (`shadow_audit` + `cve_triage`) runs on Day 1 across all tiers
        require_gate = getattr(args, "require_training_gate", False)
        triage_res = consolidate_fleet_triage(
            audit_files,
            out_dir=out_dir,
            force_triage=not require_gate or getattr(args, "force_triage", False),
        )
        fleet_data["triage"] = triage_res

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

    if "triage" in fleet_data:
        tr = fleet_data["triage"]
        print(f"\nAXIOM Dual-Model Triage: {tr['status']} (Inference Ready: True | Custom Retraining Ready: {tr['is_ready']})")
        if tr["status"] == "ACTIVE":
            print(f"  Shadow AI Provider:  {tr['execution_provider'].upper()}")
            print(f"  Escalated Endpoints: {tr['escalated_count']} | Needs Review: {tr['needs_review_count']}")
            print(f"  Analyst Queue File:  {out_dir / 'analyst_queue.json'}")
            cve_sum = tr.get("cve_summary") or {}
            print(f"  CVE Triage Provider: {str(tr.get('cve_execution_provider', 'kev-local-fallback')).upper()}")
            print(f"  CVE Candidates:      {cve_sum.get('total_candidates', 0)} "
                  f"(Active Breach: {cve_sum.get('active_breach', 0)}, Manual Review: {cve_sum.get('manual_review', 0)})")
            print(f"  CVE Queue File:      {out_dir / 'cve_triage_queue.json'}")
        else:
            print(f"  Retraining Progress: {tr['readiness_score']:.1%}")
            for r in tr.get("reasons", []):
                print(f"    - {r}")

    print("\nGenerated Fleet Artifacts:")
    print(f"  - {json_path}")
    print(f"  - {aibom_path}")
    print(f"  - {md_path}")
    if "triage" in fleet_data and fleet_data["triage"]["status"] == "ACTIVE":
        print(f"  - {out_dir / 'analyst_queue.json'}")


def cmd_triage(args: argparse.Namespace) -> None:
    """Inspect AXIOM fleet readiness, manage policy enable/disable, train weights, or view queue."""
    from .triage import evaluate_fleet_readiness

    action = getattr(args, "triage_cmd", "status")

    if action == "enable":
        cfg_path = set_triage_policy(True)
        print(f"[OK] AXIOM Enterprise Triage enabled in {cfg_path}.")
        print("  Consolidation runs (`shadow-audit consolidate`) will now execute multi-stream triage automatically.")
        return

    if action == "disable":
        cfg_path = set_triage_policy(False)
        print(f"[OK] AXIOM Enterprise Triage disabled in {cfg_path}.")
        return

    if action == "train":
        from .triage.train import load_training_data_from_store, train_model
        store_path = Path(args.store) if getattr(args, "store", None) else DEFAULT_STORE
        drops_dir = Path(getattr(args, "drops_dir", "fleet_audits"))
        epochs = getattr(args, "epochs", 15)
        lr = getattr(args, "lr", 0.05)
        out_weights = Path(getattr(args, "out", "audit_output/axiom_weights.json"))
        force_train = getattr(args, "force", False)

        if not force_train:
            audits_for_gate = []
            if drops_dir.exists():
                for p in sorted(drops_dir.glob("*.json")):
                    if not p.name.startswith(".") and p.name != "admins.json":
                        try:
                            audits_for_gate.append(json.loads(p.read_text(encoding="utf-8")))
                        except Exception:
                            pass
            gate_rep = evaluate_fleet_readiness(DispositionStore(store_path), consolidated_audits=audits_for_gate)
            if not gate_rep.training_ready:
                print("=== AXIOM Custom Retraining Gate: PENDING ===")
                print("  Pre-trained AXIOM dual-model inference is already active across all tiers.")
                print(f"  Custom local fine-tuning requires >= {gate_rep.required_endpoints} endpoints and >= {gate_rep.required_dispositions} dispositions (current score: {gate_rep.readiness_score:.1%}).")
                for r in gate_rep.reasons:
                    print(f"  * {r}")
                print("  (Pass `--force` to override the statistical gate in lab/testing environments.)")
                return

        print("=== AXIOM Dual-Model Triage: Training Custom Model Weights ===")
        features_list, labels = load_training_data_from_store(store_path, drops_dir)
        if not features_list:
            print("[INFO] No labelled samples discovered from human dispositions.")
            print("  Run `shadow-audit disposition list` and `shadow-audit disposition set` first.")
            return

        res = train_model(features_list, labels, epochs=epochs, lr=lr, weights_out=out_weights)
        print(f"Training Status: {res['status']}")
        print(f"  Samples:        {res['samples_trained']} ({res['class_balance_escalated']} escalated, {res['class_balance_clean']} clean)")
        print(f"  Epochs:         {res['epochs_run']}")
        print(f"  Loss:           {res['initial_loss']:.4f} -> {res['final_loss']:.4f}")
        print(f"  Train Accuracy: {res['accuracy']:.1%}")
        print(f"  Saved Weights:  {res['weights_saved_to']}")
        return

    if action == "status":
        store_path = Path(args.store) if getattr(args, "store", None) else DEFAULT_STORE
        store = DispositionStore(store_path)
        report = evaluate_fleet_readiness(store)

        bar_len = 24
        filled = int(report.readiness_score * bar_len)
        bar = "#" * filled + "-" * (bar_len - filled)

        print("=== AXIOM Fleet Triage Readiness Meter ===")
        print(f"Overall Readiness: [{bar}] {report.readiness_score:.1%} ({'READY' if report.is_ready else 'PENDING'})\n")
        print(f"  Endpoints Consolidated:  {report.endpoints_count:>5} / {report.required_endpoints} required")
        print(f"  Human Dispositions:      {report.dispositions_count:>5} / {report.required_dispositions} required")
        print(f"  Class Balance (Minority):{report.minority_ratio:>5.1%} / {report.required_minority_ratio:.1%} required")
        print(f"  Data Span (Days):        {report.timespan_days:>5.1f} / {report.required_timespan_days} required\n")

        print("Readiness Criteria Status:")
        for r in report.reasons:
            print(f"  * {r}")

        print("\nUnlocked Capabilities:")
        for f in report.unlocked_features:
            print(f"  [OK] {f.replace('—', '-')}")

    elif action == "queue":
        q_path = Path(args.path)
        if not q_path.exists():
            print(f"Analyst queue file not found at: {q_path}")
            print("Run `shadow_audit consolidate --triage` to generate the queue.")
            return

        data = json.loads(q_path.read_text(encoding="utf-8"))
        summary = data.get("summary", {})
        meta = data.get("model_metadata", {})
        items = data.get("items", [])

        limit = getattr(args, "limit", 20)
        items_to_show = items[:limit]

        print("=== AXIOM Prioritized Analyst Queue ===")
        print(f"Generated At:       {data.get('generated_at')}")
        print(f"Model Engine:       {meta.get('version')} (SHA: {meta.get('model_sha256')})")
        print(f"Hardware Provider:  {meta.get('execution_provider', '').upper()}")
        print(f"Queue Overview:     Total={summary.get('total_endpoints', 0)} | "
              f"Escalated={summary.get('escalated', 0)} | "
              f"Needs Review={summary.get('needs_review', 0)} | "
              f"Clean={summary.get('clean', 0)}\n")

        if not items_to_show:
            print("No items in queue.")
            return

        for idx, it in enumerate(items_to_show, 1):
            weights = it.get("attention_weights", {})
            w_str = (
                f"MCP:{weights.get('mcp', 0):.0%} "
                f"LocalAI:{weights.get('local_ai', 0):.0%} "
                f"Ext:{weights.get('extensions', 0):.0%} "
                f"Proc:{weights.get('processes', 0):.0%}"
            )
            flags = []
            if it.get("is_ood"):
                flags.append("OOD_DRIFT")
            if it.get("abstain"):
                flags.append("CONFORMAL_ABSTAIN")
            flag_str = f" [{' | '.join(flags)}]" if flags else ""
            conf_str = f" | Conf: {it['confidence']:.0%}" if "confidence" in it else ""
            print(f"#{idx:<2} [{it.get('verdict')}]{flag_str} {it.get('host')} (Score: {it.get('escalation_score', 0):.2f}{conf_str})")
            print(f"    Stream Attention: {w_str}")
            print(f"    Attribution:      {it.get('forensic_explanation')}\n")

    elif action == "cve-queue":
        q_path = Path(args.path)
        if not q_path.exists():
            print(f"CVE triage queue file not found at: {q_path}")
            print("Run `shadow_audit consolidate --triage` to generate the CVE queue.")
            return
        data = json.loads(q_path.read_text(encoding="utf-8"))
        summary = data.get("summary", {})
        meta = data.get("model_metadata", {})
        items = data.get("items", [])[: getattr(args, "limit", 20)]
        print("=== AXIOM Endpoint CVE Triage Queue ===")
        print(f"Generated At:       {data.get('generated_at')}")
        print(f"Model Engine:       {meta.get('version')} (Provider: {meta.get('execution_provider', '').upper()})")
        print(f"Queue Overview:     Candidates={summary.get('total_candidates', 0)} | "
              f"Active Breach={summary.get('active_breach', 0)} | "
              f"Manual Review={summary.get('manual_review', 0)} | "
              f"Benign={summary.get('benign', 0)} | "
              f"Abstentions={summary.get('abstentions', 0)} | OOD={summary.get('ood_flags', 0)}\n")
        if not items:
            print("No CISA KEV candidates matched across audited endpoints.")
            return
        for idx, it in enumerate(items, 1):
            print(f"#{idx:<2} [{it.get('verdict')}] {it.get('host')} - {it.get('cve_id')} ({it.get('vendor')} {it.get('product')} {it.get('version')})")
            print(f"    Summary: {it.get('forensic_summary')}\n")


def _load_last_audit() -> Dict[str, Any]:
    path = OUT_DIR / "audit_results.json"
    if not path.exists():
        print("No audit found. Run `shadow_audit audit` first.", file=sys.stderr)
        raise SystemExit(1)
    return json.loads(path.read_text(encoding="utf-8"))


def _audit_host(results: Dict[str, Any]) -> str:
    return str(results.get("host") or socket.gethostname())


def cmd_disposition(args: argparse.Namespace) -> None:
    """Record and review analyst verdicts on findings.

    The store is deliberately separate from the compliance artifacts: a disposition can
    never alter the AI-BOM or the SHA-256 evidence seal.
    """
    store = DispositionStore(getattr(args, "store", None) or DEFAULT_STORE)
    action = args.disposition_cmd

    if action == "list":
        results = _load_last_audit()
        host = _audit_host(results)
        current = store.latest()
        findings = results.get("findings", []) or []
        if not findings:
            print("No findings in the last audit.")
            return
        print(f"{'FINGERPRINT':<18} {'RISK':<8} {'VERDICT':<16} TOOL")
        print("-" * 88)
        for f in findings:
            fp = finding_fingerprint(f, host)
            d = current.get(fp)
            verdict = d.verdict if d else "-- pending --"
            if args.pending_only and d:
                continue
            print(f"{fp:<18} {str(f.get('risk','?')):<8} {verdict:<16} {f.get('tool','?')}")
        return

    if action == "set":
        results = _load_last_audit()
        host = _audit_host(results)
        match = None
        for f in results.get("findings", []) or []:
            if finding_fingerprint(f, host) == args.fingerprint:
                match = f
                break
        if match is None:
            print(
                f"Fingerprint {args.fingerprint} not present in the last audit. "
                "Run `shadow_audit disposition list` to see valid values.",
                file=sys.stderr,
            )
            raise SystemExit(1)
        d = store.append(
            Disposition(
                fingerprint=args.fingerprint,
                verdict=args.verdict,
                analyst=args.analyst,
                rationale=args.rationale or "",
                host=host,
                category=str(match.get("category", "")),
                rule_id=str(match.get("rule_id", "")),
                tool=str(match.get("tool", "")),
                rule_risk=str(match.get("risk", "")),
                evidence=str(match.get("evidence", "")),
            )
        )
        flag = " (disagrees with rule severity)" if d.disagrees_with_rule else ""
        print(f"Recorded {d.verdict} for {d.fingerprint} by {d.analyst}{flag}")
        print(f"Store: {store.path}")
        return

    if action == "stats":
        st = store.stats()
        print("=== Disposition statistics ===")
        print(f"  Records (incl. history): {st['total_records']}")
        print(f"  Unique findings:         {st['unique_findings']}")
        for verdict, n in st["by_verdict"].items():
            print(f"    {verdict:<16} {n}")
        rate = st["disagreement_rate"]
        shown = "n/a" if rate is None else f"{rate:.1%}"
        print(f"  Decided:                 {st['decided']}")
        print(f"  Analyst/rule disagreement: {st['disagreements']} ({shown})")
        print()
        print(f"  {st['interpretation']}")
        return

    if action == "export":
        drops_dir_arg = getattr(args, "drops_dir", None)
        audits_to_export: List[Dict[str, Any]] = []
        if drops_dir_arg and Path(drops_dir_arg).exists():
            for p in sorted(Path(drops_dir_arg).glob("*.json")):
                if not p.name.startswith(".") and p.name != "admins.json":
                    try:
                        d = json.loads(p.read_text(encoding="utf-8"))
                        if isinstance(d, dict):
                            d.setdefault("host", p.stem.replace("audit_", ""))
                            audits_to_export.append(d)
                    except Exception:
                        pass
        else:
            results = _load_last_audit()
            results.setdefault("host", _audit_host(results))
            audits_to_export.append(results)

        rows = store.export_training_rows(audits_to_export)
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("w", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row, sort_keys=True) + "\n")
        print(f"Exported {len(rows)} labelled row(s) -> {out}")
        if not rows:
            print("  (no host had a decided disposition; nothing to label yet)")
        return


def cmd_license(args: argparse.Namespace) -> None:
    """Inspect, verify, or activate an offline license key.

    License issuance is intentionally absent from the customer-facing CLI; vendors use
    scripts/issue_license.py with the private key held in vendor custody.
    """
    raw_key = getattr(args, "key", None) or getattr(args, "key_pos", None)
    if args.action == "verify":
        info = verify_license_key(raw_key or "")
        print(f"Company:     {info.company_name}")
        print(f"License ID:  {info.license_id}")
        print(f"Tier:        {info.tier}")
        print(f"Seat Limit:  {info.seat_limit}")
        print(f"Expires:     {info.expires_at}")
        print(f"Format:      {info.key_version} ({info.algorithm})")
        print(f"Status:      {'VALID' if info.is_valid else 'INVALID'} ({info.status_message})")
    elif args.action == "activate":
        info = save_activated_license(raw_key or "")
        if not info.is_valid:
            print(f"Error: Cannot activate invalid license key ({info.status_message})", file=sys.stderr)
            sys.exit(1)
        print(f"[OK] Activated ShadowAudit {info.tier.upper()} license for {info.company_name} ({info.seat_limit} seats, expires {info.expires_at}).")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="shadow_audit", description="ShadowAudit: Endpoint AI & MCP Auditor + ISO 42001 Compliance Evidence"
    )
    sub = parser.add_subparsers(dest="command", required=False)

    # audit (combined A+B)
    a = sub.add_parser("audit", help="Run multi-surface endpoint audit (Processes, MCP, Local LLMs, Extensions)")
    a.add_argument("-o", "--output-file", help="Path to write JSON audit report packet (for MDM/console drops)")
    a.add_argument("--out-dir", help="Output directory for generated audit artifacts")
    a.add_argument("--console-url", help="Optional Central Console URL to upload this audit packet to")
    a.add_argument("--token", default="", help="Workstation drop token (sat_drop_...) when using --console-url")
    a.add_argument("--open-dashboard", action="store_true", help="Open the local HTML dashboard after audit completes")
    a.set_defaults(func=cmd_audit)

    # install-agent (standalone binary enrollment & drop without MDM)
    ia = sub.add_parser(
        "install-agent",
        aliases=["enroll"],
        help="Run baseline audit and transmit directly to Central Console (for small businesses without MDM)",
    )
    ia.add_argument("--console-url", required=True, help="Central Console URL (e.g. http://192.168.1.50:8080)")
    ia.add_argument("--token", default="", help="Workstation drop token (sat_drop_...)")
    ia.add_argument("--company", help="Optional company name override")
    ia.add_argument("--out-dir", help="Local output directory for audit artifacts")
    ia.add_argument("--watch", action="store_true", help="Stay running and periodically report scans to the console")
    ia.add_argument("-i", "--interval", type=int, default=300, help="Seconds between reports when --watch is enabled")
    ia.set_defaults(func=cmd_install_agent)

    # consolidate (fleet consolidation)
    c = sub.add_parser("consolidate", help="Consolidate multiple workstation audits into master company certificate")
    c.add_argument("--dir", default="./fleet_audits", help="Directory containing workstation JSON audit packets")
    c.add_argument("--company", help="Company name (defaults to license or config)")
    c.add_argument("--license", help="Offline license key string")
    c.add_argument("--out-dir", help="Output directory for master certificate")
    c.add_argument("--triage", action="store_true", help="Execute AXIOM multi-stream fleet triage alongside consolidation")
    c.add_argument("--force-triage", action="store_true", help="Force AXIOM triage execution even if readiness threshold is pending")
    c.add_argument("--strict-license", action="store_true", help="Reject consolidation if host count exceeds license seat limit")
    c.set_defaults(func=cmd_consolidate)

    # triage (AXIOM multi-stream fleet triage & readiness)
    tr = sub.add_parser("triage", help="AXIOM Enterprise Multi-Stream Fleet Triage")
    tr_sub = tr.add_subparsers(dest="triage_cmd", required=True)

    tr_stat = tr_sub.add_parser("status", help="Display AXIOM fleet readiness meter and training telemetry")
    tr_stat.add_argument("--store", default=None, help="Path to dispositions.jsonl")
    tr_stat.set_defaults(func=cmd_triage)

    tr_en = tr_sub.add_parser("enable", help="Enable AXIOM multi-stream fleet triage in policy")
    tr_en.set_defaults(func=cmd_triage)

    tr_dis = tr_sub.add_parser("disable", help="Disable AXIOM multi-stream fleet triage in policy")
    tr_dis.set_defaults(func=cmd_triage)

    tr_train = tr_sub.add_parser("train", help="Train AXIOM slot-attention weights from human dispositions")
    tr_train.add_argument("--store", default=None, help="Path to dispositions.jsonl")
    tr_train.add_argument("--drops-dir", default="fleet_audits", help="Directory of workstation JSON drops")
    tr_train.add_argument("--epochs", type=int, default=15, help="Number of training epochs")
    tr_train.add_argument("--lr", type=float, default=0.05, help="Learning rate")
    tr_train.add_argument("--out", default="audit_output/axiom_weights.json", help="Path to output weights JSON")
    tr_train.add_argument("--force", action="store_true", help="Override the 500-endpoint / 2000-disposition statistical retraining gate")
    tr_train.set_defaults(func=cmd_triage)

    tr_q = tr_sub.add_parser("queue", help="Display prioritized Shadow AI analyst queue with slot-attention attributions")
    tr_q.add_argument("--path", default="audit_output/analyst_queue.json", help="Path to analyst_queue.json")
    tr_q.add_argument("--limit", type=int, default=20, help="Max endpoints to display")
    tr_q.set_defaults(func=cmd_triage)

    tr_cve = tr_sub.add_parser("cve-queue", help="Display prioritized Endpoint CVE active-exploitation triage queue")
    tr_cve.add_argument("--path", default="audit_output/cve_triage_queue.json", help="Path to cve_triage_queue.json")
    tr_cve.add_argument("--limit", type=int, default=20, help="Max CVE candidates to display")
    tr_cve.set_defaults(func=cmd_triage)

    # disposition (analyst verdicts)
    disp = sub.add_parser(
        "disposition",
        help="Record and review analyst verdicts on findings (never affects the evidence seal)",
    )
    disp.add_argument("--store", default=None, help=f"Disposition store path (default: {DEFAULT_STORE})")
    disp_sub = disp.add_subparsers(dest="disposition_cmd", required=True)

    dl = disp_sub.add_parser("list", help="List findings from the last audit with their current verdict")
    dl.add_argument("--pending-only", action="store_true", help="Show only findings with no verdict yet")

    ds = disp_sub.add_parser("set", help="Record an analyst verdict for a finding")
    ds.add_argument("--fingerprint", required=True, help="Finding fingerprint (see `disposition list`)")
    ds.add_argument("--verdict", required=True, choices=list(VERDICTS))
    ds.add_argument("--analyst", required=True, help="Who decided (required: unattributed decisions are not evidence)")
    ds.add_argument("--rationale", default="", help="Why")

    disp_sub.add_parser("stats", help="Verdict counts and the analyst/rule disagreement rate")

    de = disp_sub.add_parser("export", help="Export labelled BYOD rows (`mcp_stream`, `local_ai_stream`, `extensions_stream`, `processes_stream`, `label`) for AXIOM training")
    de.add_argument("--out", default="audit_output/disposition_training.jsonl")
    de.add_argument("--drops-dir", default=None, help="Optional directory of fleet audit drops (e.g. fleet_audits) to join against")
    disp.set_defaults(func=cmd_disposition)

    lic = sub.add_parser("license", help="Verify or activate offline airgapped license keys")
    lic_sub = lic.add_subparsers(dest="action", required=True)

    lic_verify = lic_sub.add_parser("verify", help="Inspect and verify an offline license key")
    lic_verify.add_argument("key_pos", nargs="?", help="License key string to verify")
    lic_verify.add_argument("--key", help="License key string to verify")
    lic_verify.set_defaults(func=cmd_license)

    lic_act = lic_sub.add_parser("activate", help="Activate and persist an offline license key on this appliance")
    lic_act.add_argument("key_pos", nargs="?", help="License key string to activate")
    lic_act.add_argument("--key", help="License key string to activate")
    lic_act.set_defaults(func=cmd_license)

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
    w = sub.add_parser("watch", help="Run live watcher daemon with alerts and optional console reporting")
    w.add_argument("-i", "--interval", type=int, default=300, help="Seconds between scans (default: 300)")
    w.add_argument("--once", action="store_true", help="Scan once and exit")
    w.add_argument("--alerts-config", help="Path to alerts.yaml")
    w.add_argument("--console-url", help="Optional Central Console URL to push each scan to (/api/drop)")
    w.add_argument("--token", default="", help="Workstation drop token (sat_drop_...) for console reporting")
    w.set_defaults(func=cmd_watch)

    # notify
    n = sub.add_parser("notify", help="Send alerts from a previous audit result")
    n.add_argument("--path", help="Path to audit_results.json")
    n.add_argument("--host", default="unknown", help="Hostname for alert context")
    n.add_argument("--alerts-config", help="Path to alerts.yaml")
    n.set_defaults(func=cmd_notify)

    # serve / server (central appliance web server)
    srv = sub.add_parser("serve", aliases=["server"], help="Start central console web server & ingestion appliance")
    srv.add_argument("--port", type=int, default=8080, help="Port to listen on (default: 8080)")
    srv.add_argument("--host", default="0.0.0.0", help="Host interface to bind (default: 0.0.0.0)")
    srv.add_argument("--drop-dir", default="fleet_audits", help="Directory where workstation audit drops are saved")
    srv.add_argument("--token", help="Console administrator & enrollment pre-shared token")
    srv.set_defaults(func=cmd_serve)

    # generate
    g = sub.add_parser("generate", help="Write a watcher tuned to your tech stack")
    g.add_argument("--out", help="Output path for the generated watcher")
    g.set_defaults(func=cmd_generate)

    return parser


def _configure_safe_stdio() -> None:
    """Ensure Windows non-UTF8 consoles/pipes (e.g. cp1252) never crash on Unicode output."""
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            enc = (getattr(stream, "encoding", None) or "").lower()
            try:
                if "utf" not in enc:
                    reconf(encoding="utf-8", errors="replace")
                else:
                    reconf(errors="replace")
            except Exception:
                try:
                    reconf(errors="replace")
                except Exception:
                    pass


def main(argv: list[str] | None = None) -> int:
    _configure_safe_stdio()
    args = build_parser().parse_args(argv)
    if getattr(args, "func", None) is None:
        args.output_file = None
        args.out_dir = None
        args.open_dashboard = bool(getattr(sys, "frozen", False))
        cmd_audit(args)
        return 0
    args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
