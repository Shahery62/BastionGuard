from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path
from typing import Sequence

from bastionguard.db import DEFAULT_DB_PATH, get_connection, init_db
from bastionguard.modules import cloud_mod, gov_mod, ir_mod
from bastionguard.modules._common import verify_audit_chain
from bastionguard.registry import list_modules, run_category, run_module
from bastionguard.services import (
    VERSION,
    analyze_log_text,
    audit_web_target,
    export_blocklist,
    export_sarif,
    fim_init,
    fim_verify,
    get_dashboard_summary,
    scan_directory,
    scan_ports,
    seed_demo_data,
)
from bastionguard.daemons import run_honeypot, run_watch
from bastionguard.orchestrator import diff_snapshots, run_fleet, run_playbook
from bastionguard.plugins import load_plugins, run_self_test
import threading
from bastionguard.feeds import import_ioc_feed
from bastionguard.hardener import harden_directory
from bastionguard.reports import generate_report
from bastionguard.rules import run_custom_rules
from bastionguard.vault import seal_file, unseal_file
from bastionguard.tui import run_top
from bastionguard.web import serve


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bastionguard",
        description="Zero-dependency 100-module AppSec, Host, Network/PCAP, Cloud/IaC, SOC & IR suite.",
    )
    parser.add_argument("--db", default=str(DEFAULT_DB_PATH), help="Path to SQLite database.")
    sub = parser.add_subparsers(dest="command", required=True)

    init_p = sub.add_parser("init", help="Initialize the SQLite database.")
    init_p.add_argument("--seed", action="store_true", help="Seed sample security findings, web audits, and SOC alerts.")

    scan_p = sub.add_parser("scan", help="Scan a file or directory for leaked secrets.")
    scan_p.add_argument("path", help="File or directory path to scan.")

    audit_p = sub.add_parser("audit-url", help="Audit an HTTP/HTTPS URL for security headers and TLS.")
    audit_p.add_argument("url", help="Target URL (http:// or https://).")

    log_p = sub.add_parser("analyze-log", help="Analyze an auth/HTTP log file for brute-force or scanning IPs.")
    log_p.add_argument("file", help="Path to log file.")
    log_p.add_argument("--threshold", type=int, default=5, help="Hit threshold per IP (default: 5).")

    blk_p = sub.add_parser("blocklist", help="Print firewall blocklist for blocked IPs.")
    blk_p.add_argument("--format", choices=("ufw", "iptables", "nftables", "nginx"), default="ufw")

    sub.add_parser("sarif", help="Export open secret findings as SARIF 2.1.0 JSON.")
    ports_p = sub.add_parser("ports", help="Scan common TCP ports on a host and flag risky exposures.")
    ports_p.add_argument("host", nargs="?", default="127.0.0.1", help="Target host (default: 127.0.0.1).")
    f_init = sub.add_parser("fim-init", help="Record SHA-256 File Integrity Monitoring baseline.")
    f_init.add_argument("path", help="Directory or file path.")
    f_ver = sub.add_parser("fim-verify", help="Verify files against recorded SHA-256 FIM baseline.")
    f_ver.add_argument("path", help="Directory or file path.")

    mods_p = sub.add_parser("modules", help="List all 100 registered security modules.")
    mods_p.add_argument("--category", help="Filter by category (secrets,sast,fim,web,net,host,cloud,soc,gov,ir).")
    mods_p.add_argument("--json", action="store_true", help="Output JSON.")

    run_p = sub.add_parser("run", help="Run a specific module by ID (e.g. sast-01, cloud-05, net-10).")
    run_p.add_argument("module_id", help="Module ID (e.g. sec-01).")
    run_p.add_argument("target", nargs="?", default=None, help="Optional target path/URL/host/domain.")

    runcat_p = sub.add_parser("run-category", help="Run all 10 modules in a category.")
    runcat_p.add_argument("category", help="Category name.")
    runcat_p.add_argument("target", nargs="?", default=None, help="Target path/URL/host.")

    gate_p = sub.add_parser("gate", help="Run CI/CD policy gate across secrets, SAST, and cloud/IaC.")
    gate_p.add_argument("--target", default=".", help="Target directory.")
    gate_p.add_argument("--fail-on", default="critical,high", help="Comma-separated severities that fail the gate.")

    sub.add_parser("compliance", help="Map current findings to OWASP, CIS, SOC2, and ISO27001.")
    sub.add_parser("audit-verify", help="Verify SHA-256 hash chain integrity of audit_log.")

    tok_p = sub.add_parser("token-create", help="Create a SHA-256 hashed API token.")
    tok_p.add_argument("label", help="Token label.")
    tok_p.add_argument("--role", choices=("admin", "readonly"), default="readonly")

    ioc_p = sub.add_parser("ioc-add", help="Add an IP, domain, or SHA-256 IOC indicator.")
    ioc_p.add_argument("indicator", help="IP/domain/hash indicator.")
    ioc_p.add_argument("--type", choices=("ip", "domain", "sha256"), default="ip")
    ioc_p.add_argument("--severity", choices=("critical", "high", "medium", "low"), default="high")

    ir_p = sub.add_parser("ir-bundle", help="Create a SHA-256-manifested forensic IR .tar.gz bundle.")
    ir_p.add_argument("--out", default="bastionguard_ir_bundle.tar.gz")

    bak_p = sub.add_parser("backup", help="Create an integrity-verified SQLite backup (.bgbak).")
    bak_p.add_argument("--out", default="bastionguard.bgbak")

    res_p = sub.add_parser("restore", help="Verify SHA-256 and restore a .bgbak snapshot.")
    res_p.add_argument("bak_path", help="Path to .bgbak file.")

    sub.add_parser("doctor", help="Run environment and SQLite health checks.")
    sub.add_parser("self-test", help="Verify 100-module registry and subsystem health.")
    fl_p = sub.add_parser("fleet", help="Scan a fleet.json inventory concurrently.")
    fl_p.add_argument("inventory", help="Path to fleet.json.")
    df_p = sub.add_parser("diff", help="Diff live DB against a baseline .bgbak snapshot.")
    df_p.add_argument("baseline_db", help="Path to baseline SQLite/.bgbak file.")
    pb_p = sub.add_parser("playbook", help="Run an automated IR playbook.")
    pb_p.add_argument("name", choices=("secret-leak", "ssh-intrusion", "web-tamper"))
    pb_p.add_argument("target", nargs="?", default=".")
    cs_p = sub.add_parser("custom-scan", help="Scan target with custom regex rules JSON & .bastionguardignore.")
    cs_p.add_argument("path")
    cs_p.add_argument("--rules", required=True)
    pl_p = sub.add_parser("plugins", help="List external BastionGuard plugins from a directory.")
    pl_p.add_argument("--dir", default="plugins")
    vs_p = sub.add_parser("vault-seal", help="Encrypt a file with PBKDF2-HMAC-SHA256 authenticated vault.")
    vs_p.add_argument("in_file")
    vs_p.add_argument("out_file")
    vs_p.add_argument("--passphrase", required=True)
    vu_p = sub.add_parser("vault-unseal", help="Decrypt and authenticate a .bgvault file.")
    vu_p.add_argument("in_file")
    vu_p.add_argument("out_file")
    vu_p.add_argument("--passphrase", required=True)
    hd_p = sub.add_parser("harden", help="Generate/apply hardened .gitignore, nginx, sshd, and security.txt configs.")
    hd_p.add_argument("path", nargs="?", default=".")
    hd_p.add_argument("--apply", action="store_true")
    ii_p = sub.add_parser("ioc-import", help="Import IP/domain/SHA-256 IOC feed (TXT/CSV/JSON/URL).")
    ii_p.add_argument("source")
    ii_p.add_argument("--severity", choices=("critical", "high", "medium", "low"), default="high")
    rp_p = sub.add_parser("report", help="Generate HTML, Markdown, or JSON security posture report.")
    rp_p.add_argument("--format", choices=("html", "md", "json"), default="html")
    rp_p.add_argument("--out")
    dm_p = sub.add_parser("daemon", help="Run unified HTTP console + background watch daemon.")
    dm_p.add_argument("--path", default=".")
    dm_p.add_argument("--host", default="127.0.0.1")
    dm_p.add_argument("--port", type=int, default=8080)
    dm_p.add_argument("--interval", type=float, default=60.0)
    sub.add_parser("top", help="Launch interactive multi-tab curses terminal console.")
    hp_p = sub.add_parser("honeypot", help="Run live TCP decoy honeypot listener.")
    hp_p.add_argument("--host", default="127.0.0.1")
    hp_p.add_argument("--port", type=int, default=2222)
    hp_p.add_argument("--no-auto-block", action="store_true")
    hp_p.add_argument("--max-events", type=int, default=0)
    wt_p = sub.add_parser("watch", help="Run continuous FIM, secret, and canary watch daemon.")
    wt_p.add_argument("--path", default=".")
    wt_p.add_argument("--interval", type=float, default=60.0)
    wt_p.add_argument("--webhook", default="")
    wt_p.add_argument("--secret", default="")
    wt_p.add_argument("--max-cycles", type=int, default=0)
    sub.add_parser("version", help="Print BastionGuard version.")

    srv_p = sub.add_parser("serve", help="Start the BastionGuard SOC web console.")
    srv_p.add_argument("--host", default="127.0.0.1")
    srv_p.add_argument("--port", type=int, default=8080)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "init":
            init_db(args.db)
            print(f"Initialized database at {args.db}")
            if args.seed:
                with closing(get_connection(args.db)) as conn:
                    print(f"Seeded {seed_demo_data(conn)} demo records.")
            return 0
        if args.command == "version":
            print(f"BastionGuard v{VERSION} (100 modules)")
            return 0
        if args.command == "serve":
            serve(db_path=args.db, host=args.host, port=args.port)
            return 0
        if args.command == "top":
            run_top(args.db)
            return 0
        if args.command == "honeypot":
            cnt = run_honeypot(args.db, host=args.host, port=args.port, auto_block=not args.no_auto_block, max_events=args.max_events)
            print(f"Honeypot handled {cnt} probe(s).")
            return 0
        if args.command == "watch":
            reps = run_watch(args.db, target_path=args.path, interval=args.interval, webhook_url=args.webhook, webhook_secret=args.secret, max_cycles=args.max_cycles)
            print(json.dumps(reps, indent=2))
            return 0
        if args.command == "modules":
            mods = list_modules(category=args.category)
            if args.json:
                print(json.dumps(mods, indent=2))
            else:
                print(f"BastionGuard v{VERSION} — {len(mods)} module(s)")
                for m in mods:
                    print(f"  {m['id']:<9} [{m['category']:<7}] {m['name']} — {m['description']}")
            return 0

        init_db(args.db)
        with closing(get_connection(args.db)) as conn:
            if args.command == "scan":
                findings = scan_directory(conn, args.path)
                print(f"Scan complete: {len(findings)} potential secrets found.")
                for f in findings:
                    print(f"  [{f['severity'].upper()}] {f['file_path']}:{f['line_num']} {f['rule_id']} ({f['snippet_masked']})")
            elif args.command == "audit-url":
                res = audit_web_target(conn, args.url)
                print(f"{res['url']} -> Grade {res['grade']} ({res['score']}/100) TLS={res['tls_version'] or 'none'}")
            elif args.command == "analyze-log":
                text = Path(args.file).read_text(encoding="utf-8", errors="ignore")
                alerts = analyze_log_text(conn, text, source_name=args.file, threshold=args.threshold)
                print(f"Detected {len(alerts)} suspicious IP(s).")
                for a in alerts:
                    print(f"  [{a['severity'].upper()}] {a['source_ip']} {a['alert_type']} hits={a['hit_count']}")
            elif args.command == "blocklist":
                print(export_blocklist(conn, fmt=args.format), end="")
            elif args.command == "ports":
                res = scan_ports(conn, args.host)
                print(f"{res['host']} open={res['open_ports']} risky={res['risky_ports']}")
            elif args.command == "fim-init":
                print(f"Baselined {fim_init(conn, args.path)} files.")
            elif args.command == "fim-verify":
                print(json.dumps(fim_verify(conn, args.path), indent=2))
            elif args.command == "sarif":
                print(json.dumps(export_sarif(conn), indent=2))
            elif args.command == "run":
                print(json.dumps(run_module(conn, args.module_id, target=args.target), indent=2))
            elif args.command == "run-category":
                print(json.dumps(run_category(conn, args.category, target=args.target), indent=2))
            elif args.command == "gate":
                sevs = tuple(s.strip() for s in args.fail_on.split(",") if s.strip())
                res = cloud_mod.cloud_10_policy_gate(conn, args.target, fail_on=sevs)
                print(json.dumps(res, indent=2))
                return 0 if res["passed"] else 2
            elif args.command == "compliance":
                out = {
                    "owasp": gov_mod.gov_01_owasp_map(conn),
                    "cis": gov_mod.gov_02_cis_map(conn),
                    "soc2": gov_mod.gov_03_soc2_map(conn),
                    "iso27001": gov_mod.gov_04_iso27001_map(conn),
                }
                print(json.dumps(out, indent=2))
            elif args.command == "audit-verify":
                v = verify_audit_chain(conn)
                print(json.dumps(v, indent=2))
                return 0 if v["valid"] else 2
            elif args.command == "token-create":
                res = gov_mod.gov_06_token_issue(conn, label=args.label, role=args.role)
                print(json.dumps(res, indent=2))
            elif args.command == "ioc-add":
                conn.execute("INSERT OR REPLACE INTO iocs (indicator, ioc_type, severity, source) VALUES (?, ?, ?, ?)", (args.indicator, args.type, args.severity, "cli"))
                conn.commit()
                print(f"Added IOC {args.indicator} ({args.type}, {args.severity})")
            elif args.command == "ir-bundle":
                print(json.dumps(ir_mod.ir_05_bundle(conn, out_path=args.out), indent=2))
            elif args.command == "backup":
                print(json.dumps(ir_mod.ir_06_db_backup(conn, db_path=args.db, out_path=args.out), indent=2))
            elif args.command == "restore":
                print(json.dumps(ir_mod.ir_07_db_restore(conn, bak_path=args.bak_path, db_path=args.db), indent=2))
            elif args.command == "doctor":
                print(json.dumps(gov_mod.gov_10_doctor(conn, "."), indent=2))
            elif args.command == "self-test":
                print(json.dumps(run_self_test(), indent=2))
            elif args.command == "fleet":
                print(json.dumps(run_fleet(conn, args.inventory), indent=2))
            elif args.command == "diff":
                print(json.dumps(diff_snapshots(args.db, args.baseline_db), indent=2))
            elif args.command == "playbook":
                print(json.dumps(run_playbook(conn, args.name, target=args.target), indent=2))
            elif args.command == "custom-scan":
                print(json.dumps(run_custom_rules(conn, args.path, args.rules), indent=2))
            elif args.command == "plugins":
                print(json.dumps(load_plugins(args.dir), indent=2))
            elif args.command == "vault-seal":
                print(json.dumps({"sealed_bytes": seal_file(args.in_file, args.out_file, args.passphrase)}))
            elif args.command == "vault-unseal":
                print(json.dumps({"unsealed_bytes": unseal_file(args.in_file, args.out_file, args.passphrase)}))
            elif args.command == "harden":
                print(json.dumps(harden_directory(args.path, apply=args.apply), indent=2))
            elif args.command == "ioc-import":
                print(json.dumps(import_ioc_feed(conn, args.source, severity=args.severity), indent=2))
            elif args.command == "report":
                print(generate_report(conn, fmt=args.format, out_path=args.out))
            elif args.command == "daemon":
                t = threading.Thread(target=run_watch, args=(args.db,), kwargs={"target_path": args.path, "interval": args.interval}, daemon=True)
                t.start()
                serve(db_path=args.db, host=args.host, port=args.port)
        return 0
    except (ValueError, KeyError, OSError, sqlite3.Error) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
