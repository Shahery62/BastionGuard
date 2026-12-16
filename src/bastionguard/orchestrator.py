from __future__ import annotations

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from typing import Any

from bastionguard.db import get_connection
from bastionguard.modules import fim_mod, gov_mod, ir_mod, net_mod, sast_mod, secrets_mod, soc_mod, web_mod
from bastionguard.modules._common import log_audit


def run_fleet(conn: sqlite3.Connection, inventory_path: str | Path, max_workers: int = 8) -> dict[str, Any]:
    inv = json.loads(Path(inventory_path).read_text(encoding="utf-8"))
    tasks: list[tuple[str, str]] = []
    for repo in inv.get("repos", []):
        tasks.append(("repo", str(repo)))
    for host in inv.get("hosts", []):
        tasks.append(("host", str(host)))
    for url in inv.get("urls", []):
        tasks.append(("url", str(url)))

    def _exec(item: tuple[str, str]) -> dict[str, Any]:
        kind, tgt = item
        if kind == "repo":
            r1 = secrets_mod.sec_01_aws_keys(None, tgt)
            r2 = sast_mod.sast_03_py_cmd_injection(None, tgt)
            cnt = r1["findings_count"] + r2["findings_count"]
            return {"kind": kind, "target": tgt, "findings_count": cnt, "status": "fail" if cnt else "pass"}
        if kind == "host":
            r = net_mod.net_01_port_scan(None, tgt)
            return {"kind": kind, "target": tgt, "findings_count": r["findings_count"], "open_ports": r["summary"]["open_ports"], "status": r["status"]}
        r = web_mod.web_01_headers(None, tgt)
        return {"kind": kind, "target": tgt, "grade": r["summary"]["grade"], "score": r["summary"]["score"], "status": r["status"]}

    with ThreadPoolExecutor(max_workers=min(max_workers, max(1, len(tasks)))) as pool:
        results = list(pool.map(_exec, tasks))

    log_audit(conn, "fleet.scan", str(inventory_path), f"targets={len(results)}")
    conn.commit()
    return {"targets_scanned": len(results), "results": results}


def diff_snapshots(live_db: str | Path, baseline_db: str | Path) -> dict[str, Any]:
    with closing(get_connection(live_db)) as c_live, closing(get_connection(baseline_db)) as c_base:
        def _secret_keys(c: sqlite3.Connection) -> set[tuple[str, int, str]]:
            rows = c.execute("SELECT file_path, line_num, rule_id FROM secret_findings WHERE status='open'").fetchall()
            return {(r["file_path"], int(r["line_num"]), r["rule_id"]) for r in rows}

        def _risky_ports(c: sqlite3.Connection) -> set[tuple[str, int]]:
            out: set[tuple[str, int]] = set()
            for r in c.execute("SELECT host, risky_ports FROM port_audits").fetchall():
                for p in json.loads(r["risky_ports"]):
                    out.add((r["host"], int(p)))
            return out

        def _blocked(c: sqlite3.Connection) -> set[str]:
            return {r["source_ip"] for r in c.execute("SELECT DISTINCT source_ip FROM log_alerts WHERE blocked=1").fetchall()}

        live_sec, base_sec = _secret_keys(c_live), _secret_keys(c_base)
        live_ports, base_ports = _risky_ports(c_live), _risky_ports(c_base)
        live_blk, base_blk = _blocked(c_live), _blocked(c_base)

    return {
        "new_secrets": [{"file": f, "line": ln, "rule": rl} for f, ln, rl in sorted(live_sec - base_sec)],
        "resolved_secrets": [{"file": f, "line": ln, "rule": rl} for f, ln, rl in sorted(base_sec - live_sec)],
        "new_risky_ports": [{"host": h, "port": p} for h, p in sorted(live_ports - base_ports)],
        "new_blocked_ips": sorted(live_blk - base_blk),
        "drift_detected": bool((live_sec - base_sec) or (live_ports - base_ports)),
    }


def run_playbook(conn: sqlite3.Connection, name: str, target: str = ".", out_bundle: str = "playbook_ir_bundle.tar.gz") -> dict[str, Any]:
    steps: list[dict[str, Any]] = []
    if name == "secret-leak":
        steps.append(secrets_mod.sec_01_aws_keys(conn, target, persist=True))
        steps.append(secrets_mod.sec_02_provider_tokens(conn, target, persist=True))
        steps.append(gov_mod.gov_05_audit_verify(conn))
        steps.append(ir_mod.ir_05_bundle(conn, out_path=out_bundle))
    elif name == "ssh-intrusion":
        steps.append(soc_mod.soc_06_firewall_export(conn, fmt="ufw"))
        steps.append(gov_mod.gov_05_audit_verify(conn))
        steps.append(ir_mod.ir_05_bundle(conn, out_path=out_bundle))
    elif name == "web-tamper":
        steps.append(fim_mod.fim_02_verify(conn, target))
        steps.append(fim_mod.fim_04_webshells(conn, target))
        steps.append(gov_mod.gov_05_audit_verify(conn))
        steps.append(ir_mod.ir_05_bundle(conn, out_path=out_bundle))
    else:
        raise ValueError(f"Unknown playbook: {name} (expected secret-leak, ssh-intrusion, or web-tamper)")
    log_audit(conn, f"playbook.{name}", target, f"steps={len(steps)}")
    conn.commit()
    return {"playbook": name, "target": target, "steps_completed": len(steps), "steps": steps}
