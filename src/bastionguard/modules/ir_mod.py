from __future__ import annotations

import csv
import hashlib
import hmac
import io
import json
import shutil
import sqlite3
import tarfile
from pathlib import Path
from typing import Any

from ._common import make_result, utc_now


def ir_01_export_sarif(conn: sqlite3.Connection | None, target: str = ".") -> dict[str, Any]:
    rows = conn.execute("SELECT id, file_path, line_num, rule_id, severity, snippet_masked FROM secret_findings WHERE status='open' ORDER BY id DESC").fetchall() if conn else []
    results = [{
        "ruleId": r["rule_id"],
        "level": "error" if r["severity"] in {"critical", "high"} else "warning",
        "message": {"text": f"{r['rule_id']} ({r['snippet_masked']})"},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": r["file_path"]}, "region": {"startLine": max(1, int(r["line_num"]))}}}],
    } for r in rows]
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "BastionGuard", "version": "11.0.0"}}, "results": results}],
    }
    res = make_result(conn, "ir-01", "ir", target, [], {"results_count": len(results)}, status="pass")
    res["sarif"] = sarif
    return res


def ir_02_export_csv(conn: sqlite3.Connection | None, target: str = ".") -> dict[str, Any]:
    rows = conn.execute("SELECT id, file_path, line_num, rule_id, severity, snippet_masked, entropy, status, created_at FROM secret_findings ORDER BY id DESC").fetchall() if conn else []
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "file_path", "line_num", "rule_id", "severity", "snippet_masked", "entropy", "status", "created_at"])
    for r in rows:
        w.writerow([r["id"], r["file_path"], r["line_num"], r["rule_id"], r["severity"], r["snippet_masked"], r["entropy"], r["status"], r["created_at"]])
    res = make_result(conn, "ir-02", "ir", target, [], {"rows": len(rows)}, status="pass")
    res["csv"] = buf.getvalue()
    return res


def ir_03_export_json(conn: sqlite3.Connection | None, target: str = ".") -> dict[str, Any]:
    snap: dict[str, Any] = {}
    if conn is not None:
        for tbl in ("secret_findings", "web_audits", "log_alerts", "port_audits", "module_runs"):
            snap[tbl] = [dict(r) for r in conn.execute(f"SELECT * FROM {tbl} ORDER BY id DESC LIMIT 100").fetchall()]
    res = make_result(conn, "ir-03", "ir", target, [], {"tables": list(snap.keys())}, status="pass")
    res["snapshot"] = snap
    return res


def ir_04_prometheus_metrics(conn: sqlite3.Connection | None, target: str = ".") -> dict[str, Any]:
    open_sec = conn.execute("SELECT COUNT(*) FROM secret_findings WHERE status='open'").fetchone()[0] if conn else 0
    blocked = conn.execute("SELECT COUNT(DISTINCT source_ip) FROM log_alerts WHERE blocked=1").fetchone()[0] if conn else 0
    runs = conn.execute("SELECT COUNT(*) FROM module_runs").fetchone()[0] if conn else 0
    metrics = "\n".join([
        "# HELP bastionguard_open_secrets Open secret findings",
        "# TYPE bastionguard_open_secrets gauge",
        f"bastionguard_open_secrets {open_sec}",
        "# HELP bastionguard_blocked_ips Blocked source IPs",
        "# TYPE bastionguard_blocked_ips gauge",
        f"bastionguard_blocked_ips {blocked}",
        "# HELP bastionguard_module_runs_total Total module executions",
        "# TYPE bastionguard_module_runs_total counter",
        f"bastionguard_module_runs_total {runs}",
        "",
    ])
    res = make_result(conn, "ir-04", "ir", target, [], {"open_secrets": open_sec, "blocked_ips": blocked}, status="pass")
    res["metrics"] = metrics
    return res


def ir_05_bundle(conn: sqlite3.Connection | None, out_path: str = "bastionguard_ir_bundle.tar.gz") -> dict[str, Any]:
    snap = ir_03_export_json(conn, out_path)["snapshot"]
    sarif = ir_01_export_sarif(conn, out_path)["sarif"]
    payloads = {
        "snapshot.json": json.dumps(snap, indent=2).encode("utf-8"),
        "findings.sarif": json.dumps(sarif, indent=2).encode("utf-8"),
    }
    sums = "\n".join(f"{hashlib.sha256(b).hexdigest()}  {name}" for name, b in payloads.items()) + "\n"
    payloads["SHA256SUMS"] = sums.encode("utf-8")
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out, "w:gz") as tf:
        for name, data in payloads.items():
            ti = tarfile.TarInfo(name=name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return make_result(conn, "ir-05", "ir", out_path, [], {"bundle": str(out), "bytes": out.stat().st_size}, status="pass")


def ir_06_db_backup(conn: sqlite3.Connection | None, db_path: str = "bastionguard.db", out_path: str = "bastionguard.bgbak") -> dict[str, Any]:
    src = Path(db_path)
    if not src.exists():
        return make_result(conn, "ir-06", "ir", db_path, [{"file": db_path, "rule_id": "backup-src-missing", "severity": "medium", "evidence": "db not found"}])
    raw = src.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    dst = Path(out_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(raw)
    Path(f"{out_path}.sha256").write_text(f"{digest}  {dst.name}\n", encoding="utf-8")
    return make_result(conn, "ir-06", "ir", out_path, [], {"sha256": digest, "bytes": len(raw)}, status="pass")


def ir_07_db_restore(conn: sqlite3.Connection | None, bak_path: str = "bastionguard.bgbak", db_path: str = "bastionguard.db") -> dict[str, Any]:
    bak = Path(bak_path)
    sha_file = Path(f"{bak_path}.sha256")
    if not bak.exists():
        return make_result(conn, "ir-07", "ir", bak_path, [{"file": bak_path, "rule_id": "backup-missing", "severity": "high", "evidence": "not found"}])
    raw = bak.read_bytes()
    calc = hashlib.sha256(raw).hexdigest()
    if sha_file.exists():
        expected = sha_file.read_text(encoding="utf-8").split()[0]
        if not hmac.compare_digest(calc, expected):
            return make_result(conn, "ir-07", "ir", bak_path, [{"file": bak_path, "rule_id": "backup-checksum-mismatch", "severity": "critical", "evidence": calc}])
    shutil.copy2(bak, db_path)
    return make_result(conn, "ir-07", "ir", db_path, [], {"restored": True, "sha256": calc}, status="pass")


def ir_08_markdown_report(conn: sqlite3.Connection | None, target: str = ".") -> dict[str, Any]:
    open_sec = conn.execute("SELECT rule_id, severity, file_path, line_num FROM secret_findings WHERE status='open' LIMIT 20").fetchall() if conn else []
    lines = [f"# BastionGuard Incident & Posture Report ({utc_now()})", "", f"Open Secret Findings: {len(open_sec)}", ""]
    for r in open_sec:
        lines.append(f"- [{r['severity'].upper()}] `{r['rule_id']}` at `{r['file_path']}:{r['line_num']}`")
    md = "\n".join(lines) + "\n"
    res = make_result(conn, "ir-08", "ir", target, [], {"lines": len(lines)}, status="pass")
    res["markdown"] = md
    return res


def ir_09_tui_ready(conn: sqlite3.Connection | None, target: str = "tty") -> dict[str, Any]:
    import curses  # noqa: F401
    return make_result(conn, "ir-09", "ir", target, [], {"curses_available": True}, status="pass")


def ir_10_web_console_ready(conn: sqlite3.Connection | None, target: str = "http") -> dict[str, Any]:
    static_html = Path(__file__).resolve().parent.parent / "static" / "index.html"
    return make_result(conn, "ir-10", "ir", target, [], {"static_ui_present": static_html.exists()}, status="pass")
