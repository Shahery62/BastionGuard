from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import sys
from pathlib import Path
from typing import Any

from ._common import iter_files, make_result, verify_audit_chain


def _framework_map(conn: sqlite3.Connection | None, mod_id: str, framework: str, controls: list[tuple[str, str, str]]) -> dict[str, Any]:
    open_secrets = 0
    bad_audits = 0
    unblocked_alerts = 0
    fim_count = 0
    if conn is not None:
        open_secrets = conn.execute("SELECT COUNT(*) FROM secret_findings WHERE status='open'").fetchone()[0]
        bad_audits = conn.execute("SELECT COUNT(*) FROM web_audits WHERE score < 70").fetchone()[0]
        unblocked_alerts = conn.execute("SELECT COUNT(*) FROM log_alerts WHERE blocked = 0").fetchone()[0]
        fim_count = conn.execute("SELECT COUNT(*) FROM fim_baselines").fetchone()[0]
    mapped: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    for cid, name, check_kind in controls:
        if check_kind == "secrets":
            passed = open_secrets == 0
        elif check_kind == "web":
            passed = bad_audits == 0
        elif check_kind == "soc":
            passed = unblocked_alerts == 0
        elif check_kind == "fim":
            passed = fim_count > 0
        else:
            passed = True
        mapped.append({"control": cid, "name": name, "status": "pass" if passed else "fail"})
        if not passed:
            findings.append({"target": framework, "rule_id": f"{framework.lower()}-{cid}", "severity": "medium", "evidence": name})
    res = make_result(conn, mod_id, "gov", framework, findings, {"framework": framework, "controls": mapped})
    res["controls"] = mapped
    return res


def gov_01_owasp_map(conn: sqlite3.Connection | None, target: str = "OWASP-2021") -> dict[str, Any]:
    return _framework_map(conn, "gov-01", "OWASP-Top-10", [
        ("A02", "Cryptographic Failures & Secret Hygiene", "secrets"),
        ("A05", "Security Misconfiguration (Headers/TLS)", "web"),
        ("A09", "Security Logging & Monitoring Failures", "soc"),
    ])


def gov_02_cis_map(conn: sqlite3.Connection | None, target: str = "CIS-v8") -> dict[str, Any]:
    return _framework_map(conn, "gov-02", "CIS-v8", [
        ("CIS-03", "Data Protection & Secret Management", "secrets"),
        ("CIS-04", "Secure Configuration of Enterprise Assets", "web"),
        ("CIS-08", "Audit Log Management & Integrity", "soc"),
    ])


def gov_03_soc2_map(conn: sqlite3.Connection | None, target: str = "SOC2") -> dict[str, Any]:
    return _framework_map(conn, "gov-03", "SOC2", [
        ("CC6.1", "Logical Access & Credential Protection", "secrets"),
        ("CC6.6", "Boundary & Transport Security", "web"),
        ("CC7.2", "Anomaly Detection & Threat Response", "soc"),
    ])


def gov_04_iso27001_map(conn: sqlite3.Connection | None, target: str = "ISO27001") -> dict[str, Any]:
    return _framework_map(conn, "gov-04", "ISO-27001", [
        ("A.8.24", "Use of Cryptography & Key Hygiene", "secrets"),
        ("A.8.9", "Configuration Management", "fim"),
        ("A.8.16", "Monitoring Activities", "soc"),
    ])


def gov_05_audit_verify(conn: sqlite3.Connection | None, target: str = "audit_log") -> dict[str, Any]:
    if conn is None:
        return make_result(conn, "gov-05", "gov", target, [], {"valid": True, "checked": 0}, status="pass")
    v = verify_audit_chain(conn)
    findings = [] if v["valid"] else [{"target": "audit_log", "rule_id": "audit-chain-tampered", "severity": "critical", "evidence": f"id={v['broken_id']} {v.get('reason', '')}"}]
    res = make_result(conn, "gov-05", "gov", target, findings, v, status="pass" if v["valid"] else "fail")
    res["verification"] = v
    return res


def gov_06_token_issue(conn: sqlite3.Connection | None, label: str = "cli-token", role: str = "readonly") -> dict[str, Any]:
    raw_token = f"bg_{secrets.token_urlsafe(24)}"
    thash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    if conn is not None:
        conn.execute("INSERT INTO api_tokens (token_hash, label, role) VALUES (?, ?, ?)", (thash, label, role if role in {"admin", "readonly"} else "readonly"))
    res = make_result(conn, "gov-06", "gov", label, [], {"role": role, "token_prefix": raw_token[:8]}, status="pass")
    res["token"] = raw_token
    return res


def gov_07_rbac_check(conn: sqlite3.Connection | None, token: str = "") -> dict[str, Any]:
    if conn is None or not token:
        return make_result(conn, "gov-07", "gov", "rbac", [], {"authenticated": False}, status="pass")
    thash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    row = conn.execute("SELECT label, role, revoked FROM api_tokens WHERE token_hash = ?", (thash,)).fetchone()
    valid = bool(row and row["revoked"] == 0)
    return make_result(conn, "gov-07", "gov", "rbac", [], {"authenticated": valid, "role": row["role"] if valid else None}, status="pass")


def gov_08_triage_status(conn: sqlite3.Connection | None, finding_id: str = "0", new_status: str = "resolved") -> dict[str, Any]:
    updated = 0
    if conn is not None and str(finding_id).isdigit() and int(finding_id) > 0 and new_status in {"open", "resolved", "false_positive"}:
        cur = conn.execute("UPDATE secret_findings SET status = ? WHERE id = ?", (new_status, int(finding_id)))
        updated = cur.rowcount
    return make_result(conn, "gov-08", "gov", str(finding_id), [], {"updated": updated, "status": new_status}, status="pass")


def gov_09_safe_fix(conn: sqlite3.Connection | None, target: str, apply: bool = False) -> dict[str, Any]:
    fixed: list[str] = []
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, {".env", ".pem", ".key"}):
        mode = p.stat().st_mode & 0o777
        if mode & 0o077:
            if apply:
                p.chmod(0o600)
                fixed.append(str(p))
            else:
                findings.append({"file": str(p), "rule_id": "fixable-file-perms", "severity": "medium", "evidence": f"{oct(mode)} -> 0o600"})
    return make_result(conn, "gov-09", "gov", target, findings, {"applied": apply, "fixed_files": fixed})


def gov_10_doctor(conn: sqlite3.Connection | None, target: str = ".") -> dict[str, Any]:
    checks = {
        "python_version": sys.version.split()[0],
        "sqlite_version": sqlite3.sqlite_version,
        "cwd_writable": os.access(target if Path(target).exists() else ".", os.W_OK),
        "db_connected": conn is not None,
    }
    return make_result(conn, "gov-10", "gov", target, [], checks, status="pass")
