from __future__ import annotations

import hashlib
import json
import math
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build", ".pytest_cache"}


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def mask_secret(secret: str) -> str:
    s = secret.strip()
    if len(s) <= 8:
        return "*" * len(s)
    return f"{s[:4]}{'*' * min(12, len(s) - 8)}{s[-4:]}"


def iter_files(target: str | Path, exts: set[str] | None = None, max_bytes: int = 1_500_000) -> Iterator[Path]:
    root = Path(target)
    if not root.exists():
        return
    if root.is_file():
        if root.stat().st_size <= max_bytes and (exts is None or root.suffix.lower() in exts):
            yield root
        return
    for p in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if not p.is_file():
            continue
        try:
            if p.stat().st_size > max_bytes:
                continue
        except OSError:
            continue
        if exts is not None and p.suffix.lower() not in exts and p.name not in exts:
            continue
        yield p


def log_audit(conn: sqlite3.Connection, action: str, target: str, detail: str = "") -> None:
    now = utc_now()
    prev_row = conn.execute("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    prev_hash = prev_row["row_hash"] if prev_row and prev_row["row_hash"] else "GENESIS"
    payload = f"{prev_hash}|{action}|{target}|{detail}|{now}".encode("utf-8")
    row_hash = hashlib.sha256(payload).hexdigest()
    conn.execute(
        "INSERT INTO audit_log (action, target, detail, prev_hash, row_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        (action, target, detail, prev_hash, row_hash, now),
    )


def verify_audit_chain(conn: sqlite3.Connection) -> dict[str, Any]:
    rows = conn.execute(
        "SELECT id, action, target, detail, prev_hash, row_hash, created_at FROM audit_log ORDER BY id ASC"
    ).fetchall()
    expected_prev = "GENESIS"
    checked = 0
    for r in rows:
        if not r["row_hash"]:
            continue
        checked += 1
        if r["prev_hash"] != expected_prev:
            return {"valid": False, "checked": checked, "total": len(rows), "broken_id": r["id"], "reason": "prev_hash mismatch"}
        payload = f"{r['prev_hash']}|{r['action']}|{r['target']}|{r['detail']}|{r['created_at']}".encode("utf-8")
        calc = hashlib.sha256(payload).hexdigest()
        if calc != r["row_hash"]:
            return {"valid": False, "checked": checked, "total": len(rows), "broken_id": r["id"], "reason": "row_hash mismatch"}
        expected_prev = r["row_hash"]
    return {"valid": True, "checked": checked, "total": len(rows), "broken_id": None, "head_hash": expected_prev}


def record_module_run(
    conn: sqlite3.Connection,
    module_id: str,
    category: str,
    target: str,
    status: str,
    findings_count: int,
    summary: dict[str, Any],
) -> None:
    conn.execute(
        "INSERT INTO module_runs (module_id, category, target, status, findings_count, summary_json) VALUES (?, ?, ?, ?, ?, ?)",
        (module_id, category, str(target), status, findings_count, json.dumps(summary)),
    )


def make_result(
    conn: sqlite3.Connection | None,
    module_id: str,
    category: str,
    target: str,
    findings: list[dict[str, Any]],
    summary: dict[str, Any] | None = None,
    status: str | None = None,
) -> dict[str, Any]:
    sevs = {f.get("severity", "low") for f in findings}
    if status is None:
        if "critical" in sevs or "high" in sevs:
            status = "fail"
        elif findings:
            status = "warn"
        else:
            status = "pass"
    meta = summary or {}
    meta.setdefault("findings_count", len(findings))
    if conn is not None:
        record_module_run(conn, module_id, category, str(target), status, len(findings), meta)
        log_audit(conn, f"module.{module_id}", str(target), f"status={status} findings={len(findings)}")
        conn.commit()
    return {
        "module_id": module_id,
        "category": category,
        "target": str(target),
        "status": status,
        "findings_count": len(findings),
        "findings": findings,
        "summary": meta,
    }
