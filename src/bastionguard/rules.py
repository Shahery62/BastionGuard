from __future__ import annotations

import fnmatch
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from bastionguard.modules._common import iter_files, log_audit, mask_secret


def load_ignore_patterns(root: str | Path) -> list[str]:
    ig = Path(root) / ".bastionguardignore"
    if not ig.is_file():
        return []
    return [
        ln.strip() for ln in ig.read_text(encoding="utf-8", errors="ignore").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]


def is_ignored(path: Path, root: Path, patterns: list[str]) -> bool:
    try:
        rel = str(path.relative_to(root))
    except ValueError:
        rel = str(path)
    return any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(path.name, pat) for pat in patterns)


def run_custom_rules(conn: sqlite3.Connection | None, target: str | Path, rules_path: str | Path) -> dict[str, Any]:
    rules = json.loads(Path(rules_path).read_text(encoding="utf-8"))
    compiled = [
        (r["id"], r.get("severity", "medium"), re.compile(r["pattern"]))
        for r in rules
    ]
    root = Path(target)
    ignores = load_ignore_patterns(root if root.is_dir() else root.parent)
    findings: list[dict[str, Any]] = []
    for p in iter_files(root):
        if is_ignored(p, root if root.is_dir() else root.parent, ignores):
            continue
        try:
            lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for idx, line in enumerate(lines, 1):
            for rid, sev, rx in compiled:
                m = rx.search(line)
                if m:
                    findings.append({
                        "file": str(p), "line": idx, "rule_id": rid,
                        "severity": sev, "evidence": mask_secret(m.group(0)),
                    })
    if conn is not None:
        log_audit(conn, "rules.custom_scan", str(target), f"rules={len(compiled)} findings={len(findings)}")
        conn.commit()
    return {"rules_loaded": len(compiled), "findings_count": len(findings), "findings": findings}
