from __future__ import annotations

import re
import sqlite3
import stat
import subprocess
from pathlib import Path
from typing import Any

from ._common import iter_files, make_result, mask_secret, shannon_entropy

TEXT_EXTS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".env", ".yml", ".yaml", ".json",
    ".toml", ".ini", ".cfg", ".conf", ".sh", ".bash", ".sql", ".rb", ".go",
    ".java", ".php", ".txt", ".md", ".xml", ".properties", ".tf",
}
CRED_FILES = {".env", ".env.local", ".env.production", ".npmrc", ".pypirc", ".netrc", ".htpasswd", "id_rsa", "id_ed25519"}

AWS_RE = re.compile(r"\b(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16})\b")
TOKEN_RE = re.compile(r"\b(ghp_[A-Za-z0-9]{36}|gho_[A-Za-z0-9]{36}|glpat-[A-Za-z0-9\-_]{20,}|xox[baprs]-[A-Za-z0-9\-]{10,}|sk_live_[0-9a-zA-Z]{16,})\b")
PRIVKEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
DBURI_RE = re.compile(r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:\s'\"]+:[^@\s'\"]+@[^\s'\"]+")
ASSIGN_RE = re.compile(r"(?i)(?:password|passwd|secret|api_key|apikey|auth_token|access_token|private_key)\s*[:=]\s*['\"]([^'\"]{8,})['\"]")
ENTROPY_RE = re.compile(r"['\"]([A-Za-z0-9+/=_\-]{24,})['\"]")


def _scan_regex(conn: sqlite3.Connection | None, mod_id: str, target: str, regex: re.Pattern[str], rule: str, severity: str, persist: bool = False) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for path in iter_files(target, TEXT_EXTS):
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for idx, line in enumerate(lines, 1):
            m = regex.search(line)
            if not m:
                continue
            val = m.group(1) if m.groups() else m.group(0)
            if rule == "hardcoded-password" and val.lower() in {"changeme", "example", "placeholder", "your_password_here"}:
                continue
            ent = round(shannon_entropy(val), 2)
            masked = mask_secret(val)
            findings.append({
                "file": str(path), "line": idx, "rule_id": rule,
                "severity": severity, "evidence": masked, "entropy": ent,
            })
            if persist and conn is not None:
                conn.execute(
                    "INSERT INTO secret_findings (target_path, file_path, line_num, rule_id, severity, snippet_masked, entropy) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (str(target), str(path), idx, rule, severity, masked, ent),
                )
    return make_result(conn, mod_id, "secrets", target, findings, {"rule": rule})


def sec_01_aws_keys(conn: sqlite3.Connection | None, target: str, persist: bool = False) -> dict[str, Any]:
    return _scan_regex(conn, "sec-01", target, AWS_RE, "aws-access-key", "critical", persist=persist)


def sec_02_provider_tokens(conn: sqlite3.Connection | None, target: str, persist: bool = False) -> dict[str, Any]:
    return _scan_regex(conn, "sec-02", target, TOKEN_RE, "provider-token", "critical", persist=persist)


def sec_03_private_keys(conn: sqlite3.Connection | None, target: str, persist: bool = False) -> dict[str, Any]:
    return _scan_regex(conn, "sec-03", target, PRIVKEY_RE, "private-key-material", "critical", persist=persist)


def sec_04_jwt_literals(conn: sqlite3.Connection | None, target: str, persist: bool = False) -> dict[str, Any]:
    return _scan_regex(conn, "sec-04", target, JWT_RE, "jwt-token", "high", persist=persist)


def sec_05_high_entropy(conn: sqlite3.Connection | None, target: str, persist: bool = False) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for path in iter_files(target, TEXT_EXTS):
        try:
            lines = path.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for idx, line in enumerate(lines, 1):
            for m in ENTROPY_RE.finditer(line):
                token = m.group(1)
                if " " in token or "/" in token and token.startswith("http"):
                    continue
                ent = round(shannon_entropy(token), 2)
                if ent >= 4.25:
                    masked = mask_secret(token)
                    findings.append({
                        "file": str(path), "line": idx, "rule_id": "high-entropy-string",
                        "severity": "medium", "evidence": masked, "entropy": ent,
                    })
                    if persist and conn is not None:
                        conn.execute(
                            "INSERT INTO secret_findings (target_path, file_path, line_num, rule_id, severity, snippet_masked, entropy) VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (str(target), str(path), idx, "high-entropy-string", "medium", masked, ent),
                        )
    return make_result(conn, "sec-05", "secrets", target, findings)


def sec_06_db_uris(conn: sqlite3.Connection | None, target: str, persist: bool = False) -> dict[str, Any]:
    return _scan_regex(conn, "sec-06", target, DBURI_RE, "database-uri-creds", "critical", persist=persist)


def sec_07_hardcoded_assign(conn: sqlite3.Connection | None, target: str, persist: bool = False) -> dict[str, Any]:
    return _scan_regex(conn, "sec-07", target, ASSIGN_RE, "hardcoded-password", "high", persist=persist)


def sec_08_exposed_cred_files(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    root = Path(target)
    if root.exists():
        paths = [root] if root.is_file() else list(root.rglob("*"))
        for p in paths:
            if not p.is_file() or any(d in p.parts for d in (".git", "node_modules", ".venv")):
                continue
            if p.name in CRED_FILES or p.suffix in {".pem", ".key", ".p12"}:
                mode = stat.S_IMODE(p.stat().st_mode)
                sev = "high" if (mode & 0o077) else "medium"
                findings.append({
                    "file": str(p), "rule_id": "exposed-credential-file",
                    "severity": sev, "mode": oct(mode), "evidence": p.name,
                })
    return make_result(conn, "sec-08", "secrets", target, findings)


def sec_09_git_history(conn: sqlite3.Connection | None, target: str, max_commits: int = 100) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    root = Path(target)
    if not (root / ".git").exists():
        return make_result(conn, "sec-09", "secrets", target, [], {"note": "not a git repository"}, status="pass")
    proc = subprocess.run(
        ["git", "-C", str(root), "log", f"-n{max_commits}", "-p", "--no-color", "--format=COMMIT:%H:%an:%ad"],
        capture_output=True, text=True, timeout=30,
    )
    commit_meta = ""
    for line in proc.stdout.splitlines():
        if line.startswith("COMMIT:"):
            commit_meta = line[7:]
            continue
        if not line.startswith("+") or line.startswith("+++"):
            continue
        for rule, rx, sev in (
            ("aws-access-key", AWS_RE, "critical"),
            ("provider-token", TOKEN_RE, "critical"),
            ("private-key-material", PRIVKEY_RE, "critical"),
            ("database-uri-creds", DBURI_RE, "critical"),
        ):
            m = rx.search(line)
            if m:
                findings.append({
                    "commit": commit_meta, "rule_id": rule,
                    "severity": sev, "evidence": mask_secret(m.group(0)),
                })
    return make_result(conn, "sec-09", "secrets", target, findings, {"commits_inspected": max_commits})


def sec_10_precommit_hook(conn: sqlite3.Connection | None, target: str, install: bool = False) -> dict[str, Any]:
    root = Path(target)
    hook_path = root / ".git" / "hooks" / "pre-commit"
    findings: list[dict[str, Any]] = []
    if not (root / ".git").exists():
        return make_result(conn, "sec-10", "secrets", target, [], {"note": "not a git repository"}, status="pass")
    if install:
        hook_path.parent.mkdir(parents=True, exist_ok=True)
        hook_path.write_text(
            "#!/bin/sh\nset -e\npython3 -m bastionguard gate --target . --fail-on critical,high\n",
            encoding="utf-8",
        )
        hook_path.chmod(0o755)
    if not hook_path.exists():
        findings.append({"file": str(hook_path), "rule_id": "missing-precommit-hook", "severity": "low", "evidence": "no pre-commit secret gate"})
    elif "bastionguard" not in hook_path.read_text(encoding="utf-8", errors="ignore"):
        findings.append({"file": str(hook_path), "rule_id": "unmanaged-precommit-hook", "severity": "low", "evidence": "pre-commit hook lacks bastionguard"})
    return make_result(conn, "sec-10", "secrets", target, findings, {"installed": hook_path.exists()})
