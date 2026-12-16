from __future__ import annotations

import csv
import hashlib
import io
import json
import math
import re
import socket
import sqlite3
import ssl
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

VERSION = "20.0.0"

SECRET_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    ("aws-access-key", "critical", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("github-token", "critical", re.compile(r"\b((?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("private-key-header", "critical", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)")),
    ("jwt-token", "high", re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b")),
    ("hardcoded-secret", "high", re.compile(r"(?i)(?:api[_-]?key|secret|password|token)\s*[:=]\s*[\"']([A-Za-z0-9/+_=-]{12,})[\"']")),
    ("weak-hash-algo", "medium", re.compile(r"(?i)\b(hashlib\.(?:md5|sha1)|md5\(|sha1\()")),
    ("insecure-debug-flag", "medium", re.compile(r"(?i)\b(DEBUG\s*=\s*True)\b")),
]

REQUIRED_HEADERS = (
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
)

COMMON_PORTS = (21, 22, 23, 25, 80, 443, 3306, 5432, 6379, 8080, 9200, 27017)
RISKY_PORTS = {21, 23, 3306, 5432, 6379, 9200, 27017}

_SSH_FAIL_RE = re.compile(r"Failed password for .*? from (\d{1,3}(?:\.\d{1,3}){3})")
_HTTP_LOG_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})\s+\S+\s+\S+\s+\[[^\]]+\]\s+\"(?:GET|POST|HEAD)\s+(\S+)[^\"]*\"\s+(401|403|404|429)")
_SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "dist", "build"}


def log_audit(conn: sqlite3.Connection, action: str, target: str, detail: str = "") -> None:
    from bastionguard.modules._common import log_audit as _chained_audit
    with conn:
        _chained_audit(conn, action[:64], target[:120], detail[:300])


def list_audit_log(conn: sqlite3.Connection, limit: int = 20) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?;", (limit,)).fetchall()
    return [dict(r) for r in rows]


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 2)


def _mask_secret(raw: str) -> str:
    if len(raw) <= 8:
        return "****"
    return f"{raw[:4]}****{raw[-4:]}"


def _iter_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root]
    return [
        p for p in root.rglob("*")
        if p.is_file() and not any(part in _SKIP_DIRS for part in p.parts) and p.stat().st_size <= 512_000
    ]


def scan_directory(conn: sqlite3.Connection, target_path: str | Path) -> list[dict[str, Any]]:
    root = Path(target_path).resolve()
    if not root.exists():
        raise ValueError(f"Target path does not exist: {root}")

    found: list[dict[str, Any]] = []
    with conn:
        for file_path in _iter_files(root):
            rel = str(file_path.relative_to(root)) if root.is_dir() else file_path.name
            if file_path.name.startswith(".env") or file_path.suffix in (".pem", ".key"):
                try:
                    mode = file_path.stat().st_mode
                    if mode & 0o077:
                        cur = conn.execute(
                            """
                            INSERT INTO secret_findings (target_path, file_path, line_num, rule_id, severity, snippet_masked, entropy)
                            VALUES (?, ?, 1, 'weak-file-perms', 'medium', ?, 0.0);
                            """,
                            (str(root), rel, f"chmod {oct(mode & 0o777)}"),
                        )
                        found.append(dict(conn.execute("SELECT * FROM secret_findings WHERE id = ?;", (int(cur.lastrowid),)).fetchone()))
                except OSError:
                    pass

            try:
                text = file_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for line_num, line in enumerate(text.splitlines(), start=1):
                for rule_id, severity, pattern in SECRET_RULES:
                    match = pattern.search(line)
                    if not match:
                        continue
                    secret_val = match.group(1)
                    entropy = shannon_entropy(secret_val)
                    if rule_id == "hardcoded-secret" and entropy < 3.0:
                        continue
                    masked = secret_val if rule_id in ("insecure-debug-flag", "weak-hash-algo") else _mask_secret(secret_val)
                    cur = conn.execute(
                        """
                        INSERT INTO secret_findings (target_path, file_path, line_num, rule_id, severity, snippet_masked, entropy)
                        VALUES (?, ?, ?, ?, ?, ?, ?);
                        """,
                        (str(root), rel, line_num, rule_id, severity, masked, entropy),
                    )
                    found.append(dict(conn.execute("SELECT * FROM secret_findings WHERE id = ?;", (int(cur.lastrowid),)).fetchone()))
    log_audit(conn, "secrets.scan", str(root), f"findings={len(found)}")
    return found


def update_finding_status(conn: sqlite3.Connection, finding_id: int, status: str) -> dict[str, Any]:
    if status not in ("open", "resolved", "false_positive"):
        raise ValueError("Status must be 'open', 'resolved', or 'false_positive'.")
    with conn:
        cur = conn.execute("UPDATE secret_findings SET status = ? WHERE id = ?;", (status, finding_id))
        if cur.rowcount == 0:
            raise ValueError(f"Finding not found: {finding_id}")
    log_audit(conn, "secrets.triage", f"#{finding_id}", f"status={status}")
    return dict(conn.execute("SELECT * FROM secret_findings WHERE id = ?;", (finding_id,)).fetchone())


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def fim_init(conn: sqlite3.Connection, target_path: str | Path) -> int:
    root = Path(target_path).resolve()
    if not root.exists():
        raise ValueError(f"Target path does not exist: {root}")
    files = _iter_files(root)
    with conn:
        conn.execute("DELETE FROM fim_baselines WHERE root_path = ?;", (str(root),))
        for fp in files:
            rel = str(fp.relative_to(root)) if root.is_dir() else fp.name
            conn.execute(
                "INSERT INTO fim_baselines (root_path, file_path, sha256, size_bytes) VALUES (?, ?, ?, ?);",
                (str(root), rel, _sha256_file(fp), fp.stat().st_size),
            )
    log_audit(conn, "fim.baseline", str(root), f"files={len(files)}")
    return len(files)


def fim_verify(conn: sqlite3.Connection, target_path: str | Path) -> dict[str, Any]:
    root = Path(target_path).resolve()
    if not root.exists():
        raise ValueError(f"Target path does not exist: {root}")
    rows = conn.execute("SELECT file_path, sha256 FROM fim_baselines WHERE root_path = ?;", (str(root),)).fetchall()
    if not rows:
        raise ValueError(f"No FIM baseline found for {root}. Run fim-init first.")
    baseline = {r["file_path"]: r["sha256"] for r in rows}

    current: dict[str, str] = {}
    for fp in _iter_files(root):
        rel = str(fp.relative_to(root)) if root.is_dir() else fp.name
        current[rel] = _sha256_file(fp)

    modified = sorted(f for f in current if f in baseline and current[f] != baseline[f])
    added = sorted(f for f in current if f not in baseline)
    deleted = sorted(f for f in baseline if f not in current)
    clean = not (modified or added or deleted)
    log_audit(conn, "fim.verify", str(root), f"mod={len(modified)} add={len(added)} del={len(deleted)}")
    return {"root_path": str(root), "clean": clean, "modified": modified, "added": added, "deleted": deleted}


def export_sarif(conn: sqlite3.Connection) -> dict[str, Any]:
    rows = conn.execute("SELECT * FROM secret_findings WHERE status = 'open' ORDER BY id DESC;").fetchall()
    results = [
        {
            "ruleId": r["rule_id"],
            "level": "error" if r["severity"] in ("critical", "high") else "warning",
            "message": {"text": f"Potential issue ({r['rule_id']}, entropy={r['entropy']}): {r['snippet_masked']}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": r["file_path"]},
                        "region": {"startLine": r["line_num"]},
                    }
                }
            ],
        }
        for r in rows
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "BastionGuard", "version": VERSION}}, "results": results}],
    }


def export_findings_csv(conn: sqlite3.Connection) -> str:
    rows = conn.execute("SELECT id, target_path, file_path, line_num, rule_id, severity, snippet_masked, entropy, status, created_at FROM secret_findings ORDER BY id DESC;").fetchall()
    buf = io.StringIO()
    fields = ("id", "target_path", "file_path", "line_num", "rule_id", "severity", "snippet_masked", "entropy", "status", "created_at")
    writer = csv.DictWriter(buf, fieldnames=fields)
    writer.writeheader()
    for r in rows:
        writer.writerow(dict(r))
    return buf.getvalue()


def _inspect_tls(hostname: str, port: int = 443, timeout_sec: int = 5) -> tuple[str, int | None]:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout_sec) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                tls_ver = str(ssock.version() or "")
                cert = ssock.getpeercert()
        days = None
        if cert and cert.get("notAfter"):
            expires = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days = (expires - datetime.now(timezone.utc)).days
        return tls_ver, days
    except (OSError, ssl.SSLError, ValueError):
        return "", None


def _score_to_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def audit_web_target(conn: sqlite3.Connection, url: str, timeout_sec: int = 5) -> dict[str, Any]:
    clean_url = url.strip()
    if not clean_url.startswith(("http://", "https://")):
        raise ValueError("URL must start with http:// or https://.")

    req = Request(clean_url, method="GET")
    req.add_header("User-Agent", f"BastionGuard/{VERSION}")
    resp_headers: dict[str, str] = {}
    error = ""
    try:
        with urlopen(req, timeout=timeout_sec) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
    except HTTPError as err:
        resp_headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
    except (URLError, TimeoutError, OSError) as err:
        error = str(getattr(err, "reason", err))

    present = [h for h in REQUIRED_HEADERS if h.lower() in resp_headers]
    missing = [h for h in REQUIRED_HEADERS if h.lower() not in resp_headers]

    tls_ver = ""
    tls_days: int | None = None
    parsed = urlparse(clean_url)
    if clean_url.startswith("https://") and parsed.hostname and not error:
        tls_ver, tls_days = _inspect_tls(parsed.hostname, parsed.port or 443, timeout_sec)

    if error:
        score = 0
    else:
        score = int((len(present) / len(REQUIRED_HEADERS)) * 80)
        if clean_url.startswith("https://"):
            score += 20 if tls_ver in ("TLSv1.3", "TLSv1.2") else 10
        elif "strict-transport-security" in resp_headers:
            score += 10
    grade = _score_to_grade(score) if not error else "F"

    with conn:
        cur = conn.execute(
            """
            INSERT INTO web_audits (url, grade, score, tls_version, tls_days_left, missing_headers, present_headers, error)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?);
            """,
            (clean_url, grade, score, tls_ver, tls_days, json.dumps(missing), json.dumps(present), error[:300]),
        )
        aid = int(cur.lastrowid)
    log_audit(conn, "web.audit", clean_url, f"grade={grade} score={score}")
    return dict(conn.execute("SELECT * FROM web_audits WHERE id = ?;", (aid,)).fetchone())


def scan_ports(
    conn: sqlite3.Connection,
    host: str = "127.0.0.1",
    ports: tuple[int, ...] = COMMON_PORTS,
    timeout_sec: float = 0.6,
) -> dict[str, Any]:
    clean_host = host.strip()
    if not clean_host:
        raise ValueError("Host cannot be empty.")

    def _probe(port: int) -> int | None:
        try:
            with socket.create_connection((clean_host, port), timeout=timeout_sec):
                return port
        except OSError:
            return None

    with ThreadPoolExecutor(max_workers=min(12, len(ports))) as pool:
        results = list(pool.map(_probe, ports))

    open_ports = sorted(p for p in results if p is not None)
    risky_ports = [p for p in open_ports if p in RISKY_PORTS]

    with conn:
        cur = conn.execute(
            "INSERT INTO port_audits (host, open_ports, risky_ports) VALUES (?, ?, ?);",
            (clean_host, json.dumps(open_ports), json.dumps(risky_ports)),
        )
        pid = int(cur.lastrowid)
    log_audit(conn, "ports.scan", clean_host, f"open={len(open_ports)} risky={len(risky_ports)}")
    row = dict(conn.execute("SELECT * FROM port_audits WHERE id = ?;", (pid,)).fetchone())
    row["open_ports"] = json.loads(row["open_ports"])
    row["risky_ports"] = json.loads(row["risky_ports"])
    return row


def analyze_log_text(
    conn: sqlite3.Connection,
    log_text: str,
    source_name: str = "auth.log",
    threshold: int = 5,
) -> list[dict[str, Any]]:
    ssh_counts: Counter[str] = Counter()
    ssh_samples: dict[str, str] = {}
    http_counts: Counter[str] = Counter()
    http_samples: dict[str, str] = {}

    for line in log_text.splitlines():
        m_ssh = _SSH_FAIL_RE.search(line)
        if m_ssh:
            ip = m_ssh.group(1)
            ssh_counts[ip] += 1
            ssh_samples.setdefault(ip, line.strip()[:180])
            continue
        m_http = _HTTP_LOG_RE.search(line)
        if m_http:
            ip, path, code = m_http.group(1), m_http.group(2), m_http.group(3)
            http_counts[ip] += 1
            http_samples.setdefault(ip, f"HTTP {code} {path}")

    created: list[dict[str, Any]] = []
    with conn:
        for ip, count in ssh_counts.items():
            if count >= threshold:
                sev = "critical" if count >= threshold * 3 else "high"
                cur = conn.execute(
                    """
                    INSERT INTO log_alerts (source_log, source_ip, alert_type, hit_count, severity, sample_event)
                    VALUES (?, ?, 'ssh_brute_force', ?, ?, ?);
                    """,
                    (source_name, ip, count, sev, ssh_samples[ip]),
                )
                created.append(dict(conn.execute("SELECT * FROM log_alerts WHERE id = ?;", (int(cur.lastrowid),)).fetchone()))
        for ip, count in http_counts.items():
            if count >= threshold:
                sev = "high" if count >= threshold * 2 else "medium"
                cur = conn.execute(
                    """
                    INSERT INTO log_alerts (source_log, source_ip, alert_type, hit_count, severity, sample_event)
                    VALUES (?, ?, 'http_scanner', ?, ?, ?);
                    """,
                    (source_name, ip, count, sev, http_samples[ip]),
                )
                created.append(dict(conn.execute("SELECT * FROM log_alerts WHERE id = ?;", (int(cur.lastrowid),)).fetchone()))
    log_audit(conn, "logs.analyze", source_name, f"alerts={len(created)}")
    return created


def toggle_ip_block(conn: sqlite3.Connection, alert_id: int, blocked: bool) -> dict[str, Any]:
    with conn:
        cur = conn.execute("UPDATE log_alerts SET blocked = ? WHERE id = ?;", (1 if blocked else 0, alert_id))
        if cur.rowcount == 0:
            raise ValueError(f"Alert not found: {alert_id}")
    row = dict(conn.execute("SELECT * FROM log_alerts WHERE id = ?;", (alert_id,)).fetchone())
    log_audit(conn, "firewall.block" if blocked else "firewall.unblock", row["source_ip"])
    return row


def export_blocklist(conn: sqlite3.Connection, fmt: str = "ufw") -> str:
    rows = conn.execute("SELECT DISTINCT source_ip FROM log_alerts WHERE blocked = 1 ORDER BY source_ip ASC;").fetchall()
    ips = [r["source_ip"] for r in rows]
    if fmt == "iptables":
        return "\n".join(f"iptables -A INPUT -s {ip} -j DROP" for ip in ips) + ("\n" if ips else "")
    if fmt == "nginx":
        return "\n".join(f"deny {ip};" for ip in ips) + ("\n" if ips else "")
    return "\n".join(f"ufw deny from {ip} to any" for ip in ips) + ("\n" if ips else "")


def get_dashboard_summary(conn: sqlite3.Connection) -> dict[str, Any]:
    secrets = [dict(r) for r in conn.execute("SELECT * FROM secret_findings ORDER BY id DESC LIMIT 50;").fetchall()]
    audits = []
    for r in conn.execute("SELECT * FROM web_audits ORDER BY id DESC LIMIT 30;").fetchall():
        d = dict(r)
        d["missing_headers"] = json.loads(d["missing_headers"])
        d["present_headers"] = json.loads(d["present_headers"])
        audits.append(d)
    alerts = [dict(r) for r in conn.execute("SELECT * FROM log_alerts ORDER BY id DESC LIMIT 50;").fetchall()]
    port_audits = []
    for r in conn.execute("SELECT * FROM port_audits ORDER BY id DESC LIMIT 15;").fetchall():
        d = dict(r)
        d["open_ports"] = json.loads(d["open_ports"])
        d["risky_ports"] = json.loads(d["risky_ports"])
        port_audits.append(d)
    fim_count = conn.execute("SELECT COUNT(*) FROM fim_baselines;").fetchone()[0]

    open_secrets = sum(1 for s in secrets if s["status"] == "open")
    critical_secrets = sum(1 for s in secrets if s["status"] == "open" and s["severity"] == "critical")
    blocked_ips = len({a["source_ip"] for a in alerts if a["blocked"] == 1})
    avg_score = round(sum(a["score"] for a in audits) / len(audits), 1) if audits else 100.0
    risky_port_count = sum(len(p["risky_ports"]) for p in port_audits[:1])

    return {
        "version": VERSION,
        "kpis": {
            "open_secrets": open_secrets,
            "critical_secrets": critical_secrets,
            "web_audits": len(audits),
            "avg_web_score": avg_score,
            "avg_web_grade": _score_to_grade(int(avg_score)) if audits else "—",
            "log_alerts": len(alerts),
            "blocked_ips": blocked_ips,
            "risky_ports": risky_port_count,
            "fim_files": fim_count,
        },
        "secret_findings": secrets,
        "web_audits": audits,
        "log_alerts": alerts,
        "port_audits": port_audits,
        "audit_log": list_audit_log(conn, 15),
    }


def render_prometheus_metrics(conn: sqlite3.Connection) -> str:
    s = get_dashboard_summary(conn)
    k = s["kpis"]
    return (
        "# HELP bastionguard_secrets_open Number of open secret/hygiene findings.\n"
        "# TYPE bastionguard_secrets_open gauge\n"
        f"bastionguard_secrets_open {k['open_secrets']}\n"
        "# HELP bastionguard_web_posture_score Average HTTP/TLS security header score.\n"
        "# TYPE bastionguard_web_posture_score gauge\n"
        f"bastionguard_web_posture_score {k['avg_web_score']}\n"
        "# HELP bastionguard_blocked_ips Total unique IPs on the firewall deny list.\n"
        "# TYPE bastionguard_blocked_ips gauge\n"
        f"bastionguard_blocked_ips {k['blocked_ips']}\n"
        "# HELP bastionguard_log_alerts_total Total SOC log alerts recorded.\n"
        "# TYPE bastionguard_log_alerts_total gauge\n"
        f"bastionguard_log_alerts_total {k['log_alerts']}\n"
        "# HELP bastionguard_fim_files_tracked Total files tracked in SHA-256 FIM baselines.\n"
        "# TYPE bastionguard_fim_files_tracked gauge\n"
        f"bastionguard_fim_files_tracked {k['fim_files']}\n"
    )


def seed_demo_data(conn: sqlite3.Connection) -> int:
    if conn.execute("SELECT COUNT(*) FROM secret_findings;").fetchone()[0] > 0:
        return 0
    with conn:
        conn.execute(
            """
            INSERT INTO secret_findings (target_path, file_path, line_num, rule_id, severity, snippet_masked, entropy, status)
            VALUES
              ('/srv/payments-api', '.env.production', 14, 'aws-access-key', 'critical', 'AKIA****MPLE', 3.92, 'open'),
              ('/srv/payments-api', 'src/auth.py', 42, 'jwt-token', 'high', 'eyJh****k9PQ', 4.61, 'open'),
              ('/srv/payments-api', 'config/settings.py', 4, 'insecure-debug-flag', 'medium', 'DEBUG=True', 3.18, 'open'),
              ('/srv/payments-api', 'config/local.py', 8, 'hardcoded-secret', 'high', 'dev_****9912', 3.45, 'resolved');
            """
        )
        conn.execute(
            """
            INSERT INTO web_audits (url, grade, score, tls_version, tls_days_left, missing_headers, present_headers)
            VALUES
              ('https://api.internal.example', 'A', 90, 'TLSv1.3', 84, '["Permissions-Policy"]', '["Strict-Transport-Security","Content-Security-Policy","X-Content-Type-Options","X-Frame-Options","Referrer-Policy"]'),
              ('https://legacy-admin.example', 'C', 60, 'TLSv1.2', 11, '["Content-Security-Policy","Referrer-Policy","Permissions-Policy"]', '["Strict-Transport-Security","X-Content-Type-Options","X-Frame-Options"]');
            """
        )
        conn.execute(
            """
            INSERT INTO log_alerts (source_log, source_ip, alert_type, hit_count, severity, sample_event, blocked)
            VALUES
              ('/var/log/auth.log', '203.0.113.42', 'ssh_brute_force', 28, 'critical', 'Failed password for invalid user admin from 203.0.113.42', 1),
              ('/var/log/nginx/access.log', '198.51.100.19', 'http_scanner', 14, 'high', 'HTTP 404 /wp-login.php', 0);
            """
        )
        conn.execute(
            """
            INSERT INTO port_audits (host, open_ports, risky_ports)
            VALUES ('127.0.0.1', '[22, 80, 443, 5432, 6379]', '[5432, 6379]');
            """
        )
        conn.execute(
            """
            INSERT INTO audit_log (action, target, detail)
            VALUES
              ('secrets.scan', '/srv/payments-api', 'findings=4'),
              ('firewall.block', '203.0.113.42', 'ssh_brute_force');
            """
        )
    return 11
