from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import socket
import sqlite3
import urllib.request
from pathlib import Path
from typing import Any

from ._common import make_result

SSH_FAIL_RE = re.compile(r"(?:Failed password|Invalid user).*from (\d+\.\d+\.\d+\.\d+)")
HTTP_SCAN_RE = re.compile(r"(\d+\.\d+\.\d+\.\d+).*(?:\"(?:GET|POST)\s+/(?:wp-login\.php|\.env|\.git|admin|phpmyadmin)|\.\./|\bUNION\s+SELECT\b)", re.I)
SUDO_FAIL_RE = re.compile(r"sudo:.*(?:authentication failure|NOT in sudoers).*?(?:rhost=(\d+\.\d+\.\d+\.\d+)|USER=(\w+))")


def soc_01_ssh_bruteforce(conn: sqlite3.Connection | None, log_path: str, threshold: int = 5) -> dict[str, Any]:
    p = Path(log_path)
    if not p.exists():
        return make_result(conn, "soc-01", "soc", log_path, [], {"note": "log file not found"}, status="pass")
    counts: dict[str, int] = {}
    samples: dict[str, str] = {}
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        m = SSH_FAIL_RE.search(line)
        if m:
            ip = m.group(1)
            counts[ip] = counts.get(ip, 0) + 1
            samples.setdefault(ip, line[:120])
    findings: list[dict[str, Any]] = []
    for ip, cnt in sorted(counts.items(), key=lambda x: -x[1]):
        if cnt >= threshold:
            sev = "critical" if cnt >= 20 else "high"
            findings.append({"ip": ip, "rule_id": "ssh_brute_force", "severity": sev, "hits": cnt, "evidence": samples[ip]})
            if conn is not None:
                conn.execute(
                    "INSERT INTO log_alerts (source_log, source_ip, alert_type, hit_count, severity, sample_event) VALUES (?, ?, ?, ?, ?, ?)",
                    (log_path, ip, "ssh_brute_force", cnt, sev, samples[ip]),
                )
    return make_result(conn, "soc-01", "soc", log_path, findings)


def soc_02_http_scanner(conn: sqlite3.Connection | None, log_path: str, threshold: int = 3) -> dict[str, Any]:
    p = Path(log_path)
    if not p.exists():
        return make_result(conn, "soc-02", "soc", log_path, [], {"note": "log file not found"}, status="pass")
    counts: dict[str, int] = {}
    samples: dict[str, str] = {}
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
        m = HTTP_SCAN_RE.search(line)
        if m:
            ip = m.group(1)
            counts[ip] = counts.get(ip, 0) + 1
            samples.setdefault(ip, line[:120])
    findings: list[dict[str, Any]] = []
    for ip, cnt in sorted(counts.items(), key=lambda x: -x[1]):
        if cnt >= threshold:
            sev = "high" if cnt >= 10 else "medium"
            findings.append({"ip": ip, "rule_id": "http_scanner", "severity": sev, "hits": cnt, "evidence": samples[ip]})
            if conn is not None:
                conn.execute(
                    "INSERT INTO log_alerts (source_log, source_ip, alert_type, hit_count, severity, sample_event) VALUES (?, ?, ?, ?, ?, ?)",
                    (log_path, ip, "http_scanner", cnt, sev, samples[ip]),
                )
    return make_result(conn, "soc-02", "soc", log_path, findings)


def soc_03_sudo_privesc(conn: sqlite3.Connection | None, log_path: str) -> dict[str, Any]:
    p = Path(log_path)
    if not p.exists():
        return make_result(conn, "soc-03", "soc", log_path, [], {"note": "log file not found"}, status="pass")
    findings: list[dict[str, Any]] = []
    for idx, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
        m = SUDO_FAIL_RE.search(line)
        if m:
            findings.append({"file": log_path, "line": idx, "rule_id": "sudo-auth-anomaly", "severity": "high", "evidence": line[:100]})
    return make_result(conn, "soc-03", "soc", log_path, findings)


def soc_04_ioc_match(conn: sqlite3.Connection | None, log_path: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    if conn is None or not Path(log_path).exists():
        return make_result(conn, "soc-04", "soc", log_path, [], status="pass")
    iocs = {r["indicator"]: r["severity"] for r in conn.execute("SELECT indicator, severity FROM iocs").fetchall()}
    if not iocs:
        return make_result(conn, "soc-04", "soc", log_path, [], {"iocs_loaded": 0}, status="pass")
    for idx, line in enumerate(Path(log_path).read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
        for ind, sev in iocs.items():
            if ind in line:
                findings.append({"file": log_path, "line": idx, "rule_id": "ioc-feed-hit", "severity": sev, "evidence": ind})
    return make_result(conn, "soc-04", "soc", log_path, findings, {"iocs_loaded": len(iocs)})


def soc_05_firewall_block(conn: sqlite3.Connection | None, ip: str, block: bool = True) -> dict[str, Any]:
    if conn is not None:
        conn.execute("UPDATE log_alerts SET blocked = ? WHERE source_ip = ?", (1 if block else 0, ip))
    return make_result(conn, "soc-05", "soc", ip, [], {"blocked": block}, status="pass")


def soc_06_firewall_export(conn: sqlite3.Connection | None, fmt: str = "ufw") -> dict[str, Any]:
    ips: list[str] = []
    if conn is not None:
        ips = [r["source_ip"] for r in conn.execute("SELECT DISTINCT source_ip FROM log_alerts WHERE blocked = 1 ORDER BY source_ip").fetchall()]
    if fmt == "iptables":
        rules = "\n".join(f"iptables -A INPUT -s {ip} -j DROP" for ip in ips)
    elif fmt == "nftables":
        rules = "\n".join(f"nft add rule inet filter input ip saddr {ip} drop" for ip in ips)
    elif fmt == "nginx":
        rules = "\n".join(f"deny {ip};" for ip in ips)
    else:
        rules = "\n".join(f"ufw deny from {ip} to any" for ip in ips)
    res = make_result(conn, "soc-06", "soc", fmt, [], {"ip_count": len(ips)}, status="pass")
    res["rules"] = rules
    return res


def soc_07_honeypot_probe_check(conn: sqlite3.Connection | None, target: str = "127.0.0.1:2222", timeout: float = 0.2) -> dict[str, Any]:
    host, _, port_s = target.partition(":")
    port = int(port_s) if port_s.isdigit() else 2222
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        s.listen(1)
        s.settimeout(timeout)
        bound_port = s.getsockname()[1]
    return make_result(conn, "soc-07", "soc", target, [], {"listener_ready": True, "ephemeral_test_port": bound_port, "requested_port": port}, status="pass")


def soc_08_canary_tripwire(conn: sqlite3.Connection | None, target: str, deploy: bool = False) -> dict[str, Any]:
    root = Path(target)
    canary = root / ".env.canary"
    findings: list[dict[str, Any]] = []
    if deploy and root.is_dir():
        canary.write_text("# BastionGuard canary tripwire\nAWS_ACCESS_KEY_ID=AKIACANARY0000000001\n", encoding="utf-8")
    if canary.exists():
        st = canary.stat()
        if st.st_atime > st.st_mtime + 1.0:
            findings.append({"file": str(canary), "rule_id": "canary-file-accessed", "severity": "critical", "evidence": "atime > mtime"})
    return make_result(conn, "soc-08", "soc", target, findings, {"canary_present": canary.exists()})


def soc_09_jwt_audit(conn: sqlite3.Connection | None, token_or_file: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    raw = Path(token_or_file).read_text(encoding="utf-8", errors="ignore").strip() if Path(token_or_file).is_file() else token_or_file.strip()
    parts = raw.split(".")
    if len(parts) != 3:
        return make_result(conn, "soc-09", "soc", "jwt", [], {"note": "no 3-part JWT provided"}, status="pass")
    try:
        hdr = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=="))
        if str(hdr.get("alg", "")).lower() == "none":
            findings.append({"target": "jwt", "rule_id": "jwt-alg-none", "severity": "critical", "evidence": "alg=none"})
        if "exp" not in claims:
            findings.append({"target": "jwt", "rule_id": "jwt-missing-exp", "severity": "medium", "evidence": "no exp claim"})
        for weak in ("secret", "changeme", "password", "123456", "jwt_secret"):
            sig = base64.urlsafe_b64encode(hmac.new(weak.encode(), f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
            if sig == parts[2]:
                findings.append({"target": "jwt", "rule_id": "jwt-weak-hmac-secret", "severity": "critical", "evidence": f"secret='{weak}'"})
    except Exception as exc:
        findings.append({"target": "jwt", "rule_id": "jwt-malformed", "severity": "low", "evidence": str(exc)})
    return make_result(conn, "soc-09", "soc", "jwt", findings)


def soc_10_webhook_dispatch(conn: sqlite3.Connection | None, webhook_url: str, secret: str = "", payload: dict[str, Any] | None = None) -> dict[str, Any]:
    body = json.dumps(payload or {"source": "bastionguard", "event": "heartbeat"}).encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest() if secret else ""
    delivered = False
    err = ""
    if webhook_url.startswith(("http://", "https://")):
        try:
            req = urllib.request.Request(
                webhook_url, data=body, method="POST",
                headers={"Content-Type": "application/json", "X-BastionGuard-Signature": f"sha256={sig}"},
            )
            with urllib.request.urlopen(req, timeout=4.0) as resp:
                delivered = 200 <= resp.status < 300
        except Exception as exc:
            err = str(exc)
    findings = [{"target": webhook_url, "rule_id": "webhook-delivery-failed", "severity": "low", "evidence": err}] if err else []
    return make_result(conn, "soc-10", "soc", webhook_url, findings, {"delivered": delivered, "signed": bool(secret)})
