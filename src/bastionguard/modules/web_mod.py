from __future__ import annotations

import base64
import json
import re
import socket
import sqlite3
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ._common import iter_files, make_result

REQUIRED_HEADERS = {
    "strict-transport-security": 20,
    "content-security-policy": 25,
    "x-frame-options": 15,
    "x-content-type-options": 15,
    "referrer-policy": 15,
    "permissions-policy": 10,
}


def _fetch_headers(url: str, method: str = "GET", extra_headers: dict[str, str] | None = None, timeout: float = 5.0) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, method=method, headers=extra_headers or {"User-Agent": "BastionGuard/11.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, hdrs, resp.read(8192)
    except urllib.error.HTTPError as exc:
        hdrs = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        return exc.code, hdrs, b""


def web_01_headers(conn: sqlite3.Connection | None, url: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    score = 0
    missing: list[str] = []
    present: list[str] = []
    error = ""
    try:
        _, hdrs, _ = _fetch_headers(url)
        for h, pts in REQUIRED_HEADERS.items():
            if h in hdrs:
                score += pts
                present.append(h)
            else:
                missing.append(h)
                findings.append({"target": url, "rule_id": f"missing-{h}", "severity": "medium" if pts >= 20 else "low", "evidence": h})
    except Exception as exc:
        error = str(exc)
        findings.append({"target": url, "rule_id": "http-unreachable", "severity": "high", "evidence": error})
    grade = "A+" if score >= 95 else "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 55 else "D" if score >= 40 else "F"
    if conn is not None:
        conn.execute(
            "INSERT INTO web_audits (url, grade, score, missing_headers, present_headers, error) VALUES (?, ?, ?, ?, ?, ?)",
            (url, grade, score, json.dumps(missing), json.dumps(present), error),
        )
    return make_result(conn, "web-01", "web", url, findings, {"grade": grade, "score": score, "missing": missing, "present": present, "error": error})


def web_02_tls_ciphers(conn: sqlite3.Connection | None, url: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    parsed = urlparse(url if "://" in url else f"https://{url}")
    host = parsed.hostname or url
    port = parsed.port or 443
    tls_ver = ""
    cipher = ""
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=5.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                tls_ver = ssock.version() or ""
                c = ssock.cipher()
                cipher = c[0] if c else ""
        if tls_ver in {"TLSv1", "TLSv1.1"}:
            findings.append({"target": host, "rule_id": "weak-tls-version", "severity": "critical", "evidence": tls_ver})
    except Exception as exc:
        findings.append({"target": host, "rule_id": "tls-handshake-error", "severity": "high", "evidence": str(exc)})
    return make_result(conn, "web-02", "web", url, findings, {"tls_version": tls_ver, "cipher": cipher})


def web_03_tls_expiry(conn: sqlite3.Connection | None, url: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    parsed = urlparse(url if "://" in url else f"https://{url}")
    host = parsed.hostname or url
    port = parsed.port or 443
    days_left: int | None = None
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=5.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
        not_after = cert.get("notAfter", "") if cert else ""
        if not_after:
            exp = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            days_left = (exp - datetime.now(timezone.utc)).days
            if days_left < 0:
                findings.append({"target": host, "rule_id": "tls-cert-expired", "severity": "critical", "evidence": f"{days_left}d"})
            elif days_left < 21:
                findings.append({"target": host, "rule_id": "tls-cert-expiring-soon", "severity": "high", "evidence": f"{days_left}d"})
    except Exception as exc:
        findings.append({"target": host, "rule_id": "tls-cert-check-failed", "severity": "medium", "evidence": str(exc)})
    return make_result(conn, "web-03", "web", url, findings, {"days_left": days_left})


def web_04_local_cert_audit(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    certs_checked = 0
    for p in iter_files(target, {".pem", ".crt", ".cer"}):
        raw = p.read_text(encoding="utf-8", errors="ignore")
        if "BEGIN CERTIFICATE" not in raw:
            continue
        certs_checked += 1
        try:
            b64 = re.search(r"-----BEGIN CERTIFICATE-----\s+(.*?)\s+-----END CERTIFICATE-----", raw, re.S)
            if b64:
                der = base64.b64decode(b64.group(1))
                if b"\x06\x05\x2b\x0e\x03\x02\x1a" in der:  # sha1OID
                    findings.append({"file": str(p), "rule_id": "cert-sha1-oid", "severity": "high", "evidence": "SHA-1 OID detected in DER"})
        except Exception:
            pass
    return make_result(conn, "web-04", "web", target, findings, {"certs_checked": certs_checked})


def web_05_local_key_hygiene(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, {".key", ".pem"}):
        raw = p.read_text(encoding="utf-8", errors="ignore")
        if "BEGIN RSA PRIVATE KEY" in raw or "BEGIN PRIVATE KEY" in raw or "BEGIN EC PRIVATE KEY" in raw:
            if "ENCRYPTED" not in raw:
                findings.append({"file": str(p), "rule_id": "unencrypted-private-key", "severity": "high", "evidence": p.name})
    return make_result(conn, "web-05", "web", target, findings)


def web_06_cors_probe(conn: sqlite3.Connection | None, url: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    evil = "https://evil.bastionguard.invalid"
    try:
        _, hdrs, _ = _fetch_headers(url, extra_headers={"Origin": evil, "User-Agent": "BastionGuard/11.0"})
        acao = hdrs.get("access-control-allow-origin", "")
        acac = hdrs.get("access-control-allow-credentials", "").lower()
        if acao == evil and acac == "true":
            findings.append({"target": url, "rule_id": "cors-arbitrary-origin-creds", "severity": "critical", "evidence": f"ACAO={acao} ACAC=true"})
        elif acao == "*" and acac == "true":
            findings.append({"target": url, "rule_id": "cors-wildcard-creds", "severity": "high", "evidence": "ACAO=* ACAC=true"})
    except Exception as exc:
        findings.append({"target": url, "rule_id": "cors-probe-error", "severity": "low", "evidence": str(exc)})
    return make_result(conn, "web-06", "web", url, findings)


def web_07_exposed_paths(conn: sqlite3.Connection | None, url: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    base = url.rstrip("/")
    for path, marker in [("/.git/HEAD", "ref:"), ("/.env", "="), ("/.DS_Store", "Bud1")]:
        try:
            code, _, body = _fetch_headers(base + path, timeout=3.0)
            if code == 200 and marker.encode() in body:
                findings.append({"target": base + path, "rule_id": "exposed-sensitive-path", "severity": "critical", "evidence": f"HTTP 200 {path}"})
        except Exception:
            continue
    return make_result(conn, "web-07", "web", url, findings)


def web_08_http_methods(conn: sqlite3.Connection | None, url: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for method in ("TRACE", "PUT", "DELETE"):
        try:
            code, _, _ = _fetch_headers(url, method=method, timeout=3.0)
            if code in {200, 201, 204}:
                findings.append({"target": url, "rule_id": "dangerous-http-method", "severity": "medium", "evidence": f"{method} -> HTTP {code}"})
        except Exception:
            continue
    return make_result(conn, "web-08", "web", url, findings)


def web_09_cookie_flags(conn: sqlite3.Connection | None, url: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "BastionGuard/11.0"})
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            cookies = resp.headers.get_all("Set-Cookie") or []
        for c in cookies:
            low = c.lower()
            name = c.split("=", 1)[0].strip()
            if "httponly" not in low:
                findings.append({"target": url, "rule_id": "cookie-missing-httponly", "severity": "medium", "evidence": name})
            if url.startswith("https://") and "secure" not in low:
                findings.append({"target": url, "rule_id": "cookie-missing-secure", "severity": "medium", "evidence": name})
            if "samesite" not in low:
                findings.append({"target": url, "rule_id": "cookie-missing-samesite", "severity": "low", "evidence": name})
    except Exception as exc:
        findings.append({"target": url, "rule_id": "cookie-probe-error", "severity": "low", "evidence": str(exc)})
    return make_result(conn, "web-09", "web", url, findings)


def web_10_security_txt(conn: sqlite3.Connection | None, url: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    base = url.rstrip("/")
    found = False
    for p in ("/.well-known/security.txt", "/security.txt"):
        try:
            code, _, body = _fetch_headers(base + p, timeout=3.0)
            if code == 200 and b"Contact:" in body:
                found = True
                break
        except Exception:
            continue
    if not found:
        findings.append({"target": url, "rule_id": "missing-security-txt", "severity": "low", "evidence": "/.well-known/security.txt absent"})
    return make_result(conn, "web-10", "web", url, findings)
