# BastionGuard

![Python](https://img.shields.io/badge/python-3.10%2B-0f141c?style=flat-square)
![Dependencies](https://img.shields.io/badge/dependencies-zero-2ea043?style=flat-square)
![License](https://img.shields.io/badge/license-MIT-1e2633?style=flat-square)

Zero-dependency Python + SQLite **AppSec, File Integrity & SOC Operations Console** combining secret/hygiene scanning, SHA-256 File Integrity Monitoring, HTTP security header & TLS grading, TCP port exposure auditing, and auth/access log anomaly detection.

Built by **syxherrya**.

![BastionGuard SOC Workstation](docs/preview.png)

## Capabilities

- **Secret & Config Hygiene Scanner**: Detects AWS keys, GitHub tokens, private keys, JWTs, high-entropy hardcoded secrets, weak hash usage (`MD5`/`SHA1`), `DEBUG=True`, and world-readable `.env`/`.pem`/`.key` permissions. Masks secrets in SQLite and exports **SARIF 2.1.0** (`/api/export.sarif`) + CSV (`/api/export.csv`).
- **SHA-256 File Integrity Monitoring (FIM)**: Snapshots cryptographic baselines (`bastionguard fim-init`) and detects modified, added, or deleted files (`bastionguard fim-verify`).
- **HTTP Security Header & TLS Auditor**: Audits `HSTS`, `CSP`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, and TLS version/expiry, grading hosts `A+`–`F`.
- **TCP Port Exposure & SOC Log Analyzer**: Concurrent TCP port scanner (`bastionguard ports`) plus SSH/HTTP log brute-force & path-scanner detection with `ufw`, `iptables`, and `nginx` blocklist export (`/api/blocklist?format=ufw`).
- **Observability & Auditability**: Prometheus `/metrics` endpoint, operator `audit_log`, `X-API-Key` / Bearer guard (`BASTIONGUARD_API_KEY`), Docker, and `contrib/bastionguard.service`.

## Quickstart

```bash
pip install -e .
bastionguard init --seed
bastionguard serve --port 8080
```

CLI examples:

```bash
bastionguard scan ./my-repo
bastionguard fim-init ./src && bastionguard fim-verify ./src
bastionguard audit-url https://example.com
bastionguard ports 127.0.0.1
bastionguard analyze-log /var/log/auth.log --threshold 5
bastionguard blocklist --format ufw
bastionguard sarif > results.sarif
```

## Run Tests

```bash
make test
```
