# Changelog

## v20.0.0 (2026-12-16)
- Added unified `bastionguard daemon` running the HTTP SOC Console + continuous background `watch` thread together, plus `GET /api/version` capability matrix.

## v19.0.0 (2026-12-16)
- Added multi-format security posture reporter (`bastionguard report --format html|md|json` and `GET /api/report`).

## v18.0.0 (2026-12-16)
- Added threat-feed IOC importer (`bastionguard ioc-import <txt|csv|json|url>`) with IP/domain/SHA-256 auto-classification.

## v17.0.0 (2026-12-16)
- Added deterministic config hardener (`bastionguard harden <path> --apply`) generating `.gitignore`, `nginx-security-headers.conf`, `99-bastionguard-sshd.conf`, and `.well-known/security.txt`.

## v16.0.0 (2026-12-16)
- Added PBKDF2-HMAC-SHA256 + Encrypt-then-MAC authenticated encryption vault (`bastionguard vault-seal` / `vault-unseal`) for IR bundles and backups.


## v15.0.0 (2026-12-16)
- Added Server-Sent Events (SSE) live posture stream (`GET /api/stream`) and `bastionguard self-test` (`/api/self-test`).
- Added external plugin SDK (`src/bastionguard/plugins.py`, `bastionguard plugins --dir ...`) for loading custom `ModuleSpec` packs.

## v14.0.0 (2026-12-16)
- Added custom regex rule engine (`bastionguard custom-scan <path> --rules rules.json`) and `.bastionguardignore` glob suppression.

## v13.0.0 (2026-12-16)
- Added concurrent `bastionguard fleet <fleet.json>` multi-target orchestrator (`/api/fleet`).
- Added `bastionguard diff <baseline.bgbak>` snapshot drift detector.
- Added automated IR playbook runner (`bastionguard playbook secret-leak|ssh-intrusion|web-tamper`, `/api/playbook`).


## v12.0.0 (2026-12-16)
- Added live `bastionguard honeypot` TCP decoy listener with banner emission, payload capture, auto-blocking, and hash-chained audit logging.
- Added continuous `bastionguard watch` daemon loop combining FIM drift, secret scanning, canary tripwires, and HMAC-SHA256 webhook alerts.
- Upgraded `bastionguard top` to an interactive 4-tab `curses` TUI (`[1] RUNS`, `[2] SECRETS`, `[3] ALERTS`, `[4] MODULES`) with keyboard triage (`x` resolve, `b` block/unblock).
- Added `.github/workflows/ci.yml` (pinned SHA actions) and `zipapp` packaging (`make pyz` -> `bastionguard.pyz`) with `pkgutil` resource loading.


## v11.0.0 (2026-12-16)
- Expanded to **100 real, zero-dependency security modules** across 10 categories (`secrets`, `sast`, `fim`, `web`, `net`, `host`, `cloud`, `soc`, `gov`, `ir`).
- Added Python AST SAST analyzers (`eval`/`exec`, `pickle`, `shell=True`, SQL f-strings, weak crypto, `yaml.load`), CycloneDX 1.5 SBOM, JS XSS & shell hazard scanners.
- Added raw ELF (`\x7fELF`) and PE (`MZ`) binary hardening inspectors, ZIP/TAR traversal & zip-bomb guards, webshell & polyglot magic-byte scanners.
- Added `/proc/net` socket/ARP/route inspectors, raw-UDP DNS SPF/DMARC/CAA auditors, `crt.sh` CT recon, and pure-Python `.pcap` packet analyzer.
- Added `sshd_config`, `/proc/sys` kernel `sysctl`, `/etc/passwd`/`/etc/shadow`, cron/systemd/SSH/shell-RC persistence hunters.
- Added Dockerfile, docker-compose, Kubernetes, Terraform, GitHub Actions, Nginx, and CI/CD policy gate (`bastionguard gate`).
- Added OWASP/CIS/SOC2/ISO27001 compliance mappers, SHA-256 hash-chained `audit_log`, RBAC API tokens, IR `.tar.gz` evidence bundler, `.bgbak` backup/restore, and native `curses` `bastionguard top`.
- Added `[6] MODULES (100)` tab and `/api/modules` + `/api/modules/run` endpoints to the terminal-native web console.


## v10.0.0 — 2026-12-16
- **Dark-First SOC Analyst Workstation UI**: Dense monospace telemetry bar, sharp 2px corners, left-border severity accents, inline log analyzer, and FIM verification panel.
- **SHA-256 File Integrity Monitoring (FIM)**: `bastionguard fim-init` / `fim-verify` and `/api/fim/init` / `/api/fim/verify` detect modified, added, and deleted files.
- **AppSec Hygiene**: Weak hash detection (`MD5`/`SHA1`), `DEBUG=True` detection, `.env`/`.pem`/`.key` permission checks, and SARIF 2.1.0 + CSV export.
- **Network & Web Posture**: Concurrent TCP port exposure scanner (`bastionguard ports`) and HTTP security headers + TLS version/expiry grading (`A+`–`F`).
- **SOC Log & Blocklist**: SSH brute-force and HTTP scanner detection with `ufw`, `iptables`, and `nginx` deny-list export, Prometheus `/metrics`, and operator `audit_log`.
