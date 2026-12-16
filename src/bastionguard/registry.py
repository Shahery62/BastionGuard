from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Any, Callable

from .modules import (
    cloud_mod,
    fim_mod,
    gov_mod,
    host_mod,
    ir_mod,
    net_mod,
    sast_mod,
    secrets_mod,
    soc_mod,
    web_mod,
)


@dataclass(frozen=True)
class ModuleSpec:
    id: str
    category: str
    name: str
    description: str
    default_target: str
    fn: Callable[..., dict[str, Any]]

    def to_dict(self) -> dict[str, str]:
        return {
            "id": self.id,
            "category": self.category,
            "name": self.name,
            "description": self.description,
            "default_target": self.default_target,
        }


MODULES: list[ModuleSpec] = [
    # 1. Secrets & Credential Hygiene (10)
    ModuleSpec("sec-01", "secrets", "AWS Access Key Scanner", "Detects AKIA/ASIA AWS access keys in source/config", ".", secrets_mod.sec_01_aws_keys),
    ModuleSpec("sec-02", "secrets", "Provider Token Scanner", "Detects GitHub, GitLab, Slack, and Stripe live tokens", ".", secrets_mod.sec_02_provider_tokens),
    ModuleSpec("sec-03", "secrets", "Private Key Material Scanner", "Detects RSA/EC/DSA/OPENSSH/PGP private key headers", ".", secrets_mod.sec_03_private_keys),
    ModuleSpec("sec-04", "secrets", "JWT Literal Scanner", "Detects hardcoded JSON Web Tokens in source files", ".", secrets_mod.sec_04_jwt_literals),
    ModuleSpec("sec-05", "secrets", "High-Entropy Secret Detector", "Flags quoted strings with Shannon entropy >= 4.25", ".", secrets_mod.sec_05_high_entropy),
    ModuleSpec("sec-06", "secrets", "Database URI Credential Scanner", "Detects embedded passwords in Postgres/MySQL/Mongo/Redis URIs", ".", secrets_mod.sec_06_db_uris),
    ModuleSpec("sec-07", "secrets", "Hardcoded Password Assignment Scanner", "Detects literal password/api_key/secret assignments", ".", secrets_mod.sec_07_hardcoded_assign),
    ModuleSpec("sec-08", "secrets", "Exposed Credential File Detector", "Flags .env, .npmrc, .pypirc, .netrc, and key files", ".", secrets_mod.sec_08_exposed_cred_files),
    ModuleSpec("sec-09", "secrets", "Git Commit History Secret Scanner", "Audits git log -p diffs for leaked historical credentials", ".", secrets_mod.sec_09_git_history),
    ModuleSpec("sec-10", "secrets", "Git Pre-Commit Secret Gate", "Checks or installs .git/hooks/pre-commit secret gate", ".", secrets_mod.sec_10_precommit_hook),

    # 2. SAST & Code Security (10)
    ModuleSpec("sast-01", "sast", "Python AST eval/exec Analyzer", "Walks AST for eval(), exec(), and compile() sinks", ".", sast_mod.sast_01_py_eval_exec),
    ModuleSpec("sast-02", "sast", "Python AST Deserialization Analyzer", "Detects pickle/cPickle/marshal/shelve unsafe loads", ".", sast_mod.sast_02_py_deserialization),
    ModuleSpec("sast-03", "sast", "Python AST Command Injection Analyzer", "Detects os.system/popen and subprocess(..., shell=True)", ".", sast_mod.sast_03_py_cmd_injection),
    ModuleSpec("sast-04", "sast", "Python AST SQL Injection Analyzer", "Detects f-string and concatenated SQL in .execute()", ".", sast_mod.sast_04_py_sql_injection),
    ModuleSpec("sast-05", "sast", "Python AST Weak Cryptography Analyzer", "Detects MD5/SHA1/MD4 usage in hashlib calls", ".", sast_mod.sast_05_py_weak_crypto),
    ModuleSpec("sast-06", "sast", "Python AST YAML/mktemp Analyzer", "Detects yaml.load without SafeLoader and tempfile.mktemp", ".", sast_mod.sast_06_py_yaml_xxe_mktemp),
    ModuleSpec("sast-07", "sast", "Insecure Debug & TLS Verify Scanner", "Detects DEBUG=True and verify=False TLS bypasses", ".", sast_mod.sast_07_insecure_flags),
    ModuleSpec("sast-08", "sast", "JS/TS DOM XSS Sink Scanner", "Detects innerHTML, dangerouslySetInnerHTML, document.write, eval", ".", sast_mod.sast_08_js_xss_sinks),
    ModuleSpec("sast-09", "sast", "Shell Script Hazard Scanner", "Detects curl|bash pipes and unquoted rm -rf /$VAR", ".", sast_mod.sast_09_shell_hazards),
    ModuleSpec("sast-10", "sast", "CycloneDX 1.5 SBOM & Dep Auditor", "Builds CycloneDX SBOM and flags unpinned/HTTP dependencies", ".", sast_mod.sast_10_sbom_deps),

    # 3. File Integrity & Malware/Upload Guard (10)
    ModuleSpec("fim-01", "fim", "SHA-256 FIM Baseline Initializer", "Indexes target directory SHA-256 hashes into SQLite", ".", fim_mod.fim_01_init),
    ModuleSpec("fim-02", "fim", "SHA-256 FIM Drift Verifier", "Detects modified, added, and deleted files against baseline", ".", fim_mod.fim_02_verify),
    ModuleSpec("fim-03", "fim", "World-Writable & SUID/SGID Auditor", "Flags o+w files and SUID/SGID binaries", ".", fim_mod.fim_03_perms),
    ModuleSpec("fim-04", "fim", "Webshell Signature Scanner", "Detects PHP/Python/JSP webshell execution patterns", ".", fim_mod.fim_04_webshells),
    ModuleSpec("fim-05", "fim", "Polyglot Magic-Byte Mismatch Detector", "Flags ELF/PE/PHP/script magic bytes inside image/text extensions", ".", fim_mod.fim_05_polyglot_magic),
    ModuleSpec("fim-06", "fim", "High-Entropy Packed Binary Detector", "Flags binaries/payloads with Shannon entropy >= 7.5", ".", fim_mod.fim_06_packed_entropy),
    ModuleSpec("fim-07", "fim", "ZIP Zip-Slip & Bomb Auditor", "Inspects .zip archives for ../ traversal and compression bombs", ".", fim_mod.fim_07_zip_audit),
    ModuleSpec("fim-08", "fim", "TAR Path-Traversal & Symlink Auditor", "Inspects .tar/.tar.gz archives for traversal and symlink escapes", ".", fim_mod.fim_08_tar_audit),
    ModuleSpec("fim-09", "fim", "Raw ELF Binary Hardening Inspector", "Parses \\x7fELF headers for NX, PIE, RELRO, and stack canary", ".", fim_mod.fim_09_elf_audit),
    ModuleSpec("fim-10", "fim", "Raw PE Binary ASLR/DEP Inspector", "Parses MZ/PE headers for DYNAMIC_BASE (ASLR) and NX_COMPAT (DEP)", ".", fim_mod.fim_10_pe_audit),

    # 4. Web, HTTP Headers & TLS (10)
    ModuleSpec("web-01", "web", "HTTP Security Headers Grader", "Grades HSTS, CSP, XFO, XCTO, Referrer-Policy, Permissions-Policy", "https://example.com", web_mod.web_01_headers),
    ModuleSpec("web-02", "web", "Live TLS Version & Cipher Auditor", "Inspects negotiated TLS protocol version and cipher suite", "https://example.com", web_mod.web_02_tls_ciphers),
    ModuleSpec("web-03", "web", "Live TLS Certificate Expiry Checker", "Checks peer X.509 certificate remaining validity days", "https://example.com", web_mod.web_03_tls_expiry),
    ModuleSpec("web-04", "web", "Local X.509 Certificate Auditor", "Inspects local .pem/.crt files for weak SHA-1 OIDs", ".", web_mod.web_04_local_cert_audit),
    ModuleSpec("web-05", "web", "Local Private Key Encryption Auditor", "Flags unencrypted local .key/.pem private keys", ".", web_mod.web_05_local_key_hygiene),
    ModuleSpec("web-06", "web", "Active CORS Misconfiguration Prober", "Tests Origin reflection paired with Allow-Credentials: true", "https://example.com", web_mod.web_06_cors_probe),
    ModuleSpec("web-07", "web", "Exposed Sensitive Path Prober", "Probes /.git/HEAD, /.env, and /.DS_Store exposure", "https://example.com", web_mod.web_07_exposed_paths),
    ModuleSpec("web-08", "web", "Dangerous HTTP Method Prober", "Tests whether TRACE, PUT, or DELETE return 2xx", "https://example.com", web_mod.web_08_http_methods),
    ModuleSpec("web-09", "web", "Set-Cookie Security Flag Auditor", "Checks HttpOnly, Secure, and SameSite cookie attributes", "https://example.com", web_mod.web_09_cookie_flags),
    ModuleSpec("web-10", "web", "Security.txt Posture Checker", "Verifies /.well-known/security.txt Contact presence", "https://example.com", web_mod.web_10_security_txt),

    # 5. Network, DNS & Packet Analysis (10)
    ModuleSpec("net-01", "net", "Concurrent TCP Port Scanner", "Scans common service ports concurrently via socket", "127.0.0.1", net_mod.net_01_port_scan),
    ModuleSpec("net-02", "net", "Risky Service Port Detector", "Checks exposed Telnet/Redis/Postgres/Mongo/Docker ports", "127.0.0.1", net_mod.net_02_risky_services),
    ModuleSpec("net-03", "net", "Service Banner Fingerprinter", "Grabs TCP service banners to detect legacy daemon versions", "127.0.0.1", net_mod.net_03_banner_grab),
    ModuleSpec("net-04", "net", "Linux /proc/net/tcp Socket Inspector", "Parses kernel TCP socket table for wildcard risky listeners", "/proc/net/tcp", net_mod.net_04_proc_sockets),
    ModuleSpec("net-05", "net", "Linux ARP Spoofing Detector", "Detects duplicate MAC addresses across /proc/net/arp", "/proc/net/arp", net_mod.net_05_arp_spoof_check),
    ModuleSpec("net-06", "net", "Linux Routing Table Inspector", "Audits /proc/net/route for unexpected default gateways", "/proc/net/route", net_mod.net_06_route_audit),
    ModuleSpec("net-07", "net", "Raw-UDP DNS SPF & DMARC Auditor", "Queries TXT & _dmarc records over raw UDP DNS packets", "example.com", net_mod.net_07_dns_spf_dmarc),
    ModuleSpec("net-08", "net", "Raw-UDP DNS CAA Record Auditor", "Queries DNS type-257 CAA records over raw UDP", "example.com", net_mod.net_08_dns_caa),
    ModuleSpec("net-09", "net", "Certificate Transparency Recon", "Queries crt.sh CT logs for subdomain inventory", "example.com", net_mod.net_09_ct_recon),
    ModuleSpec("net-10", "net", "Pure-Python PCAP Traffic Analyzer", "Parses .pcap captures for cleartext creds, SYN bursts, DNS tunnels", "capture.pcap", net_mod.net_10_pcap_audit),

    # 6. Host, OS & Kernel Hardening (10)
    ModuleSpec("host-01", "host", "SSHD Config CIS Auditor", "Checks PermitRootLogin, PasswordAuthentication, EmptyPasswords", "/etc/ssh/sshd_config", host_mod.host_01_sshd_config),
    ModuleSpec("host-02", "host", "Kernel sysctl Memory/ASLR Auditor", "Audits randomize_va_space, kptr_restrict, dmesg_restrict", "/proc/sys", host_mod.host_02_sysctl_kernel),
    ModuleSpec("host-03", "host", "Kernel sysctl Network Auditor", "Audits ip_forward, accept_redirects, tcp_syncookies, rp_filter", "/proc/sys", host_mod.host_03_sysctl_net),
    ModuleSpec("host-04", "host", "Kernel sysctl Filesystem Auditor", "Audits suid_dumpable, protected_hardlinks, protected_symlinks", "/proc/sys", host_mod.host_04_sysctl_fs),
    ModuleSpec("host-05", "host", "/etc/passwd Account Auditor", "Checks duplicate UID 0, empty passwords, service shells", "/etc/passwd", host_mod.host_05_passwd_audit),
    ModuleSpec("host-06", "host", "/etc/shadow Hash Strength Auditor", "Detects empty hashes and legacy $1$ MD5 crypt hashes", "/etc/shadow", host_mod.host_06_shadow_audit),
    ModuleSpec("host-07", "host", "Cron Persistence Hunter", "Scans /etc/crontab and cron.d for /tmp or curl|sh hooks", "/etc", host_mod.host_07_cron_persist),
    ModuleSpec("host-08", "host", "Systemd Unit Persistence Auditor", "Audits .service ExecStart paths for /tmp or /dev/shm payloads", "/etc/systemd/system", host_mod.host_08_systemd_persist),
    ModuleSpec("host-09", "host", "SSH authorized_keys Auditor", "Flags weak ssh-dss keys and forced command= entries", ".", host_mod.host_09_ssh_authorized_keys),
    ModuleSpec("host-10", "host", "Shell RC Persistence Hunter", "Scans .bashrc/.profile for /dev/tcp, nc -e, LD_PRELOAD hooks", ".", host_mod.host_10_shell_rc_persist),

    # 7. Cloud, Containers & CI/CD (10)
    ModuleSpec("cloud-01", "cloud", "Dockerfile Hardening Auditor", "Flags root USER, :latest, ADD http://, and ENV secrets", ".", cloud_mod.cloud_01_dockerfile),
    ModuleSpec("cloud-02", "cloud", "Docker Compose Security Auditor", "Flags privileged: true, network_mode: host, docker.sock mounts", ".", cloud_mod.cloud_02_docker_compose),
    ModuleSpec("cloud-03", "cloud", "Kubernetes Workload Auditor", "Flags privileged, allowPrivilegeEscalation, hostNetwork, hostPID", ".", cloud_mod.cloud_03_k8s_workload),
    ModuleSpec("cloud-04", "cloud", "Kubernetes Ingress & NetPol Auditor", "Flags Ingress without TLS and 0.0.0.0/0 NetworkPolicies", ".", cloud_mod.cloud_04_k8s_ingress),
    ModuleSpec("cloud-05", "cloud", "Terraform IaC Security Auditor", "Flags 0.0.0.0/0 CIDRs and unencrypted storage blocks", ".", cloud_mod.cloud_05_terraform),
    ModuleSpec("cloud-06", "cloud", "GitHub Actions SHA Pinning Auditor", "Flags actions referenced by @tag/@branch instead of 40-char SHA", ".", cloud_mod.cloud_06_gha_unpinned),
    ModuleSpec("cloud-07", "cloud", "GitHub Actions pull_request_target RCE", "Detects pull_request_target paired with PR head checkout", ".", cloud_mod.cloud_07_gha_pr_target),
    ModuleSpec("cloud-08", "cloud", "GitHub Actions Perms & Injection", "Detects write-all permissions and github.event script injection", ".", cloud_mod.cloud_08_gha_injection_perms),
    ModuleSpec("cloud-09", "cloud", "Nginx Config Hardening Auditor", "Flags autoindex on, server_tokens on, and TLSv1/1.1", ".", cloud_mod.cloud_09_nginx_hardening),
    ModuleSpec("cloud-10", "cloud", "CI/CD Multi-Scanner Policy Gate", "Runs secrets+SAST+cloud gate and fails on critical/high", ".", cloud_mod.cloud_10_policy_gate),

    # 8. SOC Logs, Threat Intel & Deception (10)
    ModuleSpec("soc-01", "soc", "SSH Brute-Force Log Detector", "Parses auth logs for SSH invalid user / password bursts", "auth.log", soc_mod.soc_01_ssh_bruteforce),
    ModuleSpec("soc-02", "soc", "HTTP Scanner & SQLi Log Detector", "Detects /wp-login, /.env, traversal, and UNION SELECT probes", "access.log", soc_mod.soc_02_http_scanner),
    ModuleSpec("soc-03", "soc", "Sudo Privilege Anomaly Detector", "Flags sudo authentication failures and unauthorized users", "auth.log", soc_mod.soc_03_sudo_privesc),
    ModuleSpec("soc-04", "soc", "IOC Threat-Feed Log Matcher", "Cross-references log lines against SQLite IOC indicators", "auth.log", soc_mod.soc_04_ioc_match),
    ModuleSpec("soc-05", "soc", "Firewall IP Block Triage", "Marks or unmarks source IPs in the firewall deny list", "127.0.0.1", soc_mod.soc_05_firewall_block),
    ModuleSpec("soc-06", "soc", "Firewall Ruleset Exporter", "Exports deny list as ufw, iptables, nftables, or nginx rules", "ufw", soc_mod.soc_06_firewall_export),
    ModuleSpec("soc-07", "soc", "TCP Honeypot Listener Readiness", "Verifies non-blocking TCP decoy listener socket binding", "127.0.0.1:2222", soc_mod.soc_07_honeypot_probe_check),
    ModuleSpec("soc-08", "soc", "Canary File Tripwire", "Deploys or checks .env.canary access-time tripwire", ".", soc_mod.soc_08_canary_tripwire),
    ModuleSpec("soc-09", "soc", "JWT Offline Security Auditor", "Detects alg=none, missing exp, and weak HMAC signing secrets", "", soc_mod.soc_09_jwt_audit),
    ModuleSpec("soc-10", "soc", "HMAC-SHA256 Webhook Dispatcher", "Dispatches signed JSON security alerts over HTTP/HTTPS", "", soc_mod.soc_10_webhook_dispatch),

    # 9. Compliance, Governance & Access (10)
    ModuleSpec("gov-01", "gov", "OWASP Top 10 (2021) Mapper", "Maps live BastionGuard posture to OWASP A02/A05/A09", "OWASP-2021", gov_mod.gov_01_owasp_map),
    ModuleSpec("gov-02", "gov", "CIS Controls v8 Scorer", "Maps live posture to CIS-03/04/08 controls", "CIS-v8", gov_mod.gov_02_cis_map),
    ModuleSpec("gov-03", "gov", "SOC 2 CC6/CC7 Readiness Mapper", "Maps live posture to SOC 2 Trust Services Criteria", "SOC2", gov_mod.gov_03_soc2_map),
    ModuleSpec("gov-04", "gov", "ISO 27001 Annex A Mapper", "Maps live posture to ISO 27001 A.8.9/A.8.16/A.8.24", "ISO27001", gov_mod.gov_04_iso27001_map),
    ModuleSpec("gov-05", "gov", "Audit Log Hash-Chain Verifier", "Cryptographically verifies SHA-256 chain across audit_log", "audit_log", gov_mod.gov_05_audit_verify),
    ModuleSpec("gov-06", "gov", "API Token Issuer", "Generates SHA-256 hashed Bearer/X-API-Key tokens", "cli-token", gov_mod.gov_06_token_issue),
    ModuleSpec("gov-07", "gov", "RBAC Token Validator", "Validates API token hash and admin/readonly scope", "", gov_mod.gov_07_rbac_check),
    ModuleSpec("gov-08", "gov", "Finding Triage Updater", "Updates finding state (open, resolved, false_positive)", "0", gov_mod.gov_08_triage_status),
    ModuleSpec("gov-09", "gov", "Deterministic Safe Remediation", "Audits or applies chmod 0600 on exposed .env/.pem/.key files", ".", gov_mod.gov_09_safe_fix),
    ModuleSpec("gov-10", "gov", "Environment Health Doctor", "Verifies Python, SQLite WAL, and workspace permissions", ".", gov_mod.gov_10_doctor),

    # 10. Forensics, Reporting & Integrations (10)
    ModuleSpec("ir-01", "ir", "SARIF 2.1.0 Exporter", "Generates SARIF 2.1.0 JSON for GitHub Code Scanning", ".", ir_mod.ir_01_export_sarif),
    ModuleSpec("ir-02", "ir", "CSV Findings Exporter", "Exports secret findings inventory to RFC-4180 CSV", ".", ir_mod.ir_02_export_csv),
    ModuleSpec("ir-03", "ir", "JSON Full-State Snapshot", "Exports findings, audits, alerts, ports, and runs to JSON", ".", ir_mod.ir_03_export_json),
    ModuleSpec("ir-04", "ir", "Prometheus OpenMetrics Exporter", "Generates /metrics gauges and counters for scraping", ".", ir_mod.ir_04_prometheus_metrics),
    ModuleSpec("ir-05", "ir", "Forensic IR Evidence Bundler", "Packages snapshot, SARIF, and SHA256SUMS into .tar.gz", "bastionguard_ir_bundle.tar.gz", ir_mod.ir_05_bundle),
    ModuleSpec("ir-06", "ir", "Integrity-Verified DB Backup", "Creates .bgbak + .sha256 SQLite snapshot", "bastionguard.db", ir_mod.ir_06_db_backup),
    ModuleSpec("ir-07", "ir", "Verified DB Restore", "Verifies SHA-256 digest before restoring .bgbak", "bastionguard.bgbak", ir_mod.ir_07_db_restore),
    ModuleSpec("ir-08", "ir", "Markdown Incident Report", "Generates structured Markdown posture & findings summary", ".", ir_mod.ir_08_markdown_report),
    ModuleSpec("ir-09", "ir", "Native Curses TUI Readiness", "Verifies Python curses runtime for SSH/Termux console", "tty", ir_mod.ir_09_tui_ready),
    ModuleSpec("ir-10", "ir", "Web Console Readiness", "Verifies embedded terminal-native static console asset", "http", ir_mod.ir_10_web_console_ready),
]

MODULE_MAP: dict[str, ModuleSpec] = {m.id: m for m in MODULES}


def list_modules(category: str | None = None) -> list[dict[str, str]]:
    items = MODULES if not category else [m for m in MODULES if m.category == category]
    return [m.to_dict() for m in items]


def get_module(module_id: str) -> ModuleSpec:
    if module_id not in MODULE_MAP:
        raise KeyError(f"Unknown module_id: {module_id}")
    return MODULE_MAP[module_id]


def run_module(conn: sqlite3.Connection | None, module_id: str, target: str | None = None, **kwargs: Any) -> dict[str, Any]:
    spec = get_module(module_id)
    tgt = spec.default_target if target is None else target
    return spec.fn(conn, tgt, **kwargs)


def run_category(conn: sqlite3.Connection | None, category: str, target: str | None = None) -> list[dict[str, Any]]:
    specs = [m for m in MODULES if m.category == category]
    if not specs:
        raise KeyError(f"Unknown category: {category}")
    return [m.fn(conn, m.default_target if target is None else target) for m in specs]
