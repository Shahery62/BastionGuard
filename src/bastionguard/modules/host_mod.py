from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any

from ._common import iter_files, make_result


def host_01_sshd_config(conn: sqlite3.Connection | None, target: str = "/etc/ssh/sshd_config") -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    p = Path(target)
    if not p.exists():
        return make_result(conn, "host-01", "host", target, [], {"note": "sshd_config not found"}, status="pass")
    checks = {
        "permitrootlogin": ("no", "critical"),
        "passwordauthentication": ("no", "high"),
        "permitemptypasswords": ("no", "critical"),
        "x11forwarding": ("no", "low"),
    }
    for idx, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        parts = s.split()
        if len(parts) >= 2:
            k, v = parts[0].lower(), parts[1].lower()
            if k in checks and v != checks[k][0]:
                findings.append({"file": target, "line": idx, "rule_id": f"sshd-{k}", "severity": checks[k][1], "evidence": f"{parts[0]} {parts[1]}"})
    return make_result(conn, "host-01", "host", target, findings)


def _check_sysctl(conn: sqlite3.Connection | None, mod_id: str, target: str, rules: list[tuple[str, str, str, str]]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    root = Path(target)
    if not root.exists():
        return make_result(conn, mod_id, "host", target, [], {"note": "proc/sys unavailable"}, status="pass")
    checked = 0
    for rel, expected, rule_id, sev in rules:
        fp = root / rel
        if not fp.exists():
            continue
        checked += 1
        try:
            val = fp.read_text(encoding="utf-8").strip()
            if val != expected:
                findings.append({"file": str(fp), "rule_id": rule_id, "severity": sev, "evidence": f"{val} (want {expected})"})
        except OSError:
            continue
    return make_result(conn, mod_id, "host", target, findings, {"params_checked": checked})


def host_02_sysctl_kernel(conn: sqlite3.Connection | None, target: str = "/proc/sys") -> dict[str, Any]:
    return _check_sysctl(conn, "host-02", target, [
        ("kernel/randomize_va_space", "2", "sysctl-aslr-weak", "high"),
        ("kernel/kptr_restrict", "2", "sysctl-kptr-exposed", "medium"),
        ("kernel/dmesg_restrict", "1", "sysctl-dmesg-unrestricted", "low"),
    ])


def host_03_sysctl_net(conn: sqlite3.Connection | None, target: str = "/proc/sys") -> dict[str, Any]:
    return _check_sysctl(conn, "host-03", target, [
        ("net/ipv4/ip_forward", "0", "sysctl-ip-forward-enabled", "medium"),
        ("net/ipv4/conf/all/accept_redirects", "0", "sysctl-icmp-redirects", "medium"),
        ("net/ipv4/tcp_syncookies", "1", "sysctl-syncookies-disabled", "high"),
        ("net/ipv4/conf/all/rp_filter", "1", "sysctl-rp-filter-disabled", "medium"),
    ])


def host_04_sysctl_fs(conn: sqlite3.Connection | None, target: str = "/proc/sys") -> dict[str, Any]:
    return _check_sysctl(conn, "host-04", target, [
        ("fs/suid_dumpable", "0", "sysctl-suid-dumpable", "high"),
        ("fs/protected_hardlinks", "1", "sysctl-unprotected-hardlinks", "medium"),
        ("fs/protected_symlinks", "1", "sysctl-unprotected-symlinks", "medium"),
    ])


def host_05_passwd_audit(conn: sqlite3.Connection | None, target: str = "/etc/passwd") -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    p = Path(target)
    if not p.exists():
        return make_result(conn, "host-05", "host", target, [], {"note": "passwd not found"}, status="pass")
    for idx, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
        parts = line.split(":")
        if len(parts) < 7:
            continue
        user, pw, uid, shell = parts[0], parts[1], parts[2], parts[6]
        if uid == "0" and user != "root":
            findings.append({"file": target, "line": idx, "rule_id": "duplicate-uid-zero", "severity": "critical", "evidence": user})
        if pw == "":
            findings.append({"file": target, "line": idx, "rule_id": "passwd-empty-password-field", "severity": "critical", "evidence": user})
        if user in {"www-data", "nobody", "daemon", "postgres", "redis"} and shell not in {"/usr/sbin/nologin", "/sbin/nologin", "/bin/false"}:
            findings.append({"file": target, "line": idx, "rule_id": "service-acct-interactive-shell", "severity": "medium", "evidence": f"{user}:{shell}"})
    return make_result(conn, "host-05", "host", target, findings)


def host_06_shadow_audit(conn: sqlite3.Connection | None, target: str = "/etc/shadow") -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    p = Path(target)
    if not p.exists():
        return make_result(conn, "host-06", "host", target, [], {"note": "shadow not found"}, status="pass")
    try:
        lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
    except PermissionError:
        return make_result(conn, "host-06", "host", target, [], {"note": "permission denied (non-root)"}, status="pass")
    for idx, line in enumerate(lines, 1):
        parts = line.split(":")
        if len(parts) < 2:
            continue
        user, h = parts[0], parts[1]
        if h == "":
            findings.append({"file": target, "line": idx, "rule_id": "shadow-empty-hash", "severity": "critical", "evidence": user})
        elif h.startswith("$1$"):
            findings.append({"file": target, "line": idx, "rule_id": "shadow-weak-md5-crypt", "severity": "high", "evidence": user})
    return make_result(conn, "host-06", "host", target, findings)


def host_07_cron_persist(conn: sqlite3.Connection | None, target: str = "/etc") -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    rx = re.compile(r"(?:curl|wget|nc\s+-e|/dev/tcp/|/tmp/|/dev/shm/|python3?\s+-c)")
    root = Path(target)
    candidates = [root] if root.is_file() else [p for p in [root / "crontab", *(list((root / "cron.d").glob("*")) if (root / "cron.d").exists() else [])] if p.is_file()]
    for p in candidates:
        for idx, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if not line.strip().startswith("#") and rx.search(line):
                findings.append({"file": str(p), "line": idx, "rule_id": "suspicious-cron-job", "severity": "high", "evidence": line.strip()[:70]})
    return make_result(conn, "host-07", "host", target, findings)


def host_08_systemd_persist(conn: sqlite3.Connection | None, target: str = "/etc/systemd/system") -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, {".service"}):
        for idx, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if line.strip().startswith("ExecStart=") and any(x in line for x in ("/tmp/", "/dev/shm/", "curl ", "nc ")):
                findings.append({"file": str(p), "line": idx, "rule_id": "systemd-suspicious-execstart", "severity": "critical", "evidence": line.strip()[:70]})
    return make_result(conn, "host-08", "host", target, findings)


def host_09_ssh_authorized_keys(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    p = Path(target)
    files = [p] if p.is_file() else list(iter_files(p, {"authorized_keys"}))
    for fp in files:
        for idx, line in enumerate(fp.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if "ssh-dss" in s:
                findings.append({"file": str(fp), "line": idx, "rule_id": "ssh-weak-dsa-key", "severity": "high", "evidence": "ssh-dss"})
            if s.startswith("command="):
                findings.append({"file": str(fp), "line": idx, "rule_id": "ssh-forced-command-key", "severity": "medium", "evidence": s[:60]})
    return make_result(conn, "host-09", "host", target, findings)


def host_10_shell_rc_persist(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    rx = re.compile(r"(/dev/tcp/|nc\s+-e|mkfifo\s+/tmp|curl[^\n]+\|\s*(?:sh|bash)|LD_PRELOAD=)")
    p = Path(target)
    files = [p] if p.is_file() else [x for x in iter_files(p, {".bashrc", ".zshrc", ".profile", ".bash_profile"})]
    for fp in files:
        for idx, line in enumerate(fp.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if rx.search(line):
                findings.append({"file": str(fp), "line": idx, "rule_id": "shell-rc-persistence", "severity": "critical", "evidence": line.strip()[:70]})
    return make_result(conn, "host-10", "host", target, findings)
