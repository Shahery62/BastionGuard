from __future__ import annotations

import re
import sqlite3
from pathlib import Path
from typing import Any

from ._common import iter_files, make_result
from . import sast_mod, secrets_mod


def cloud_01_dockerfile(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, {"Dockerfile"}):
        lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        has_non_root = False
        for idx, line in enumerate(lines, 1):
            s = line.strip()
            if s.upper().startswith("FROM ") and ":latest" in s.lower():
                findings.append({"file": str(p), "line": idx, "rule_id": "dockerfile-latest-tag", "severity": "low", "evidence": s[:60]})
            if s.upper().startswith("ADD http://"):
                findings.append({"file": str(p), "line": idx, "rule_id": "dockerfile-insecure-add-http", "severity": "high", "evidence": s[:60]})
            if re.match(r"^ENV\s+.*(PASSWORD|SECRET|TOKEN|API_KEY)\s*=", s, re.I):
                findings.append({"file": str(p), "line": idx, "rule_id": "dockerfile-env-secret", "severity": "critical", "evidence": s[:40]})
            if re.match(r"^USER\s+(?!root\b)\S+", s, re.I):
                has_non_root = True
        if lines and not has_non_root:
            findings.append({"file": str(p), "line": 1, "rule_id": "dockerfile-runs-as-root", "severity": "medium", "evidence": "no non-root USER"})
    return make_result(conn, "cloud-01", "cloud", target, findings)


def cloud_02_docker_compose(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, {".yml", ".yaml"}):
        if "compose" not in p.name.lower():
            continue
        for idx, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if "privileged: true" in line:
                findings.append({"file": str(p), "line": idx, "rule_id": "compose-privileged", "severity": "critical", "evidence": line.strip()})
            if "network_mode: host" in line:
                findings.append({"file": str(p), "line": idx, "rule_id": "compose-host-network", "severity": "high", "evidence": line.strip()})
            if "/var/run/docker.sock" in line:
                findings.append({"file": str(p), "line": idx, "rule_id": "compose-docker-sock-mount", "severity": "critical", "evidence": line.strip()})
    return make_result(conn, "cloud-02", "cloud", target, findings)


def cloud_03_k8s_workload(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, {".yml", ".yaml"}):
        txt = p.read_text(encoding="utf-8", errors="ignore")
        if "kind:" not in txt or ("Pod" not in txt and "Deployment" not in txt and "DaemonSet" not in txt):
            continue
        for idx, line in enumerate(txt.splitlines(), 1):
            for key, sev in (("privileged: true", "critical"), ("allowPrivilegeEscalation: true", "high"), ("hostNetwork: true", "high"), ("hostPID: true", "critical")):
                if key in line:
                    findings.append({"file": str(p), "line": idx, "rule_id": f"k8s-{key.split(':')[0]}", "severity": sev, "evidence": line.strip()})
    return make_result(conn, "cloud-03", "cloud", target, findings)


def cloud_04_k8s_ingress(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, {".yml", ".yaml"}):
        txt = p.read_text(encoding="utf-8", errors="ignore")
        if "kind: Ingress" in txt and "tls:" not in txt:
            findings.append({"file": str(p), "line": 1, "rule_id": "k8s-ingress-no-tls", "severity": "high", "evidence": p.name})
        if "0.0.0.0/0" in txt and "NetworkPolicy" in txt:
            findings.append({"file": str(p), "line": 1, "rule_id": "k8s-netpol-open-cidr", "severity": "medium", "evidence": "0.0.0.0/0"})
    return make_result(conn, "cloud-04", "cloud", target, findings)


def cloud_05_terraform(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, {".tf"}):
        for idx, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if "0.0.0.0/0" in line:
                findings.append({"file": str(p), "line": idx, "rule_id": "tf-open-cidr-0.0.0.0", "severity": "high", "evidence": line.strip()})
            if re.search(r"(encrypted|storage_encrypted)\s*=\s*false", line):
                findings.append({"file": str(p), "line": idx, "rule_id": "tf-unencrypted-storage", "severity": "high", "evidence": line.strip()})
    return make_result(conn, "cloud-05", "cloud", target, findings)


def cloud_06_gha_unpinned(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    rx = re.compile(r"uses:\s*([A-Za-z0-9_.\-/]+)@([A-Za-z0-9_.\-]+)")
    for p in iter_files(target, {".yml", ".yaml"}):
        if ".github" not in p.parts and "workflows" not in p.parts:
            continue
        for idx, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            m = rx.search(line)
            if m and not re.fullmatch(r"[0-9a-f]{40}", m.group(2)):
                findings.append({"file": str(p), "line": idx, "rule_id": "gha-unpinned-action", "severity": "medium", "evidence": f"{m.group(1)}@{m.group(2)}"})
    return make_result(conn, "cloud-06", "cloud", target, findings)


def cloud_07_gha_pr_target(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, {".yml", ".yaml"}):
        if ".github" not in p.parts and "workflows" not in p.parts:
            continue
        txt = p.read_text(encoding="utf-8", errors="ignore")
        if "pull_request_target" in txt and "github.event.pull_request.head" in txt:
            findings.append({"file": str(p), "line": 1, "rule_id": "gha-pr-target-pwn", "severity": "critical", "evidence": "pull_request_target + head checkout"})
    return make_result(conn, "cloud-07", "cloud", target, findings)


def cloud_08_gha_injection_perms(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    rx_inj = re.compile(r"\$\{\{\s*github\.event\.(?:issue|pull_request|comment)\.(?:title|body)")
    for p in iter_files(target, {".yml", ".yaml"}):
        if ".github" not in p.parts and "workflows" not in p.parts:
            continue
        for idx, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            if "write-all" in line:
                findings.append({"file": str(p), "line": idx, "rule_id": "gha-permissions-write-all", "severity": "high", "evidence": "write-all"})
            if rx_inj.search(line):
                findings.append({"file": str(p), "line": idx, "rule_id": "gha-script-injection", "severity": "critical", "evidence": line.strip()[:60]})
    return make_result(conn, "cloud-08", "cloud", target, findings)


def cloud_09_nginx_hardening(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, {".conf", "nginx.conf"}):
        for idx, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            s = line.strip()
            if "autoindex on" in s:
                findings.append({"file": str(p), "line": idx, "rule_id": "nginx-autoindex-on", "severity": "medium", "evidence": s})
            if "server_tokens on" in s:
                findings.append({"file": str(p), "line": idx, "rule_id": "nginx-server-tokens-on", "severity": "low", "evidence": s})
            if "TLSv1 " in s or "TLSv1.1" in s:
                findings.append({"file": str(p), "line": idx, "rule_id": "nginx-legacy-tls", "severity": "high", "evidence": s})
    return make_result(conn, "cloud-09", "cloud", target, findings)


def cloud_10_policy_gate(conn: sqlite3.Connection | None, target: str, fail_on: tuple[str, ...] = ("critical", "high")) -> dict[str, Any]:
    results = [
        secrets_mod.sec_01_aws_keys(conn, target),
        secrets_mod.sec_02_provider_tokens(conn, target),
        secrets_mod.sec_03_private_keys(conn, target),
        secrets_mod.sec_06_db_uris(conn, target),
        sast_mod.sast_02_py_deserialization(conn, target),
        sast_mod.sast_03_py_cmd_injection(conn, target),
        sast_mod.sast_04_py_sql_injection(conn, target),
        cloud_01_dockerfile(conn, target),
        cloud_03_k8s_workload(conn, target),
        cloud_05_terraform(conn, target),
    ]
    all_findings = [f for r in results for f in r["findings"]]
    breaches = [f for f in all_findings if f.get("severity") in fail_on]
    status = "fail" if breaches else "pass"
    res = make_result(conn, "cloud-10", "cloud", target, breaches, {"total_findings": len(all_findings), "policy_breaches": len(breaches), "fail_on": list(fail_on)}, status=status)
    res["passed"] = len(breaches) == 0
    return res
