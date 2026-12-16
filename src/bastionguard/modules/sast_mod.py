from __future__ import annotations

import ast
import json
import re
import sqlite3
from pathlib import Path
from typing import Any

from ._common import iter_files, make_result

try:
    import tomllib
except ImportError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]


def _parse_py(path: Path) -> tuple[ast.AST | None, list[str]]:
    try:
        src = path.read_text(encoding="utf-8", errors="ignore")
        return ast.parse(src, filename=str(path)), src.splitlines()
    except (OSError, SyntaxError):
        return None, []


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        parts: list[str] = [node.func.attr]
        cur = node.func.value
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def sast_01_py_eval_exec(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, {".py"}):
        tree, _ = _parse_py(p)
        if not tree:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = _call_name(node)
                if name in {"eval", "exec", "compile"}:
                    findings.append({"file": str(p), "line": node.lineno, "rule_id": "py-dangerous-eval", "severity": "high", "evidence": name})
    return make_result(conn, "sast-01", "sast", target, findings)


def sast_02_py_deserialization(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    bad = {"pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads", "shelve.open"}
    for p in iter_files(target, {".py"}):
        tree, _ = _parse_py(p)
        if not tree:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = _call_name(node)
                if name in bad:
                    findings.append({"file": str(p), "line": node.lineno, "rule_id": "py-insecure-deserialization", "severity": "critical", "evidence": name})
    return make_result(conn, "sast-02", "sast", target, findings)


def sast_03_py_cmd_injection(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, {".py"}):
        tree, _ = _parse_py(p)
        if not tree:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = _call_name(node)
                if name in {"os.system", "os.popen"}:
                    findings.append({"file": str(p), "line": node.lineno, "rule_id": "py-os-system", "severity": "high", "evidence": name})
                elif name.startswith("subprocess."):
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            findings.append({"file": str(p), "line": node.lineno, "rule_id": "py-subprocess-shell-true", "severity": "high", "evidence": f"{name}(shell=True)"})
    return make_result(conn, "sast-03", "sast", target, findings)


def sast_04_py_sql_injection(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    sql_kw = re.compile(r"\b(SELECT|INSERT|UPDATE|DELETE)\b", re.I)
    for p in iter_files(target, {".py"}):
        tree, _ = _parse_py(p)
        if not tree:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and _call_name(node).endswith(".execute") and node.args:
                arg0 = node.args[0]
                if isinstance(arg0, ast.JoinedStr):
                    findings.append({"file": str(p), "line": node.lineno, "rule_id": "py-sql-fstring", "severity": "critical", "evidence": "f-string in .execute()"})
                elif isinstance(arg0, ast.BinOp) and isinstance(arg0.op, (ast.Mod, ast.Add)):
                    findings.append({"file": str(p), "line": node.lineno, "rule_id": "py-sql-concat", "severity": "critical", "evidence": "string concat/% in .execute()"})
            elif isinstance(node, ast.JoinedStr):
                raw = "".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
                if sql_kw.search(raw) and ("FROM" in raw.upper() or "INTO" in raw.upper() or "SET" in raw.upper()):
                    findings.append({"file": str(p), "line": node.lineno, "rule_id": "py-sql-fstring-literal", "severity": "high", "evidence": raw[:60]})
    return make_result(conn, "sast-04", "sast", target, findings)


def sast_05_py_weak_crypto(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, {".py"}):
        tree, _ = _parse_py(p)
        if not tree:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = _call_name(node)
                if name in {"hashlib.md5", "hashlib.sha1"}:
                    findings.append({"file": str(p), "line": node.lineno, "rule_id": "py-weak-hash", "severity": "medium", "evidence": name})
                elif name == "hashlib.new" and node.args and isinstance(node.args[0], ast.Constant):
                    if str(node.args[0].value).lower() in {"md5", "sha1", "md4"}:
                        findings.append({"file": str(p), "line": node.lineno, "rule_id": "py-weak-hash", "severity": "medium", "evidence": f"hashlib.new({node.args[0].value})"})
    return make_result(conn, "sast-05", "sast", target, findings)


def sast_06_py_yaml_xxe_mktemp(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, {".py"}):
        tree, _ = _parse_py(p)
        if not tree:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                name = _call_name(node)
                if name == "yaml.load":
                    has_safe = any(kw.arg == "Loader" and isinstance(kw.value, ast.Attribute) and "Safe" in kw.value.attr for kw in node.keywords)
                    if not has_safe:
                        findings.append({"file": str(p), "line": node.lineno, "rule_id": "py-yaml-unsafe-load", "severity": "high", "evidence": "yaml.load without SafeLoader"})
                elif name == "tempfile.mktemp":
                    findings.append({"file": str(p), "line": node.lineno, "rule_id": "py-insecure-mktemp", "severity": "medium", "evidence": "tempfile.mktemp"})
    return make_result(conn, "sast-06", "sast", target, findings)


def sast_07_insecure_flags(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    rx_debug = re.compile(r"\bDEBUG\s*=\s*True\b")
    rx_tls = re.compile(r"\bverify\s*=\s*False\b")
    for p in iter_files(target, {".py", ".cfg", ".ini"}):
        try:
            lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for idx, line in enumerate(lines, 1):
            if rx_debug.search(line):
                findings.append({"file": str(p), "line": idx, "rule_id": "insecure-debug-flag", "severity": "medium", "evidence": "DEBUG=True"})
            if rx_tls.search(line):
                findings.append({"file": str(p), "line": idx, "rule_id": "tls-verify-disabled", "severity": "high", "evidence": "verify=False"})
    return make_result(conn, "sast-07", "sast", target, findings)


def sast_08_js_xss_sinks(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    rx = re.compile(r"\b(innerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\(|eval\s*\()")
    for p in iter_files(target, {".js", ".ts", ".jsx", ".tsx"}):
        try:
            lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for idx, line in enumerate(lines, 1):
            m = rx.search(line)
            if m:
                findings.append({"file": str(p), "line": idx, "rule_id": "js-dom-xss-sink", "severity": "high", "evidence": m.group(1).strip()})
    return make_result(conn, "sast-08", "sast", target, findings)


def sast_09_shell_hazards(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    rx_pipe = re.compile(r"(?:curl|wget)[^\n|]*\|\s*(?:sh|bash)\b")
    rx_rm = re.compile(r"rm\s+-rf\s+/\$\{?[A-Za-z_]")
    for p in iter_files(target, {".sh", ".bash"}):
        try:
            lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for idx, line in enumerate(lines, 1):
            if rx_pipe.search(line):
                findings.append({"file": str(p), "line": idx, "rule_id": "sh-remote-pipe-exec", "severity": "high", "evidence": line.strip()[:80]})
            if rx_rm.search(line):
                findings.append({"file": str(p), "line": idx, "rule_id": "sh-unquoted-rm-root", "severity": "critical", "evidence": line.strip()[:80]})
    return make_result(conn, "sast-09", "sast", target, findings)


def sast_10_sbom_deps(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    components: list[dict[str, str]] = []
    root = Path(target)
    for req in iter_files(root, {"requirements.txt"}):
        for idx, line in enumerate(req.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if "git+http://" in s or "http://" in s:
                findings.append({"file": str(req), "line": idx, "rule_id": "dep-insecure-http", "severity": "high", "evidence": s})
            if "==" not in s and "@" not in s:
                findings.append({"file": str(req), "line": idx, "rule_id": "dep-unpinned-version", "severity": "low", "evidence": s})
            name = re.split(r"[=<>!~\[]", s, 1)[0].strip()
            ver = s.split("==", 1)[1].strip() if "==" in s else "unpinned"
            components.append({"type": "library", "name": name, "version": ver, "purl": f"pkg:pypi/{name}@{ver}"})
    for pkg in iter_files(root, {"package-lock.json", "package.json"}):
        try:
            data = json.loads(pkg.read_text(encoding="utf-8", errors="ignore"))
        except json.JSONDecodeError:
            continue
        deps = data.get("dependencies", {})
        if isinstance(deps, dict):
            for name, spec in list(deps.items())[:200]:
                ver = spec.get("version", "*") if isinstance(spec, dict) else str(spec)
                if ver in {"*", "latest"} or ver.startswith("http://"):
                    findings.append({"file": str(pkg), "line": 1, "rule_id": "npm-unpinned-or-http", "severity": "medium", "evidence": f"{name}@{ver}"})
                components.append({"type": "library", "name": name, "version": ver, "purl": f"pkg:npm/{name}@{ver}"})
    sbom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components}
    res = make_result(conn, "sast-10", "sast", target, findings, {"component_count": len(components)})
    res["sbom"] = sbom
    return res
