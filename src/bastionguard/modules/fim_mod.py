from __future__ import annotations

import hashlib
import re
import sqlite3
import stat
import struct
import tarfile
import zipfile
from pathlib import Path
from typing import Any

from ._common import iter_files, make_result, shannon_entropy

WEBSHELL_RE = re.compile(
    r"(eval\s*\(\s*base64_decode\s*\(|shell_exec\s*\(\s*\$_(?:GET|POST|REQUEST)|passthru\s*\(\s*\$_|pty\.spawn\s*\(|Runtime\.getRuntime\(\)\.exec\()",
    re.I,
)
IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".txt", ".pdf"}
EXEC_MAGICS = [(b"\x7fELF", "ELF"), (b"MZ", "PE"), (b"#!/", "SCRIPT"), (b"<?php", "PHP")]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def fim_01_init(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    root = Path(target).resolve()
    files = list(iter_files(root, max_bytes=10_000_000))
    if conn is not None:
        conn.execute("DELETE FROM fim_baselines WHERE root_path = ?", (str(root),))
        for p in files:
            conn.execute(
                "INSERT INTO fim_baselines (root_path, file_path, sha256, size_bytes) VALUES (?, ?, ?, ?)",
                (str(root), str(p.resolve()), _sha256_file(p), p.stat().st_size),
            )
    return make_result(conn, "fim-01", "fim", target, [], {"indexed_files": len(files)}, status="pass")


def fim_02_verify(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    root = Path(target).resolve()
    findings: list[dict[str, Any]] = []
    if conn is None:
        return make_result(conn, "fim-02", "fim", target, [], {"note": "no db connection"}, status="pass")
    rows = conn.execute("SELECT file_path, sha256 FROM fim_baselines WHERE root_path = ?", (str(root),)).fetchall()
    baseline = {r["file_path"]: r["sha256"] for r in rows}
    current = {str(p.resolve()): _sha256_file(p) for p in iter_files(root, max_bytes=10_000_000)}
    for path, digest in sorted(baseline.items()):
        if path not in current:
            findings.append({"file": path, "rule_id": "fim-deleted", "severity": "high", "evidence": "missing from disk"})
        elif current[path] != digest:
            findings.append({"file": path, "rule_id": "fim-modified", "severity": "critical", "evidence": f"sha256 changed ({current[path][:12]})"})
    for path in sorted(current):
        if path not in baseline:
            findings.append({"file": path, "rule_id": "fim-added", "severity": "medium", "evidence": "new untracked file"})
    return make_result(conn, "fim-02", "fim", target, findings, {"baseline_count": len(baseline)})


def fim_03_perms(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, max_bytes=10_000_000):
        mode = stat.S_IMODE(p.stat().st_mode)
        if mode & stat.S_IWOTH:
            findings.append({"file": str(p), "rule_id": "world-writable-file", "severity": "high", "evidence": oct(mode)})
        if mode & (stat.S_ISUID | stat.S_ISGID):
            findings.append({"file": str(p), "rule_id": "suid-sgid-binary", "severity": "medium", "evidence": oct(mode)})
    return make_result(conn, "fim-03", "fim", target, findings)


def fim_04_webshells(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, {".php", ".phtml", ".py", ".jsp", ".asp", ".aspx", ".js"}):
        try:
            text = p.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        m = WEBSHELL_RE.search(text)
        if m:
            findings.append({"file": str(p), "rule_id": "webshell-signature", "severity": "critical", "evidence": m.group(0)[:60]})
    return make_result(conn, "fim-04", "fim", target, findings)


def fim_05_polyglot_magic(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, IMAGE_EXTS):
        try:
            head = p.read_bytes()[:64]
        except OSError:
            continue
        for magic, label in EXEC_MAGICS:
            if head.startswith(magic):
                findings.append({"file": str(p), "rule_id": "polyglot-magic-mismatch", "severity": "critical", "evidence": f"{label} magic in {p.suffix}"})
    return make_result(conn, "fim-05", "fim", target, findings)


def fim_06_packed_entropy(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, {".bin", ".so", ".elf", ".exe", ".dll", ".dat"}):
        try:
            raw = p.read_bytes()[:65536]
        except OSError:
            continue
        if not raw:
            continue
        freq = [0] * 256
        for b in raw:
            freq[b] += 1
        import math
        n = len(raw)
        ent = -sum((c / n) * math.log2(c / n) for c in freq if c)
        if ent >= 7.5:
            findings.append({"file": str(p), "rule_id": "high-entropy-packed-binary", "severity": "medium", "evidence": f"entropy={ent:.2f}"})
    return make_result(conn, "fim-06", "fim", target, findings)


def fim_07_zip_audit(conn: sqlite3.Connection | None, target: str, max_ratio: float = 100.0) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, {".zip"}, max_bytes=25_000_000):
        try:
            with zipfile.ZipFile(p, "r") as zf:
                for info in zf.infolist():
                    if info.filename.startswith("/") or ".." in Path(info.filename).parts:
                        findings.append({"file": str(p), "rule_id": "zip-slip-traversal", "severity": "critical", "evidence": info.filename})
                    if info.compress_size > 0 and (info.file_size / info.compress_size) > max_ratio:
                        findings.append({"file": str(p), "rule_id": "zip-bomb-ratio", "severity": "high", "evidence": f"{info.filename} ratio={info.file_size // info.compress_size}x"})
        except (OSError, zipfile.BadZipFile):
            continue
    return make_result(conn, "fim-07", "fim", target, findings)


def fim_08_tar_audit(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, {".tar", ".tgz", ".gz"}, max_bytes=25_000_000):
        if p.suffix == ".gz" and not p.name.endswith(".tar.gz"):
            continue
        try:
            with tarfile.open(p, "r:*") as tf:
                for m in tf.getmembers():
                    if m.name.startswith("/") or ".." in Path(m.name).parts:
                        findings.append({"file": str(p), "rule_id": "tar-slip-traversal", "severity": "critical", "evidence": m.name})
                    if m.issym() and (m.linkname.startswith("/") or ".." in Path(m.linkname).parts):
                        findings.append({"file": str(p), "rule_id": "tar-symlink-escape", "severity": "high", "evidence": f"{m.name}->{m.linkname}"})
        except (OSError, tarfile.TarError):
            continue
    return make_result(conn, "fim-08", "fim", target, findings)


def fim_09_elf_audit(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, max_bytes=10_000_000):
        try:
            data = p.read_bytes()
        except OSError:
            continue
        if len(data) < 64 or data[:4] != b"\x7fELF":
            continue
        ei_class = data[4]
        endian = "<" if data[5] == 1 else ">"
        if ei_class == 2 and len(data) >= 64:  # ELF64
            e_type = struct.unpack(f"{endian}H", data[16:18])[0]
            e_phoff = struct.unpack(f"{endian}Q", data[32:40])[0]
            e_phentsize, e_phnum = struct.unpack(f"{endian}HH", data[54:58])
            has_relro = False
            nx_enabled = False
            for i in range(min(e_phnum, 64)):
                off = e_phoff + i * e_phentsize
                if off + e_phentsize > len(data):
                    break
                p_type, p_flags = struct.unpack(f"{endian}II", data[off:off + 8])
                if p_type == 0x6474E552:  # PT_GNU_RELRO
                    has_relro = True
                if p_type == 0x6474E551:  # PT_GNU_STACK
                    nx_enabled = (p_flags & 0x1) == 0  # PF_X not set
            if e_type != 3:  # ET_DYN (PIE)
                findings.append({"file": str(p), "rule_id": "elf-no-pie", "severity": "medium", "evidence": f"e_type={e_type}"})
            if not has_relro:
                findings.append({"file": str(p), "rule_id": "elf-no-relro", "severity": "medium", "evidence": "missing PT_GNU_RELRO"})
            if not nx_enabled:
                findings.append({"file": str(p), "rule_id": "elf-exec-stack", "severity": "high", "evidence": "PT_GNU_STACK executable"})
            if b"__stack_chk_fail" not in data:
                findings.append({"file": str(p), "rule_id": "elf-no-stack-canary", "severity": "low", "evidence": "missing __stack_chk_fail"})
    return make_result(conn, "fim-09", "fim", target, findings)


def fim_10_pe_audit(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for p in iter_files(target, {".exe", ".dll", ".sys"}, max_bytes=10_000_000):
        try:
            data = p.read_bytes()
        except OSError:
            continue
        if len(data) < 0x40 or data[:2] != b"MZ":
            continue
        pe_off = struct.unpack("<I", data[0x3C:0x40])[0]
        if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\x00\x00":
            continue
        opt_off = pe_off + 24
        if opt_off + 72 <= len(data):
            magic = struct.unpack("<H", data[opt_off:opt_off + 2])[0]
            dll_chars_off = opt_off + (70 if magic in (0x10B, 0x20B) else 70)
            dll_chars = struct.unpack("<H", data[dll_chars_off:dll_chars_off + 2])[0]
            if not (dll_chars & 0x0040):  # IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE (ASLR)
                findings.append({"file": str(p), "rule_id": "pe-no-aslr", "severity": "medium", "evidence": hex(dll_chars)})
            if not (dll_chars & 0x0100):  # IMAGE_DLLCHARACTERISTICS_NX_COMPAT (DEP)
                findings.append({"file": str(p), "rule_id": "pe-no-dep", "severity": "high", "evidence": hex(dll_chars)})
    return make_result(conn, "fim-10", "fim", target, findings)
