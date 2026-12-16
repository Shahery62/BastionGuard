from __future__ import annotations

import json
import re
import sqlite3
import urllib.request
from pathlib import Path
from typing import Any

from bastionguard.modules._common import log_audit

IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def import_ioc_feed(conn: sqlite3.Connection, source: str, severity: str = "high") -> dict[str, Any]:
    if source.startswith(("http://", "https://")):
        req = urllib.request.Request(source, headers={"User-Agent": "BastionGuard/20.0"})
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            raw = resp.read(2_000_000).decode("utf-8", errors="ignore")
    else:
        raw = Path(source).read_text(encoding="utf-8", errors="ignore")

    indicators: list[tuple[str, str]] = []
    stripped = raw.strip()
    if stripped.startswith("["):
        for item in json.loads(stripped):
            ind = str(item.get("indicator", item) if isinstance(item, dict) else item).strip()
            if ind:
                itype = "ip" if IP_RE.match(ind) else "sha256" if SHA256_RE.match(ind) else "domain"
                indicators.append((ind, itype))
    else:
        for line in raw.splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith(";"):
                continue
            token = s.split(",")[0].split()[0].strip()
            if IP_RE.match(token):
                indicators.append((token, "ip"))
            elif SHA256_RE.match(token):
                indicators.append((token, "sha256"))
            elif "." in token and " " not in token:
                indicators.append((token, "domain"))

    inserted = 0
    for ind, itype in indicators:
        conn.execute(
            "INSERT OR REPLACE INTO iocs (indicator, ioc_type, severity, source) VALUES (?, ?, ?, ?)",
            (ind, itype, severity, source[:120]),
        )
        inserted += 1
    log_audit(conn, "ioc.import", source[:120], f"imported={inserted}")
    conn.commit()
    return {"source": source, "imported": inserted}
