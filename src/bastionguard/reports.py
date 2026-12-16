from __future__ import annotations

import html
import json
import sqlite3
from pathlib import Path
from typing import Any

from bastionguard.modules import gov_mod
from bastionguard.modules._common import utc_now, verify_audit_chain
from bastionguard.services import get_dashboard_summary


def generate_report(conn: sqlite3.Connection, fmt: str = "html", out_path: str | Path | None = None) -> str:
    summary = get_dashboard_summary(conn)
    chain = verify_audit_chain(conn)
    owasp = gov_mod.gov_01_owasp_map(conn)
    k = summary["kpis"]

    if fmt == "json":
        content = json.dumps({"generated_at": utc_now(), "kpis": k, "audit_chain": chain, "owasp": owasp, "summary": summary}, indent=2)
    elif fmt == "md":
        lines = [
            f"# BastionGuard Security Posture Report ({utc_now()})",
            "",
            f"- **Open Secrets**: {k['open_secrets']} (Critical: {k['critical_secrets']})",
            f"- **Average Web Grade**: {k['avg_web_grade']} ({k['avg_web_score']}/100)",
            f"- **FIM Tracked Files**: {k['fim_files']}",
            f"- **Blocked IPs**: {k['blocked_ips']}",
            f"- **Audit Log Chain Valid**: {chain['valid']}",
            "",
            "## Open Secret Findings",
        ]
        for s in summary["secret_findings"][:25]:
            lines.append(f"- `[{s['severity'].upper()}]` {s['rule_id']} at `{s['file_path']}:{s['line_num']}` ({s['status']})")
        content = "\n".join(lines) + "\n"
    else:
        rows_sec = "".join(
            f"<tr><td>#{s['id']}</td><td>{html.escape(s['severity'])}</td><td>{html.escape(s['rule_id'])}</td>"
            f"<td>{html.escape(s['file_path'])}:{s['line_num']}</td><td>{html.escape(s['status'])}</td></tr>"
            for s in summary["secret_findings"][:30]
        )
        content = (
            "<!DOCTYPE html><html><head><meta charset='utf-8'><title>BastionGuard Report</title>"
            "<style>body{background:#0c0e11;color:#d1d5db;font-family:monospace;padding:20px;font-size:13px}"
            "table{width:100%;border-collapse:collapse;margin-top:10px}th,td{border-bottom:1px solid #242933;padding:6px;text-align:left}"
            "th{color:#8b949e}</style></head><body>"
            f"<h1>BastionGuard Posture Report ({utc_now()})</h1>"
            f"<p>open_secrets={k['open_secrets']} | web_grade={k['avg_web_grade']} | fim_files={k['fim_files']} | "
            f"blocked_ips={k['blocked_ips']} | audit_chain_valid={chain['valid']}</p>"
            "<table><thead><tr><th>ID</th><th>SEV</th><th>RULE</th><th>LOCATION</th><th>STATE</th></tr></thead>"
            f"<tbody>{rows_sec}</tbody></table></body></html>"
        )

    if out_path is not None:
        Path(out_path).write_text(content, encoding="utf-8")
    return content
