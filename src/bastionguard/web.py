from __future__ import annotations

import hashlib
import hmac
import json
import os
import pkgutil
from contextlib import closing
from functools import partial
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from bastionguard.db import DEFAULT_DB_PATH, get_connection, init_db
from bastionguard.modules import gov_mod
from bastionguard.modules._common import verify_audit_chain
from bastionguard.orchestrator import run_fleet, run_playbook
from bastionguard.plugins import run_self_test
from bastionguard.reports import generate_report
from bastionguard.registry import list_modules, run_category, run_module
from bastionguard.services import (
    analyze_log_text,
    audit_web_target,
    export_blocklist,
    export_findings_csv,
    export_sarif,
    fim_init,
    fim_verify,
    get_dashboard_summary,
    render_prometheus_metrics,
    scan_directory,
    scan_ports,
    seed_demo_data,
    toggle_ip_block,
    update_finding_status,
)

STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"


class BastionHandler(BaseHTTPRequestHandler):
    def __init__(self, *args: Any, db_path: Path, api_key: str | None = None, **kwargs: Any) -> None:
        self.db_path = db_path
        self.api_key = api_key
        super().__init__(*args, **kwargs)

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _is_authorized(self) -> bool:
        key = self.headers.get("X-API-Key", "")
        if not key:
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Bearer "):
                key = auth[len("Bearer "):].strip()
        if self.api_key and hmac.compare_digest(key, self.api_key):
            return True
        if not self.api_key:
            return True
        if key:
            with closing(get_connection(self.db_path)) as conn:
                thash = hashlib.sha256(key.encode("utf-8")).hexdigest()
                row = conn.execute("SELECT role, revoked FROM api_tokens WHERE token_hash = ?", (thash,)).fetchone()
                if row and row["revoked"] == 0:
                    return True
        return False

    def _send_json(self, status: HTTPStatus, payload: Any) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_text(self, status: HTTPStatus, content_type: str, text: str) -> None:
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            return {}
        data = json.loads(self.rfile.read(length).decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object.")
        return data

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        if path == "/":
            self._send_text(HTTPStatus.OK, "text/html; charset=utf-8", (pkgutil.get_data("bastionguard", "static/index.html").decode("utf-8") if pkgutil.get_data("bastionguard", "static/index.html") else STATIC_INDEX.read_text(encoding="utf-8")))
            return

        with closing(get_connection(self.db_path)) as conn:
            if path == "/api/health":
                self._send_json(HTTPStatus.OK, {"status": "ok", "version": "20.0.0", "modules": 100, "auth_required": bool(self.api_key)})
            elif path == "/api/summary":
                summary = get_dashboard_summary(conn)
                summary["modules_total"] = 100
                summary["recent_module_runs"] = [dict(r) for r in conn.execute("SELECT * FROM module_runs ORDER BY id DESC LIMIT 30").fetchall()]
                self._send_json(HTTPStatus.OK, summary)
            elif path == "/api/modules":
                cat = (qs.get("category") or [None])[0]
                mods = list_modules(category=cat)
                self._send_json(HTTPStatus.OK, {"count": len(mods), "modules": mods})
            elif path == "/api/compliance":
                res = {
                    "owasp": gov_mod.gov_01_owasp_map(conn),
                    "cis": gov_mod.gov_02_cis_map(conn),
                    "soc2": gov_mod.gov_03_soc2_map(conn),
                    "iso27001": gov_mod.gov_04_iso27001_map(conn),
                }
                self._send_json(HTTPStatus.OK, res)
            elif path == "/api/audit/verify":
                self._send_json(HTTPStatus.OK, verify_audit_chain(conn))
            elif path == "/api/version":
                self._send_json(HTTPStatus.OK, {"version": "20.0.0", "modules": 100, "features": ["vault", "hardener", "feeds", "reports", "fleet", "diff", "playbooks", "rules", "plugins", "honeypot", "watch", "sse"]})
            elif path == "/api/report":
                fmt = (qs.get("format") or ["html"])[0]
                ct = "application/json; charset=utf-8" if fmt == "json" else "text/markdown; charset=utf-8" if fmt == "md" else "text/html; charset=utf-8"
                self._send_text(HTTPStatus.OK, ct, generate_report(conn, fmt=fmt))
            elif path == "/api/self-test":
                self._send_json(HTTPStatus.OK, run_self_test())
            elif path == "/api/stream":
                snap = get_dashboard_summary(conn)
                ev = f"event: posture\ndata: {json.dumps(snap['kpis'])}\n\n"
                self._send_text(HTTPStatus.OK, "text/event-stream; charset=utf-8", ev)
            elif path == "/api/iocs":
                rows = [dict(r) for r in conn.execute("SELECT * FROM iocs ORDER BY id DESC").fetchall()]
                self._send_json(HTTPStatus.OK, {"iocs": rows})
            elif path == "/api/export.sarif":
                self._send_json(HTTPStatus.OK, export_sarif(conn))
            elif path == "/api/export.csv":
                self._send_text(HTTPStatus.OK, "text/csv; charset=utf-8", export_findings_csv(conn))
            elif path == "/metrics":
                self._send_text(HTTPStatus.OK, "text/plain; version=0.0.4; charset=utf-8", render_prometheus_metrics(conn))
            elif path == "/api/blocklist":
                fmt = (qs.get("format") or ["ufw"])[0]
                self._send_text(HTTPStatus.OK, "text/plain; charset=utf-8", export_blocklist(conn, fmt=fmt))
            else:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_POST(self) -> None:
        if not self._is_authorized():
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid or missing API key."})
            return

        path = urlparse(self.path).path
        if path == "/api/demo":
            with closing(get_connection(self.db_path)) as conn:
                self._send_json(HTTPStatus.OK, {"seeded": seed_demo_data(conn)})
            return

        try:
            payload = self._read_json()
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON: {exc}"})
            return

        with closing(get_connection(self.db_path)) as conn:
            try:
                if path == "/api/modules/run":
                    mod_id = payload.get("module_id")
                    cat = payload.get("category")
                    target = payload.get("target")
                    if mod_id:
                        self._send_json(HTTPStatus.OK, run_module(conn, str(mod_id), target=target))
                    elif cat:
                        runs = run_category(conn, str(cat), target=target)
                        self._send_json(HTTPStatus.OK, {"category": cat, "count": len(runs), "results": runs})
                    else:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Provide module_id or category"})
                elif path == "/api/fleet":
                    self._send_json(HTTPStatus.OK, run_fleet(conn, str(payload.get("inventory_path", "fleet.json"))))
                elif path == "/api/playbook":
                    self._send_json(HTTPStatus.OK, run_playbook(conn, str(payload.get("name", "secret-leak")), target=str(payload.get("target", "."))))
                elif path == "/api/iocs":
                    ind = str(payload.get("indicator", "")).strip()
                    itype = str(payload.get("ioc_type", "ip"))
                    sev = str(payload.get("severity", "high"))
                    if not ind:
                        raise ValueError("indicator is required")
                    conn.execute("INSERT OR REPLACE INTO iocs (indicator, ioc_type, severity, source) VALUES (?, ?, ?, ?)", (ind, itype, sev, "api"))
                    conn.commit()
                    self._send_json(HTTPStatus.OK, {"added": ind})
                elif path == "/api/scan":
                    findings = scan_directory(conn, str(payload.get("path", ".")))
                    self._send_json(HTTPStatus.OK, {"found": len(findings), "findings": findings})
                elif path == "/api/fim/init":
                    count = fim_init(conn, str(payload.get("path", ".")))
                    self._send_json(HTTPStatus.OK, {"files_baselined": count})
                elif path == "/api/fim/verify":
                    res = fim_verify(conn, str(payload.get("path", ".")))
                    self._send_json(HTTPStatus.OK, res)
                elif path == "/api/scan-ports":
                    res = scan_ports(conn, str(payload.get("host") or "127.0.0.1"))
                    self._send_json(HTTPStatus.OK, {"port_audit": res})
                elif path == "/api/audit-url":
                    audit = audit_web_target(conn, str(payload.get("url", "")))
                    self._send_json(HTTPStatus.OK, {"audit": audit})
                elif path == "/api/analyze-log":
                    alerts = analyze_log_text(
                        conn,
                        str(payload.get("log_text", "")),
                        source_name=str(payload.get("source_name") or "uploaded.log"),
                        threshold=int(payload.get("threshold") or 5),
                    )
                    self._send_json(HTTPStatus.OK, {"alerts_created": len(alerts), "alerts": alerts})
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            except (ValueError, KeyError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    def do_PATCH(self) -> None:
        if not self._is_authorized():
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid or missing API key."})
            return

        path = urlparse(self.path).path
        try:
            payload = self._read_json()
        except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON: {exc}"})
            return

        with closing(get_connection(self.db_path)) as conn:
            try:
                if path.startswith("/api/secrets/"):
                    fid = int(path[len("/api/secrets/"):].strip("/"))
                    row = update_finding_status(conn, fid, str(payload.get("status", "")))
                    self._send_json(HTTPStatus.OK, {"finding": row})
                elif path.startswith("/api/alerts/"):
                    aid = int(path[len("/api/alerts/"):].strip("/"))
                    row = toggle_ip_block(conn, aid, bool(payload.get("blocked", True)))
                    self._send_json(HTTPStatus.OK, {"alert": row})
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            except ValueError as exc:
                status = HTTPStatus.NOT_FOUND if "not found" in str(exc).lower() else HTTPStatus.BAD_REQUEST
                self._send_json(status, {"error": str(exc)})


def create_server(
    db_path: str | Path = DEFAULT_DB_PATH,
    host: str = "127.0.0.1",
    port: int = 8080,
    api_key: str | None = None,
) -> ThreadingHTTPServer:
    resolved = Path(db_path)
    init_db(resolved)
    key = api_key if api_key is not None else (os.environ.get("BASTIONGUARD_API_KEY") or None)
    handler = partial(BastionHandler, db_path=resolved, api_key=key)
    return ThreadingHTTPServer((host, port), handler)


def serve(db_path: str | Path = DEFAULT_DB_PATH, host: str = "127.0.0.1", port: int = 8080) -> None:
    server = create_server(db_path=db_path, host=host, port=port)
    actual_host, actual_port = server.server_address[:2]
    print(f"BastionGuard v20.0.0 (100 modules) running at http://{actual_host}:{actual_port} (db: {db_path})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
