from __future__ import annotations

import socket
import time
from contextlib import closing
from pathlib import Path
from typing import Any

from bastionguard.db import get_connection, init_db
from bastionguard.modules import fim_mod, secrets_mod, soc_mod
from bastionguard.modules._common import log_audit


def run_honeypot(
    db_path: str | Path,
    host: str = "127.0.0.1",
    port: int = 2222,
    banner: bytes = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3\r\n",
    auto_block: bool = True,
    max_events: int = 0,
    ready_callback: Any = None,
) -> int:
    init_db(db_path)
    events = 0
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((host, port))
        srv.listen(16)
        srv.settimeout(0.5)
        actual_port = srv.getsockname()[1]
        if ready_callback is not None:
            ready_callback(actual_port)
        while True:
            if max_events > 0 and events >= max_events:
                break
            try:
                client, addr = srv.accept()
            except socket.timeout:
                continue
            peer_ip = addr[0]
            payload = ""
            with client:
                client.settimeout(1.0)
                try:
                    if banner:
                        client.sendall(banner)
                    data = client.recv(512)
                    payload = data.decode("utf-8", errors="ignore").strip()[:120]
                except OSError:
                    pass
            with closing(get_connection(db_path)) as conn:
                conn.execute(
                    "INSERT INTO log_alerts (source_log, source_ip, alert_type, hit_count, severity, sample_event, blocked) VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (f"honeypot:{actual_port}", peer_ip, "honeypot_probe", 1, "high", payload or "tcp_connect", 1 if auto_block else 0),
                )
                log_audit(conn, "honeypot.probe", peer_ip, f"port={actual_port} blocked={auto_block}")
                conn.commit()
            events += 1
    return events


def run_watch(
    db_path: str | Path,
    target_path: str | Path = ".",
    interval: float = 60.0,
    webhook_url: str = "",
    webhook_secret: str = "",
    max_cycles: int = 0,
) -> list[dict[str, Any]]:
    init_db(db_path)
    cycles = 0
    reports: list[dict[str, Any]] = []
    while True:
        with closing(get_connection(db_path)) as conn:
            fim_res = fim_mod.fim_02_verify(conn, str(target_path))
            sec_res = secrets_mod.sec_01_aws_keys(conn, str(target_path))
            can_res = soc_mod.soc_08_canary_tripwire(conn, str(target_path))
            total_findings = fim_res["findings_count"] + sec_res["findings_count"] + can_res["findings_count"]
            cycle_report = {
                "cycle": cycles + 1,
                "fim_findings": fim_res["findings_count"],
                "secret_findings": sec_res["findings_count"],
                "canary_findings": can_res["findings_count"],
                "total_findings": total_findings,
            }
            if webhook_url and total_findings > 0:
                soc_mod.soc_10_webhook_dispatch(conn, webhook_url, secret=webhook_secret, payload=cycle_report)
            reports.append(cycle_report)
        cycles += 1
        if max_cycles > 0 and cycles >= max_cycles:
            break
        time.sleep(max(0.05, interval))
    return reports
