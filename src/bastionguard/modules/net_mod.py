from __future__ import annotations

import json
import os
import random
import socket
import sqlite3
import struct
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from ._common import make_result, shannon_entropy

DEFAULT_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443, 27017]
RISKY_PORTS = {21, 23, 445, 2375, 3389, 5432, 6379, 27017}


def _probe_port(host: str, port: int, timeout: float = 0.6) -> int | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            if s.connect_ex((host, port)) == 0:
                return port
    except OSError:
        pass
    return None


def net_01_port_scan(conn: sqlite3.Connection | None, host: str, ports: list[int] | None = None) -> dict[str, Any]:
    plist = ports or DEFAULT_PORTS
    with ThreadPoolExecutor(max_workers=min(32, max(1, len(plist)))) as pool:
        open_ports = sorted(p for p in pool.map(lambda pt: _probe_port(host, pt), plist) if p is not None)
    risky = [p for p in open_ports if p in RISKY_PORTS]
    if conn is not None:
        conn.execute("INSERT INTO port_audits (host, open_ports, risky_ports) VALUES (?, ?, ?)", (host, json.dumps(open_ports), json.dumps(risky)))
    findings = [{"host": host, "rule_id": "open-tcp-port", "severity": "high" if p in RISKY_PORTS else "low", "evidence": f"port {p}"} for p in open_ports]
    return make_result(conn, "net-01", "net", host, findings, {"open_ports": open_ports, "risky_ports": risky})


def net_02_risky_services(conn: sqlite3.Connection | None, host: str) -> dict[str, Any]:
    with ThreadPoolExecutor(max_workers=16) as pool:
        open_risky = sorted(p for p in pool.map(lambda pt: _probe_port(host, pt), sorted(RISKY_PORTS)) if p is not None)
    findings = [{"host": host, "rule_id": "exposed-risky-service", "severity": "critical" if p in {23, 2375, 6379, 27017} else "high", "evidence": f"port {p}"} for p in open_risky]
    return make_result(conn, "net-02", "net", host, findings, {"risky_ports": open_risky})


def net_03_banner_grab(conn: sqlite3.Connection | None, host: str, ports: list[int] | None = None) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    banners: dict[int, str] = {}
    for p in (ports or [21, 22, 25, 80, 6379]):
        try:
            with socket.create_connection((host, p), timeout=0.8) as s:
                s.settimeout(0.8)
                if p in {80, 8080}:
                    s.sendall(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")
                data = s.recv(256).decode("utf-8", errors="ignore").strip().splitlines()[0]
                banners[p] = data[:100]
                if "OpenSSH_7." in data or "vsFTPd 2." in data:
                    findings.append({"host": host, "rule_id": "legacy-service-banner", "severity": "medium", "evidence": f"{p}: {data[:60]}"})
        except Exception:
            continue
    return make_result(conn, "net-03", "net", host, findings, {"banners": banners})


def _hex_ip_port(token: str) -> tuple[str, int]:
    ip_hex, port_hex = token.split(":")
    port = int(port_hex, 16)
    if len(ip_hex) == 8:
        raw = bytes.fromhex(ip_hex)
        ip = ".".join(str(b) for b in reversed(raw))
        return ip, port
    return ip_hex, port


def net_04_proc_sockets(conn: sqlite3.Connection | None, target: str = "/proc/net/tcp") -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    sockets_list: list[dict[str, Any]] = []
    p = Path(target)
    if not p.exists():
        return make_result(conn, "net-04", "net", target, [], {"note": "procfs unavailable"}, status="pass")
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
        parts = line.split()
        if len(parts) < 4:
            continue
        lip, lport = _hex_ip_port(parts[1])
        rip, rport = _hex_ip_port(parts[2])
        state = parts[3]
        sockets_list.append({"local": f"{lip}:{lport}", "remote": f"{rip}:{rport}", "state": state})
        if state == "0A" and lip == "0.0.0.0" and lport in RISKY_PORTS:
            findings.append({"target": target, "rule_id": "wildcard-risky-listen", "severity": "high", "evidence": f"0.0.0.0:{lport}"})
    return make_result(conn, "net-04", "net", target, findings, {"socket_count": len(sockets_list)})


def net_05_arp_spoof_check(conn: sqlite3.Connection | None, target: str = "/proc/net/arp") -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    p = Path(target)
    if not p.exists():
        return make_result(conn, "net-05", "net", target, [], {"note": "arp table unavailable"}, status="pass")
    mac_to_ips: dict[str, list[str]] = {}
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 4:
            ip, mac = parts[0], parts[3].lower()
            if mac != "00:00:00:00:00:00":
                mac_to_ips.setdefault(mac, []).append(ip)
    for mac, ips in mac_to_ips.items():
        if len(ips) > 1:
            findings.append({"target": target, "rule_id": "arp-duplicate-mac", "severity": "critical", "evidence": f"{mac} -> {','.join(ips)}"})
    return make_result(conn, "net-05", "net", target, findings, {"arp_entries": sum(len(v) for v in mac_to_ips.values())})


def net_06_route_audit(conn: sqlite3.Connection | None, target: str = "/proc/net/route") -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    p = Path(target)
    if not p.exists():
        return make_result(conn, "net-06", "net", target, [], {"note": "route table unavailable"}, status="pass")
    gateways: list[str] = []
    for line in p.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "00000000":
            raw = bytes.fromhex(parts[2])
            gw = ".".join(str(b) for b in reversed(raw))
            gateways.append(f"{parts[0]}:{gw}")
    if len(gateways) > 1:
        findings.append({"target": target, "rule_id": "multiple-default-gateways", "severity": "medium", "evidence": ", ".join(gateways)})
    return make_result(conn, "net-06", "net", target, findings, {"default_gateways": gateways})


def _dns_query_txt(domain: str, qtype: int = 16, resolver: str = "1.1.1.1") -> list[str]:
    tid = random.randint(1, 65535)
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(lbl)]) + lbl.encode("ascii") for lbl in domain.strip(".").split(".") if lbl) + b"\x00"
    question = header + qname + struct.pack("!HH", qtype, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(2.5)
        s.sendto(question, (resolver, 53))
        data, _ = s.recvfrom(2048)
    ancount = struct.unpack("!H", data[6:8])[0]
    if ancount == 0:
        return []
    # Skip question section
    idx = 12
    while idx < len(data) and data[idx] != 0:
        idx += data[idx] + 1
    idx += 5
    results: list[str] = []
    for _ in range(ancount):
        if idx + 12 > len(data):
            break
        if (data[idx] & 0xC0) == 0xC0:
            idx += 2
        else:
            while idx < len(data) and data[idx] != 0:
                idx += data[idx] + 1
            idx += 1
        rtype, _, _, rdlen = struct.unpack("!HHIH", data[idx:idx + 10])
        idx += 10
        rdata = data[idx:idx + rdlen]
        idx += rdlen
        if rtype == 16 and rdata:
            pos = 0
            chunks: list[str] = []
            while pos < len(rdata):
                ln = rdata[pos]
                chunks.append(rdata[pos + 1:pos + 1 + ln].decode("utf-8", errors="ignore"))
                pos += 1 + ln
            results.append("".join(chunks))
        elif rtype == 257 and len(rdata) >= 3:  # CAA
            tlen = rdata[1]
            tag = rdata[2:2 + tlen].decode("ascii", errors="ignore")
            val = rdata[2 + tlen:].decode("utf-8", errors="ignore")
            results.append(f"{tag}={val}")
    return results


def net_07_dns_spf_dmarc(conn: sqlite3.Connection | None, domain: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    try:
        txts = _dns_query_txt(domain, 16)
        dmarc = _dns_query_txt(f"_dmarc.{domain}", 16)
        has_spf = any("v=spf1" in t.lower() for t in txts)
        has_dmarc = any("v=dmarc1" in t.lower() for t in dmarc)
        if not has_spf:
            findings.append({"target": domain, "rule_id": "dns-missing-spf", "severity": "medium", "evidence": "no v=spf1 TXT"})
        if not has_dmarc:
            findings.append({"target": domain, "rule_id": "dns-missing-dmarc", "severity": "medium", "evidence": "no v=DMARC1 TXT"})
    except Exception as exc:
        findings.append({"target": domain, "rule_id": "dns-query-failed", "severity": "low", "evidence": str(exc)})
    return make_result(conn, "net-07", "net", domain, findings)


def net_08_dns_caa(conn: sqlite3.Connection | None, domain: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    caas: list[str] = []
    try:
        caas = _dns_query_txt(domain, 257)
        if not caas:
            findings.append({"target": domain, "rule_id": "dns-missing-caa", "severity": "low", "evidence": "no CAA record restricting CA issuance"})
    except Exception as exc:
        findings.append({"target": domain, "rule_id": "dns-caa-error", "severity": "low", "evidence": str(exc)})
    return make_result(conn, "net-08", "net", domain, findings, {"caa_records": caas})


def net_09_ct_recon(conn: sqlite3.Connection | None, domain: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    subdomains: set[str] = set()
    try:
        req = urllib.request.Request(f"https://crt.sh/?q=%25.{domain}&output=json", headers={"User-Agent": "BastionGuard/11.0"})
        with urllib.request.urlopen(req, timeout=6.0) as resp:
            rows = json.loads(resp.read(500_000).decode("utf-8", errors="ignore"))
        for row in rows[:200]:
            for name in str(row.get("name_value", "")).splitlines():
                subdomains.add(name.strip().lstrip("*."))
    except Exception as exc:
        findings.append({"target": domain, "rule_id": "ct-recon-error", "severity": "low", "evidence": str(exc)})
    return make_result(conn, "net-09", "net", domain, findings, {"subdomains_found": len(subdomains), "sample": sorted(subdomains)[:15]})


def net_10_pcap_audit(conn: sqlite3.Connection | None, target: str) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    p = Path(target)
    if not p.exists():
        return make_result(conn, "net-10", "net", target, [], {"note": "pcap file not found"}, status="pass")
    data = p.read_bytes()
    if len(data) < 24:
        return make_result(conn, "net-10", "net", target, [], {"note": "empty pcap"}, status="pass")
    magic = data[:4]
    endian = "<" if magic in {b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"} else ">" if magic in {b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"} else None
    if endian is None:
        return make_result(conn, "net-10", "net", target, [{"file": target, "rule_id": "invalid-pcap-magic", "severity": "low", "evidence": magic.hex()}])
    off = 24
    pkts = 0
    syn_counts: dict[str, int] = {}
    while off + 16 <= len(data):
        _, _, incl_len, _ = struct.unpack(f"{endian}IIII", data[off:off + 16])
        off += 16
        pkt = data[off:off + incl_len]
        off += incl_len
        pkts += 1
        if len(pkt) >= 34 and pkt[12:14] == b"\x08\x00":  # IPv4
            ihl = (pkt[14] & 0x0F) * 4
            proto = pkt[23]
            src_ip = ".".join(str(b) for b in pkt[26:30])
            if proto == 6 and len(pkt) >= 14 + ihl + 20:  # TCP
                tcp = pkt[14 + ihl:]
                dport = struct.unpack("!H", tcp[2:4])[0]
                flags = tcp[13]
                if (flags & 0x02) and not (flags & 0x10):  # SYN only
                    syn_counts[src_ip] = syn_counts.get(src_ip, 0) + 1
                payload = tcp[20:]
                if dport in {21, 23, 80} and (b"USER " in payload or b"Authorization: Basic " in payload or b"password=" in payload):
                    findings.append({"file": target, "rule_id": "pcap-cleartext-creds", "severity": "critical", "evidence": f"{src_ip} -> port {dport}"})
            elif proto == 17 and len(pkt) >= 14 + ihl + 8:  # UDP DNS
                udp = pkt[14 + ihl:]
                dport = struct.unpack("!H", udp[2:4])[0]
                if dport == 53 and len(udp) > 20:
                    q = udp[20:].decode("ascii", errors="ignore")
                    if len(q) > 45 and shannon_entropy(q) > 3.8:
                        findings.append({"file": target, "rule_id": "pcap-dns-tunnel-suspect", "severity": "high", "evidence": f"{src_ip} len={len(q)}"})
    for sip, cnt in syn_counts.items():
        if cnt >= 25:
            findings.append({"file": target, "rule_id": "pcap-syn-scan-burst", "severity": "high", "evidence": f"{sip} ({cnt} SYNs)"})
    return make_result(conn, "net-10", "net", target, findings, {"packets_parsed": pkts})
