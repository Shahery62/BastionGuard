from __future__ import annotations

from pathlib import Path
from typing import Any

GITIGNORE_BLOCK = (
    "\n# BastionGuard secret hygiene\n"
    ".env\n.env.*\n*.pem\n*.key\n*.p12\n*.bgbak\n*.bgvault\n"
)

NGINX_HEADERS_CONF = (
    "# BastionGuard hardened security headers\n"
    "add_header Strict-Transport-Security \"max-age=63072000; includeSubDomains; preload\" always;\n"
    "add_header Content-Security-Policy \"default-src 'self'\" always;\n"
    "add_header X-Frame-Options \"DENY\" always;\n"
    "add_header X-Content-Type-Options \"nosniff\" always;\n"
    "add_header Referrer-Policy \"strict-origin-when-cross-origin\" always;\n"
    "add_header Permissions-Policy \"geolocation=(), microphone=(), camera=()\" always;\n"
    "server_tokens off;\n"
)

SSHD_DROPIN = (
    "# BastionGuard CIS SSHD hardening drop-in\n"
    "PermitRootLogin no\n"
    "PasswordAuthentication no\n"
    "PermitEmptyPasswords no\n"
    "X11Forwarding no\n"
    "MaxAuthTries 3\n"
)


def harden_directory(target: str | Path, apply: bool = False) -> dict[str, Any]:
    root = Path(target)
    root.mkdir(parents=True, exist_ok=True)
    planned: list[str] = []

    gi = root / ".gitignore"
    gi_txt = gi.read_text(encoding="utf-8", errors="ignore") if gi.exists() else ""
    if "*.pem" not in gi_txt or ".env" not in gi_txt:
        planned.append(str(gi))
        if apply:
            gi.write_text(gi_txt.rstrip() + GITIGNORE_BLOCK, encoding="utf-8")

    hardening_dir = root / "hardening"
    nginx_p = hardening_dir / "nginx-security-headers.conf"
    sshd_p = hardening_dir / "99-bastionguard-sshd.conf"
    sec_txt = root / ".well-known" / "security.txt"

    for fp, content in (
        (nginx_p, NGINX_HEADERS_CONF),
        (sshd_p, SSHD_DROPIN),
        (sec_txt, "Contact: mailto:security@example.com\nPreferred-Languages: en\n"),
    ):
        if not fp.exists():
            planned.append(str(fp))
            if apply:
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_text(content, encoding="utf-8")

    return {"target": str(root), "applied": apply, "files": planned}
