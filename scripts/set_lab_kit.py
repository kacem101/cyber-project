#!/usr/bin/env python3
"""Cross-platform Kali/WSL2 SET lab helper and evidence manifest generator.

Provides isolated, loopback-only utilities for the Chapter 4 SET demonstrations:
  - preflight: checks OS, Python, setoolkit availability, and local port bindings
  - serve-dummy: serves the synthetic local login target on 127.0.0.1:8080
  - smtp-debug: runs a local loopback-only debugging SMTP server (no relay)
  - manifest: hashes captured SET screenshots in evidence/screenshots/
  - update-report: updates report/report.src.md when real captures exist
"""
from __future__ import annotations

import argparse
import hashlib
import http.server
import json
import logging
import os
import platform
import shutil
import socket
import socketserver
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
ASSETS_DIR = ROOT / "scripts" / "set_lab_assets"
DUMMY_HTML_PATH = ASSETS_DIR / "dummy_login.html"
SCREENSHOTS_DIR = ROOT / "evidence" / "screenshots"
RAW_SET_DIR = ROOT / "evidence" / "raw" / "set"
REPORT_SRC_PATH = ROOT / "report" / "report.src.md"

LOOPBACK_HOST = "127.0.0.1"
ALLOWED_BIND_HOSTS = {"127.0.0.1", "localhost", "::1"}
DEFAULT_HTTP_PORT = 8080
DEFAULT_SMTP_PORT = 25
PREFLIGHT_PORTS = (80, 8080, 25, 1025)
HASH_CHUNK_BYTES = 1 << 20
PENDING_TOKEN = "pending capture"

EXPECTED_CAPTURES: list[dict[str, str]] = [
    {
        "index": "1",
        "filename": "set_01_os_release_setoolkit.png",
        "shows": "Kali release (`/etc/os-release`) and `which setoolkit`",
        "step": "§4.1 verification",
        "placeholder": "[SCREENSHOT: Kali (WSL2) verification — cat /etc/os-release showing the Kali release and which setoolkit confirming the installed SET package]",
    },
    {
        "index": "2",
        "filename": "set_02_main_menu.png",
        "shows": "SET main menu after terms-of-service acceptance, version banner",
        "step": "`setoolkit` launch, ToS `y`",
        "placeholder": "[SCREENSHOT: SET main menu in the Kali (WSL2) console after accepting the terms of service, showing the version banner and the top-level menu entries]",
    },
    {
        "index": "3",
        "filename": "set_03_harvester_path.png",
        "shows": "Credential-harvester menu path and port-80 listener",
        "step": "1 -> 2 -> 3 -> 2",
        "placeholder": "[SCREENSHOT: SET terminal showing the credential-harvester menu path (1 -> 2 -> 3 -> 2) and the site-cloner listener running on port 80]",
    },
    {
        "index": "4",
        "filename": "set_04_cloned_page_browser.png",
        "shows": "Cloned login page at `http://localhost` in the Windows browser",
        "step": "§4.3 step 4",
        "placeholder": "[SCREENSHOT: cloned login page at http://localhost in the Windows browser (WSL2 mirrored networking)]",
    },
    {
        "index": "5",
        "filename": "set_05_captured_credentials.png",
        "shows": "SET terminal showing the captured submission",
        "step": "§4.3 step 5",
        "placeholder": "[SCREENSHOT: SET terminal showing the captured test submission (synthetic test credentials only)]",
    },
    {
        "index": "6",
        "filename": "set_06_phish_template.png",
        "shows": "Spear-phishing menu path and generated email template",
        "step": "1 -> 1, benign path",
        "placeholder": "[SCREENSHOT: SET terminal showing the spear-phishing menu path and the generated email template (attacker@test.local -> victim@test.local, local targets only)]",
    },
    {
        "index": "7",
        "filename": "set_07_smtp_debug_output.png",
        "shows": "Debug SMTP server output for the delivery attempt",
        "step": "§4.4 step 4",
        "placeholder": "[SCREENSHOT: local SMTP debug-server output showing the delivery attempt to victim@test.local (loopback only)]",
    },
]

LOGGER = logging.getLogger("set_lab_kit")


def configure_logging(verbose: bool = False) -> None:
    """Configure structured console logging."""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(HASH_CHUNK_BYTES), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_bytes(payload: bytes) -> str:
    """Compute SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(payload).hexdigest()


def ensure_loopback(host: str) -> str:
    """Enforce loopback-only binding per lab isolation rules."""
    if host not in ALLOWED_BIND_HOSTS:
        raise ValueError(
            f"Refusing non-loopback bind host '{host}'. Allowed: {sorted(ALLOWED_BIND_HOSTS)}"
        )
    return host


def is_port_in_use(host: str, port: int) -> bool:
    """Check whether a TCP port is currently listening on host."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.5)
            return sock.connect_ex((host, port)) == 0
    except OSError:
        return False


def read_os_release() -> dict[str, str]:
    """Read /etc/os-release key/value pairs on Linux hosts."""
    os_release = Path("/etc/os-release")
    if not os_release.exists():
        return {}
    result: dict[str, str] = {}
    try:
        for line in os_release.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" not in line or line.lstrip().startswith("#"):
                continue
            key, val = line.split("=", 1)
            result[key.strip()] = val.strip().strip('"')
    except OSError as exc:
        LOGGER.warning("Unable to read /etc/os-release: %s", exc)
    return result


def collect_preflight() -> dict[str, Any]:
    """Collect cross-platform preflight diagnostics for the SET lab."""
    os_rel = read_os_release()
    setoolkit_path = shutil.which("setoolkit")
    port_status = {str(p): is_port_in_use(LOOPBACK_HOST, p) for p in PREFLIGHT_PORTS}
    return {
        "checked_at_utc": utc_now_iso(),
        "system": platform.system(),
        "release": platform.release(),
        "python_version": platform.python_version(),
        "os_release_pretty": os_rel.get("PRETTY_NAME", ""),
        "is_kali": "kali" in os_rel.get("ID", "").lower() or "kali" in os_rel.get("PRETTY_NAME", "").lower(),
        "setoolkit_path": setoolkit_path,
        "dummy_html_exists": DUMMY_HTML_PATH.exists(),
        "screenshots_dir": str(SCREENSHOTS_DIR),
        "loopback_ports_in_use": port_status,
    }


def cmd_preflight(args: argparse.Namespace) -> int:
    """Run preflight checks and write summary to stdout."""
    info = collect_preflight()
    sys.stdout.write(json.dumps(info, indent=2) + "\n")
    if not info["dummy_html_exists"]:
        LOGGER.error("Missing dummy login target: %s", DUMMY_HTML_PATH)
        return 1
    return 0


class DummyLabHandler(http.server.BaseHTTPRequestHandler):
    """Serve the static synthetic dummy login page on loopback only."""

    server_version = "SELabDummy/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        LOGGER.info("HTTP %s - %s", self.address_string(), format % args)

    def do_GET(self) -> None:
        if self.path in ("/", "/index.html", "/login"):
            try:
                body = DUMMY_HTML_PATH.read_bytes()
            except OSError as exc:
                self.send_error(500, f"Cannot load dummy page: {exc}")
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_error(404, "Not found")

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length > 0:
            _ = self.rfile.read(min(length, 65536))
        confirmation = (
            "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
            "<title>Lab Submission Received</title></head><body>"
            "<h2>Synthetic Lab Form Received</h2>"
            "<p>This loopback dummy target does not store or forward submissions.</p>"
            "</body></html>"
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(confirmation)))
        self.end_headers()
        self.wfile.write(confirmation)


def cmd_serve_dummy(args: argparse.Namespace) -> int:
    """Start the loopback-only dummy login page server."""
    host = ensure_loopback(args.host)
    if not DUMMY_HTML_PATH.exists():
        LOGGER.error("Missing dummy HTML file: %s", DUMMY_HTML_PATH)
        return 1
    try:
        server = http.server.ThreadingHTTPServer((host, args.port), DummyLabHandler)
    except OSError as exc:
        LOGGER.error("Failed to bind %s:%d: %s", host, args.port, exc)
        return 1
    LOGGER.info("Serving synthetic dummy login page at http://%s:%d (Ctrl+C to stop)", host, args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        LOGGER.info("Stopping dummy HTTP server.")
    finally:
        server.server_close()
    return 0


class DebugSMTPServer(socketserver.ThreadingTCPServer):
    """Loopback-only debugging SMTP server that records without relaying."""

    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], log_path: Path) -> None:
        self.log_path = log_path
        super().__init__(server_address, DebugSMTPHandler)


class DebugSMTPHandler(socketserver.StreamRequestHandler):
    """Handle one SMTP session and record the received message."""

    def handle(self) -> None:
        self.wfile.write(b"220 localhost.localdomain SE-Lab Debug SMTP Ready\r\n")
        self.wfile.flush()
        mail_from = ""
        rcpt_to: list[str] = []
        in_data = False
        data_lines: list[str] = []

        while True:
            try:
                raw_line = self.rfile.readline(65536)
            except OSError:
                break
            if not raw_line:
                break
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")

            if in_data:
                if line == ".":
                    in_data = False
                    raw_message = "\n".join(data_lines)
                    self._record_message(mail_from, rcpt_to, raw_message)
                    data_lines = []
                    self.wfile.write(b"250 2.0.0 Ok: recorded locally (not relayed)\r\n")
                    self.wfile.flush()
                else:
                    if line.startswith(".."):
                        line = line[1:]
                    data_lines.append(line)
                continue

            upper = line.upper()
            if upper.startswith("EHLO") or upper.startswith("HELO"):
                self.wfile.write(b"250-localhost.localdomain\r\n250 SIZE 10485760\r\n")
            elif upper.startswith("MAIL FROM:"):
                mail_from = line.split(":", 1)[1].strip()
                self.wfile.write(b"250 2.1.0 Ok\r\n")
            elif upper.startswith("RCPT TO:"):
                rcpt_to.append(line.split(":", 1)[1].strip())
                self.wfile.write(b"250 2.1.5 Ok\r\n")
            elif upper == "DATA":
                in_data = True
                data_lines = []
                self.wfile.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            elif upper == "RSET":
                mail_from = ""
                rcpt_to = []
                self.wfile.write(b"250 2.0.0 Ok\r\n")
            elif upper == "NOOP":
                self.wfile.write(b"250 2.0.0 Ok\r\n")
            elif upper == "QUIT":
                self.wfile.write(b"221 2.0.0 Bye\r\n")
                self.wfile.flush()
                break
            else:
                self.wfile.write(b"502 5.5.2 Command not implemented\r\n")
            self.wfile.flush()

    def _record_message(self, mail_from: str, rcpt_to: list[str], raw_message: str) -> None:
        record = {
            "timestamp_utc": utc_now_iso(),
            "peer": f"{self.client_address[0]}:{self.client_address[1]}",
            "mail_from": mail_from,
            "rcpt_to": rcpt_to,
            "sha256": sha256_bytes(raw_message.encode("utf-8")),
            "raw_message": raw_message,
        }
        log_path: Path = self.server.log_path
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")
        separator = "-" * 60
        sys.stdout.write(
            f"\n{separator}\n"
            f"[{record['timestamp_utc']}] LOOPBACK SMTP CAPTURE\n"
            f"MAIL FROM: {mail_from}\n"
            f"RCPT TO:   {', '.join(rcpt_to)}\n"
            f"SHA-256:   {record['sha256']}\n"
            f"{separator}\n"
            f"{raw_message}\n"
            f"{separator}\n"
        )
        sys.stdout.flush()


def cmd_smtp_debug(args: argparse.Namespace) -> int:
    """Start the loopback-only debugging SMTP server."""
    host = ensure_loopback(args.host)
    log_path = Path(args.log_file)
    try:
        server = DebugSMTPServer((host, args.port), log_path)
    except OSError as exc:
        LOGGER.error("Failed to bind SMTP debug server on %s:%d: %s", host, args.port, exc)
        return 1
    LOGGER.info(
        "Debug SMTP server listening on %s:%d (log: %s, Ctrl+C to stop)",
        host,
        args.port,
        log_path,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        LOGGER.info("Stopping debug SMTP server.")
    finally:
        server.server_close()
    return 0


def build_set_manifest(screenshots_dir: Path) -> list[dict[str, Any]]:
    """Inspect expected SET screenshots and return manifest rows."""
    rows: list[dict[str, Any]] = []
    for spec in EXPECTED_CAPTURES:
        path = screenshots_dir / spec["filename"]
        if path.exists() and path.is_file():
            stat = path.stat()
            rows.append(
                {
                    "index": spec["index"],
                    "filename": spec["filename"],
                    "shows": spec["shows"],
                    "step": spec["step"],
                    "placeholder": spec["placeholder"],
                    "status": "captured",
                    "timestamp_utc": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).strftime(
                        "%Y-%m-%dT%H:%M:%SZ"
                    ),
                    "sha256": sha256_file(path),
                    "bytes": stat.st_size,
                }
            )
        else:
            rows.append(
                {
                    "index": spec["index"],
                    "filename": spec["filename"],
                    "shows": spec["shows"],
                    "step": spec["step"],
                    "placeholder": spec["placeholder"],
                    "status": PENDING_TOKEN,
                    "timestamp_utc": PENDING_TOKEN,
                    "sha256": PENDING_TOKEN,
                    "bytes": 0,
                }
            )
    return rows


def render_manifest_table(rows: list[dict[str, Any]]) -> str:
    """Format the Section 4.6 Markdown manifest table."""
    lines = [
        "| # | Capture (filename pattern) | Shows | Menu path / step | UTC timestamp | SHA-256 |",
        "|---|---|---|---|---|---|",
    ]
    for row in rows:
        ts = f"`{row['timestamp_utc']}`" if row["status"] == "captured" else PENDING_TOKEN
        digest = f"`{row['sha256']}`" if row["status"] == "captured" else PENDING_TOKEN
        lines.append(
            f"| {row['index']} | `{row['filename']}` | {row['shows']} | {row['step']} | {ts} | {digest} |"
        )
    return "\n".join(lines)


def cmd_manifest(args: argparse.Namespace) -> int:
    """Compute SET screenshot manifest and print the Markdown table."""
    screenshots_dir = Path(args.screenshots_dir)
    out_path = Path(args.out_file)
    rows = build_set_manifest(screenshots_dir)
    captured_count = sum(1 for r in rows if r["status"] == "captured")
    payload = {
        "generated_at_utc": utc_now_iso(),
        "networking_mode": "WSL2 mirrored",
        "captured_count": captured_count,
        "total_expected": len(rows),
        "captures": rows,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    sys.stdout.write(render_manifest_table(rows) + "\n")
    LOGGER.info("Captured %d/%d SET screenshots; wrote %s", captured_count, len(rows), out_path)
    return 0


def cmd_update_report(args: argparse.Namespace) -> int:
    """Update report/report.src.md Section 4.6 (and placeholders if all 7 exist)."""
    screenshots_dir = Path(args.screenshots_dir)
    report_path = Path(args.report_src)
    if not report_path.exists():
        LOGGER.error("Report source not found: %s", report_path)
        return 1

    rows = build_set_manifest(screenshots_dir)
    captured_count = sum(1 for r in rows if r["status"] == "captured")
    if captured_count == 0:
        LOGGER.warning("No SET screenshots found in %s; leaving %s unchanged.", screenshots_dir, report_path)
        return 0

    text = report_path.read_text(encoding="utf-8")
    for row in rows:
        if row["status"] != "captured":
            continue
        old_pending_row = (
            f"| {row['index']} | `{row['filename']}` | {row['shows']} | {row['step']} | "
            f"{PENDING_TOKEN} | {PENDING_TOKEN} |"
        )
        new_row = (
            f"| {row['index']} | `{row['filename']}` | {row['shows']} | {row['step']} | "
            f"`{row['timestamp_utc']}` | `{row['sha256']}` |"
        )
        if old_pending_row in text:
            text = text.replace(old_pending_row, new_row, 1)

        alt_text = row["placeholder"].removeprefix("[SCREENSHOT: ").removesuffix("]")
        img_ref = f"![{alt_text}](../evidence/screenshots/{row['filename']})"
        if row["placeholder"] in text:
            text = text.replace(row["placeholder"], img_ref, 1)

    report_path.write_text(text, encoding="utf-8", newline="\n")
    LOGGER.info("Updated %s with %d captured SET entries.", report_path, captured_count)
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(description="Cross-platform Kali/WSL2 SET lab helper.")
    parser.add_argument("--verbose", action="store_true", help="Enable debug logging.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_pre = sub.add_parser("preflight", help="Check OS, setoolkit, and local loopback ports.")
    p_pre.set_defaults(func=cmd_preflight)

    p_http = sub.add_parser("serve-dummy", help="Serve the synthetic dummy login page on loopback.")
    p_http.add_argument("--host", default=LOOPBACK_HOST, help="Loopback bind host (default: 127.0.0.1).")
    p_http.add_argument("--port", type=int, default=DEFAULT_HTTP_PORT, help="Bind port (default: 8080).")
    p_http.set_defaults(func=cmd_serve_dummy)

    p_smtp = sub.add_parser("smtp-debug", help="Run a local loopback-only debugging SMTP server.")
    p_smtp.add_argument("--host", default=LOOPBACK_HOST, help="Loopback bind host (default: 127.0.0.1).")
    p_smtp.add_argument("--port", type=int, default=DEFAULT_SMTP_PORT, help="Bind port (default: 25).")
    p_smtp.add_argument(
        "--log-file",
        default=str(RAW_SET_DIR / "smtp_debug_log.jsonl"),
        help="Path to append captured loopback SMTP messages.",
    )
    p_smtp.set_defaults(func=cmd_smtp_debug)

    p_man = sub.add_parser("manifest", help="Scan SET screenshots and print/write Section 4.6 manifest.")
    p_man.add_argument("--screenshots-dir", default=str(SCREENSHOTS_DIR), help="Screenshots directory.")
    p_man.add_argument(
        "--out-file",
        default=str(RAW_SET_DIR / "set_manifest.json"),
        help="Output JSON manifest path.",
    )
    p_man.set_defaults(func=cmd_manifest)

    p_upd = sub.add_parser("update-report", help="Update report/report.src.md from captured PNGs.")
    p_upd.add_argument("--screenshots-dir", default=str(SCREENSHOTS_DIR), help="Screenshots directory.")
    p_upd.add_argument("--report-src", default=str(REPORT_SRC_PATH), help="Path to report.src.md.")
    p_upd.set_defaults(func=cmd_update_report)

    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point."""
    parser = build_parser()
    args = parser.parse_args(argv)
    configure_logging(args.verbose)
    try:
        return int(args.func(args))
    except ValueError as exc:
        LOGGER.error("%s", exc)
        return 2


if __name__ == "__main__":
    sys.exit(main())
