#!/usr/bin/env python3
"""Small network probe helper for E1 / E6 evidence. Emits one JSON line."""
from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone


def utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def tcp_probe(host: str, port: int, timeout: float) -> dict:
    start = time.perf_counter()
    connected = False
    outcome = "error"
    error = ""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            connected = True
            outcome = "connected"
    except socket.timeout:
        outcome = "timeout"
        error = "timed out"
    except ConnectionRefusedError as exc:
        outcome = "refused"
        error = str(exc)
    except OSError as exc:
        outcome = "unreachable" if getattr(exc, "errno", None) in (101, 113, 10051, 10065, 10060) else "error"
        error = f"{type(exc).__name__}: {exc}"
    duration_ms = round((time.perf_counter() - start) * 1000.0, 1)
    return {
        "ts_utc": utc_iso(),
        "probe": "tcp",
        "target": f"{host}:{port}",
        "connected": connected,
        "outcome": outcome,
        "duration_ms": duration_ms,
        "error": error,
    }


def dns_probe(name: str, timeout: float, server: str | None) -> dict:
    start = time.perf_counter()
    cmd = ["dig", f"+time={max(1, int(round(timeout)))}", "+tries=1", "+noall", "+comments", "+answer"]
    if server:
        cmd.append(f"@{server}")
    # Allow `--name "acme-lab.test TXT"` style queries.
    cmd.extend(name.split())
    answers: list[str] = []
    status = "error"
    rcode = ""
    raw = ""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 3)
        raw = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
        for line in raw.splitlines():
            if "status:" in line and ">>>" in line:
                try:
                    status = line.split("status:", 1)[1].strip().split(",", 1)[0].strip()
                except IndexError:
                    pass
            elif line and not line.startswith(";"):
                answers.append(line.strip())
        if proc.returncode != 0 and status in ("error", ""):
            status = "dig_error"
        if status == "NOERROR" and not answers:
            status = "no_data"
    except subprocess.TimeoutExpired:
        status = "timeout"
    except FileNotFoundError as exc:
        status = "dig_missing"
        raw = str(exc)
    duration_ms = round((time.perf_counter() - start) * 1000.0, 1)
    return {
        "ts_utc": utc_iso(),
        "probe": "dns",
        "target": name,
        "resolver": server or "system",
        "rcode": status,
        "resolved": bool(answers),
        "outcome": "resolved" if answers else ("nxdomain" if status == "NXDOMAIN" else status.lower()),
        "answers": answers[:6],
        "duration_ms": duration_ms,
        "error": "" if answers else raw.strip().splitlines()[-1][:200] if raw.strip() else status,
    }


def http_probe(url: str, timeout: float) -> dict:
    start = time.perf_counter()
    status = None
    outcome = "error"
    error = ""
    if not (url.startswith("http://") or url.startswith("https://")):
        url = "http://" + url
    try:
        req = urllib.request.Request(url, method="GET", headers={"User-Agent": "se-lab-probe/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = resp.status
            resp.read(256)
        outcome = "ok" if status and 200 <= status < 400 else "http_error"
    except urllib.error.HTTPError as exc:
        status = exc.code
        outcome = "http_error"
        error = f"HTTP {exc.code}"
    except socket.timeout:
        outcome = "timeout"
        error = "timed out"
    except (urllib.error.URLError, OSError) as exc:
        outcome = "unreachable" if "timed out" in str(exc).lower() else "error"
        error = f"{type(exc).__name__}: {exc}"
    duration_ms = round((time.perf_counter() - start) * 1000.0, 1)
    return {
        "ts_utc": utc_iso(),
        "probe": "http",
        "target": url,
        "status": status,
        "ok": outcome == "ok",
        "outcome": outcome,
        "duration_ms": duration_ms,
        "error": error[:200],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_tcp = sub.add_parser("tcp")
    p_tcp.add_argument("--host", required=True)
    p_tcp.add_argument("--port", type=int, required=True)
    p_tcp.add_argument("--timeout", type=float, default=3.0)
    p_dns = sub.add_parser("dns")
    p_dns.add_argument("--name", required=True)
    p_dns.add_argument("--timeout", type=float, default=3.0)
    p_dns.add_argument("--server", default=None)
    p_http = sub.add_parser("http")
    p_http.add_argument("--url", required=True)
    p_http.add_argument("--timeout", type=float, default=5.0)
    args = ap.parse_args()
    if args.cmd == "tcp":
        res = tcp_probe(args.host, args.port, args.timeout)
    elif args.cmd == "dns":
        res = dns_probe(args.name, args.timeout, args.server)
    elif args.cmd == "http":
        res = http_probe(args.url, args.timeout)
    else:
        return 2
    print(json.dumps(res, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
