#!/usr/bin/env python3
"""E6 simulated enforcement API (in-cluster quarantine store).

Endpoints:
  GET  /healthz
  POST /quarantine   {indicator_type, indicator, alert, artifacts, ...}
  GET  /check?indicator=...&type=...
  GET  /quarantined
  GET  /             HTML status + optional lookup form rendering
Stdlib only; state is held in memory for the experiment window and every
mutation is appended to /evidence/raw/e6/enforcement_events.jsonl.
"""
from __future__ import annotations

import json
import os
import threading
import urllib.parse
from datetime import datetime, timezone
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

EVIDENCE_DIR = Path(os.environ.get("EVIDENCE_DIR", "/evidence"))
OUT_DIR = EVIDENCE_DIR / "raw" / "e6"
EVENTS_LOG = OUT_DIR / "enforcement_events.jsonl"
PORT = int(os.environ.get("PORT", "8080"))
ALLOWED_TYPES = {"source_ip", "lookalike_domain"}

_lock = threading.Lock()
_store: dict[tuple[str, str], dict[str, Any]] = {}


def utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def append_log(rec: dict[str, Any]) -> None:
    EVENTS_LOG.parent.mkdir(parents=True, exist_ok=True)
    with _lock:
        with open(EVENTS_LOG, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(rec, ensure_ascii=True, separators=(",", ":")) + "\n")
            f.flush()
            os.fsync(f.fileno())


def quarantine(payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    itype = str(payload.get("indicator_type") or "")
    indicator = str(payload.get("indicator") or "").strip()
    alert = str(payload.get("alert") or "")
    artifacts = payload.get("artifacts") or []
    if itype not in ALLOWED_TYPES or not indicator:
        return 400, {"error": "indicator_type must be source_ip or lookalike_domain and indicator is required"}
    key = (itype, indicator)
    now = utc_iso()
    with _lock:
        existing = _store.get(key)
        if existing is not None:
            record = dict(existing)
            record["artifacts"] = sorted(set(existing.get("artifacts") or []) | set(map(str, artifacts)))
            record["last_seen_at_utc"] = now
            record["times_requested"] = int(existing.get("times_requested", 1)) + 1
            _store[key] = record
            created = False
        else:
            record = {
                "indicator_type": itype,
                "indicator": indicator,
                "alert": alert,
                "artifacts": sorted(set(map(str, artifacts))),
                "quarantined_at_utc": now,
                "last_seen_at_utc": now,
                "first_live_event_utc": payload.get("first_live_event_utc"),
                "requested_at_utc": payload.get("requested_at_utc"),
                "times_requested": 1,
                "quarantined": True,
                "enforcement_mode": "simulated-in-cluster-blocklist",
            }
            _store[key] = record
            created = True
    append_log({"event_type": "enforcement_event", "action": "quarantine", "created": created, "timestamp_utc": now, **record})
    return (201 if created else 200), {"quarantined": True, "created": created, "record": record}


def check(itype: str, indicator: str) -> dict[str, Any]:
    with _lock:
        record = _store.get((itype, indicator))
    return {
        "indicator_type": itype,
        "indicator": indicator,
        "quarantined": record is not None,
        "record": record,
        "checked_at_utc": utc_iso(),
    }


def list_all() -> list[dict[str, Any]]:
    with _lock:
        return list(_store.values())


def html_page(query: dict[str, str]) -> str:
    items = sorted(list_all(), key=lambda r: r.get("quarantined_at_utc", ""))
    rows = "".join(
        "<tr>"
        f"<td>{escape(str(r.get('indicator_type')))}</td>"
        f"<td><code>{escape(str(r.get('indicator')))}</code></td>"
        f"<td>{escape(str(r.get('alert')))}</td>"
        f"<td>{escape(','.join(r.get('artifacts') or []))}</td>"
        f"<td>{escape(str(r.get('quarantined_at_utc')))}</td>"
        f"<td class='ok'>QUARANTINED</td>"
        "</tr>"
        for r in items
    ) or "<tr><td colspan='6'>No indicators quarantined yet.</td></tr>"
    lookup_html = ""
    if "indicator" in query:
        itype = query.get("type", "source_ip")
        res = check(itype, query.get("indicator", ""))
        rec = res.get("record") or {}
        verdict = "QUARANTINED" if res["quarantined"] else "NOT QUARANTINED"
        css = "ok" if res["quarantined"] else "bad"
        lookup_html = f"""<div class="card lookup"><h2>Lookup result</h2>
<div class="verdict {css}">{verdict}</div>
<table><tbody>
<tr><th>Indicator type</th><td>{escape(itype)}</td></tr>
<tr><th>Indicator</th><td><code>{escape(str(query.get('indicator','')))}</code></td></tr>
<tr><th>Alert</th><td>{escape(str(rec.get('alert','')))}</td></tr>
<tr><th>Artifacts</th><td>{escape(', '.join(rec.get('artifacts') or []))}</td></tr>
<tr><th>Quarantined at (UTC)</th><td>{escape(str(rec.get('quarantined_at_utc','')))}</td></tr>
<tr><th>Mode</th><td>{escape(str(rec.get('enforcement_mode','')))}</td></tr>
</tbody></table></div>"""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>se-soc Enforcement API — Quarantine Store</title>
<style>
:root{{color-scheme:dark}}
*{{box-sizing:border-box}}
body{{margin:0;background:#0b1220;color:#e6edf7;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif}}
header{{background:#111b2e;border-bottom:1px solid #22314d;padding:18px 28px}}
h1{{margin:0;font-size:20px}} .sub{{color:#8fa3c2;font-size:13px;margin-top:4px}}
main{{padding:24px 28px;display:grid;grid-template-columns:1.4fr 1fr;gap:18px}}
.card{{background:#111b2e;border:1px solid #22314d;border-radius:10px;padding:18px 20px}}
h2{{margin:0 0 12px;font-size:16px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid #1c2a42;vertical-align:top}}
th{{color:#8fa3c2;font-weight:600;text-transform:uppercase;letter-spacing:.04em;font-size:11px}}
.ok{{color:#4ade80;font-weight:700}} .bad{{color:#f87171;font-weight:700}}
code{{color:#93c5fd}} .verdict{{font-size:22px;font-weight:800;margin:6px 0 14px}}
.pill{{display:inline-block;padding:2px 9px;border-radius:999px;background:#16324f;color:#93c5fd;font-size:11px;margin-right:6px}}
.lookup{{align-self:start}}
</style></head><body>
<header><h1>se-soc Enforcement API</h1><div class="sub">Simulated in-cluster quarantine store · indicators quarantined by the E6 responder</div></header>
<main>
<div class="card"><span class="pill">service=enforcement</span><span class="pill">namespace=soc</span><span class="pill">quarantined={len(items)}</span>
<h2 style="margin-top:16px">Quarantined indicators</h2>
<table><thead><tr><th>Type</th><th>Indicator</th><th>Alert</th><th>Artifacts</th><th>Quarantined (UTC)</th><th>State</th></tr></thead><tbody>{rows}</tbody></table></div>
{lookup_html or '<div class="card lookup"><h2>Lookup</h2><p style="color:#8fa3c2;font-size:13px">Use <code>/check?indicator=...&amp;type=...</code> or add those query parameters to this page to render a verification card.</p></div>'}
</main></body></html>"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "se-soc-enforcement/1.0"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send(self, status: int, body: bytes, ctype: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: int, obj: Any) -> None:
        self._send(status, json.dumps(obj, indent=2).encode("utf-8"), "application/json; charset=utf-8")

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlparse(self.path)
        query = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items() if v}
        if parsed.path == "/healthz":
            self._json(200, {"status": "ok", "service": "enforcement", "quarantined": len(list_all())})
        elif parsed.path == "/check":
            self._json(200, check(query.get("type", "source_ip"), query.get("indicator", "")))
        elif parsed.path == "/quarantined":
            self._json(200, {"quarantined": list_all()})
        elif parsed.path in ("/", "/ui"):
            self._send(200, html_page(query).encode("utf-8"), "text/html; charset=utf-8")
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlparse(self.path).path
        if path != "/quarantine":
            self._json(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0 or length > 100_000:
            self._json(400, {"error": "invalid content length"})
            return
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._json(400, {"error": "invalid json"})
            return
        if not isinstance(payload, dict):
            self._json(400, {"error": "json object required"})
            return
        status, obj = quarantine(payload)
        self._json(status, obj)


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"enforcement API listening on 0.0.0.0:{PORT}; log={EVENTS_LOG}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
