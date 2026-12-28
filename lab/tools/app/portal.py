#!/usr/bin/env python3
"""Benign synthetic training portal for the isolated se-lab network.

No credentials, no input fields, no uploads, no external redirects.
Serves a notice page with two actions (open a benign training page, report to
security), logs click/report events to /evidence/raw/e5/portal_events.jsonl,
and accepts JSON events at POST /api/event for the synthetic-agent runner.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

PORT = int(os.environ.get("PORTAL_PORT", "8080"))
EVIDENCE = Path(os.environ.get("EVIDENCE_DIR", "/evidence"))
EVENTS_PATH = EVIDENCE / "raw" / "e5" / "portal_events.jsonl"
ALLOWED_ACTIONS = {"click", "report"}
ALLOWED_ARMS = {"control", "training"}
ALLOWED_DATASETS = {"simulation", "demo"}

_lock = threading.Lock()
_events_fh = None
_events_since_fsync = 0


def utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _open_events() -> None:
    global _events_fh
    if _events_fh is None:
        EVENTS_PATH.parent.mkdir(parents=True, exist_ok=True)
        _events_fh = open(EVENTS_PATH, "a", encoding="utf-8", newline="\n")


def append_event(record: dict[str, Any]) -> None:
    """Append one event line. Flushes every write; fsyncs every 50 events or 1 s."""
    global _events_since_fsync
    with _lock:
        _open_events()
        assert _events_fh is not None
        _events_fh.write(json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n")
        _events_fh.flush()
        _events_since_fsync += 1
        if _events_since_fsync >= 50:
            os.fsync(_events_fh.fileno())
            _events_since_fsync = 0


def flush_events() -> None:
    with _lock:
        if _events_fh is not None:
            _events_fh.flush()
            try:
                os.fsync(_events_fh.fileno())
            except OSError:
                pass


def _flusher() -> None:
    while True:
        time.sleep(1.0)
        try:
            flush_events()
        except Exception:
            pass


_STYLE = """
:root{color-scheme:light}
*{box-sizing:border-box}
body{margin:0;background:#f3f5f9;color:#172033;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;line-height:1.5}
.sim{background:#fff3cd;color:#5c4300;border-bottom:1px solid #e6cf7a;padding:10px 18px;font-size:13.5px;font-weight:600;text-align:center;letter-spacing:.01em}
.wrap{max-width:760px;margin:34px auto;padding:0 18px}
.card{background:#fff;border:1px solid #dfe4ee;border-radius:12px;box-shadow:0 6px 22px rgba(20,35,70,.07);padding:34px 38px}
.brand{display:flex;align-items:center;gap:12px;margin-bottom:22px}
.logo{width:38px;height:38px;border-radius:9px;background:#1f4e8c;color:#fff;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:15px}
.brand small{display:block;color:#5c6b85;font-weight:400;font-size:12.5px}
h1{font-size:25px;margin:0 0 10px;letter-spacing:-.01em}
.meta{color:#5c6b85;font-size:13px;margin-bottom:18px}
p{margin:0 0 14px;font-size:15.5px}
.actions{display:flex;gap:12px;flex-wrap:wrap;margin:24px 0 8px}
a.btn,button.btn{display:inline-block;padding:12px 20px;border-radius:8px;font-weight:600;font-size:14.5px;text-decoration:none;cursor:pointer;border:1px solid transparent}
a.primary{background:#1f4e8c;color:#fff}
a.primary:hover{background:#173d70}
a.secondary{background:#fff;color:#1f4e8c;border-color:#b9c7dd}
a.secondary:hover{background:#eef3fa}
.note{font-size:12.5px;color:#66748c;border-top:1px solid #e7ebf2;margin-top:22px;padding-top:14px}
ul{margin:8px 0 14px 20px;padding:0}
li{margin:5px 0}
.badge{display:inline-block;background:#e8f3ec;color:#1f6b3a;border:1px solid #b9dcc6;border-radius:999px;padding:3px 11px;font-size:12px;font-weight:600;margin-bottom:14px}
.badge.warn{background:#fdf0e6;color:#8a4b12;border-color:#ecc9a8}
.footer{color:#7a879d;font-size:12px;text-align:center;margin:18px 0 30px}
"""


def _notice_page(q: dict[str, str]) -> str:
    qs = "&".join(f"{k}={escape(q[k])}" for k in ("agent_id", "arm", "cycle", "replication", "dataset") if q.get(k))
    suffix = ("?" + qs) if qs else ""
    who = f"{escape(q.get('arm', 'guest'))} / {escape(q.get('agent_id', 'demo'))} / cycle {escape(q.get('cycle', '0'))}"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ACME Lab — Staff Training Notice (Synthetic)</title><style>{_STYLE}</style></head>
<body>
<div class="sim">SIMULATION — Authorized academic lab environment. Synthetic training page. No credentials are requested or collected.</div>
<div class="wrap"><div class="card">
  <div class="brand"><div class="logo">AL</div><div><strong>ACME Lab Portal</strong><small>Synthetic intranet · se-lab.test · not a real organization</small></div></div>
  <span class="badge">Training notice · synthetic</span>
  <h1>Annual security awareness training is available</h1>
  <div class="meta">Session context: {who} · dataset {escape(q.get('dataset', 'demo'))}</div>
  <p>Hello,</p>
  <p>This is a benign training notice used only in an isolated academic laboratory. The updated security awareness module for this year is now available. You can open the training module below, or report this notice to the lab security team if you think it looks suspicious.</p>
  <p>This page deliberately contains <strong>no username field, no password field, no form, and no credential capture of any kind</strong>. The only actions are two internal links.</p>
  <div class="actions">
    <a class="btn primary" id="open-training" href="/training{suffix}" rel="noopener">Open training module</a>
    <a class="btn secondary" id="report-notice" href="/report{suffix}" rel="noopener">Report to security</a>
  </div>
  <div class="note">Synthetic laboratory artifact · generator se-lab-generator-1.0.0 · links stay inside the isolated lab network (10.77.0.0/24).</div>
</div></div>
<div class="footer">se-lab · isolated academic laboratory · synthetic content only</div>
</body></html>"""


def _training_page(q: dict[str, str]) -> str:
    qs = "&".join(f"{k}={escape(q[k])}" for k in ("agent_id", "arm", "cycle", "replication", "dataset") if q.get(k))
    suffix = ("?" + qs) if qs else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ACME Lab — Training Module (Synthetic)</title><style>{_STYLE}</style></head>
<body>
<div class="sim">SIMULATION — Authorized academic lab environment. Synthetic training page. No credentials are requested or collected.</div>
<div class="wrap"><div class="card">
  <div class="brand"><div class="logo">AL</div><div><strong>ACME Lab Portal</strong><small>Synthetic intranet · se-lab.test · not a real organization</small></div></div>
  <span class="badge">Training module · synthetic</span>
  <h1>Security awareness module (lab sample)</h1>
  <p>This benign page confirms that the training link was opened inside the isolated laboratory. It contains no forms, no input fields, and no credential requests.</p>
  <ul>
    <li>Verify unexpected requests through a known, independent channel.</li>
    <li>Treat look-alike domains with valid certificates and valid email authentication as suspicious until verified.</li>
    <li>Report suspected deceptive messages using the lab reporting action.</li>
  </ul>
  <div class="actions">
    <a class="btn secondary" id="report-from-training" href="/report{suffix}" rel="noopener">Report this notice to security</a>
    <a class="btn secondary" id="back-to-notice" href="/notice{suffix}" rel="noopener">Back to notice</a>
  </div>
  <div class="note">Synthetic laboratory artifact · no credential fields · internal links only.</div>
</div></div>
<div class="footer">se-lab · isolated academic laboratory · synthetic content only</div>
</body></html>"""


def _report_page(q: dict[str, str]) -> str:
    qs = "&".join(f"{k}={escape(q[k])}" for k in ("agent_id", "arm", "cycle", "replication", "dataset") if q.get(k))
    suffix = ("?" + qs) if qs else ""
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ACME Lab — Report Received (Synthetic)</title><style>{_STYLE}</style></head>
<body>
<div class="sim">SIMULATION — Authorized academic lab environment. Synthetic training page. No credentials are requested or collected.</div>
<div class="wrap"><div class="card">
  <div class="brand"><div class="logo">AL</div><div><strong>ACME Lab Portal</strong><small>Synthetic intranet · se-lab.test · not a real organization</small></div></div>
  <span class="badge">Report confirmation · synthetic</span>
  <h1>Report received — thank you</h1>
  <p>The synthetic security team has recorded your report. This confirmation page contains no forms and no credential fields; no personal data is collected.</p>
  <p><strong>What happens next (simulated):</strong> the lab's synthetic agent logs the report, and the exercise ends here. No external systems are contacted.</p>
  <div class="actions">
    <a class="btn primary" id="back-to-notice" href="/notice{suffix}" rel="noopener">Back to notice</a>
  </div>
  <div class="note">Synthetic laboratory artifact · report confirmation · internal links only.</div>
</div></div>
<div class="footer">se-lab · isolated academic laboratory · synthetic content only</div>
</body></html>"""


def _json_response(handler: BaseHTTPRequestHandler, status: int, obj: Any) -> None:
    body = json.dumps(obj).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)


def _html_response(handler: BaseHTTPRequestHandler, status: int, html_text: str) -> None:
    body = html_text.encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "text/html; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.end_headers()
    handler.wfile.write(body)


def _log_web_event(q: dict[str, str], action: str) -> None:
    """Log a click/report that arrived through a portal page link."""
    if not q.get("agent_id"):
        return
    dataset = q.get("dataset", "demo")
    if dataset not in ALLOWED_DATASETS:
        dataset = "demo"
    arm = q.get("arm", "control")
    if arm not in ALLOWED_ARMS:
        arm = "control"
    try:
        cycle = int(q.get("cycle", "0"))
        replication = int(q.get("replication", "0"))
    except ValueError:
        cycle, replication = 0, 0
    event_id = q.get("event_id") or f"web-{uuid.uuid4().hex}"
    append_event({
        "event_id": event_id,
        "event_type": "portal_event",
        "experiment": "E5",
        "dataset": dataset,
        "timestamp_utc": utc_iso(),
        "agent_id": q["agent_id"][:80],
        "arm": arm,
        "cycle": cycle,
        "replication": replication,
        "action": action,
        "source": "web",
    })


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "se-lab-portal/1.0"
    sys_version = ""

    def _q(self) -> dict[str, str]:
        parsed = urlparse(self.path)
        out: dict[str, str] = {}
        for k, v in parse_qs(parsed.query, keep_blank_values=False).items():
            if v:
                out[k] = v[0]
        return out

    def _path(self) -> str:
        return urlparse(self.path).path

    def log_message(self, fmt: str, *args: Any) -> None:  # keep container logs quiet
        return

    def do_GET(self) -> None:  # noqa: N802
        path = self._path()
        q = self._q()
        if path == "/healthz":
            _json_response(self, 200, {"status": "ok", "service": "portal"})
            return
        if path == "/":
            self.send_response(302)
            self.send_header("Location", "/notice")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/notice":
            _html_response(self, 200, _notice_page(q))
            return
        if path == "/training":
            _log_web_event(q, "click")
            _html_response(self, 200, _training_page(q))
            return
        if path == "/report":
            _log_web_event(q, "report")
            _html_response(self, 200, _report_page(q))
            return
        if path == "/api/stats":
            _json_response(self, 200, _stats())
            return
        if path == "/api/health":
            _json_response(self, 200, {"status": "ok"})
            return
        _json_response(self, 404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = self._path()
        if path != "/api/event":
            _json_response(self, 404, {"error": "not found"})
            return
        length_raw = self.headers.get("Content-Length", "0")
        try:
            length = int(length_raw)
        except ValueError:
            _json_response(self, 400, {"error": "bad content-length"})
            return
        if length <= 0 or length > 8192:
            _json_response(self, 413, {"error": "body too large or empty"})
            return
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            _json_response(self, 400, {"error": "invalid json"})
            return
        if not isinstance(payload, dict):
            _json_response(self, 400, {"error": "json object required"})
            return
        action = str(payload.get("action", ""))
        arm = str(payload.get("arm", ""))
        dataset = str(payload.get("dataset", "simulation"))
        agent_id = str(payload.get("agent_id", ""))
        if action not in ALLOWED_ACTIONS:
            _json_response(self, 400, {"error": "invalid action"})
            return
        if arm not in ALLOWED_ARMS:
            _json_response(self, 400, {"error": "invalid arm"})
            return
        if dataset not in ALLOWED_DATASETS:
            _json_response(self, 400, {"error": "invalid dataset"})
            return
        if not agent_id or len(agent_id) > 80:
            _json_response(self, 400, {"error": "invalid agent_id"})
            return
        if not re.match(r"^[A-Za-z0-9_.:-]+$", agent_id):
            _json_response(self, 400, {"error": "invalid agent_id characters"})
            return
        try:
            cycle = int(payload.get("cycle"))
            replication = int(payload.get("replication"))
        except (TypeError, ValueError):
            _json_response(self, 400, {"error": "cycle and replication must be integers"})
            return
        if not (1 <= cycle <= 6) or not (0 <= replication <= 30):
            _json_response(self, 400, {"error": "cycle/replication out of range"})
            return
        event_id = str(payload.get("event_id") or f"api-{uuid.uuid4().hex}")
        if len(event_id) > 120:
            _json_response(self, 400, {"error": "event_id too long"})
            return
        record = {
            "event_id": event_id,
            "event_type": "portal_event",
            "experiment": "E5",
            "dataset": dataset,
            "timestamp_utc": utc_iso(),
            "agent_id": agent_id,
            "arm": arm,
            "cycle": cycle,
            "replication": replication,
            "action": action,
            "source": "api",
        }
        if payload.get("ui_capture") is True:
            record["ui_capture"] = True
        accepted = record_event_dedup(record)
        _json_response(self, 201 if accepted else 200, {"ok": True, "accepted": accepted, "event_id": event_id})

    def do_HEAD(self) -> None:  # noqa: N802
        if self._path() == "/healthz":
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()


_seen_ids: set[str] = set()
_seen_loaded = False


def _load_seen() -> None:
    global _seen_loaded
    if _seen_loaded:
        return
    _seen_loaded = True
    if EVENTS_PATH.exists():
        try:
            with open(EVENTS_PATH, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    eid = ev.get("event_id")
                    if isinstance(eid, str):
                        _seen_ids.add(eid)
        except OSError:
            pass


def record_event_dedup(record: dict[str, Any]) -> bool:
    """Append event iff its event_id is new. Returns True if appended."""
    with _lock:
        _load_seen()
        eid = record["event_id"]
        if eid in _seen_ids:
            return False
        _seen_ids.add(eid)
    append_event(record)
    return True


def _stats() -> dict[str, Any]:
    counts: dict[str, Any] = {"total": 0, "by_dataset": {}, "by_arm_cycle_action": {}}
    if not EVENTS_PATH.exists():
        return counts
    with open(EVENTS_PATH, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            counts["total"] += 1
            ds = ev.get("dataset", "?")
            counts["by_dataset"][ds] = counts["by_dataset"].get(ds, 0) + 1
            key = f"{ev.get('dataset','?')}|{ev.get('arm','?')}|c{ev.get('cycle','?')}|{ev.get('action','?')}"
            counts["by_arm_cycle_action"][key] = counts["by_arm_cycle_action"].get(key, 0) + 1
    return counts


def main() -> None:
    EVENTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    _open_events()
    _load_seen()
    threading.Thread(target=_flusher, daemon=True).start()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"se-lab portal listening on 0.0.0.0:{PORT}; events -> {EVENTS_PATH}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        flush_events()


if __name__ == "__main__":
    main()
