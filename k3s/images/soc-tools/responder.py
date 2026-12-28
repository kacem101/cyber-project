#!/usr/bin/env python3
"""E6 responder: Alertmanager webhook -> Loki lookup -> enforcement API -> verification.

Stdlib only. Receives Alertmanager webhooks, queries Loki for live-phase email
events matching the alert, selects an indicator (source IP or look-alike domain),
calls the in-cluster enforcement API, verifies quarantine via GET /check, and
appends a structured action_event to /evidence/raw/e6/action_events.jsonl.
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

LOKI_URL = os.environ.get("LOKI_URL", "http://loki.soc.svc.cluster.local:3100").rstrip("/")
ENFORCEMENT_URL = os.environ.get("ENFORCEMENT_URL", "http://enforcement.soc.svc.cluster.local:8080").rstrip("/")
EVIDENCE_DIR = Path(os.environ.get("EVIDENCE_DIR", "/evidence"))
OUT_DIR = EVIDENCE_DIR / "raw" / "e6"
ACTION_LOG = OUT_DIR / "action_events.jsonl"
WEBHOOK_LOG = OUT_DIR / "webhook_events.jsonl"
LOOKBACK_MINUTES = float(os.environ.get("LOOKBACK_MINUTES", "15"))
PORT = int(os.environ.get("PORT", "8080"))
MAX_QUERY_ENTRIES = 5000

_lock = threading.Lock()
_seen_alert_indicators: set[tuple[str, str, str]] = set()
_actions: list[dict[str, Any]] = []
_webhooks: list[dict[str, Any]] = []


def utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def log_jsonl(path: Path, rec: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with _lock:
        with open(path, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(rec, ensure_ascii=True, separators=(",", ":")) + "\n")
            f.flush()
            os.fsync(f.fileno())


def http_json(url: str, *, method: str = "GET", payload: dict[str, Any] | None = None, timeout: float = 10.0) -> tuple[int, Any]:
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", "replace")
            try:
                return resp.status, json.loads(body)
            except json.JSONDecodeError:
                return resp.status, body
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        return exc.code, raw


def loki_query(expr: str) -> list[dict[str, Any]]:
    now_ns = time.time_ns()
    start_ns = now_ns - int(LOOKBACK_MINUTES * 60 * 1e9)
    params = urllib.parse.urlencode({
        "query": expr,
        "start": str(start_ns),
        "end": str(now_ns),
        "limit": str(MAX_QUERY_ENTRIES),
        "direction": "backward",
    })
    url = f"{LOKI_URL}/loki/api/v1/query_range?{params}"
    status, data = http_json(url, timeout=15.0)
    if status != 200 or not isinstance(data, dict):
        raise RuntimeError(f"loki query failed: status={status} body={str(data)[:300]}")
    rows: list[dict[str, Any]] = []
    for stream in (data.get("data") or {}).get("result") or []:
        for value in stream.get("values") or []:
            if not isinstance(value, list) or len(value) != 2:
                continue
            ts_ns, line = value
            try:
                ev = json.loads(line)
            except (TypeError, json.JSONDecodeError):
                continue
            ev["_loki_ts_ns"] = ts_ns
            rows.append(ev)
    return rows


def load_existing() -> None:
    for path, target in ((ACTION_LOG, _actions), (WEBHOOK_LOG, _webhooks)):
        if not path.exists():
            continue
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            target.append(json.loads(line))
                        except json.JSONDecodeError:
                            pass
        except OSError:
            pass


def select_indicators(alertname: str) -> tuple[str, list[str], list[dict[str, Any]]]:
    if alertname == "LiveDmarcFailure":
        expr = '{job="se-lab", event_type="email_event", phase="live"} | json | dmarc != "pass"'
        events = [e for e in loki_query(expr) if e.get("phase") == "live" and e.get("dmarc") != "pass"]
        indicators = sorted({str(e.get("source_ip")) for e in events if e.get("source_ip")})
        return "source_ip", indicators, events
    if alertname == "LiveLookalikeDomain":
        expr = '{job="se-lab", event_type="email_event", phase="live"} | json | lookalike_from_domain = 1'
        events = [
            e for e in loki_query(expr)
            if e.get("phase") == "live" and str(e.get("lookalike_from_domain")) in ("1", "1.0", "True", "true")
        ]
        indicators = sorted({str(e.get("from_domain")) for e in events if e.get("from_domain")})
        return "lookalike_domain", indicators, events
    return "", [], []


def process_alert(alert: dict[str, Any], webhook_received: str) -> None:
    labels = alert.get("labels") or {}
    alertname = str(labels.get("alertname") or "")
    if alertname not in ("LiveDmarcFailure", "LiveLookalikeDomain"):
        return
    action_started = utc_iso()
    indicator_type, indicators, events = select_indicators(alertname)
    artifacts = sorted({str(e.get("artifact_id")) for e in events if e.get("artifact_id")})
    # First live event time from Loki entry itself (for optional event-to-action latency).
    first_live_ns = min((int(e["_loki_ts_ns"]) for e in events if "_loki_ts_ns" in e), default=None)
    first_live_iso = (
        datetime.fromtimestamp(first_live_ns / 1e9, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        if first_live_ns else None
    )
    for indicator in indicators:
        key = (alertname, indicator_type, indicator)
        with _lock:
            duplicate = key in _seen_alert_indicators
            _seen_alert_indicators.add(key)
        if duplicate:
            print(f"responder duplicate skipped alert={alertname} type={indicator_type} indicator={indicator}", flush=True)
            continue
        requested_at = utc_iso()
        quarantine_payload = {
            "indicator_type": indicator_type,
            "indicator": indicator,
            "alert": alertname,
            "artifacts": artifacts,
            "first_live_event_utc": first_live_iso,
            "requested_at_utc": requested_at,
        }
        try:
            post_status, post_body = http_json(f"{ENFORCEMENT_URL}/quarantine", method="POST", payload=quarantine_payload, timeout=10.0)
        except Exception as exc:
            post_status, post_body = 0, f"{type(exc).__name__}: {exc}"
        qs = urllib.parse.urlencode({"indicator": indicator, "type": indicator_type})
        try:
            check_status, check_body = http_json(f"{ENFORCEMENT_URL}/check?{qs}", timeout=10.0)
        except Exception as exc:
            check_status, check_body = 0, f"{type(exc).__name__}: {exc}"
        verified = bool(
            check_status == 200 and isinstance(check_body, dict) and check_body.get("quarantined") is True
        )
        verified_at = utc_iso()
        rec = {
            "event_type": "action_event",
            "experiment": "E6",
            "phase": "live",
            "alert": alertname,
            "alert_instance": labels.get("instance"),
            "indicator_type": indicator_type,
            "indicator": indicator,
            "artifact_ids": artifacts,
            "matched_event_count": len(events),
            "webhook_received_at_utc": webhook_received,
            "action_started_at_utc": action_started,
            "quarantine_requested_at_utc": requested_at,
            "action_verified_at_utc": verified_at,
            "timestamp_utc": verified_at,
            "first_live_event_utc": first_live_iso,
            "enforcement_post_status": post_status,
            "enforcement_post_response": post_body,
            "enforcement_check_status": check_status,
            "enforcement_check_response": check_body,
            "verified": verified,
            "latency_webhook_to_verified_ms": round(
                (datetime.fromisoformat(verified_at.replace("Z", "+00:00")) - datetime.fromisoformat(webhook_received.replace("Z", "+00:00"))).total_seconds() * 1000.0, 1
            ),
            "latency_first_live_event_to_verified_ms": (
                round((datetime.fromisoformat(verified_at.replace("Z", "+00:00")) - datetime.fromisoformat(first_live_iso.replace("Z", "+00:00"))).total_seconds() * 1000.0, 1)
                if first_live_iso else None
            ),
            "source": "responder",
        }
        log_jsonl(ACTION_LOG, rec)
        with _lock:
            _actions.append(rec)
        print(f"responder action alert={alertname} indicator={indicator} verified={verified}", flush=True)


def handle_webhook(payload: dict[str, Any]) -> None:
    received = utc_iso()
    alerts = payload.get("alerts") or []
    names = [str((a.get("labels") or {}).get("alertname") or "") for a in alerts]
    summary = {
        "event_type": "webhook_event",
        "experiment": "E6",
        "received_at_utc": received,
        "status": payload.get("status"),
        "alerts": names,
        "groupLabels": payload.get("groupLabels"),
        "commonLabels": payload.get("commonLabels"),
    }
    log_jsonl(WEBHOOK_LOG, summary)
    with _lock:
        _webhooks.append(summary)
    for alert in alerts:
        status = str(alert.get("status") or payload.get("status") or "firing")
        if status != "firing":
            continue
        try:
            process_alert(alert, received)
        except Exception as exc:
            print(f"responder error processing {alert.get('labels')}: {type(exc).__name__}: {exc}", flush=True)


def html_page() -> str:
    rows = []
    for a in reversed(_actions[-25:]):
        rows.append(
            "<tr>"
            f"<td>{escape(str(a.get('action_verified_at_utc', '')))}</td>"
            f"<td>{escape(str(a.get('alert', '')))}</td>"
            f"<td>{escape(str(a.get('indicator_type', '')))}</td>"
            f"<td><code>{escape(str(a.get('indicator', '')))}</code></td>"
            f"<td>{escape(','.join(a.get('artifact_ids') or []))}</td>"
            f"<td class='{'ok' if a.get('verified') else 'bad'}'>{'VERIFIED' if a.get('verified') else 'FAILED'}</td>"
            f"<td>{escape(str(a.get('latency_webhook_to_verified_ms', '')))} ms</td>"
            "</tr>"
        )
    if not rows:
        rows.append("<tr><td colspan='7'>No action events recorded yet.</td></tr>")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>se-soc Responder — Action Evidence</title>
<style>
:root{{color-scheme:dark}}
*{{box-sizing:border-box}}
body{{margin:0;background:#0b1220;color:#e6edf7;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Arial,sans-serif}}
header{{background:#111b2e;border-bottom:1px solid #22314d;padding:18px 28px}}
h1{{margin:0;font-size:20px}} .sub{{color:#8fa3c2;font-size:13px;margin-top:4px}}
main{{padding:24px 28px}}
.card{{background:#111b2e;border:1px solid #22314d;border-radius:10px;padding:18px 20px;margin-bottom:18px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th,td{{text-align:left;padding:9px 10px;border-bottom:1px solid #1c2a42;vertical-align:top}}
th{{color:#8fa3c2;font-weight:600;text-transform:uppercase;letter-spacing:.04em;font-size:11px}}
.ok{{color:#4ade80;font-weight:700}} .bad{{color:#f87171;font-weight:700}}
code{{color:#93c5fd}}
.pill{{display:inline-block;padding:2px 9px;border-radius:999px;background:#16324f;color:#93c5fd;font-size:11px;margin-right:6px}}
</style></head><body>
<header><h1>se-soc Responder</h1><div class="sub">Alertmanager webhook → Loki live-event lookup → enforcement API → verification · automated action evidence</div></header>
<main>
<div class="card"><span class="pill">service=responder</span><span class="pill">namespace=soc</span><span class="pill">actions={len(_actions)}</span><span class="pill">webhooks={len(_webhooks)}</span></div>
<div class="card"><h2 style="margin-top:0;font-size:16px">Verified quarantine actions</h2>
<table><thead><tr><th>Verified (UTC)</th><th>Alert</th><th>Indicator type</th><th>Indicator</th><th>Artifacts</th><th>Status</th><th>Webhook→verified</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></div>
<div class="card"><h2 style="margin-top:0;font-size:16px">Recent Alertmanager webhooks</h2>
<table><thead><tr><th>Received (UTC)</th><th>Status</th><th>Alerts</th></tr></thead><tbody>
{''.join(f"<tr><td>{escape(str(w.get('received_at_utc','')))}</td><td>{escape(str(w.get('status','')))}</td><td>{escape(', '.join(w.get('alerts') or []))}</td></tr>" for w in reversed(_webhooks[-10:])) or '<tr><td colspan="3">No webhooks recorded yet.</td></tr>'}
</tbody></table></div>
</main></body></html>"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "se-soc-responder/1.0"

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
        path = urllib.parse.urlparse(self.path).path
        if path == "/healthz":
            self._json(200, {"status": "ok", "service": "responder", "actions": len(_actions), "webhooks": len(_webhooks)})
        elif path == "/actions":
            self._json(200, {"actions": _actions, "webhooks": _webhooks})
        elif path in ("/", "/ui"):
            self._send(200, html_page().encode("utf-8"), "text/html; charset=utf-8")
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urllib.parse.urlparse(self.path).path
        if path not in ("/webhook", "/alerts"):
            self._json(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length <= 0 or length > 1_000_000:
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
        # Acknowledge first, then process asynchronously to keep Alertmanager webhook fast.
        threading.Thread(target=handle_webhook, args=(payload,), daemon=True).start()
        self._json(200, {"received": True})


def main() -> None:
    load_existing()
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"responder listening on 0.0.0.0:{PORT}; loki={LOKI_URL}; enforcement={ENFORCEMENT_URL}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
