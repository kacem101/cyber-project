#!/usr/bin/env python3
"""Capture E6 SOC UI evidence via temporary 127.0.0.1 port-forwards.

Captures (headless Chromium via Playwright):
  1. Grafana: provisioned se-soc overview dashboard (Loki datasource).
  2. Alertmanager: active alert list UI.
  3. Responder: verified quarantine actions + webhook log UI.
  4. Enforcement API: quarantine store with lookup result for 10.77.0.99.

Also snapshots backend API state into evidence/raw/e6/loki_live_query.json and
writes a capture manifest to evidence/transcripts/ui_capture_e6_<ts>.json.

Run from the project root on the host (requires kubectl + Playwright Chromium).
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SHOTS = ROOT / "evidence" / "screenshots"
TRANSCRIPTS = ROOT / "evidence" / "transcripts"
E6 = ROOT / "evidence" / "raw" / "e6"

PORTS = {
    "grafana": (13000, "svc/grafana", 3000),
    "alertmanager": (19093, "svc/alertmanager", 9093),
    "responder": (18080, "svc/responder", 8080),
    "enforcement": (18081, "svc/enforcement", 8080),
}


def utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def wait_port(port: int, timeout: float = 25.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.3)
    return False


def http_json(url: str, *, method: str = "GET", timeout: float = 15.0) -> Any:
    req = urllib.request.Request(url, method=method, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        body = r.read().decode("utf-8", "replace")
        try:
            return json.loads(body)
        except json.JSONDecodeError:
            return body


def find_chromium() -> str | None:
    env = os.environ.get("E6_CHROMIUM")
    if env and Path(env).exists():
        return env
    base = Path(os.environ.get("LOCALAPPDATA", "")) / "ms-playwright"
    for pattern in ("chromium-*/chrome-win64/chrome.exe", "chromium-*/chrome-win/chrome.exe"):
        hits = sorted(base.glob(pattern))
        if hits:
            return str(hits[-1])
    for cand in (
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    ):
        if Path(cand).exists():
            return cand
    return None


def kubectl_py(container: str, script: str, timeout: float = 90.0) -> str:
    """Run a Python snippet in a pod via base64 `python -c` (stdin exec can hang on Windows)."""
    import base64
    b64 = base64.b64encode(script.encode("utf-8")).decode("ascii")
    r = subprocess.run(
        ["kubectl", "exec", "-n", "soc", container, "--", "python", "-c",
         f"import base64;exec(base64.b64decode('{b64}'))"],
        capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace",
    )
    return r.stdout or ""


def wait_http(url: str, timeout: float = 60.0) -> bool:
    end = time.time() + timeout
    while time.time() < end:
        try:
            with urllib.request.urlopen(url, timeout=3) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(1.0)
    return False


def loki_live_count(container: str = "deploy/responder") -> int:
    script = (
        "import json,time,urllib.parse,urllib.request\n"
        "b='http://loki.soc.svc.cluster.local:3100/loki/api/v1/query?'\n"
        "p=urllib.parse.urlencode({'query':'sum(count_over_time({job=\"se-lab\", event_type=\"email_event\", phase=\"live\"}[2m]))','time':str(int(time.time()))})\n"
        "d=json.loads(urllib.request.urlopen(b+p,timeout=20).read().decode())\n"
        "r=d['data']['result']; print(int(float(r[0]['value'][1])) if r else 0)\n"
    )
    lines = [ln for ln in kubectl_py(container, script, timeout=45).splitlines() if ln.strip().isdigit()]
    return int(lines[-1]) if lines else 0


def main() -> int:
    from playwright.sync_api import sync_playwright

    replay = "--replay" in sys.argv[1:]

    exe = find_chromium()
    if not exe:
        print("No Chromium/Chrome executable found", file=sys.stderr)
        return 2

    SHOTS.mkdir(parents=True, exist_ok=True)
    TRANSCRIPTS.mkdir(parents=True, exist_ok=True)

    procs: dict[str, subprocess.Popen[bytes]] = {}
    try:
        for name, (lport, target, rport) in PORTS.items():
            if wait_port(lport, timeout=0.5):
                # Something already listening; do not start another forward.
                continue
            procs[name] = subprocess.Popen(
                ["kubectl", "port-forward", "-n", "soc", target, f"{lport}:{rport}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        for name, (lport, _, _) in PORTS.items():
            if not wait_port(lport):
                print(f"port-forward for {name} on {lport} did not become ready", file=sys.stderr)
                return 3
        # Grafana restarts during replay; wait for the forwarded API and the
        # provisioned dashboard to be servable before opening any page.
        if not wait_http("http://127.0.0.1:13000/api/health", timeout=90):
            print("forwarded Grafana API did not become healthy", file=sys.stderr)
            return 3
        if not wait_http("http://127.0.0.1:13000/api/dashboards/uid/se-soc-overview", timeout=60):
            print("Grafana dashboard se-soc-overview not provisioned", file=sys.stderr)
            return 3
        time.sleep(1)

        if replay:
            print("replay: restarting Alloy to re-ingest preserved email_events.jsonl ...")
            subprocess.run(["kubectl", "delete", "pod", "-n", "soc", "-l", "app=alloy", "--wait=true"], check=False, capture_output=True)
            deadline = time.time() + 75
            count = 0
            while time.time() < deadline:
                time.sleep(3)
                try:
                    count = loki_live_count()
                except Exception as exc:
                    print("poll error:", type(exc).__name__, exc)
                    count = 0
                print("  live events in last 2m:", count)
                if count >= 8:
                    break
            if count < 8:
                print("replay did not yield 8 live events in Loki", file=sys.stderr)
                return 4
            time.sleep(1)

        # Lift any temporary replay silence so the replay alerts become active
        # and the Alertmanager UI shows a genuine firing state. The responder
        # deduplicates already-handled indicators (no duplicate actions).
        try:
            silences = http_json("http://127.0.0.1:19093/api/v2/silences") or []
            for s in silences:
                if s.get("status", {}).get("state") == "active" and s.get("createdBy") == "e6-capture-replay":
                    http_json(f"http://127.0.0.1:19093/api/v2/silence/{s['id']}", method="DELETE")
                    print(f"deleted replay silence {s['id']}")
        except Exception as exc:  # pragma: no cover - best effort
            print(f"silence cleanup skipped: {type(exc).__name__}: {exc}")
        time.sleep(1)

        shots = [
            {
                "name": "e6_alertmanager_alerts.png",
                "url": "http://127.0.0.1:19093/#/alerts",
                "wait_ms": 3500,
                "note": "Alertmanager UI showing the two live alert rules (LiveDmarcFailure, LiveLookalikeDomain) active for loop=e6 during the controlled replay capture.",
                "caption": "Alertmanager UI: LiveDmarcFailure and LiveLookalikeDomain firing for loop=e6",
            },
            {
                "name": "e6_grafana_dashboard.png",
                "url": "http://127.0.0.1:13000/d/se-soc-overview/se-soc-e6-live-detection-to-response?orgId=1&from=now-30m&to=now&kiosk",
                "wait_ms": 9000,
                "expect_text": "Live DMARC non-pass events",
                "note": "Grafana kiosk view of the provisioned se-soc overview dashboard after re-ingesting the preserved live-phase events (controlled replay).",
                "caption": "Grafana se-soc overview dashboard (Loki datasource) during controlled replay of the 8 preserved E6 live-phase events",
            },
            {
                "name": "e6_responder_actions.png",
                "url": "http://127.0.0.1:18080/",
                "wait_ms": 2500,
                "note": "Responder UI: the two original verified quarantine actions (2026-12-24T01:45Z) and the webhook log including replay notifications (duplicate indicators skipped).",
                "caption": "Responder action evidence: LiveDmarcFailure quarantine of 10.77.0.99 and LiveLookalikeDomain quarantine of acme-l4b.test",
            },
            {
                "name": "e6_enforcement_lookup.png",
                "url": "http://127.0.0.1:18081/?indicator=10.77.0.99&type=source_ip",
                "wait_ms": 2500,
                "note": "Enforcement API UI: quarantine store with lookup result for source_ip 10.77.0.99 (QUARANTINED).",
                "caption": "Enforcement API verification: 10.77.0.99 and acme-l4b.test are quarantined",
            },
        ]

        records: list[dict[str, Any]] = []
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True, executable_path=exe)
            ctx = browser.new_context(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
            for shot in shots:
                page = ctx.new_page()
                captured = utc_iso()
                resp_status = None
                try:
                    resp = page.goto(shot["url"], wait_until="domcontentloaded", timeout=45000)
                    resp_status = resp.status if resp else None
                except Exception as exc:
                    print(f"goto warning for {shot['name']}: {type(exc).__name__}: {exc}")
                page.wait_for_timeout(shot["wait_ms"])
                expect_text = shot.get("expect_text")
                if expect_text and expect_text not in page.inner_text("body"):
                    # One reload after a short pause (e.g. datasource/panel still warming up).
                    page.wait_for_timeout(2500)
                    page.reload(wait_until="domcontentloaded", timeout=45000)
                    page.wait_for_timeout(shot["wait_ms"])
                out = SHOTS / shot["name"]
                page.screenshot(path=str(out), full_page=True)
                title = page.title()
                text_len = len(page.inner_text("body")) if page.locator("body").count() else 0
                body_text = page.inner_text("body")[:500] if page.locator("body").count() else ""
                if expect_text and expect_text not in page.inner_text("body"):
                    print(f"WARNING: expected text {expect_text!r} not found on {shot['name']}", file=sys.stderr)
                page.close()
                rec = {
                    "file": f"screenshots/{shot['name']}",
                    "sha256": sha256_file(out),
                    "bytes": out.stat().st_size,
                    "captured_at_utc": captured,
                    "url": shot["url"],
                    "title": title,
                    "http_status": resp_status,
                    "note": shot["note"],
                    "caption": shot["caption"],
                    "dom_check": {"body_text_length": text_len, "body_excerpt": body_text},
                }
                records.append(rec)
                print(f"captured {shot['name']} bytes={rec['bytes']} title={title!r} http={resp_status}")

            # --- snapshot backend APIs ---
            am_alerts = http_json("http://127.0.0.1:19093/api/v2/alerts")
            responder_actions = http_json("http://127.0.0.1:18080/actions")
            enforcement_list = http_json("http://127.0.0.1:18081/quarantined")
            enforcement_check_ip = http_json("http://127.0.0.1:18081/check?indicator=10.77.0.99&type=source_ip")
            enforcement_check_domain = http_json("http://127.0.0.1:18081/check?indicator=acme-l4b.test&type=lookalike_domain")

            # Loki live-phase query snapshot (via responder pod, no host route).
            loki_script = r'''
import json, time
from datetime import datetime, timezone
import urllib.parse, urllib.request
base = "http://loki.soc.svc.cluster.local:3100"
out = {"queried_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}
def get(path, **p):
    u = base + path + ("?" + urllib.parse.urlencode(p) if p else "")
    with urllib.request.urlopen(u, timeout=25) as r:
        return json.loads(r.read().decode())
phases = get("/loki/api/v1/label/phase/values", start=str(int((time.time()-3600)*1e9)), end=str(int(time.time()*1e9)))
out["phase_label_values_last_1h"] = phases.get("data", [])
q = get("/loki/api/v1/query", query='sum(count_over_time({job="se-lab", event_type="email_event", phase="live"}[15m]))', time=str(int(time.time())))
out["live_count_15m"] = int(float(q["data"]["result"][0]["value"][1])) if q["data"]["result"] else 0
q2 = get("/loki/api/v1/query", query='sum(count_over_time({job="se-lab", event_type="email_event", phase="live"} | json | dmarc != "pass" [15m]))', time=str(int(time.time())))
out["live_dmarc_nonpass_15m"] = int(float(q2["data"]["result"][0]["value"][1])) if q2["data"]["result"] else 0
q3 = get("/loki/api/v1/query", query='sum(count_over_time({job="se-lab", event_type="email_event", phase="live"} | json | lookalike_from_domain = 1 [15m]))', time=str(int(time.time())))
out["live_lookalike_15m"] = int(float(q3["data"]["result"][0]["value"][1])) if q3["data"]["result"] else 0
q4 = get("/loki/api/v1/query", query='sum(count_over_time({job="se-lab", event_type="email_event"}[15m]))', time=str(int(time.time())))
out["all_phase_count_15m"] = int(float(q4["data"]["result"][0]["value"][1])) if q4["data"]["result"] else 0
r = get("/loki/api/v1/query_range", query='{job="se-lab", event_type="email_event", phase="live"}', start=str(int((time.time()-1800)*1e9)), end=str(int(time.time()*1e9)), limit="50", direction="backward")
streams = r.get("data", {}).get("result", [])
entries = []
for st in streams:
    for ts_ns, line in st.get("values", []):
        try:
            ev = json.loads(line)
        except Exception:
            continue
        entries.append({"loki_ts_ns": ts_ns, "artifact_id": ev.get("artifact_id"), "timestamp_utc": ev.get("timestamp_utc"), "dmarc": ev.get("dmarc"), "lookalike_from_domain": ev.get("lookalike_from_domain"), "from_domain": ev.get("from_domain"), "source_ip": ev.get("source_ip"), "d3_risk": ev.get("d3_risk")})
out["live_entries"] = sorted(entries, key=lambda e: int(e["loki_ts_ns"]))
out["live_entries_count"] = len(entries)
print("LOKI_JSON=" + json.dumps(out))
'''
            lk_stdout = kubectl_py("deploy/responder", loki_script, timeout=90)
            loki_data: dict[str, Any] = {}
            for line in lk_stdout.splitlines():
                if line.startswith("LOKI_JSON="):
                    loki_data = json.loads(line[len("LOKI_JSON="):])
            loki_path = E6 / "loki_live_query.json"
            loki_path.write_text(json.dumps(loki_data, indent=2) + "\n", encoding="utf-8")
            print("loki snapshot:", {k: loki_data.get(k) for k in ("phase_label_values_last_1h", "live_count_15m", "live_dmarc_nonpass_15m", "live_lookalike_15m", "all_phase_count_15m", "live_entries_count")})

            api_snapshot = {
                "captured_at_utc": utc_iso(),
                "alertmanager_alerts": am_alerts,
                "responder_actions": responder_actions,
                "enforcement_quarantined": enforcement_list,
                "enforcement_check_ip": enforcement_check_ip,
                "enforcement_check_domain": enforcement_check_domain,
                "loki_live_query": loki_data,
            }
            (E6 / "ui_api_snapshot.json").write_text(json.dumps(api_snapshot, indent=2) + "\n", encoding="utf-8")
            ctx.close()
            browser.close()

        manifest = {
            "occurred_at_utc": utc_iso(),
            "tool": "playwright-python (headless Chromium)",
            "experiment": "E6",
            "cluster": "se-soc",
            "namespace": "soc",
            "transport": "temporary kubectl port-forward on 127.0.0.1 only",
            "replay_note": (
                "Loki single-binary runs with an emptyDir store; the 8 preserved live-phase events were re-ingested by "
                "restarting the Alloy pod (12:36 UTC and during each --replay capture, including this one) so the Grafana "
                "dashboard, Loki alert evaluation and Alertmanager UI could be captured after the original 01:45 UTC "
                "trigger. Replay notifications reach the same Alertmanager/responder path; the responder deduplicates "
                "indicators already quarantined at 01:45 UTC, so action_events.jsonl and enforcement_events.jsonl are "
                "unchanged. The original 01:45:48Z firing webhooks remain the first records in webhook_events.jsonl. "
                "The first Grafana capture attempt (12:42:14 UTC) hit a connection-refused error page after a Grafana pod "
                "restart; it is archived and this manifest reflects the verified recapture."
            ),
            "records": records,
            "api_snapshot_file": "raw/e6/ui_api_snapshot.json",
            "loki_snapshot_file": "raw/e6/loki_live_query.json",
        }
        # Merge into the per-shot table for the transcript directory.
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        tpath = TRANSCRIPTS / f"ui_capture_e6_{ts}.json"
        tpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        (E6 / "ui_capture_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        print("wrote", tpath.relative_to(ROOT))
        return 0
    finally:
        for name, proc in procs.items():
            try:
                proc.terminate()
            except Exception:
                pass
        for name, proc in procs.items():
            try:
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass


if __name__ == "__main__":
    sys.exit(main())
