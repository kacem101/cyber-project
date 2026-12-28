#!/usr/bin/env python3
"""Playwright evidence capture for E5 portal UI and E2 Mailpit message views.

Runs inside the isolated `browser-capture` container on se-lab-net.
- Portal screenshots use dataset=demo so they are excluded from E5 metrics.
- Mailpit screenshots show the E2 canonical messages with headers/auth results.
- Every capture writes a manifest record (URL, UTC, DOM checks, SHA-256).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from playwright.sync_api import sync_playwright

EVIDENCE = Path(os.environ.get("EVIDENCE_DIR", "/evidence"))
SHOTS = EVIDENCE / "screenshots"
PORTAL = os.environ.get("PORTAL_URL", "http://10.77.0.80:8080").rstrip("/")
MAILPIT = os.environ.get("MAILPIT_URL", "http://10.77.0.26:8025").rstrip("/")
VIEWPORT = {"width": 1366, "height": 900}


def utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def snap(page, name: str, records: list[dict[str, Any]], *, note: str = "") -> Path:
    path = SHOTS / name
    path.parent.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(path), full_page=True)
    rec = {
        "file": str(path.relative_to(EVIDENCE)).replace("\\", "/"),
        "sha256": sha256_file(path),
        "bytes": path.stat().st_size,
        "captured_at_utc": utc(),
        "url": page.url,
        "title": page.title(),
        "note": note,
    }
    records.append(rec)
    print(f"captured {rec['file']} ({rec['bytes']} bytes) url={rec['url']}", flush=True)
    return path


def mailpit_find_id(subject: str) -> str | None:
    data = json.loads(urllib.request.urlopen(f"{MAILPIT}/api/v1/messages?limit=1000", timeout=15).read())
    for msg in data.get("messages", []):
        if msg.get("Subject") == subject:
            return str(msg.get("ID"))
    return None


def capture_portal(browser, records: list[dict[str, Any]]) -> None:
    context = browser.new_context(viewport=VIEWPORT, device_scale_factor=1)
    page = context.new_page()
    q = "agent_id=DEMO-001&arm=control&cycle=0&replication=0&dataset=demo"
    notice_url = f"{PORTAL}/notice?{q}"
    page.goto(notice_url, wait_until="networkidle")
    page.wait_for_selector("text=SIMULATION")
    dom_check = page.evaluate(
        """() => ({
            inputs: document.querySelectorAll('input, textarea, select').length,
            forms: document.querySelectorAll('form').length,
            passwordFields: document.querySelectorAll('input[type=password]').length,
            clickLink: !!document.querySelector('#open-training'),
            reportLink: !!document.querySelector('#report-notice'),
            simulationBanner: (document.querySelector('.sim')?.innerText || '').includes('SIMULATION'),
            bodyText: document.body.innerText
        })"""
    )
    snap(page, "e5_portal_notice.png", records, note="Portal notice page (dataset=demo). No credential fields.")
    records[-1]["dom_check"] = {k: v for k, v in dom_check.items() if k != "bodyText"}
    records[-1]["dom_check"]["noCredentialFields"] = (
        dom_check["inputs"] == 0 and dom_check["forms"] == 0 and dom_check["passwordFields"] == 0
    )

    # Training link -> click event (demo)
    page.click("#open-training")
    page.wait_for_load_state("networkidle")
    page.wait_for_selector("text=Security awareness module")
    snap(page, "e5_portal_training.png", records, note="Training module page after clicking Open training module (dataset=demo).")

    # Back to notice, then report link -> report confirmation page (demo)
    page.goto(notice_url, wait_until="networkidle")
    page.click("#report-notice")
    page.wait_for_load_state("networkidle")
    page.wait_for_selector("text=Report received")
    dom_report = page.evaluate(
        """() => ({
            inputs: document.querySelectorAll('input, textarea, select').length,
            forms: document.querySelectorAll('form').length,
            bodyText: document.body.innerText
        })"""
    )
    snap(page, "e5_portal_report_confirmation.png", records, note="Report confirmation page after clicking Report to security (dataset=demo).")
    records[-1]["dom_check"] = {"inputs": dom_report["inputs"], "forms": dom_report["forms"]}
    context.close()


def capture_mailpit(browser, records: list[dict[str, Any]], cases: list[tuple[str, str]]) -> None:
    context = browser.new_context(viewport=VIEWPORT, device_scale_factor=1)
    page = context.new_page()
    for name, subject in cases:
        mid = mailpit_find_id(subject)
        if not mid:
            records.append({"file": None, "error": f"Mailpit message not found for subject: {subject}", "captured_at_utc": utc()})
            print(f"WARN mailpit message not found: {subject}", flush=True)
            continue
        # Try known Mailpit client routes until the message content renders.
        loaded = False
        last_err = ""
        for route in (f"/view/{mid}", f"/#/view/{mid}", f"/#/message/{mid}", f"/message/{mid}"):
            try:
                page.goto(f"{MAILPIT}{route}", wait_until="networkidle")
                page.wait_for_timeout(1200)
                body = page.inner_text("body")
                if subject in body or "Authentication-Results" in body:
                    loaded = True
                    break
                last_err = f"route {route} did not show subject"
            except Exception as exc:  # keep trying
                last_err = f"{route}: {type(exc).__name__}: {exc}"
        if not loaded:
            records.append({"file": None, "error": f"could not render Mailpit message {mid}: {last_err}", "captured_at_utc": utc()})
            print(f"WARN could not render Mailpit {mid}: {last_err}", flush=True)
            continue
        # Try to reveal full headers/auth results using UI controls when present.
        for selector in ("text=Headers", "button:has-text('Headers')", "a:has-text('Headers')", "text=Raw", "text=Show headers"):
            try:
                loc = page.locator(selector).first
                if loc.count() > 0 and loc.is_visible():
                    loc.click(timeout=1500)
                    page.wait_for_timeout(400)
                    break
            except Exception:
                continue
        page.wait_for_timeout(500)
        snap(page, name, records, note=f"Mailpit UI view of E2 case message (mailpit id {mid}, subject {subject!r}).")
        records[-1]["mailpit_id"] = mid
        records[-1]["contains_authentication_results"] = "Authentication-Results" in page.inner_text("body")
    context.close()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--portal", action="store_true", help="capture portal UI screenshots (E5)")
    ap.add_argument("--mailpit", action="store_true", help="capture Mailpit E2 message screenshots")
    ap.add_argument("--all", action="store_true")
    args = ap.parse_args()
    do_portal = args.portal or args.all or not (args.portal or args.mailpit)
    do_mailpit = args.mailpit or args.all

    records: list[dict[str, Any]] = []
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, args=["--no-sandbox", "--disable-dev-shm-usage"])
        try:
            if do_portal:
                capture_portal(browser, records)
            if do_mailpit:
                capture_mailpit(
                    browser,
                    records,
                    [
                        ("e2_case_b_direct_spoof_mailpit.png", "Urgent: updated travel policy"),
                        ("e2_case_d_lookalike_mailpit.png", "Shared document: training update"),
                    ],
                )
        finally:
            browser.close()

    out = EVIDENCE / "transcripts" / f"ui_capture_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({"captured_at_utc": utc(), "tool": "playwright-python", "records": records}, indent=2) + "\n", encoding="utf-8")
    print(f"manifest {out}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
