#!/usr/bin/env python3
"""Send synthetic .eml artifacts listed in a manifest through the lab gateway."""
from __future__ import annotations

import argparse
import json
import smtplib
import sys
import time
from pathlib import Path
from typing import Any

from common import EVIDENCE, SMTP_HOST, SMTP_PORT, append_jsonl, read_jsonl, utc_iso


def send_manifest(
    manifest_path: Path,
    role: str,
    log_path: Path,
    *,
    delay: float = 0.0,
    host: str = SMTP_HOST,
    port: int = SMTP_PORT,
) -> dict[str, Any]:
    records = [r for r in read_jsonl(manifest_path) if r.get("sender_role") == role]
    sent = 0
    failed = 0
    first_started = None
    last_finished = None
    batch_started = utc_iso()

    def connect() -> smtplib.SMTP:
        return smtplib.SMTP(host=host, port=port, timeout=30, local_hostname=f"{role}.se-lab.test")

    conn: smtplib.SMTP | None = None
    for rec in records:
        started = utc_iso()
        if first_started is None:
            first_started = started
        eml_path = EVIDENCE / rec["eml_rel"]
        raw = eml_path.read_bytes()
        entry: dict[str, Any] = {
            "ts_utc": started,
            "phase": rec.get("phase"),
            "split": rec.get("split"),
            "artifact_id": rec["artifact_id"],
            "sender_role": role,
            "envelope_from": rec["envelope_from"],
            "rcpt_to": rec["rcpt_to"],
            "eml_rel": rec["eml_rel"],
            "ok": False,
        }
        for attempt in range(1, 5):
            try:
                if conn is None:
                    conn = connect()
                conn.sendmail(rec["envelope_from"], [rec["rcpt_to"]], raw)
                entry["ok"] = True
                entry["attempts"] = attempt
                sent += 1
                break
            except (smtplib.SMTPException, OSError) as exc:
                entry["error"] = f"{type(exc).__name__}: {exc}"
                entry["attempts"] = attempt
                try:
                    if conn is not None:
                        conn.close()
                except Exception:
                    pass
                conn = None
                time.sleep(0.5 * attempt)
        if not entry["ok"]:
            failed += 1
        finished = utc_iso()
        entry["finished_at_utc"] = finished
        last_finished = finished
        append_jsonl(log_path, entry)
        if delay:
            time.sleep(delay)

    if conn is not None:
        try:
            conn.quit()
        except Exception:
            pass

    summary = {
        "manifest": str(manifest_path),
        "role": role,
        "selected": len(records),
        "sent": sent,
        "failed": failed,
        "batch_started_utc": batch_started,
        "first_started_utc": first_started,
        "last_finished_utc": last_finished,
        "log": str(log_path),
    }
    return summary


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--manifest", required=True)
    ap.add_argument("--role", choices=["legit", "sim"], required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--delay", type=float, default=0.0)
    ap.add_argument("--summary-out", default=None)
    args = ap.parse_args()
    summary = send_manifest(Path(args.manifest), args.role, Path(args.log), delay=args.delay)
    if args.summary_out:
        Path(args.summary_out).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    if summary["failed"] > 0:
        sys.exit(2)


if __name__ == "__main__":
    main()
