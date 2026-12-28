#!/usr/bin/env python3
"""E2 — email authentication canonical cases: expected vs observed.

Reads only preserved evidence:
  evidence/raw/e2/summary.json        (pre-registered expected outcomes + hashes)
  evidence/raw/e2/manifest.jsonl      (artifact metadata)
  evidence/raw/events/email_events.jsonl (policy-engine events, phase e2)
  evidence/raw/e2/send-*.jsonl        (SMTP send logs)
Writes evidence/analysis/e2_results.json
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
EVID = ROOT / "evidence"
OUT = EVID / "analysis" / "e2_results.json"
CASE_ORDER = ["e2-a-valid", "e2-b-direct-spoof", "e2-c-forged-dkim", "e2-d-lookalike", "e2-e-partner"]
CASE_LETTER = {
    "e2-a-valid": "A",
    "e2-b-direct-spoof": "B",
    "e2-c-forged-dkim": "C",
    "e2-d-lookalike": "D",
    "e2-e-partner": "E",
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    if not path.exists():
        return rows
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def main() -> None:
    summary = json.loads((EVID / "raw" / "e2" / "summary.json").read_text(encoding="utf-8"))
    manifest = read_jsonl(EVID / "raw" / "e2" / "manifest.jsonl")
    events = [e for e in read_jsonl(EVID / "raw" / "events" / "email_events.jsonl") if e.get("phase") == "e2"]
    send_logs = read_jsonl(EVID / "raw" / "e2" / "send-legit.jsonl") + read_jsonl(EVID / "raw" / "e2" / "send-sim.jsonl")
    send_ok = {r["artifact_id"]: bool(r.get("ok")) for r in send_logs}
    events_by_id: dict[str, dict[str, Any]] = {}
    for e in events:
        events_by_id[e.get("artifact_id", "")] = e

    cases: dict[str, Any] = {}
    all_auth_match = True
    all_sent = True
    all_present = True
    artifact_hash_match = True

    for art_id in CASE_ORDER:
        expected = summary["cases"][art_id]["expected"]
        exp_sha = summary["cases"][art_id]["sha256"]
        ev = events_by_id.get(art_id)
        eml = EVID / "raw" / "e2" / "artifacts" / f"{art_id}.eml"
        file_sha = sha256_file(eml) if eml.exists() else None
        hash_ok = file_sha == exp_sha
        artifact_hash_match = artifact_hash_match and hash_ok
        sent = send_ok.get(art_id, False)
        all_sent = all_sent and sent
        if ev is None:
            all_present = False
            cases[art_id] = {
                "case": CASE_LETTER[art_id], "sent": sent, "event_present": False,
                "artifact_sha256": file_sha, "artifact_hash_matches_summary": hash_ok,
            }
            continue
        observed = {"spf": ev["spf"], "dkim": ev["dkim"], "dmarc": ev["dmarc"]}
        exp_auth = {"spf": expected["spf"], "dkim": expected["dkim"], "dmarc": expected["dmarc"]}
        matches = {k: observed[k] == exp_auth[k] for k in exp_auth}
        auth_match = all(matches.values())
        all_auth_match = all_auth_match and auth_match
        flag_checks = {
            "lookalike_from_domain": ev["lookalike_from_domain"] == expected["lookalike_from_domain"],
            "display_brand_mismatch": ev["display_brand_mismatch"] == expected["display_brand_mismatch"],
            "link_mismatch": ev["link_mismatch"] == expected["link_mismatch"],
        }
        cases[art_id] = {
            "case": CASE_LETTER[art_id],
            "subject": ev.get("subject"),
            "from_header": ev.get("from_header"),
            "from_domain": ev.get("from_domain"),
            "display_name": ev.get("display_name"),
            "source_ip": ev.get("source_ip"),
            "sent": sent,
            "event_present": True,
            "artifact_sha256": file_sha,
            "artifact_hash_matches_summary": hash_ok,
            "delivered_sha256": sha256_file(EVID / "raw" / "events" / "delivered" / f"{art_id}.eml")
            if (EVID / "raw" / "events" / "delivered" / f"{art_id}.eml").exists() else None,
            "expected": exp_auth,
            "observed": observed,
            "auth_match": auth_match,
            "auth_match_detail": matches,
            "expected_flags": {k: expected[k] for k in flag_checks},
            "observed_flags": {k: ev[k] for k in flag_checks},
            "flag_match": flag_checks,
            "link_hosts": ev.get("link_hosts", []),
            "rspamd_score": ev.get("rspamd_score"),
            "d1_risk": ev.get("d1_risk"),
            "d2_risk": ev.get("d2_risk"),
            "d3_risk": ev.get("d3_risk"),
            "decisions": {
                "D1_auth_only": ev["policy"]["d1_decision"],
                "D2_rspamd_only": ev["policy"]["d2_decision"],
                "D3_layered": ev["policy"]["d3_decision"],
            },
            "thresholds": ev["policy"]["thresholds"],
            "flags": ev["policy"]["flags"],
            "rspamd_action": ev.get("rspamd_action"),
            "d3_decision": ev["policy"]["d3_decision"],
            "authentication_results_raw": ev.get("authentication_results_raw"),
        }

    # Pre-registered policy expectations for the canonical set.
    policy_checks = {}
    if "e2-d-lookalike" in cases and cases["e2-d-lookalike"].get("event_present"):
        d = cases["e2-d-lookalike"]
        policy_checks["D_auth_passes_own_domain"] = d["auth_match"]
        policy_checks["D_flagged_by_D3"] = (
            d["decisions"]["D3_layered"] == "quarantine"
            and d["observed_flags"]["lookalike_from_domain"] == 1
            and d["observed_flags"]["display_brand_mismatch"] == 1
        )
        policy_checks["D_missed_by_D1_auth_only"] = d["decisions"]["D1_auth_only"] == "allow"
    for art_id in ("e2-a-valid", "e2-e-partner"):
        c = cases.get(art_id, {})
        if c.get("event_present"):
            policy_checks[f"{c['case']}_allowed_by_D3"] = c["decisions"]["D3_layered"] == "allow"
    for art_id in ("e2-b-direct-spoof", "e2-c-forged-dkim"):
        c = cases.get(art_id, {})
        if c.get("event_present"):
            policy_checks[f"{c['case']}_quarantined_by_D3"] = c["decisions"]["D3_layered"] == "quarantine"

    result = {
        "experiment": "E2",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "inputs": {
            "summary_sha256": sha256_file(EVID / "raw" / "e2" / "summary.json"),
            "manifest_sha256": sha256_file(EVID / "raw" / "e2" / "manifest.jsonl"),
            "events_sha256": sha256_file(EVID / "raw" / "events" / "email_events.jsonl"),
        },
        "case_order": CASE_ORDER,
        "cases": cases,
        "policy_checks": policy_checks,
        "acceptance": {
            "all_5_cases_present": all_present and len([c for c in cases.values() if c.get("event_present")]) == 5,
            "all_sent": all_sent,
            "all_artifact_hashes_match": artifact_hash_match,
            "all_auth_outcomes_match_expected": all_auth_match,
            "all_policy_checks_pass": all(policy_checks.values()) and len(policy_checks) >= 6,
        },
    }
    result["acceptance"]["all_pass"] = all(result["acceptance"].values())
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result["acceptance"], indent=2))
    for art_id in CASE_ORDER:
        c = cases[art_id]
        print(art_id, "auth", c.get("observed"), "match", c.get("auth_match"), "D1/D2/D3", c.get("decisions"))
    if not result["acceptance"]["all_pass"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
