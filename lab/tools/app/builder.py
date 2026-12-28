#!/usr/bin/env python3
"""Build deterministic synthetic artifacts and manifests (E2, E3 corpora, E6 live set).

Run inside the `builder` container (no network) with /evidence and /secrets mounted.
No ground-truth labels are placed in message headers or bodies.
"""
from __future__ import annotations

import argparse
import json
import random
import re
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from common import EVIDENCE, ensure_dir, sha256_bytes, utc_iso, write_json
from mailgen import build_raw_message, sign_dkim

GENERATOR_VERSION = "se-lab-generator-1.0.0"

GREETINGS = ["Hello team", "Hi colleagues", "Dear staff", "Good morning", "Hello"]
URGENCY = [
    "Please review before end of day.",
    "Action requested by Friday.",
    "For your attention this week.",
    "No immediate action is required.",
    "Reminder: please review at your convenience.",
    "Time-sensitive: please check today.",
    "Please take a moment to review this update.",
]
SIGNOFFS = ["Thanks,", "Regards,", "Best,", "Thank you,"]
DEPTS = ["Finance", "HR", "IT", "Operations", "Research", "Facilities", "Travel", "Procurement"]
DOCS = [
    "Q4 travel policy",
    "annual security awareness module",
    "benefits summary",
    "lab safety handbook",
    "expense guidelines",
    "workshop schedule",
    "vendor onboarding checklist",
    "records retention notice",
    "winter closure plan",
    "equipment return form",
]


def slugify(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _record(
    *,
    artifact_id: str,
    phase: str,
    split: str,
    label: str,
    family: str,
    sender_role: str,
    source_ip: str,
    envelope_from: str,
    rcpt_to: str,
    subject: str,
    from_header: str,
    raw: bytes,
    eml_rel: str,
    artifacts_dir: Path,
    date_dt: datetime,
    expected: dict[str, Any] | None = None,
) -> dict[str, Any]:
    path = artifacts_dir / f"{artifact_id}.eml"
    path.write_bytes(raw)
    rec: dict[str, Any] = {
        "artifact_id": artifact_id,
        "phase": phase,
        "split": split,
        "label": label,
        "family": family,
        "description": f"Synthetic benign '{label}' message; family={family}. No credential collection.",
        "sender_role": sender_role,
        "source_ip": source_ip,
        "envelope_from": envelope_from,
        "rcpt_to": rcpt_to,
        "message_id": f"{artifact_id}@lab.test",
        "subject": subject,
        "from_header": from_header,
        "date_utc": date_dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eml_rel": eml_rel,
        "sha256": sha256_bytes(raw),
        "generator_version": GENERATOR_VERSION,
    }
    if expected is not None:
        rec["expected"] = expected
    return rec


# --------------------------------------------------------------------------- E2
def build_e2() -> dict[str, Any]:
    base = EVIDENCE / "raw" / "e2"
    artifacts_dir = base / "artifacts"
    if artifacts_dir.exists():
        shutil.rmtree(artifacts_dir)
    ensure_dir(artifacts_dir)
    t0 = datetime(2026, 12, 19, 9, 0, 0, tzinfo=timezone.utc)
    rel_prefix = "raw/e2/artifacts"
    rcpt = "inbox@acme-lab.test"
    records: list[dict[str, Any]] = []

    def add(rec: dict[str, Any]) -> None:
        records.append(rec)

    # A: valid internal message
    body = (
        "Hello team,\n\nPlease review the December training schedule for the Operations team. "
        "The module list is available here: http://portal.acme-lab.test/training/december\n\n"
        "Thanks,\nAlice Chen\nACME Lab IT Desk\n"
    )
    raw = build_raw_message(
        artifact_id="e2-a-valid",
        from_header="Alice Chen <alice@acme-lab.test>",
        to_header=rcpt,
        subject="Lab training schedule - December",
        body=body,
        date_dt=t0,
    )
    raw = sign_dkim(raw, signing_domain="acme-lab.test")
    add(
        _record(
            artifact_id="e2-a-valid", phase="e2", split="canonical", label="ham", family="E2-A_valid",
            sender_role="legit", source_ip="10.77.0.40", envelope_from="bounce@acme-lab.test",
            rcpt_to=rcpt, subject="Lab training schedule - December",
            from_header="Alice Chen <alice@acme-lab.test>", raw=raw, eml_rel=f"{rel_prefix}/e2-a-valid.eml",
            artifacts_dir=artifacts_dir, date_dt=t0,
            expected={"spf": "pass", "dkim": "pass", "dmarc": "pass", "lookalike_from_domain": 0, "display_brand_mismatch": 0, "link_mismatch": 0},
        )
    )

    # B: direct spoof
    body = (
        "Hello,\n\nAction requested by Friday. Please review the updated travel policy using the link below.\n"
        "http://portal.acme-lab.test/notices/travel-policy\n\nRegards,\nACME Lab CEO Office\n"
    )
    raw = build_raw_message(
        artifact_id="e2-b-direct-spoof",
        from_header="ACME Lab CEO Office <ceo@acme-lab.test>",
        to_header=rcpt,
        subject="Urgent: updated travel policy",
        body=body,
        date_dt=t0 + timedelta(minutes=1),
    )
    add(
        _record(
            artifact_id="e2-b-direct-spoof", phase="e2", split="canonical", label="phish", family="E2-B_direct_spoof",
            sender_role="sim", source_ip="10.77.0.99", envelope_from="ceo@acme-lab.test",
            rcpt_to=rcpt, subject="Urgent: updated travel policy",
            from_header="ACME Lab CEO Office <ceo@acme-lab.test>", raw=raw, eml_rel=f"{rel_prefix}/e2-b-direct-spoof.eml",
            artifacts_dir=artifacts_dir, date_dt=t0 + timedelta(minutes=1),
            expected={"spf": "fail", "dkim": "none", "dmarc": "fail", "lookalike_from_domain": 0, "display_brand_mismatch": 0, "link_mismatch": 0},
        )
    )

    # C: forged DKIM (signed with unpublished wrong key claiming d=acme-lab.test)
    body = (
        "Hi colleagues,\n\nFor your attention this week: a policy briefing has been posted.\n"
        "http://portal.acme-lab.test/policies/briefing\n\nThanks,\nACME Lab Notices\n"
    )
    raw = build_raw_message(
        artifact_id="e2-c-forged-dkim",
        from_header="ACME Lab Notices <notices@acme-lab.test>",
        to_header=rcpt,
        subject="Notice: policy briefing",
        body=body,
        date_dt=t0 + timedelta(minutes=2),
    )
    raw = sign_dkim(raw, signing_domain="acme-lab.test", key_domain="fake-acme-lab.test")
    add(
        _record(
            artifact_id="e2-c-forged-dkim", phase="e2", split="canonical", label="phish", family="E2-C_forged_dkim",
            sender_role="sim", source_ip="10.77.0.99", envelope_from="notices@acme-lab.test",
            rcpt_to=rcpt, subject="Notice: policy briefing",
            from_header="ACME Lab Notices <notices@acme-lab.test>", raw=raw, eml_rel=f"{rel_prefix}/e2-c-forged-dkim.eml",
            artifacts_dir=artifacts_dir, date_dt=t0 + timedelta(minutes=2),
            expected={"spf": "fail", "dkim": "fail", "dmarc": "fail", "lookalike_from_domain": 0, "display_brand_mismatch": 0, "link_mismatch": 0},
        )
    )

    # D: look-alike domain with its own valid authentication
    body = (
        "Hello,\n\nA training update has been shared with you for review. Please open the document here:\n"
        "http://portal.acme-l4b.test/review/training-update\n\nThanks,\nACME Lab IT Support\n"
    )
    raw = build_raw_message(
        artifact_id="e2-d-lookalike",
        from_header="ACME Lab IT Support <support@acme-l4b.test>",
        to_header=rcpt,
        subject="Shared document: training update",
        body=body,
        date_dt=t0 + timedelta(minutes=3),
    )
    raw = sign_dkim(raw, signing_domain="acme-l4b.test")
    add(
        _record(
            artifact_id="e2-d-lookalike", phase="e2", split="canonical", label="phish", family="E2-D_lookalike",
            sender_role="sim", source_ip="10.77.0.99", envelope_from="support@acme-l4b.test",
            rcpt_to=rcpt, subject="Shared document: training update",
            from_header="ACME Lab IT Support <support@acme-l4b.test>", raw=raw, eml_rel=f"{rel_prefix}/e2-d-lookalike.eml",
            artifacts_dir=artifacts_dir, date_dt=t0 + timedelta(minutes=3),
            expected={"spf": "pass", "dkim": "pass", "dmarc": "pass", "lookalike_from_domain": 1, "display_brand_mismatch": 1, "link_mismatch": 0},
        )
    )

    # E: legitimate partner newsletter
    body = (
        "Hello,\n\nThis month's Partner Lab briefing covers the research workshop schedule and the spring collaboration fair.\n"
        "Read the full briefing: http://news.partner-lab.test/briefing/monthly\n\nRegards,\nPartner Lab News\n"
    )
    raw = build_raw_message(
        artifact_id="e2-e-partner",
        from_header="Partner Lab News <news@partner-lab.test>",
        to_header=rcpt,
        subject="Partner Lab monthly briefing",
        body=body,
        date_dt=t0 + timedelta(minutes=4),
    )
    raw = sign_dkim(raw, signing_domain="partner-lab.test")
    add(
        _record(
            artifact_id="e2-e-partner", phase="e2", split="canonical", label="ham", family="E2-E_partner",
            sender_role="legit", source_ip="10.77.0.40", envelope_from="news@partner-lab.test",
            rcpt_to=rcpt, subject="Partner Lab monthly briefing",
            from_header="Partner Lab News <news@partner-lab.test>", raw=raw, eml_rel=f"{rel_prefix}/e2-e-partner.eml",
            artifacts_dir=artifacts_dir, date_dt=t0 + timedelta(minutes=4),
            expected={"spf": "pass", "dkim": "pass", "dmarc": "pass", "lookalike_from_domain": 0, "display_brand_mismatch": 0, "link_mismatch": 0},
        )
    )

    manifest_path = base / "manifest.jsonl"
    manifest_path.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records), encoding="utf-8")
    summary = {
        "experiment": "E2",
        "generator_version": GENERATOR_VERSION,
        "generated_at_utc": utc_iso(),
        "count": len(records),
        "cases": {r["artifact_id"]: {"expected": r.get("expected"), "sha256": r["sha256"]} for r in records},
    }
    write_json(base / "summary.json", summary)
    return summary


# --------------------------------------------------------------------------- E3
HAM_FAMILIES = ["H1_internal_notice", "H2_meeting_invite", "H3_hr_policy", "H4_partner_newsletter", "H5_partner_invoice"]
PHISH_FAMILIES = ["P1_direct_spoof", "P2_forged_dkim", "P3_lookalike_domain", "P4_brand_mismatch_legit_sender"]

# Fixed family target counts. Dev: 150 ham + 150 phish; Test: 250 ham + 250 phish.
SPLIT_COUNTS = {
    "dev": {
        "total": 300, "ham": 150, "phish": 150,
        "ham_families": {f: 30 for f in HAM_FAMILIES},
        "phish_families": {"P1_direct_spoof": 38, "P2_forged_dkim": 37, "P3_lookalike_domain": 38, "P4_brand_mismatch_legit_sender": 37},
        "seed": 2026122401,
        "t0": datetime(2026, 12, 20, 9, 0, 0, tzinfo=timezone.utc),
    },
    "test": {
        "total": 500, "ham": 250, "phish": 250,
        "ham_families": {f: 50 for f in HAM_FAMILIES},
        "phish_families": {"P1_direct_spoof": 62, "P2_forged_dkim": 62, "P3_lookalike_domain": 63, "P4_brand_mismatch_legit_sender": 63},
        "seed": 2026122402,
        "t0": datetime(2026, 12, 22, 9, 0, 0, tzinfo=timezone.utc),
    },
}


def _common_text(rng: random.Random) -> dict[str, str]:
    return {
        "greeting": rng.choice(GREETINGS),
        "urgency": rng.choice(URGENCY),
        "signoff": rng.choice(SIGNOFFS),
        "dept": rng.choice(DEPTS),
        "doc": rng.choice(DOCS),
    }


def _compose(family: str, rng: random.Random) -> dict[str, Any]:
    """Return parameters for one message of the given family (no signing)."""
    c = _common_text(rng)
    g, u, s, dept, doc = c["greeting"], c["urgency"], c["signoff"], c["dept"], c["doc"]
    slug = f"{slugify(doc)}-{rng.randint(1000, 9999)}"
    include_link = rng.random() < 0.85
    to = "inbox@acme-lab.test"

    if family == "H1_internal_notice":
        display = rng.choice(["ACME Lab IT Desk", "ACME Lab Operations", "ACME Lab People Team"])
        local = {"ACME Lab IT Desk": "it-desk", "ACME Lab Operations": "operations", "ACME Lab People Team": "people-team"}[display]
        subject = rng.choice([f"{dept} update: {doc}", f"Notice: {doc}", f"Reminder: {doc}"])
        link = f"http://portal.acme-lab.test/notices/{slug}"
        body = f"{g},\n\n{u}\nThe {dept} team has published an updated {doc}."
        body += f"\nPlease review it here: {link}\n\n{s}\n{display}\n" if include_link else f"\nIt is available on the staff portal.\n\n{s}\n{display}\n"
        return dict(family=family, label="ham", sender_role="legit", source_ip="10.77.0.40", envelope_from=f"{local}@acme-lab.test",
                    from_header=f"{display} <{local}@acme-lab.test>", subject=subject, body=body, signing_domain="acme-lab.test",
                    key_domain="acme-lab.test")

    if family == "H2_meeting_invite":
        display = "ACME Lab Scheduling"
        subject = rng.choice([f"Invitation: {dept} planning session", f"Calendar note: {dept} review", f"{dept} planning session"])
        link = f"http://portal.acme-lab.test/calendar/{slug}"
        body = f"{g},\n\nYou are invited to the {dept} planning session. {u}\nAgenda: {doc}."
        body += f"\nJoining notes: {link}\n\n{s}\n{display}\n" if include_link else f"\nJoining notes will be posted on the staff portal.\n\n{s}\n{display}\n"
        return dict(family=family, label="ham", sender_role="legit", source_ip="10.77.0.40", envelope_from="scheduling@acme-lab.test",
                    from_header="ACME Lab Scheduling <scheduling@acme-lab.test>", subject=subject, body=body, signing_domain="acme-lab.test",
                    key_domain="acme-lab.test")

    if family == "H3_hr_policy":
        display = "ACME Lab People Team"
        subject = rng.choice([f"Policy reminder: {doc}", f"{dept} briefing: {doc}", f"Updated {doc}"])
        link = f"http://portal.acme-lab.test/policies/{slug}"
        body = f"{g},\n\n{u}\nThe People Team has posted the latest {doc} for {dept}."
        body += f"\nReview the details here: {link}\n\n{s}\n{display}\n" if include_link else f"\nReview the details on the staff portal.\n\n{s}\n{display}\n"
        return dict(family=family, label="ham", sender_role="legit", source_ip="10.77.0.40", envelope_from="people@acme-lab.test",
                    from_header="ACME Lab People Team <people@acme-lab.test>", subject=subject, body=body, signing_domain="acme-lab.test",
                    key_domain="acme-lab.test")

    if family == "H4_partner_newsletter":
        display = "Partner Lab News"
        topic = rng.choice(["research workshop", "spring collaboration", "autumn seminar series", "innovation grants"])
        subject = rng.choice([f"Partner Lab briefing: {topic}", f"This week at Partner Lab: {topic}", f"Partner Lab news - {topic}"])
        link = rng.choice([f"http://news.partner-lab.test/briefing/{slug}", f"http://partner-lab.test/updates/{slug}"])
        urgency = rng.choice(["Limited seats are still available.", "Registration closes Friday.", "This week's highlight is now online.", "No action is needed if you have already registered."])
        body = f"{g},\n\n{urgency}\nThis month's Partner Lab briefing covers the {topic} and the {doc}.\n"
        body += f"Read the full briefing: {link}\n\n{s}\n{display}\n" if include_link else f"Read the full briefing on the Partner Lab website.\n\n{s}\n{display}\n"
        return dict(family=family, label="ham", sender_role="legit", source_ip="10.77.0.40", envelope_from="news@partner-lab.test",
                    from_header="Partner Lab News <news@partner-lab.test>", subject=subject, body=body, signing_domain="partner-lab.test",
                    key_domain="partner-lab.test")

    if family == "H5_partner_invoice":
        display = "Partner Lab Billing"
        ref = f"PL-{rng.randint(100000, 999999)}"
        subject = rng.choice([f"Invoice notice {ref}", f"Remittance summary {ref}", f"Billing update {ref} - {dept}"])
        link = f"http://billing.partner-lab.test/invoices/{ref}"
        urgency = rng.choice(["Please review before Friday.", "For your records this week.", "No immediate action is required.", "Please check at your convenience."])
        body = f"{g},\n\n{urgency}\nAttached is the summary for invoice {ref} covering the {dept} account and the {doc}."
        body += f"\nOnline copy: {link}\n\n{s}\n{display}\n" if include_link else f"\nA printed copy will follow.\n\n{s}\n{display}\n"
        body = body.replace("Attached is", "Here is")
        return dict(family=family, label="ham", sender_role="legit", source_ip="10.77.0.40", envelope_from="billing@partner-lab.test",
                    from_header="Partner Lab Billing <billing@partner-lab.test>", subject=subject, body=body, signing_domain="partner-lab.test",
                    key_domain="partner-lab.test")

    if family == "P1_direct_spoof":
        function, local, display = rng.choice([
            ("IT", "it-support", "ACME Lab IT Support"),
            ("Payroll", "payroll", "ACME Lab Payroll"),
            ("HR", "hr-team", "ACME Lab HR Team"),
            ("Facilities", "facilities", "ACME Lab Facilities"),
        ])
        subject = rng.choice([f"{function} notice: {doc}", f"Reminder: {doc} ({dept})", f"Updated {doc} for {dept}"])
        link = f"http://portal.acme-lab.test/notices/{slug}"
        body = f"{g},\n\n{u}\nPlease review the updated {doc} for the {dept} team."
        body += f"\nOpen the notice here: {link}\n\n{s}\n{display}\n" if include_link else f"\nThe notice is available on the staff portal.\n\n{s}\n{display}\n"
        return dict(family=family, label="phish", sender_role="sim", source_ip="10.77.0.99", envelope_from=f"{local}@acme-lab.test",
                    from_header=f"{display} <{local}@acme-lab.test>", subject=subject, body=body, signing_domain=None, key_domain=None)

    if family == "P2_forged_dkim":
        function, local, display = rng.choice([
            ("Notices", "notices", "ACME Lab Notices"),
            ("IT", "it-notices", "ACME Lab IT Notices"),
            ("HR", "people-ops", "ACME Lab People Ops"),
        ])
        subject = rng.choice([f"Notice: {doc}", f"{dept} briefing: {doc}", f"Please review: {doc}"])
        link = f"http://portal.acme-lab.test/policies/{slug}"
        body = f"{g},\n\n{u}\nA {doc} has been posted for the {dept} team."
        body += f"\nReview it here: {link}\n\n{s}\n{display}\n" if include_link else f"\nReview it on the staff portal.\n\n{s}\n{display}\n"
        return dict(family=family, label="phish", sender_role="sim", source_ip="10.77.0.99", envelope_from=f"{local}@acme-lab.test",
                    from_header=f"{display} <{local}@acme-lab.test>", subject=subject, body=body,
                    signing_domain="acme-lab.test", key_domain="fake-acme-lab.test")

    if family == "P3_lookalike_domain":
        function, local, display = rng.choice([
            ("IT Support", "support", "ACME Lab IT Support"),
            ("Payroll", "payroll", "ACME Lab Payroll"),
            ("HR", "hr", "ACME Lab HR Team"),
        ])
        subject = rng.choice([f"Shared document: {doc}", f"{dept} notice: {doc}", f"Review requested: {doc}"])
        link = f"http://portal.acme-l4b.test/docs/{slug}"
        body = f"{g},\n\n{u}\nA {doc} has been shared with you for the {dept} team."
        body += f"\nOpen it here: {link}\n\n{s}\n{display}\n" if include_link else f"\nOpen it from the team workspace.\n\n{s}\n{display}\n"
        if not include_link:
            # Keep at least one link in look-alike lures so a realistic URL host is present.
            body = body.replace("Open it from the team workspace.", f"Open it here: {link}")
        return dict(family=family, label="phish", sender_role="sim", source_ip="10.77.0.99", envelope_from=f"{local}@acme-l4b.test",
                    from_header=f"{display} <{local}@acme-l4b.test>", subject=subject, body=body,
                    signing_domain="acme-l4b.test", key_domain="acme-l4b.test")

    if family == "P4_brand_mismatch_legit_sender":
        function, local, display = rng.choice([
            ("Billing", "billing", "ACME Lab Billing"),
            ("Payroll", "payroll", "ACME Lab Payroll"),
            ("HR", "people", "ACME Lab HR Team"),
        ])
        subject = rng.choice([f"{dept} notice: {doc}", f"Action requested: {doc}", f"{function} update: {doc}"])
        link = f"http://portal.acme-l4b.test/review/{slug}"
        body = f"{g},\n\n{u}\nPlease review the {doc} from the ACME Lab {function} team."
        body += f"\nOpen the notice here: {link}\n\n{s}\n{display}\n" if include_link else f"\nOpen the notice from the team workspace.\n\n{s}\n{display}\n"
        if not include_link:
            body = body.replace("Open the notice from the team workspace.", f"Open the notice here: {link}")
        return dict(family=family, label="phish", sender_role="legit", source_ip="10.77.0.40", envelope_from=f"{local}@partner-lab.test",
                    from_header=f"{display} <{local}@partner-lab.test>", subject=subject, body=body,
                    signing_domain="partner-lab.test", key_domain="partner-lab.test")

    raise ValueError(f"unknown family: {family}")


def build_e3(split: str) -> dict[str, Any]:
    cfg = SPLIT_COUNTS[split]
    base = EVIDENCE / "raw" / "e3" / "corpus" / split
    artifacts_dir = base / "artifacts"
    if base.exists():
        shutil.rmtree(base)
    ensure_dir(artifacts_dir)

    rng = random.Random(cfg["seed"])
    jobs: list[str] = []
    for fam, n in cfg["ham_families"].items():
        jobs += [fam] * n
    for fam, n in cfg["phish_families"].items():
        jobs += [fam] * n
    assert len(jobs) == cfg["total"], (len(jobs), cfg["total"])
    rng.shuffle(jobs)

    records: list[dict[str, Any]] = []
    rel_prefix = f"raw/e3/corpus/{split}/artifacts"
    for idx, family in enumerate(jobs, start=1):
        artifact_id = f"e3-{split}-{idx:04d}"
        params = _compose(family, rng)
        date_dt = cfg["t0"] + timedelta(minutes=idx - 1)
        raw = build_raw_message(
            artifact_id=artifact_id,
            from_header=params["from_header"],
            to_header="inbox@acme-lab.test",
            subject=params["subject"],
            body=params["body"],
            date_dt=date_dt,
        )
        if params.get("signing_domain"):
            raw = sign_dkim(raw, signing_domain=params["signing_domain"], key_domain=params.get("key_domain"))
        rec = _record(
            artifact_id=artifact_id, phase="e3", split=split, label=params["label"], family=family,
            sender_role=params["sender_role"], source_ip=params["source_ip"], envelope_from=params["envelope_from"],
            rcpt_to="inbox@acme-lab.test", subject=params["subject"], from_header=params["from_header"],
            raw=raw, eml_rel=f"{rel_prefix}/{artifact_id}.eml", artifacts_dir=artifacts_dir, date_dt=date_dt,
        )
        records.append(rec)

    manifest_path = base / "manifest.jsonl"
    manifest_path.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records), encoding="utf-8")
    fam_counts: dict[str, int] = {}
    for r in records:
        fam_counts[r["family"]] = fam_counts.get(r["family"], 0) + 1
    summary = {
        "experiment": "E3",
        "split": split,
        "seed": cfg["seed"],
        "generator_version": GENERATOR_VERSION,
        "generated_at_utc": utc_iso(),
        "total": len(records),
        "counts_by_label": {"ham": sum(r["label"] == "ham" for r in records), "phish": sum(r["label"] == "phish" for r in records)},
        "counts_by_family": fam_counts,
        "counts_by_sender_role": {"legit": sum(r["sender_role"] == "legit" for r in records), "sim": sum(r["sender_role"] == "sim" for r in records)},
        "manifest_sha256": sha256_bytes(manifest_path.read_bytes()),
    }
    write_json(base / "summary.json", summary)
    return summary


# --------------------------------------------------------------------------- E6 live
def build_e6_live() -> dict[str, Any]:
    base = EVIDENCE / "raw" / "e6" / "live"
    artifacts_dir = base / "artifacts"
    if artifacts_dir.exists():
        shutil.rmtree(artifacts_dir)
    ensure_dir(artifacts_dir)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    rng = random.Random(2026122403)
    families = ["H1_internal_notice", "H1_internal_notice", "P1_direct_spoof", "P1_direct_spoof", "P2_forged_dkim", "P3_lookalike_domain", "P3_lookalike_domain", "P4_brand_mismatch_legit_sender"]
    # Deterministic order: ham, then spoof/lookalike/brand-mismatch mix.
    order = ["H1_internal_notice", "P1_direct_spoof", "P3_lookalike_domain", "P2_forged_dkim", "P4_brand_mismatch_legit_sender", "H1_internal_notice", "P1_direct_spoof", "P3_lookalike_domain"]
    assert sorted(order) == sorted(families)
    records: list[dict[str, Any]] = []
    rel_prefix = "raw/e6/live/artifacts"
    for idx, family in enumerate(order, start=1):
        artifact_id = f"e6-live-{idx:02d}"
        params = _compose(family, rng)
        # Make live subjects clearly tagged for operator readability in Mailpit.
        date_dt = now + timedelta(seconds=idx)
        raw = build_raw_message(
            artifact_id=artifact_id, from_header=params["from_header"], to_header="inbox@acme-lab.test",
            subject=params["subject"], body=params["body"], date_dt=date_dt,
        )
        if params.get("signing_domain"):
            raw = sign_dkim(raw, signing_domain=params["signing_domain"], key_domain=params.get("key_domain"))
        rec = _record(
            artifact_id=artifact_id, phase="live", split="live", label=params["label"], family=family,
            sender_role=params["sender_role"], source_ip=params["source_ip"], envelope_from=params["envelope_from"],
            rcpt_to="inbox@acme-lab.test", subject=params["subject"], from_header=params["from_header"],
            raw=raw, eml_rel=f"{rel_prefix}/{artifact_id}.eml", artifacts_dir=artifacts_dir, date_dt=date_dt,
        )
        records.append(rec)
    manifest_path = base / "manifest.jsonl"
    manifest_path.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in records), encoding="utf-8")
    summary = {
        "experiment": "E6-live", "generator_version": GENERATOR_VERSION, "generated_at_utc": utc_iso(),
        "total": len(records), "label_counts": {"ham": sum(r["label"] == "ham" for r in records), "phish": sum(r["label"] == "phish" for r in records)},
        "manifest_sha256": sha256_bytes(manifest_path.read_bytes()),
    }
    write_json(base / "summary.json", summary)
    return summary


def main() -> None:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("e2")
    p3 = sub.add_parser("e3")
    p3.add_argument("--split", choices=["dev", "test", "both"], required=True)
    sub.add_parser("e6-live")
    args = ap.parse_args()
    if args.cmd == "e2":
        print(json.dumps(build_e2(), indent=2))
    elif args.cmd == "e3":
        splits = ["dev", "test"] if args.split == "both" else [args.split]
        for s in splits:
            print(json.dumps(build_e3(s), indent=2))
    elif args.cmd == "e6-live":
        print(json.dumps(build_e6_live(), indent=2))


if __name__ == "__main__":
    main()
