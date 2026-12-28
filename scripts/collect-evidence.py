#!/usr/bin/env python3
"""Collect evidence/manifest.json for the Social Engineering Laboratory project.

Every project file (raw artifacts, delivered copies, analysis outputs, figures,
screenshots, transcripts, scripts, lab/k3s code and configs, docs, report files)
is recorded with: path, SHA-256, byte count, UTC modification time, experiment
tag, kind, and provenance/source note. The manifest file itself, the
agent-tooling runtime directory .github/modernize/, and bytecode caches are
excluded.

Usage: python scripts/collect-evidence.py
"""
from __future__ import annotations

import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
MANIFEST_REL = "evidence/manifest.json"

EXCLUDED_DIR_NAMES = {"__pycache__", ".git", ".pytest_cache", ".mypy_cache"}
EXCLUDED_SUFFIXES = {".pyc", ".pyo"}
EXCLUDED_RELS = {MANIFEST_REL}
EXCLUDED_PREFIXES = {".github/modernize/"}  # agent-tooling runtime, not project evidence


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def classify(rel: str) -> tuple[str, str, str]:
    """Return (experiment, kind, source) for a project-relative posix path."""
    p = Path(rel)
    s = p.as_posix()
    name = p.name
    parts = p.parts

    # ------------------------------------------------------------ root / docs
    if s == "Social_Engineering_Report.pdf":
        return ("SOURCE", "source_document",
                "Original conceptual source report (27 pages, 210,869 bytes, created 2026-12-20); unmodified; audited in docs/source-audit.md")
    if s == "PLAN.md":
        return ("PROGRAM", "plan", "Master plan: architecture, experiment design, evidence standards, report outline; authored before lab build")
    if s == "PROGRESS.md":
        return ("PROGRAM", "tracker", "Checkpoint tracker, locked decisions, deviations log, and session log")
    if s == "README.md":
        return ("PROGRAM", "doc", "Project README and demo/reproduction runbook")
    if s.startswith("docs/"):
        if name == "experiment-protocol.md":
            return ("PROTOCOL", "protocol", "Pre-registered experiment protocol v1.0 (frozen 2026-12-24 before experiment execution)")
        if name == "rules-of-engagement.md":
            return ("PROTOCOL", "protocol", "Rules of engagement v1.0: authorization, safety boundary, prohibited activities, teardown")
        if name == "source-audit.md":
            return ("PROTOCOL", "protocol", "Source report audit: claim-to-experiment traceability, SET exclusion, 99.8% numerical check")
        if name == "e7-case-study-matrix.md":
            return ("E7", "analysis_doc", "E7 case-study tabletop matrix (companion document generated from e7_results.json)")
        return ("PROTOCOL", "doc", "Supporting project documentation")

    # ---------------------------------------------------------------- evidence
    if s.startswith("evidence/raw/"):
        sub = parts[2]
        if sub == "env":
            return ("ENV", "raw", "Environment baseline captured before lab build (tool versions, existing container/cluster inventory)")
        if sub == "events":
            if s == "evidence/raw/events/email_events.jsonl":
                return ("E2/E3/E6", "raw", "Policy-engine gateway event log (phases e2, e3, live); single source of truth for email features and outcomes")
            if s.startswith("evidence/raw/events/delivered/"):
                if name.startswith("e2-"):
                    exp = "E2"
                elif name.startswith("e3-"):
                    exp = "E3"
                elif name.startswith("e6-live-"):
                    exp = "E6"
                else:
                    exp = "E2/E3/E6"
                return (exp, "raw_delivered_eml", "Delivered .eml copy with gateway-added headers (Authentication-Results, Received) as stored by Mailpit")
            return ("E2/E3/E6", "raw", "Policy-engine event state file supporting append-only event logging")

        if sub == "e1":
            if name == "probes.jsonl":
                return ("E1", "raw", "E1 isolation probe suite results: 35 probes (12 prohibited, 14 required, 2 residual, 7 host ingress) — scripts/run_e1_probes.py")
            if name == "probes_summary.json":
                return ("E1", "raw", "E1 probe summary: 35/35 pass, published-ports audit pass")
            if name == "port_bindings.json":
                return ("E1", "raw", "Published-ports audit for the 8 se-lab containers (no published ports)")
            if name == "reset_redeploy_check.json":
                return ("E1", "raw", "Clean reset and redeploy proof (scripts/reset_redeploy.py): teardown, redeploy, state checks, E1 re-probe")
            if "prereset" in name:
                return ("E1", "raw_snapshot", "Pre-reset snapshot preserved as the comparison baseline for the reset/redeploy check")
            if "run1" in name:
                return ("E1", "raw_snapshot", "First E1 probe/port run (superseded; 1 harness failure on dns container preserved; rerun is authoritative)")
            return ("E1", "raw", "E1 raw evidence artifact")

        if sub == "e2":
            if name == "manifest.jsonl":
                return ("E2", "raw", "E2 canonical message manifest: artifact_id -> sha256, label, family, sender role, source IP")
            if s.startswith("evidence/raw/e2/artifacts/"):
                return ("E2", "raw_artifact", "Preserved E2 canonical message artifact (.eml), reproduced verbatim in report §7.2")
            if name == "summary.json":
                return ("E2", "raw", "E2 pre-registered expectations vs observed results summary")
            if name.startswith("send-"):
                return ("E2", "raw", "E2 lab-sender send log/summary (sender-legit or sender-sim -> mail-gateway)")
            return ("E2", "raw", "E2 raw evidence artifact")

        if sub == "e3":
            if s.startswith("evidence/raw/e3/corpus/dev/artifacts/"):
                return ("E3", "raw_artifact", "Preserved E3 development-corpus message artifact (generator se-lab-generator-1.0.0; used for threshold selection only)")
            if s.startswith("evidence/raw/e3/corpus/test/artifacts/"):
                return ("E3", "raw_artifact", "Preserved E3 held-out test-corpus message artifact (generator se-lab-generator-1.0.0; evaluated once)")
            if name == "manifest.jsonl":
                split = parts[4] if len(parts) > 4 else "corpus"
                return ("E3", "raw", f"E3 {split} corpus manifest: artifact_id, label, family, split, seed, sha256 (frozen before tuning/evaluation)")
            if name == "summary.json":
                split = parts[4] if len(parts) > 4 else "corpus"
                return ("E3", "raw", f"E3 {split} corpus summary: counts by label (frozen)")
            if name == "thresholds.json":
                return ("E3", "raw", "Frozen E3 detector thresholds selected on dev only (locked before test evaluation; SHA-256 anchor)")
            if name.startswith("send-"):
                return ("E3", "raw", "E3 lab-sender send log/summary (dev or test split)")
            return ("E3", "raw", "E3 raw evidence artifact")

        if sub == "e5":
            if name == "portal_events.jsonl":
                return ("E5", "raw", "Append-only portal event log (simulation + 2 demo screenshot events); raw source for E5 metrics")
            if name == "run_manifest.json":
                return ("E5", "raw", "E5 run manifest: synthetic-agent design, behavioral model, seed policy, generator reconciliation, HTTP counts")
            return ("E5", "raw", "E5 raw evidence artifact")

        if sub == "e6":
            if name == "action_events.jsonl":
                return ("E6", "raw", "Responder action log: two verified quarantine actions with timestamps, indicator, artifact IDs, latencies")
            if name == "enforcement_events.jsonl":
                return ("E6", "raw", "Enforcement API quarantine records (simulated in-cluster blocklist); created/verified via GET /check")
            if name == "webhook_events.jsonl":
                return ("E6", "raw", "Alertmanager webhook receiver log: 12 records (6 firing, 6 resolved; first two firing records are the live trigger)")
            if name == "loki_live_query.json":
                return ("E6", "raw", "Loki query verification snapshot: phase label values, live counts, distinct artifacts, replay note")
            if name == "networkpolicy_probes.json":
                return ("E6", "raw", "Authoritative E6 NetworkPolicy probe results (15 probes: 14 pass, 1 documented external-DNS residual)")
            if name == "networkpolicy_probes.run1_harness_bug.json":
                return ("E6", "raw_snapshot", "First NetworkPolicy probe run (superseded; probe-harness exit-code bug preserved; rerun is authoritative)")
            if name == "ui_api_snapshot.json":
                return ("E6", "raw", "API snapshots captured at UI capture time (Grafana, Alertmanager, responder, enforcement, Loki)")
            if name == "ui_capture_manifest.json":
                return ("E6", "raw", "Final E6 UI capture manifest: 4 screenshots with SHA-256, bytes, URLs, captions, replay note")
            if name == "ui_capture_manifest.attempt1.json":
                return ("E6", "raw_snapshot", "First E6 UI capture manifest (superseded; Grafana connection-refused attempt archived)")
            if name.startswith("send-live-"):
                return ("E6", "raw", "E6 live-trigger lab-sender send log/summary")
            if s.startswith("evidence/raw/e6/live/artifacts/"):
                return ("E6", "raw_artifact", "Preserved E6 live-phase trigger message artifact (.eml), reproduced verbatim in report §7.5")
            if name == "manifest.jsonl":
                return ("E6", "raw", "E6 live-trigger manifest: 8 fresh messages (6 phish / 2 ham), artifact_id -> sha256")
            if name == "summary.json":
                return ("E6", "raw", "E6 live-trigger summary: counts, generator version, generation timestamp")
            return ("E6", "raw", "E6 raw evidence artifact")

        return ("LAB", "raw", "Raw evidence artifact")

    if s.startswith("evidence/analysis/"):
        if s.endswith("e2_results.json"):
            return ("E2", "analysis", "E2 analysis result: canonical case outcomes, policy checks, acceptance (analysis/e2_auth.py)")
        if name.startswith("e3_"):
            return ("E3", "analysis", "E3 analysis output (analysis/detection_roc.py): ROC, cost curve, family errors, metrics JSON")
        if name.startswith("e4_"):
            return ("E4", "analysis", "E4 analysis output (analysis/susceptibility_loss.py): grid, scenarios, tornado, results JSON")
        if name.startswith("e5_"):
            return ("E5", "analysis", "E5 analysis output (analysis/awareness_metrics.py): arm-cycle rates, replication rates, treatment effects, results JSON")
        if name.startswith("e6_"):
            return ("E6", "analysis", "E6 analysis output (analysis/siem_metrics.py): live events, latency, NetworkPolicy probes, results JSON")
        if name == "e7_results.json":
            return ("E7", "analysis", "E7 analysis result: 3 case studies, 9 recommendations, 32 verification checks (analysis/e7_synthesis.py)")
        if name == "reproducibility_check.json":
            return ("E2-E6", "analysis", "Reproducibility check: E2-E6 analysis re-runs from raw inputs compared after removing volatile timestamp keys (scripts/reproducibility_analysis.py)")
        return ("ANALYSIS", "analysis", "Derived analysis output")

    if s.startswith("evidence/screenshots/"):
        if name.startswith("e2_"):
            return ("E2", "screenshot", "Playwright headless Chrome screenshot of Mailpit view with Authentication-Results headers visible (lab-internal capture)")
        if name.startswith("e5_"):
            return ("E5", "screenshot", "Playwright headless Chrome capture of benign portal page (dataset=demo; zero input/credential fields; lab-internal capture)")
        if name.startswith("e6_") and "archive/" not in s:
            return ("E6", "screenshot", "Playwright headless Chrome capture via temporary 127.0.0.1 kubectl port-forward during controlled replay")
        if "archive/" in s:
            return ("E6", "screenshot_archive", "Superseded first Grafana capture attempt (connection refused during Grafana restart); archived")
        return ("LAB", "screenshot", "Screenshot evidence")

    if s.startswith("evidence/transcripts/"):
        if "012845Z" in name:
            return ("E5", "transcript", "UI capture transcript (Playwright): E5 portal screenshots with SHA-256, URLs, DOM checks (0 inputs/forms/password fields)")
        if "012905Z" in name:
            return ("E2", "transcript", "UI capture transcript (Playwright): E2 Mailpit screenshots (Case B direct spoof, Case D look-alike)")
        if "120818Z" in name:
            return ("E6", "transcript", "Final E6 UI capture transcript: 4 screenshots matching ui_capture_manifest.json")
        if "ui_capture_e6_" in name:
            return ("E6", "transcript_snapshot", "Earlier E6 UI capture transcript (superseded by the 13:08 capture)")
        return ("LAB", "transcript", "Rendered capture transcript")

    # ------------------------------------------------------------------ report
    if s.startswith("report/figures/"):
        if name == "manifest.json":
            return ("REPORT", "figure_manifest", "Figure manifest: SHA-256, bytes, description, and evidence sources for the 8 report figures")
        if name.startswith("fig_e2_"):
            return ("E2", "figure", "Report figure generated by analysis/report_figures.py from evidence/analysis/e2_results.json")
        if name.startswith("fig_e3_"):
            return ("E3", "figure", "Report figure generated by analysis/report_figures.py from evidence/analysis/e3_* outputs")
        if name.startswith("fig_e4_"):
            return ("E4", "figure", "Report figure generated by analysis/report_figures.py from evidence/analysis/e4_* outputs")
        if name.startswith("fig_e5_"):
            return ("E5", "figure", "Report figure generated by analysis/report_figures.py from evidence/analysis/e5_* outputs")
        if name.startswith("fig_e6_"):
            return ("E6", "figure", "Report figure generated by analysis/report_figures.py from evidence/raw/e6/action_events.jsonl")
        return ("REPORT", "figure", "Report figure")
    if s == "report/appendix-artifacts.md":
        return ("REPORT", "report_part", "Attack Artifacts and Effects appendix ('payload proof'), generated by scripts/build_appendices.py from preserved artifacts")
    if s == "report/report.src.md":
        return ("REPORT", "report_source", "Report source body (sections 1-6, 8-11) with appendix include marker; spliced by scripts/build_report.py")
    if s == "report/report.md":
        return ("REPORT", "report", "Final Markdown report (source body + appendix spliced by scripts/build_report.py)")
    if s == "report/report.html":
        return ("REPORT", "report", "Styled standalone HTML report rendered by scripts/render_report.py (pandoc 3.8.3, resources embedded)")
    if s == "report/report.pdf":
        return ("REPORT", "report", "PDF report printed from report.html by scripts/render_report.py (Playwright headless Chromium)")
    if s == "report/report.css":
        return ("REPORT", "report_style", "Stylesheet for HTML and PDF report rendering")
    if s.startswith("report/"):
        return ("REPORT", "report", "Report artifact")

    # ----------------------------------------------------------------- scripts
    if s.startswith("analysis/") and name.endswith(".py"):
        mapping = {
            "e2_auth.py": ("E2", "E2 canonical authentication case analysis from raw evidence"),
            "detection_roc.py": ("E3", "E3 threshold selection and held-out ROC/cost/family-error analysis"),
            "susceptibility_loss.py": ("E4", "E4 analytic grid, Monte Carlo validation, expected-loss scenarios, tornado sensitivity"),
            "awareness_metrics.py": ("E5", "E5 synthetic-agent telemetry reconciliation, rates, Welch treatment effects"),
            "siem_metrics.py": ("E6", "E6 SIEM/SOC analysis: live events, alerting, latency, Loki verification, NetworkPolicy, UI manifest"),
            "e7_synthesis.py": ("E7", "E7 case-study tabletop, recommendation traceability, 32 verification checks"),
            "report_figures.py": ("REPORT", "Generates the 8 report figures and report/figures/manifest.json from evidence outputs"),
        }
        exp, src = mapping.get(name, ("ANALYSIS", "Analysis script"))
        return (exp, "analysis_script", src)

    if s.startswith("scripts/"):
        mapping = {
            "run_e1_probes.py": ("E1", "E1 isolation probe suite runner (in-container exec + host ingress attempts)"),
            "reset_redeploy.py": ("E1", "Clean-reset and redeploy proof script for Compose project se-lab (never touches k3d/other containers)"),
            "e6_probes.py": ("E6", "E6 NetworkPolicy probe suite runner (blocked paths, residual DNS, allowed SOC paths)"),
            "e6_ui_capture.py": ("E6", "E6 UI capture orchestration with temporary 127.0.0.1 port-forwards and replay"),
            "reproducibility_analysis.py": ("E2-E6", "Re-runs E2-E6 analysis scripts from raw inputs and compares outputs after removing volatile timestamp keys"),
            "build_appendices.py": ("REPORT", "Builds report/appendix-artifacts.md from preserved artifacts (recomputes and checks every SHA-256)"),
            "collect-evidence.py": ("REPORT", "Builds evidence/manifest.json: path, sha256, bytes, UTC mtime, experiment, kind, source for every project file"),
            "build_report.py": ("REPORT", "Splices the appendix into report/src body and writes report/report.md"),
            "render_report.py": ("REPORT", "Renders report.html via pandoc and report.pdf via Playwright Chromium"),
            "verify_evidence.py": ("REPORT", "Verifies manifest hashes, artifact counts, formula checks, figure hashes, report internal consistency"),
        }
        exp, src = mapping.get(name, ("LAB", "Project script"))
        return (exp, "script", src)

    # --------------------------------------------------------------- lab / k3s
    if s.startswith("lab/"):
        if s == "lab/compose.yaml":
            return ("LAB", "lab_config", "Compose project se-lab: internal-only network se-lab-net (10.77.0.0/24), static IP plan, no published ports, resource limits")
        if s.startswith("lab/configs/coredns/"):
            return ("E1/E2/E3", "lab_config", "CoreDNS configuration / authoritative synthetic .test zone (no external forwarder)")
        if s.startswith("lab/configs/policy/"):
            return ("E2/E3", "lab_config", "Provisional policy-1 thresholds/weights (used for E2 canonical run); final thresholds frozen in evidence/raw/e3/thresholds.json")
        if s.startswith("lab/configs/postfix/") or s.startswith("lab/configs/rspamd/"):
            return ("E2/E3", "lab_config", "Mail gateway Postfix/Rspamd configuration (local relay only; milter header extraction)")
        if s.startswith("lab/secrets/"):
            return ("E2/E3", "lab_key", "Locally generated synthetic DKIM key/metadata for lab .test zones only (not used outside the lab)")
        if s == "lab/scripts/gen_lab_keys.py":
            return ("E2", "lab_script", "Generates local synthetic DKIM key pairs for the lab .test zones")
        if s.startswith("lab/tools/app/"):
            app = {
                "portal.py": ("E5", "Benign synthetic training portal (no input fields, forms, uploads, redirects); logs click/report events"),
                "bots.py": ("E5", "Synthetic-agent behavioral model runner (seeded softmax model; not human subjects)"),
                "builder.py": ("E3/E6", "Synthetic corpus and live-trigger message generator (se-lab-generator-1.0.0) with manifests"),
                "mailgen.py": ("E2/E3/E6", "Message construction helpers for canonical, corpus, and live messages"),
                "policy_engine.py": ("E2/E3/E6", "Policy engine: parses gateway/Mailpit events, extracts features, scores D1/D2/D3, appends event log"),
                "send.py": ("E2/E3/E6", "Lab sender client (sender-legit / sender-sim) that posts messages to mail-gateway:25"),
                "probe.py": ("E1", "In-container probe helper used by E1 isolation probe suite"),
                "common.py": ("LAB", "Shared helper library for lab tooling"),
            }
            exp, src = app.get(name, ("LAB", "Lab tool source"))
            return (exp, "lab_code", src)
        if s.startswith("lab/tools/capture/"):
            return ("E2/E5/E6", "lab_code", "Playwright-based browser capture helper for lab-internal screenshots")
        if s.startswith("lab/gateway/"):
            return ("E2/E3", "lab_config", "Mail gateway container image definition (Postfix + Rspamd milter)")
        if s.startswith("lab/tools/"):
            return ("LAB", "lab_config", "Lab tools container image definition/requirements")
        return ("LAB", "lab_code", "Lab source/config file")

    if s.startswith("k3s/"):
        if s.startswith("k3s/images/soc-tools/"):
            return ("E6", "k3s_code", "SOC tools application code (responder or enforcement API) built as se-soc-tools:local")
        if s.startswith("k3s/manifests/"):
            return ("E6", "k3s_manifest", "Kubernetes manifest for the dedicated se-soc k3d cluster (namespaces, NetworkPolicies, Loki, Alloy, Alertmanager, responder/enforcement, Grafana, probe pod)")
        return ("E6", "k3s_code", "k3s/k3d supporting file")

    if s.startswith("tests/"):
        return ("PROGRAM", "test", "Automated self-test for the project's verification tooling")
    return ("PROGRAM", "other", "Project file (tooling/support, not experimental evidence)")


def main() -> int:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    files: list[Path] = []
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT).as_posix()
        if rel in EXCLUDED_RELS:
            continue
        if any(rel.startswith(prefix) for prefix in EXCLUDED_PREFIXES):
            continue
        if any(part in EXCLUDED_DIR_NAMES for part in path.parts):
            continue
        if path.suffix.lower() in EXCLUDED_SUFFIXES:
            continue
        files.append(path)

    artifacts: list[dict[str, Any]] = []
    for path in files:
        rel = path.relative_to(ROOT).as_posix()
        st = path.stat()
        exp, kind, source = classify(rel)
        artifacts.append({
            "path": rel,
            "sha256": sha256_file(path),
            "bytes": st.st_size,
            "mtime_utc": datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "experiment": exp,
            "kind": kind,
            "source": source,
        })

    by_exp = Counter(a["experiment"] for a in artifacts)
    by_kind = Counter(a["kind"] for a in artifacts)

    def anchor(rel: str) -> dict[str, Any]:
        p = ROOT / rel
        return {"path": rel, "sha256": sha256_file(p), "bytes": p.stat().st_size}

    manifest = {
        "manifest_version": "1.0",
        "project": "Social Engineering Laboratory",
        "generated_at_utc": now,
        "generated_by": "scripts/collect-evidence.py",
        "description": (
            "Complete file-level evidence manifest. Each entry records path, SHA-256, byte count, "
            "UTC file modification time, experiment tag, kind, and provenance note. The manifest "
            "excludes only itself (evidence/manifest.json), the agent-tooling runtime directory "
            ".github/modernize/, and Python bytecode caches."
        ),
        "exclusions": [MANIFEST_REL, ".github/modernize/**", "**/__pycache__/**", "**/*.pyc", "**/*.pyo"],
        "key_hashes": {
            "source_report": anchor("Social_Engineering_Report.pdf"),
            "experiment_protocol_v1": anchor("docs/experiment-protocol.md"),
            "rules_of_engagement_v1": anchor("docs/rules-of-engagement.md"),
            "source_audit": anchor("docs/source-audit.md"),
            "e3_thresholds_frozen": anchor("evidence/raw/e3/thresholds.json"),
            "report_figures_manifest": anchor("report/figures/manifest.json"),
        },
        "counts": {
            "total_files": len(artifacts),
            "total_bytes": sum(a["bytes"] for a in artifacts),
            "by_experiment": dict(sorted(by_exp.items())),
            "by_kind": dict(sorted(by_kind.items())),
        },
        "artifacts": artifacts,
    }

    out = ROOT / MANIFEST_REL
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {MANIFEST_REL}: {len(artifacts)} files, {manifest['counts']['total_bytes']:,} bytes")
    print("by_experiment:", json.dumps(manifest["counts"]["by_experiment"]))
    print("by_kind:", json.dumps(manifest["counts"]["by_kind"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
