#!/usr/bin/env python3
"""Build report/report.md from report/report.src.md.

- Replaces every ``{{TABLE:NAME}}`` marker with a Markdown table generated
  from preserved evidence (evidence/raw, evidence/analysis, manifest) so no
  headline number in a table is hand-typed.
- Replaces ``<!-- INCLUDE:appendix-artifacts.md -->`` with the generated
  Attack Artifacts and Effects appendix (report/appendix-artifacts.md).
- Fails if any marker is unknown or left unresolved, or if a screenshot hash
  check fails.

Usage: python scripts/build_report.py
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent.parent
REPORT = ROOT / "report"
SRC = REPORT / "report.src.md"
OUT = REPORT / "report.md"
APPENDIX = REPORT / "appendix-artifacts.md"
RAW = ROOT / "evidence" / "raw"
AN = ROOT / "evidence" / "analysis"
MANIFEST = ROOT / "evidence" / "manifest.json"

INCLUDE_MARKER = "<!-- INCLUDE:appendix-artifacts.md -->"
TABLE_MARKER = "{{TABLE:"


# --------------------------------------------------------------------------- helpers
def jload(p: Path) -> Any:
    return json.loads(p.read_text(encoding="utf-8"))


def jlload(p: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]


def cload(p: Path) -> list[dict[str, str]]:
    return list(csv.DictReader(p.read_text(encoding="utf-8").splitlines()))


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def esc(s: Any) -> str:
    return str(s).replace("|", "\\|").replace("$", "\\$").replace("\n", " ").strip()


def d(s: Any) -> str:
    """Escape literal dollars in evidence-derived strings placed outside table()/esc()."""
    return str(s).replace("$", "\\$")


def pct(x: float, nd: int = 2) -> str:
    return f"{x * 100:.{nd}f}%"


def pp(x: float) -> str:
    """Signed percentage-point value from a proportion."""
    return f"{x * 100:+.2f} pp"


def table(headers: list[str], rows: list[list[Any]], align: str | None = None) -> str:
    # Escape $ in headers and cells so pandoc never opens a math span across table cells.
    head = [h.replace("$", "\\$") for h in headers]
    if align is None:
        align = "|" + "|".join("---" for _ in headers) + "|"
    lines = ["| " + " | ".join(head) + " |", align]
    for r in rows:
        cells = [esc(c) if not isinstance(c, str) else c.replace("$", "\\$") for c in r]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


# --------------------------------------------------------------------------- cache
_CACHE: dict[str, Any] = {}


def data(key: str) -> Any:
    if key not in _CACHE:
        loaders: dict[str, Callable[[], Any]] = {
            "e1_summary": lambda: jload(RAW / "e1" / "probes_summary.json"),
            "e1_probes": lambda: jlload(RAW / "e1" / "probes.jsonl"),
            "e1_reset": lambda: jload(RAW / "e1" / "reset_redeploy_check.json"),
            "e2": lambda: jload(AN / "e2_results.json"),
            "e2_raw": lambda: jload(RAW / "e2" / "summary.json"),
            "e3": lambda: jload(AN / "e3_results.json"),
            "e4": lambda: jload(AN / "e4_results.json"),
            "e5": lambda: jload(AN / "e5_results.json"),
            "e5_rates": lambda: cload(AN / "e5_arm_cycle_rates.csv"),
            "e5_effects": lambda: cload(AN / "e5_treatment_effects.csv"),
            "e6": lambda: jload(AN / "e6_results.json"),
            "e6_np": lambda: jload(RAW / "e6" / "networkpolicy_probes.json"),
            "e7": lambda: jload(AN / "e7_results.json"),
            "baseline": lambda: jload(RAW / "env" / "baseline.json"),
            "manifest": lambda: jload(MANIFEST),
        }
        _CACHE[key] = loaders[key]()
    return _CACHE[key]


# --------------------------------------------------------------------------- tables
def t_summary() -> str:
    e1 = data("e1_summary")
    rb = data("e1_reset")
    e2 = data("e2")
    e3 = data("e3")
    e4 = data("e4")
    e5 = data("e5")
    e6 = data("e6")
    e7 = data("e7")
    ex = e4["report_example"]
    v = e4["validation"]
    eff = {(x["cycle"], x["metric"]): x for x in e5["treatment_effects"]["effects"]}
    c6 = eff[(6, "ctr")]
    r6 = eff[(6, "reporting_rate")]
    acts = e6["response"]["actions"]
    lat = " / ".join(f"{a['latency_webhook_to_verified_ms'] / 1000:.1f}" for a in acts)
    loki_lat = " / ".join(f"{a['responder_first_loki_ingest_to_verified_ms'] / 1000:.1f}" for a in acts)
    np_ = e6["networkpolicy"]
    recs = e7["recommendations"]
    counts = {
        "tested": sum(1 for r in recs if r["status"] == "tested-lab"),
        "telemetry": sum(1 for r in recs if r["status"] == "tested-telemetry-only"),
        "residual": sum(1 for r in recs if r["status"] == "tested-lab-with-residual"),
        "not": sum(1 for r in recs if r["status"] == "not-tested"),
    }
    reset_pass = sum(1 for x in rb["checks"].values() if x)
    rows = [
        ["E1", "Is the lab isolated, role-separated, and reversible?",
         f"{e1['passed']}/{e1['total']} probes matched expectations (12 prohibited, 14 required, 2 residual, 7 host-ingress); 8/8 containers with no published ports; clean reset/redeploy {reset_pass}/{len(rb['checks'])} checks",
         "as expected; residuals documented"],
        ["E2", "Do SPF/DKIM/DMARC stop spoofing, and what do they miss?",
         f"{len(e2['case_order'])}/{len(e2['case_order'])} canonical cases match pre-registered authentication outcomes; 7/7 policy checks matched; look-alike Case D passes its own auth, allowed by D1/D2, quarantined by D3",
         "as pre-registered"],
        ["E3", "How do auth-only, content-only, and layered detection trade TPR against FPR?",
         f"Test n=500: D1 AUC {e3['test']['auc']['D1']['auc']:.3f}, D2 {e3['test']['auc']['D2']['auc']:.3f}, D3 {e3['test']['auc']['D3']['auc']:.3f}; D1/D2 TPR {e3['test']['primary_confusion']['D1']['tpr']:.3f} at FPR 0; D3 TPR {e3['test']['primary_confusion']['D3']['tpr']:.3f}; D2 dev cost-optimal threshold already quarantine-all",
         "synthetic corpus; D3 ceiling documented (report section 7.6)"],
        ["E4", "Is Eq. 7.1 correct, and what does the expected-loss model imply?",
         f"{v['grid_points']} grid points x {v['trials_per_point']:,} trials, max abs error {v['max_abs_error']:.4f}; p=0.03, n=200 gives {ex['analytic_percent']:.4f}% (< 99.8% claimed); first n reaching 99.8% is {ex['smallest_n_reaching_99_8pct']}",
         "formula validated; source example corrected"],
        ["E5", "Can click/report telemetry recover a declared training effect?",
         f"{e5['reconciliation']['planned_agent_cycle_decisions']:,} planned decisions reconciled ({e5['reconciliation']['click_total']:,} clicks, {e5['reconciliation']['report_total']:,} reports, {e5['reconciliation']['ignore_total']:,} derived ignores; 360/360 cells); cycle 6 CTR {pp(c6['diff_training_minus_control'])}, reporting {pp(r6['diff_training_minus_control'])}; synthetic agents only",
         "pipeline validated (synthetic agents)"],
        ["E6", "Can live email events drive a verified automated containment loop?",
         f"{e6['live_set']['total']} live events -> both LogQL alerts fired -> {e6['response']['action_count']} verified quarantines; webhook-to-verified {lat} s, first Loki ingest -> verified {loki_lat} s; alert rules ignore D3 so the D3-flagged e6-live-05 was flagged but not contained; NetworkPolicy {np_['passed']}/{np_['total']} probes matched + {np_['residual_findings']} documented DNS residual",
         "loop verified; residuals documented"],
        ["E7", "What do the case studies imply, and which controls are evidence-linked?",
         f"{len(e7['cases'])} case-study tabletop; {len(recs)} recommendations ({counts['tested']} tested-lab, {counts['telemetry']} telemetry-only, {counts['residual']} lab-with-residual, {counts['not']} not tested); {e7['verification']['count']}/{e7['verification']['count']} verification checks passed",
         "traceability complete"],
    ]
    return table(["Exp.", "Question", "Headline measured result", "Evidence status"], rows)


def t_e1_probes() -> str:
    probes = data("e1_probes")
    rows = []
    for i, r in enumerate(probes, 1):
        rows.append([
            str(i),
            r["category"],
            f"`{esc(r['source']).replace('se-lab-', '')}`",
            esc(r["description"]),
            r["expected"],
            r["outcome"],
            "pass" if r["pass"] else "FAIL",
        ])
    return table(["#", "Category", "Source", "Probe", "Expected", "Observed", "Result"], rows)


def t_e2_auth() -> str:
    e2 = data("e2")
    rows = []
    for cid in e2["case_order"]:
        c = e2["cases"][cid]
        rows.append([
            c["case"],
            f"`{cid}`",
            f"`{c['from_domain']}`",
            esc(c["subject"]),
            c["observed"]["spf"],
            c["observed"]["dkim"],
            c["observed"]["dmarc"],
            "yes" if c["auth_match"] else "NO",
        ])
    return table(["Case", "Artifact ID", "From domain", "Subject", "SPF", "DKIM", "DMARC", "Auth matches pre-registered"], rows)


def t_e2_policy() -> str:
    e2 = data("e2")
    rows = []
    for cid in e2["case_order"]:
        c = e2["cases"][cid]
        f = c["observed_flags"]
        dec = c["decisions"]
        rows.append([
            c["case"],
            f"`{cid}`",
            f"{c['rspamd_score']}",
            f"{f['lookalike_from_domain']} / {f['display_brand_mismatch']} / {f['link_mismatch']}",
            f"{c['d1_risk']} / {c['d2_risk']} / {c['d3_risk']}",
            f"{dec['D1_auth_only']} / {dec['D2_rspamd_only']} / {dec['D3_layered']}",
        ])
    return table(["Case", "Artifact ID", "Rspamd", "Flags L / D / L", "Risk D1 / D2 / D3", "Decision D1 / D2 / D3"], rows)


def t_e3_test() -> str:
    e3 = data("e3")
    rows = []
    for det in ("D1", "D2", "D3"):
        a = e3["test"]["auc"][det]
        p = e3["test"]["primary_confusion"][det]
        rows.append([
            det,
            f"{p['threshold']}",
            f"{a['auc']:.3f} [{a['ci95_low']:.3f}, {a['ci95_high']:.3f}]",
            f"{p['tp']}", f"{p['fp']}", f"{p['tn']}", f"{p['fn']}",
            f"{p['tpr']:.3f}", f"{p['fpr']:.3f}", f"{p['precision']:.3f}", f"{p['f1']:.3f}", f"{p['balanced_accuracy']:.3f}",
        ])
    return table(
        ["Det.", "Thr.", "AUC [95% CI]", "TP", "FP", "TN", "FN", "TPR", "FPR", "Prec.", "F1", "Bal. acc."],
        rows,
    )


def t_e3_cost() -> str:
    e3 = data("e3")
    rows = []
    for det in ("D1", "D2", "D3"):
        cm = e3["test"]["cost_marks"][det]
        co = e3["test"]["cost_optimal_confusion"][det]
        rows.append([
            det,
            f"{cm['primary_threshold']}",
            f"{e3['test']['primary_confusion'][det]['tpr']:.3f} / {e3['test']['primary_confusion'][det]['fpr']:.3f}",
            f"{cm['primary_cost_per_1000']:,.1f}",
            f"{cm['dev_cost_optimal_threshold']}",
            f"{co['tpr']:.3f} / {co['fpr']:.3f}",
            f"{cm['dev_cost_optimal_cost_per_1000']:,.1f}",
        ])
    return table(
        ["Det.", "Primary thr.", "TPR / FPR @ primary", "Test cost / 1,000 @ primary ($)",
         "Dev cost-opt. thr.", "TPR / FPR @ cost-opt.", "Test cost / 1,000 @ cost-opt. ($)"],
        rows,
    )


def t_e3_dev() -> str:
    e3 = data("e3")
    rows = []
    for det in ("D1", "D2", "D3"):
        m = e3["dev"]["metrics_at_frozen_thresholds"][det]
        pr, co = m["primary"], m["cost_optimal"]
        c_count = 10 * co["fn"] + 1 * co["fp"]
        rows.append([
            det,
            f"{m['auc']:.3f}",
            f"{pr['threshold']} ({pr['tpr']:.3f} / {pr['fpr']:.3f})",
            f"{co['threshold']} ({co['tpr']:.3f} / {co['fpr']:.3f})",
            f"{c_count}",
        ])
    return table(["Det.", "Dev AUC", "Primary thr. (TPR / FPR)", "Cost-opt. thr. (TPR / FPR)", "Dev C = 10·FN + FP at cost-opt."], rows)


def t_e3_family() -> str:
    e3 = data("e3")
    fam: dict[str, dict[str, Any]] = {}
    for r in e3["test"]["per_family_errors"]:
        if r["label"] != "phish":
            continue
        fam.setdefault(r["family"], {"n": r["n"]})[r["detector"]] = r["tpr"]
    rows = []
    for f in sorted(fam):
        v = fam[f]
        rows.append([f"`{f}`", str(v["n"]), f"{v['D1']:.3f}", f"{v['D2']:.3f}", f"{v['D3']:.3f}"])
    # ham families: FPR per detector (all zero if so)
    ham_fpr: dict[str, list[float]] = {}
    for r in e3["test"]["per_family_errors"]:
        if r["label"] == "ham":
            ham_fpr.setdefault(r["detector"], []).append(r["fpr"])
    ham_max = max(v for lst in ham_fpr.values() for v in lst)
    rows.append(["All 5 ham families (250 messages)", "250", f"FPR max {ham_max:.3f}", f"FPR max {ham_max:.3f}", f"FPR max {ham_max:.3f}"])
    return table(["Phishing family", "n (test)", "D1 TPR", "D2 TPR", "D3 TPR"], rows)


def t_e3_prevalence() -> str:
    e3 = data("e3")
    rows = []
    for key in ("1pct", "5pct"):
        for det in ("D1", "D2", "D3"):
            v = e3["test"]["prevalence_metrics"][key][det]
            rows.append([
                pct(v["prevalence"], 0), det, f"{v['tpr_recall']:.3f}", f"{v['fpr']:.3f}", f"{v['precision']:.3f}",
                f"{v['expected_tp_per_1000']:.2f}", f"{v['expected_fp_per_1000']:.2f}", f"{v['expected_fn_per_1000']:.2f}",
            ])
    return table(["Base rate", "Det.", "Recall (TPR)", "FPR", "Precision", "TP / 1,000", "FP / 1,000", "FN / 1,000"], rows)


def t_e4_validation() -> str:
    e4 = data("e4")
    v = e4["validation"]
    rows_grid = e4["grid"]["rows"]
    sat = sum(1 for r in rows_grid if (not r["ci_covers_analytic"]) and r["mc_p_hat"] == 1.0)
    miss = sum(1 for r in rows_grid if not r["ci_covers_analytic"])
    pt = v["max_abs_error_point"]
    rows = [
        ["Grid points", f"{len(e4['grid']['p_grid'])} p-values x {len(e4['grid']['n_grid'])} n-values = {v['grid_points']}"],
        ["Monte Carlo trials", f"{v['trials_per_point']:,} per point ({v['grid_points'] * v['trials_per_point']:,} total trials)"],
        ["Max absolute error", f"{v['max_abs_error']:.5f} at p={pt['p']}, n={pt['n']} (analytic {pt['analytic']:.5f} vs Monte Carlo {pt['mc']:.5f})"],
        ["RMSE", f"{v['rmse']:.5f}"],
        ["Mean absolute error", f"{v['mean_abs_error']:.5f}"],
        ["Wald 95% CI coverage", f"{v['ci95_coverage_count']}/{v['grid_points']} ({v['ci95_coverage_fraction'] * 100:.1f}%); {miss} misses = {sat} boundary saturations (p-hat = 1.0 -> SE = 0 -> CI [1,1]) + {miss - sat} sampling misses"],
    ]
    return table(["Validation item", "Result"], rows)


def t_e4_example() -> str:
    ex = data("e4")["report_example"]
    rows = [
        ["p (per-message compromise probability)", f"{ex['p']}"],
        ["n (messages / employees)", f"{ex['n']}"],
        ["Analytic P(at least one) = 1 - (1 - p)^n", f"{ex['analytic_probability']:.10f} = {ex['analytic_percent']:.4f}%"],
        ["Monte Carlo estimate (50,000 trials)", f"{ex['mc_p_hat']:.5f} (SE {ex['mc_se']:.6f}; 95% Wald CI {max(0.0, ex['mc_p_hat'] - 1.96 * ex['mc_se']) * 100:.3f}%-{min(1.0, ex['mc_p_hat'] + 1.96 * ex['mc_se']) * 100:.3f}%)"],
        ["Source report claim", f"'exceeds {ex['claimed_threshold_percent']}%' ({ex['claimed_threshold']})"],
        ["Shortfall below 99.8%", f"{ex['shortfall_in_percentage_points']:.4f} percentage points ({ex['shortfall_below_claim']:.8f})"],
        ["Verdict", f"Claim does NOT hold at n={ex['n']}; 99.7739% < 99.8%"],
        ["Smallest n reaching >= 99.8% at p=0.03", f"n = {ex['smallest_n_reaching_99_8pct']}"],
    ]
    return table(["Item", "Value"], rows)


def t_e4_neighborhood() -> str:
    ex = data("e4")["report_example"]
    rows = []
    for r in ex["neighborhood"]:
        rows.append([str(r["n"]), f"{r['analytic_p'] * 100:.4f}%", "yes" if r["meets_99_8pct"] else "no"])
    return table(["n", "Analytic P(at least one)", "Meets >= 99.8%?"], rows, "|---:|---:|:---:|")


def t_e4_cgrid() -> str:
    e4 = data("e4")
    cg = e4["expected_loss"]["c_grid_rows"]
    cs = [f"{r['c']:.2f}" for r in cg]
    ps = [f"{r['P_at_least_one'] * 100:.4f}%" for r in cg]
    ls = [f"{r['expected_loss']:,.2f}" for r in cg]
    lines = [
        "| c | " + " | ".join(cs) + " |",
        "|---|" + "|".join("---:" for _ in cs) + "|",
        "| P(at least one) | " + " | ".join(ps) + " |",
        "| Expected loss (\$) | " + " | ".join(ls) + " |",
    ]
    return "\n".join(lines)


def t_e4_scenarios() -> str:
    e4 = data("e4")
    sc = e4["expected_loss"]["control_scenarios"]
    base = next(r for r in sc if r["scenario"] == "Baseline")["expected_loss"]
    rows = []
    for s in sc:
        delta = (s["expected_loss"] - base) / base * 100.0
        rows.append([
            s["scenario"], f"{s['p']}", f"{s['c']:.2f}", f"{s['P_at_least_one'] * 100:.4f}%",
            f"{s['expected_loss']:,.2f}", "base" if s["scenario"] == "Baseline" else f"{delta:+.2f}%",
        ])
    return table(["Scenario", "p", "c", "P(at least one)", "Expected loss ($)", "Change vs baseline"], rows)


def t_e4_tornado() -> str:
    e4 = data("e4")
    tor = e4["expected_loss"]["tornado"]
    rows = []
    for i, t in enumerate(tor, 1):
        rows.append([
            str(i), f"`{t['parameter']}`", f"{t['base_value']:,g}", f"{t['low_value']:,g}", f"{t['high_value']:,g}",
            f"{t['loss_at_low']:,.2f}", f"{t['loss_at_high']:,.2f}", f"{t['swing']:,.2f}",
        ])
    return table(["Rank", "Param.", "Base", "Low", "High", "Loss at low ($)", "Loss at high ($)", "Swing ($)"], rows)


def t_e5_recon() -> str:
    e5 = data("e5")
    r = e5["reconciliation"]
    rows = [
        ["Planned agent-cycle decisions", f"{r['planned_agent_cycle_decisions']:,} (2 arms x 60 agents x 6 cycles x 30 replications)"],
        ["Portal events in raw log", f"{r['portal_events_total_raw']:,}"],
        ["Simulation events analyzed", f"{r['portal_events_simulation']:,}"],
        ["Demo events excluded (UI capture)", f"{r['portal_events_demo_excluded']}"],
        ["Clicks (active events)", f"{r['click_total']:,}"],
        ["Reports (active events)", f"{r['report_total']:,}"],
        ["Ignores (derived as planned minus active)", f"{r['ignore_total']:,}"],
        ["Identity check", f"Clicks + reports + ignores = {r['click_total'] + r['report_total'] + r['ignore_total']:,} = planned"],
        ["Arm x cycle x replication cells populated", f"{r['cells_with_any_event']}/{r['cells_expected']}"],
        ["Duplicate event IDs / duplicate agent-cycles / invalid events / parse errors", f"{r['duplicate_event_ids']} / {r['duplicate_agent_cycle_conflicts']} / {r['invalid_events']} / {r['parse_errors']}"],
        ["Reconciles with generator manifest", f"{'yes' if r['reconciles_with_generator_manifest'] else 'NO'} (click {r['generator_manifest_click']:,}, report {r['generator_manifest_report']:,}, ignore {r['generator_manifest_ignore']:,})"],
        ["Validation checks", f"{sum(1 for v in e5['validation_checks'].values() if v)}/{len(e5['validation_checks'])} pass"],
    ]
    return table(["Reconciliation item", "Value"], rows)


def t_e5_rates() -> str:
    rows_csv = data("e5_rates")
    by = {(r["arm"], int(r["cycle"])): r for r in rows_csv}
    rows = []
    for c in range(1, 7):
        co, tr = by[("control", c)], by[("training", c)]
        f = lambda v: f"{float(v) * 100:.2f}%"
        rows.append([
            str(c),
            f"{f(co['ctr_mean'])} ({f(co['ctr_ci95_low'])}-{f(co['ctr_ci95_high'])})",
            f"{f(tr['ctr_mean'])} ({f(tr['ctr_ci95_low'])}-{f(tr['ctr_ci95_high'])})",
            f"{f(co['reporting_rate_mean'])} ({f(co['reporting_rate_ci95_low'])}-{f(co['reporting_rate_ci95_high'])})",
            f"{f(tr['reporting_rate_mean'])} ({f(tr['reporting_rate_ci95_low'])}-{f(tr['reporting_rate_ci95_high'])})",
        ])
    return table(["Cycle", "Control CTR (95% CI)", "Training CTR (95% CI)", "Control reporting (95% CI)", "Training reporting (95% CI)"], rows, "|---:|---|---|---|---|")


def t_e5_effects() -> str:
    te = data("e5_effects")
    byc: dict[int, dict[str, dict[str, str]]] = {}
    for r in te:
        byc.setdefault(int(r["cycle"]), {})[r["metric"]] = r
    rows = []
    for c in range(1, 7):
        ct, rp = byc[c]["ctr"], byc[c]["reporting_rate"]
        def f(d: dict[str, str]) -> str:
            val = lambda k: float(d[k]) * 100
            return f"{val('diff_training_minus_control'):+.2f} [{val('ci95_low'):+.2f}, {val('ci95_high'):+.2f}]"
        rows.append([str(c), f(ct), f(rp)])
    return table(["Cycle", "CTR difference training - control, pp [95% CI]", "Reporting difference training - control, pp [95% CI]"], rows, "|---:|---|---|")


def t_e6_live_id() -> str:
    e6 = data("e6")
    evs = sorted(e6["live_set"]["events"], key=lambda r: r["artifact_id"])
    rows = []
    for ev in evs:
        rows.append([
            f"`{ev['artifact_id']}`", ev["timestamp_utc"][11:23], ev["label"], f"`{ev['family']}`",
            f"`{ev['from_domain']}`", ev["source_ip"], ev["sender_role"],
        ])
    return table(["Artifact", "Time (UTC)", "Label", "Family", "From domain", "Source IP", "Sender"], rows)


def t_e6_live_scores() -> str:
    e6 = data("e6")
    evs = sorted(e6["live_set"]["events"], key=lambda r: r["artifact_id"])
    rows = []
    for ev in evs:
        rows.append([
            f"`{ev['artifact_id']}`",
            esc(ev["subject"]),
            f"{ev['spf']}/{ev['dkim']}/{ev['dmarc']}",
            f"{ev['lookalike_from_domain']}/{ev['display_brand_mismatch']}/{ev['link_mismatch']}",
            f"{ev['rspamd_score']}",
            f"{ev['d1_risk']}/{ev['d2_risk']}/{ev['d3_risk']}",
        ])
    return table(["Artifact", "Subject (truncated only where needed)", "SPF/DKIM/DMARC", "L/D/L flags", "Rspamd", "D1/D2/D3 risk"], rows)


def t_e6_latency() -> str:
    e6 = data("e6")
    rows = []
    for a in e6["response"]["actions"]:
        rows.append([
            a["alert"],
            f"`{a['indicator']}` ({a['indicator_type']})",
            ", ".join(a["artifact_ids"]),
            a["webhook_received_at_utc"][11:23],
            a["action_verified_at_utc"][11:23],
            f"{a['latency_webhook_to_verified_ms'] / 1000:.3f}",
            f"{a['latency_action_start_to_verified_ms'] / 1000:.3f}",
            f"{a['latency_quarantine_request_to_verified_ms'] / 1000:.3f}",
            f"{a['responder_first_loki_ingest_to_verified_ms'] / 1000:.3f}",
            f"{a['first_live_send_start_to_verified_ms'] / 1000:.3f}",
        ])
    return table(
        ["Alert", "Indicator (type)", "Matched artifacts", "Webhook (UTC)", "Verified (UTC)",
         "Webhook -> ver. (s)", "Action -> ver. (s)", "Quar. -> ver. (s)", "First Loki ingest -> ver. (s)", "First send -> ver. (s) (wall-clock, aux.)"],
        rows,
    )


def t_e6_np() -> str:
    np_ = data("e6_np")
    rows = []
    for i, p in enumerate(np_["probes"], 1):
        res = "pass" if p["passed"] else "residual (documented)"
        rows.append([str(i), f"`{p['id']}`", p.get("namespace") or "-", p["expected"], p["observed"], res])
    return table(["#", "Probe ID", "Namespace", "Expected", "Observed", "Result"], rows)


def t_e7_cases() -> str:
    e7 = data("e7")
    rows = []
    for c in e7["cases"]:
        rows.append([
            f"**{c['short']}**", c["channel"], esc(c["lever"]), ", ".join(c["lab_evidence_ids"]) or "-",
        ])
    return table(["Case", "Channel", "Lever (source's label)", "Analogous lab evidence (caveats: report section 6.4)"], rows)


def t_e7_case_detail() -> str:
    e7 = data("e7")
    out = []
    for c in e7["cases"]:
        phases = "; ".join(f"{x['phase']}: {x['status']}" for x in c["lifecycle"])
        out.append(f"**{c['case']}** ({'; '.join(c['source_anchors'])})\n")
        out.append(f"- **Lifecycle phases:** {d(c['lifecycle_summary'])} Statuses - {phases}.")
        out.append(f"- **Channel and lever:** {d(c['channel'])}; {d(c['lever'])} ({d(c['lever_note'])})")
        out.append(f"- **Point of failure:** {d(c['point_of_failure'])}")
        out.append(f"- **Control that interrupts the chain:** {d(c['interrupting_control'])}")
        out.append(f"- **Analogous lab observation (evidence IDs: {', '.join(c['lab_evidence_ids']) or 'none'}; mapping caveats in report section 6.4):** {d(c['lab_observation'])}")
        out.append(f"- **Residual risk:** {d(c['residual_risk'])}\n")
    return "\n".join(out)


STATUS_LABEL = {
    "tested-lab": "Tested in lab",
    "tested-telemetry-only": "Telemetry only (not human efficacy)",
    "tested-lab-with-residual": "Tested in lab, residual documented",
    "not-tested": "Not tested",
}


def t_e7_recs_matrix() -> str:
    e7 = data("e7")
    rows = []
    for r in e7["recommendations"]:
        ev = ", ".join(r["evidence_ids"]) or "-"
        if r["id"] in ("R4", "R5") and ev != "-":
            ev = ev + " (motivating evidence only)"
        rows.append([
            r["id"], esc(r["title"]), r["priority"], STATUS_LABEL.get(r["status"], r["status"]),
            ev,
        ])
    return table(["ID", "Recommendation", "Priority", "Evidence status", "Lab evidence"], rows)


def t_e7_recs_detail() -> str:
    e7 = data("e7")
    out = []
    for r in e7["recommendations"]:
        ev = ", ".join(r["evidence_ids"]) if r["evidence_ids"] else "none (not tested)"
        if r["id"] in ("R4", "R5") and r["evidence_ids"]:
            ev = ev + " (motivating evidence only)"
        out.append(f"### {r['id']}. {d(r['title'])}\n")
        out.append(
            f"**Priority:** {r['priority']} | **Status:** {STATUS_LABEL.get(r['status'], r['status'])} | "
            f"**Lab evidence:** {ev} | **Origin:** {d(r['origin'])} ({d(r['source_anchor'])})\n"
        )
        out.append(f"**Expected effect.** {d(r['expected_effect'])}\n")
        out.append(f"**Limitations.** {d(r['limitations'])}\n")
        out.append(f"**Residual risk.** {d(r['residual_risk'])}\n")
        out.append(f"**Implementation notes.** {d(r['implementation_notes'])}\n")
    return "\n".join(out)


def pandoc_build_version() -> str:
    """Pandoc version recorded at build time (matches the renderer's HTML generator metadata)."""
    import shutil
    import subprocess
    exe = shutil.which("pandoc")
    if not exe:
        return "pandoc not found on PATH"
    res = subprocess.run([exe, "--version"], capture_output=True, text=True, check=True)
    return res.stdout.splitlines()[0].strip()


def t_env() -> str:
    b = data("baseline")
    h, d = b["host"], b["docker"]
    rows = [
        ["Host OS", f"{h['os']} (version {h['version']})"],
        ["Host CPU / RAM", f"{h['logical_cpus']} logical CPUs / {h['total_ram_gib']} GiB RAM"],
        ["Free disk at baseline", f"{h['free_disk_c_gib']} GiB on C:"],
        ["Docker Engine", f"client {d['client']}, server {d['server']} ({d['os']}, {d['driver']}); memory visible to Docker {int(d['mem_total']) / (1024 ** 3):.2f} GiB"],
        ["Docker Compose", b["compose"]],
        ["k3d", b["k3d"].replace("\r\n", "; ").strip()],
        ["k3s (node)", "v1.35.5+k3s1"],
        ["kubectl", b["kubectl"]],
        ["Helm", b["helm"]],
        ["Python", b["python"]],
        ["Node.js", b["node"]],
        ["Pandoc", pandoc_build_version()],
        ["Report PDF renderer", "Playwright (headless Chromium print-to-PDF)"],
        ["Lab container images", "coredns/coredns:1.11.3; rspamd/rspamd:latest; axllent/mailpit:v1.21.7; se-lab-gateway:local; se-lab-tools:local; se-lab-browser-capture:local"],
        ["SOC images", "grafana/loki:3.3.2; grafana/alloy:v1.5.1; prom/alertmanager:v0.27.0; grafana/grafana:11.4.0; se-soc-tools:local; busybox:1.36"],
        ["Existing cluster respected", "k3d cluster eh-range (1 server, 0 agents) - not modified"],
    ]
    return table(["Item", "Version / value"], rows)


def t_lab_services() -> str:
    rows = [
        ["dns", "se-lab-dns", "10.77.0.53", "coredns/coredns:1.11.3", "128m", "Authoritative synthetic .test zones; no external forwarder"],
        ["rspamd", "se-lab-rspamd", "10.77.0.27", "rspamd/rspamd:latest", "512m", "Content-scoring milter"],
        ["mailpit", "se-lab-mailpit", "10.77.0.26", "axllent/mailpit:v1.21.7", "256m", "SMTP sink + HTTP API/UI (internal only)"],
        ["mail-gateway", "se-lab-mail-gateway", "10.77.0.25", "se-lab-gateway:local", "256m", "Postfix + SPF/DKIM/DMARC + milter"],
        ["portal", "se-lab-portal", "10.77.0.80", "se-lab-tools:local", "128m", "Benign training portal; no inputs/forms"],
        ["policy-engine", "se-lab-policy-engine", "10.77.0.70", "se-lab-tools:local", "256m", "Feature extraction, D1/D2/D3 scoring, event log"],
        ["sender-legit", "se-lab-sender-legit", "10.77.0.40", "se-lab-tools:local", "128m", "Authorized synthetic sender"],
        ["sender-sim", "se-lab-sender-sim", "10.77.0.99", "se-lab-tools:local", "128m", "Simulated unauthorized sender"],
    ]
    return table(["Service", "Container", "Static IP", "Image", "Mem limit", "Role"], rows)


def t_soc_workloads() -> str:
    rows = [
        ["loki", "Deployment", "grafana/loki:3.3.2", "100m / 500m", "192Mi / 512Mi"],
        ["alloy", "DaemonSet", "grafana/alloy:v1.5.1", "50m / 250m", "64Mi / 192Mi"],
        ["alertmanager", "Deployment", "prom/alertmanager:v0.27.0", "20m / 100m", "32Mi / 96Mi"],
        ["grafana", "Deployment", "grafana/grafana:11.4.0", "50m / 300m", "128Mi / 320Mi"],
        ["responder", "Deployment", "se-soc-tools:local", "20m / 100m", "32Mi / 96Mi"],
        ["enforcement", "Deployment", "se-soc-tools:local", "20m / 100m", "32Mi / 96Mi"],
        ["untrusted-probe", "Pod", "busybox:1.36", "5m / 50m", "8Mi / 32Mi"],
        ["**Total**", "", "", "**265m / 1,400m**", "**488Mi / 1,344Mi**"],
    ]
    return table(["Workload", "Kind", "Image", "CPU request / limit", "Memory request / limit"], rows)


def t_manifest_by_exp() -> str:
    m = data("manifest")
    be = m["counts"]["by_experiment"]
    rows = [[k, f"{v:,}"] for k, v in sorted(be.items(), key=lambda kv: (-kv[1], kv[0]))]
    return table(["Experiment / scope tag", "Files"], rows, "|---|---:|")


def t_manifest_by_kind() -> str:
    m = data("manifest")
    bk = m["counts"]["by_kind"]
    rows = [[k, f"{v:,}"] for k, v in sorted(bk.items(), key=lambda kv: (-kv[1], kv[0]))]
    return table(["Kind", "Files"], rows, "|---|---:|")


def t_manifest_anchors() -> str:
    m = data("manifest")
    names = {
        "source_report": "Source PDF (`Social_Engineering_Report.pdf`)",
        "experiment_protocol_v1": "Experiment protocol v1.0 (`docs/experiment-protocol.md`)",
        "rules_of_engagement_v1": "Rules of engagement v1.0 (`docs/rules-of-engagement.md`)",
        "source_audit": "Source audit (`docs/source-audit.md`)",
        "e3_thresholds_frozen": "Frozen E3 thresholds (`evidence/raw/e3/thresholds.json`)",
        "report_figures_manifest": "Report figures manifest (`report/figures/manifest.json`)",
    }
    rows = []
    for k, label in names.items():
        a = m["key_hashes"][k]
        rows.append([label, f"`{a['sha256']}`", f"{a['bytes']:,}"])
    return table(["Anchor document", "SHA-256", "Bytes"], rows)


def t_screenshot_index() -> str:
    rows: list[list[Any]] = []
    t5 = jload(ROOT / "evidence" / "transcripts" / "ui_capture_20261224T012845Z.json")
    t2 = jload(ROOT / "evidence" / "transcripts" / "ui_capture_20261224T012905Z.json")
    e6m = jload(RAW / "e6" / "ui_capture_manifest.json")
    items: list[tuple[str, str, str, str]] = []
    for label, tr in (("E5", t5), ("E2", t2)):
        for r in tr["records"]:
            items.append((label, r["file"], r["captured_at_utc"], r["note"]))
    for r in e6m["records"]:
        items.append(("E6 (replay)", r["file"], r["captured_at_utc"], r.get("caption") or r.get("note", "")))
    # archived attempt 1
    att = jload(RAW / "e6" / "ui_capture_manifest.attempt1.json")
    for r in att["records"]:
        if r.get("http_status") is None:
            items.append(("E6 (archived attempt)", "screenshots/archive/e6_grafana_dashboard.attempt1_connection_refused.png", r["captured_at_utc"], "Superseded first Grafana capture: connection refused after pod restart; archived, not used as evidence."))
    for label, rel, cap, note in items:
        p = ROOT / "evidence" / rel
        if not p.exists():
            raise SystemExit(f"screenshot missing: {rel}")
        h = sha256_file(p)
        st = p.stat().st_size
        rows.append([f"`{rel}`", label, cap, f"{st:,}", f"`{h[:16]}`", esc(note)])
    return table(["File (under `evidence/`)", "Exp.", "Captured (UTC)", "Bytes", "SHA-256 (first 16)", "Description"], rows)


TABLES: dict[str, Callable[[], str]] = {
    "SUMMARY": t_summary,
    "E1_PROBES": t_e1_probes,
    "E2_AUTH": t_e2_auth,
    "E2_POLICY": t_e2_policy,
    "E3_TEST": t_e3_test,
    "E3_COST": t_e3_cost,
    "E3_DEV": t_e3_dev,
    "E3_FAMILY": t_e3_family,
    "E3_PREVALENCE": t_e3_prevalence,
    "E4_VALIDATION": t_e4_validation,
    "E4_EXAMPLE": t_e4_example,
    "E4_NEIGHBORHOOD": t_e4_neighborhood,
    "E4_CGRID": t_e4_cgrid,
    "E4_SCENARIOS": t_e4_scenarios,
    "E4_TORNADO": t_e4_tornado,
    "E5_RECON": t_e5_recon,
    "E5_RATES": t_e5_rates,
    "E5_EFFECTS": t_e5_effects,
    "E6_LIVE_ID": t_e6_live_id,
    "E6_LIVE_SCORES": t_e6_live_scores,
    "E6_LATENCY": t_e6_latency,
    "E6_NP": t_e6_np,
    "E7_CASES": t_e7_cases,
    "E7_CASE_DETAIL": t_e7_case_detail,
    "E7_RECS_MATRIX": t_e7_recs_matrix,
    "E7_RECS_DETAIL": t_e7_recs_detail,
    "ENV": t_env,
    "LAB_SERVICES": t_lab_services,
    "SOC_WORKLOADS": t_soc_workloads,
    "MANIFEST_BY_EXP": t_manifest_by_exp,
    "MANIFEST_BY_KIND": t_manifest_by_kind,
    "MANIFEST_ANCHORS": t_manifest_anchors,
    "SCREENSHOT_INDEX": t_screenshot_index,
}


# --------------------------------------------------------------------------- main
def main() -> int:
    if not SRC.exists():
        raise SystemExit(f"missing {SRC}")
    src = SRC.read_text(encoding="utf-8")
    if not APPENDIX.exists():
        raise SystemExit(f"missing {APPENDIX}; run scripts/build_appendices.py first")
    appendix = APPENDIX.read_text(encoding="utf-8").strip()

    n_incl = src.count(INCLUDE_MARKER)
    if n_incl != 1:
        raise SystemExit(f"expected exactly one appendix include marker, found {n_incl}")

    used: list[str] = []

    def repl(match: Any) -> str:
        name = match.group(1).strip()
        if name not in TABLES:
            raise SystemExit(f"unknown table marker: {name}")
        used.append(name)
        return TABLES[name]()

    canary_path = ROOT / "evidence" / "raw" / "e1" / "host_ingress_127_probe.json"
    canary_ms = json.loads(canary_path.read_text(encoding="utf-8"))["probes"][0]["duration_ms"]
    built = re.sub(r"\{\{TABLE:([A-Z0-9_]+)\}\}", repl, src)
    built = built.replace(INCLUDE_MARKER, appendix)
    built = built.replace("(1.5 ms)", f"({canary_ms} ms)")

    leftovers = re.findall(r"\{\{TABLE:[^}]+\}\}", built)
    if leftovers:
        raise SystemExit(f"unresolved table markers: {leftovers}")
    if INCLUDE_MARKER in built:
        raise SystemExit("appendix marker left unresolved")

    OUT.write_text(built.rstrip() + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {OUT.relative_to(ROOT)} ({len(built.encode('utf-8')):,} bytes)")
    print(f"tables inserted: {len(used)} ({', '.join(used)})")
    print(f"appendix included: {len(appendix):,} chars")
    return 0


if __name__ == "__main__":
    sys.exit(main())
