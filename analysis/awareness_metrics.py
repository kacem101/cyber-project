#!/usr/bin/env python3
"""E5 — Human-layer metrics from live portal event telemetry (synthetic agents).

Metrics are computed ONLY from evidence/raw/e5/portal_events.jsonl (portal log),
never from the generator's internal decisions. Dataset != "simulation" (UI demo
captures) is excluded from analysis and counted separately.

Protocol: docs/experiment-protocol.md §5 (frozen v1.0).
"""
from __future__ import annotations

import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean
from typing import Any

import numpy as np
from scipy.stats import t as t_dist

ROOT = Path(__file__).resolve().parent.parent
EVID = ROOT / "evidence"
EVENTS_PATH = EVID / "raw" / "e5" / "portal_events.jsonl"
MANIFEST_PATH = EVID / "raw" / "e5" / "run_manifest.json"
OUT_DIR = EVID / "analysis"
RESULTS_PATH = OUT_DIR / "e5_results.json"
ARM_CYCLE_CSV = OUT_DIR / "e5_arm_cycle_rates.csv"
REP_CSV = OUT_DIR / "e5_replication_rates.csv"
EFFECT_CSV = OUT_DIR / "e5_treatment_effects.csv"

ARMS = ("control", "training")
AGENTS_PER_ARM = 60
CYCLES = 6
REPLICATIONS = 30
EXPECTED_EVENT_FIELDS = [
    "event_id", "event_type", "experiment", "dataset", "timestamp_utc",
    "agent_id", "arm", "cycle", "replication", "action",
]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def t_ci(values: list[float]) -> tuple[float, float, float, float]:
    arr = np.asarray(values, dtype=float)
    n = len(arr)
    m = float(arr.mean())
    sd = float(arr.std(ddof=1))
    half = float(t_dist.ppf(0.975, n - 1) * sd / np.sqrt(n))
    return m, m - half, m + half, sd


def welch_diff_ci(a: list[float], b: list[float]) -> dict[str, float]:
    """Welch two-sample 95% CI for mean(a) - mean(b)."""
    xa = np.asarray(a, dtype=float)
    xb = np.asarray(b, dtype=float)
    na, nb = len(xa), len(xb)
    va = float(xa.var(ddof=1))
    vb = float(xb.var(ddof=1))
    diff = float(xa.mean() - xb.mean())
    se = float(np.sqrt(va / na + vb / nb))
    if se == 0.0:
        return {"diff": diff, "se": 0.0, "df": float(na + nb - 2), "ci95_low": diff, "ci95_high": diff}
    df = float((va / na + vb / nb) ** 2 / (((va / na) ** 2) / (na - 1) + ((vb / nb) ** 2) / (nb - 1)))
    half = float(t_dist.ppf(0.975, df) * se)
    return {"diff": diff, "se": se, "df": df, "ci95_low": diff - half, "ci95_high": diff + half}


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8")) if MANIFEST_PATH.exists() else {}

    raw_lines = 0
    parse_errors = 0
    events: list[dict[str, Any]] = []
    with open(EVENTS_PATH, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            raw_lines += 1
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                parse_errors += 1

    dataset_counts: dict[str, int] = {}
    for ev in events:
        ds = str(ev.get("dataset", "missing"))
        dataset_counts[ds] = dataset_counts.get(ds, 0) + 1

    demo_events = [e for e in events if e.get("dataset") == "demo"]
    sim_events = [e for e in events if e.get("dataset") == "simulation"]
    other_events = [e for e in events if e.get("dataset") not in ("simulation", "demo")]

    seen_ids: set[str] = set()
    duplicate_event_ids = 0
    invalid_events: list[dict[str, Any]] = []
    conflict_duplicates = 0
    unique_agent_cycles: dict[tuple[int, str, str, int], dict[str, Any]] = {}

    for ev in sim_events:
        missing = [k for k in EXPECTED_EVENT_FIELDS if k not in ev]
        if missing:
            invalid_events.append({"event_id": ev.get("event_id"), "reason": f"missing fields: {missing}"})
            continue
        eid = str(ev["event_id"])
        if eid in seen_ids:
            duplicate_event_ids += 1
            continue
        seen_ids.add(eid)
        arm = str(ev["arm"])
        agent = str(ev["agent_id"])
        action = str(ev["action"])
        cycle = ev["cycle"]
        rep = ev["replication"]
        bad = []
        if arm not in ARMS:
            bad.append("arm")
        if action not in ("click", "report"):
            bad.append("action")
        if not isinstance(cycle, int) or not (1 <= cycle <= CYCLES):
            bad.append("cycle")
        if not isinstance(rep, int) or not (1 <= rep <= REPLICATIONS):
            bad.append("replication")
        expected_prefix = "C-" if arm == "control" else "T-"
        if not agent.startswith(expected_prefix):
            bad.append("agent_arm_prefix")
        if bad:
            invalid_events.append({"event_id": eid, "reason": f"invalid: {bad}"})
            continue
        key = (rep, arm, agent, cycle)
        if key in unique_agent_cycles and unique_agent_cycles[key]["event_id"] != eid:
            conflict_duplicates += 1
            continue
        unique_agent_cycles[key] = ev

    valid_events = list(unique_agent_cycles.values())

    # Cell-level counts from portal log.
    # cells: (replication, arm, cycle) -> agent_id -> action
    cells: dict[tuple[int, str, int], dict[str, str]] = {}
    for (rep, arm, agent, cycle), ev in unique_agent_cycles.items():
        ck = (rep, arm, cycle)
        cell = cells.setdefault(ck, {})
        cell[agent] = str(ev["action"])

    cells_expected = REPLICATIONS * len(ARMS) * CYCLES
    bad_cells = 0
    rep_rate_rows: list[dict[str, Any]] = []
    totals = {"click": 0, "report": 0, "ignore": 0}
    arm_totals: dict[str, dict[str, int]] = {a: {"click": 0, "report": 0, "ignore": 0, "active": 0} for a in ARMS}
    for rep in range(1, REPLICATIONS + 1):
        for arm in ARMS:
            for cycle in range(1, CYCLES + 1):
                cell = cells.get((rep, arm, cycle), {})
                n_click = sum(1 for a in cell.values() if a == "click")
                n_report = sum(1 for a in cell.values() if a == "report")
                n_active = len(cell)
                n_ignore = AGENTS_PER_ARM - n_active
                if n_active > AGENTS_PER_ARM or n_ignore < 0:
                    bad_cells += 1
                totals["click"] += n_click
                totals["report"] += n_report
                totals["ignore"] += n_ignore
                arm_totals[arm]["click"] += n_click
                arm_totals[arm]["report"] += n_report
                arm_totals[arm]["ignore"] += n_ignore
                arm_totals[arm]["active"] += n_active
                rep_rate_rows.append({
                    "replication": rep, "arm": arm, "cycle": cycle,
                    "recipients": AGENTS_PER_ARM, "clicks": n_click, "reports": n_report,
                    "ignores": n_ignore, "ctr": n_click / AGENTS_PER_ARM, "reporting_rate": n_report / AGENTS_PER_ARM,
                    "ignore_rate": n_ignore / AGENTS_PER_ARM,
                })

    # Headline per arm/cycle: mean across 30 replications, 95% t CI (df=29).
    arm_cycle_rows: list[dict[str, Any]] = []
    headings: dict[str, dict[str, Any]] = {a: {} for a in ARMS}
    for arm in ARMS:
        for cycle in range(1, CYCLES + 1):
            sub = [r for r in rep_rate_rows if r["arm"] == arm and r["cycle"] == cycle]
            ctr_m, ctr_lo, ctr_hi, ctr_sd = t_ci([r["ctr"] for r in sub])
            rep_m, rep_lo, rep_hi, rep_sd = t_ci([r["reporting_rate"] for r in sub])
            row = {
                "arm": arm, "cycle": cycle, "replications": len(sub), "recipients_per_replication": AGENTS_PER_ARM,
                "ctr_mean": ctr_m, "ctr_sd": ctr_sd, "ctr_ci95_low": ctr_lo, "ctr_ci95_high": ctr_hi,
                "reporting_rate_mean": rep_m, "reporting_rate_sd": rep_sd,
                "reporting_rate_ci95_low": rep_lo, "reporting_rate_ci95_high": rep_hi,
            }
            arm_cycle_rows.append(row)
            headings[arm][str(cycle)] = row

    # Treatment effects (training minus control) per cycle: Welch 95% CI (primary),
    # plus paired-by-replication difference as a secondary descriptive.
    effects: list[dict[str, Any]] = []
    for cycle in range(1, CYCLES + 1):
        t_rows = [r for r in rep_rate_rows if r["arm"] == "training" and r["cycle"] == cycle]
        c_rows = [r for r in rep_rate_rows if r["arm"] == "control" and r["cycle"] == cycle]
        t_rows.sort(key=lambda r: r["replication"])
        c_rows.sort(key=lambda r: r["replication"])
        for metric in ("ctr", "reporting_rate"):
            welch = welch_diff_ci([r[metric] for r in t_rows], [r[metric] for r in c_rows])
            paired = [t[metric] - c[metric] for t, c in zip(t_rows, c_rows)]
            pm, plo, phi, psd = t_ci(paired)
            effects.append({
                "cycle": cycle, "metric": metric,
                "training_mean": float(np.mean([r[metric] for r in t_rows])),
                "control_mean": float(np.mean([r[metric] for r in c_rows])),
                "diff_training_minus_control": welch["diff"],
                "ci95_low": welch["ci95_low"], "ci95_high": welch["ci95_high"],
                "method": "Welch two-sample t interval (n=30 independent replications per arm)",
                "welch_se": welch["se"], "welch_df": welch["df"],
                "paired_diff_mean": pm, "paired_ci95_low": plo, "paired_ci95_high": phi,
            })
        # overall difference across all cycles/replications (descriptive)
    overall: dict[str, Any] = {}
    for arm in ARMS:
        overall[arm] = {
            "click": arm_totals[arm]["click"], "report": arm_totals[arm]["report"], "ignore": arm_totals[arm]["ignore"],
            "active": arm_totals[arm]["active"],
            "ctr_overall": arm_totals[arm]["click"] / (REPLICATIONS * AGENTS_PER_ARM * CYCLES),
            "reporting_rate_overall": arm_totals[arm]["report"] / (REPLICATIONS * AGENTS_PER_ARM * CYCLES),
        }

    planned_agent_cycles = REPLICATIONS * len(ARMS) * AGENTS_PER_ARM * CYCLES
    observed_active = len(valid_events)
    reconciliation = {
        "planned_agent_cycle_decisions": planned_agent_cycles,
        "portal_events_total_raw": raw_lines,
        "portal_events_simulation": len(sim_events),
        "portal_events_demo_excluded": len(demo_events),
        "portal_events_other_excluded": len(other_events),
        "dataset_counts": dataset_counts,
        "duplicate_event_ids": duplicate_event_ids,
        "duplicate_agent_cycle_conflicts": conflict_duplicates,
        "invalid_events": len(invalid_events),
        "invalid_examples": invalid_events[:5],
        "parse_errors": parse_errors,
        "valid_active_events": observed_active,
        "derived_ignores": planned_agent_cycles - observed_active,
        "cells_expected": cells_expected,
        "cells_with_any_event": sum(1 for ck in cells if cells[ck]),
        "cells_over_capacity": bad_cells,
        "click_total": totals["click"], "report_total": totals["report"], "ignore_total": totals["ignore"],
        "events_plus_ignores_equal_planned": observed_active + totals["ignore"] == planned_agent_cycles,
        "metric_denominator": "60 recipients per arm per cycle per replication (unique agents)",
    }
    # Cross-check against generator manifest (reconciliation only, not a metric source).
    gen_counts = (manifest.get("generator_active_actions") or {}) if isinstance(manifest, dict) else {}
    reconciliation["generator_manifest_click"] = gen_counts.get("click")
    reconciliation["generator_manifest_report"] = gen_counts.get("report")
    reconciliation["generator_manifest_ignore"] = gen_counts.get("ignore")
    reconciliation["reconciles_with_generator_manifest"] = (
        gen_counts.get("click") == totals["click"]
        and gen_counts.get("report") == totals["report"]
        and gen_counts.get("ignore") == totals["ignore"]
    )

    validation_checks = {
        "no_duplicate_event_ids": duplicate_event_ids == 0,
        "no_duplicate_agent_cycles": conflict_duplicates == 0,
        "no_invalid_events": len(invalid_events) == 0,
        "no_parse_errors": parse_errors == 0,
        "all_360_cells_valid": bad_cells == 0 and len(rep_rate_rows) == cells_expected,
        "active_plus_ignores_reconcile": reconciliation["events_plus_ignores_equal_planned"],
        "reconciles_with_manifest": reconciliation["reconciles_with_generator_manifest"],
        "demo_events_excluded_from_analysis": all(e.get("dataset") == "simulation" for e in valid_events),
    }

    result = {
        "experiment": "E5",
        "generated_at_utc": utc_now(),
        "framing": "Synthetic agents implementing a declared stochastic behavioral model; NOT a human-subject study and NOT evidence of real training efficacy.",
        "protocol_version": "1.0",
        "inputs": {
            "portal_events_sha256": sha256_file(EVENTS_PATH),
            "run_manifest_sha256": sha256_file(MANIFEST_PATH) if MANIFEST_PATH.exists() else None,
        },
        "design": {
            "arms": list(ARMS), "agents_per_arm_per_replication": AGENTS_PER_ARM,
            "cycles": CYCLES, "replications": REPLICATIONS, "planned_agent_cycles": planned_agent_cycles,
        },
        "reconciliation": reconciliation,
        "validation_checks": validation_checks,
        "headline": {
            "method": "per (arm, cycle): mean of 30 replication-level rates; 95% CI via t distribution (df=29); denominator 60 recipients per replication",
            "arm_cycle": arm_cycle_rows,
            "overall": overall,
        },
        "treatment_effects": {
            "method": "training minus control per cycle; 95% Welch two-sample t interval across 30 independent replications per arm (paired-by-replication interval reported as secondary)",
            "effects": effects,
        },
        "files": {},
    }
    result["acceptance_pass"] = all(validation_checks.values())

    # CSVs.
    def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        with open(path, "w", encoding="utf-8", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
            w.writeheader(); w.writerows(rows)

    write_csv(ARM_CYCLE_CSV, arm_cycle_rows)
    write_csv(REP_CSV, rep_rate_rows)
    write_csv(EFFECT_CSV, effects)
    result["files"] = {
        "arm_cycle_csv": str(ARM_CYCLE_CSV.relative_to(ROOT)),
        "replication_csv": str(REP_CSV.relative_to(ROOT)),
        "treatment_effects_csv": str(EFFECT_CSV.relative_to(ROOT)),
    }
    RESULTS_PATH.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "validation_checks": validation_checks,
        "reconciliation": {k: reconciliation[k] for k in ("planned_agent_cycle_decisions", "valid_active_events", "click_total", "report_total", "ignore_total", "portal_events_demo_excluded", "reconciles_with_generator_manifest")},
        "overall": overall,
        "effects": [(e["cycle"], e["metric"], round(e["diff_training_minus_control"], 4), round(e["ci95_low"], 4), round(e["ci95_high"], 4)) for e in effects],
    }, indent=2))
    if not result["acceptance_pass"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
