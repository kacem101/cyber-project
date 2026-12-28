#!/usr/bin/env python3
"""E4 — Susceptibility and expected-loss models (protocol §4).

Computes, from frozen parameters:
  * analytic grid P = 1 - (1-p)^n and Monte Carlo validation (50,000 trials/point)
  * verification of the source report's p=0.03, n=200 example (99.8% claim)
  * expected-loss E[Loss] = P(at least one) * I * (1-c) scenarios
  * one-way sensitivity (tornado) around the reference scenario with c=0.5

Writes evidence/analysis/e4_results.json and CSVs. Deterministic given seeds.
All values are model outputs; the loss figures are illustrative, not measured
organizational values.
"""
from __future__ import annotations

import csv
import hashlib
import json
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "evidence" / "analysis"
RESULTS_PATH = OUT_DIR / "e4_results.json"
GRID_CSV = OUT_DIR / "e4_grid.csv"
SCEN_CSV = OUT_DIR / "e4_scenarios.csv"
TORNADO_CSV = OUT_DIR / "e4_tornado.csv"

P_GRID = [0.005, 0.01, 0.02, 0.03, 0.05, 0.08, 0.10, 0.15]
N_GRID = [1, 5, 10, 25, 50, 100, 200, 300, 500]
TRIALS = 50_000
SEED_BASE = 20261224
REPORT_EXAMPLE = {"p": 0.03, "n": 200, "claimed_exceeds": 0.998}
REFERENCE = {"p": 0.03, "n": 200, "I": 100_000.0}
C_GRID = [0.0, 0.25, 0.5, 0.75, 0.90, 0.95]
CONTROL_SCENARIOS = [
    {"name": "Baseline", "p": 0.03, "c": 0.0, "meaning": "No additional control (reference p, n=200, I=100000)"},
    {"name": "Training illustrative", "p": 0.02, "c": 0.0, "meaning": "One-third reduction in individual susceptibility (illustrative)"},
    {"name": "MFA-like control illustrative", "p": 0.03, "c": 0.90, "meaning": "90% reduction in loss given compromise (illustrative)"},
    {"name": "Combined", "p": 0.02, "c": 0.90, "meaning": "Both illustrative effects combined"},
]
TORNADO_BASE = {"p": 0.03, "n": 200, "I": 100_000.0, "c": 0.5}
TORNADO_VARS = [
    ("n", 50, 500),
    ("p", 0.01, 0.10),
    ("I", 50_000.0, 500_000.0),
    ("c", 0.10, 0.95),
]


def utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def seed_for(p: float, n: int) -> int:
    """Documented deterministic per-point seed formula."""
    return SEED_BASE + int(round(p * 100_000)) * 1000 + int(n)


def analytic_p(p: float, n: int) -> float:
    return 1.0 - math.pow(1.0 - p, n)


def simulate_point(p: float, n: int) -> dict[str, float]:
    rng = np.random.default_rng(seed_for(p, n))
    k = rng.binomial(n, p, size=TRIALS)
    phat = float(np.mean(k >= 1))
    se = math.sqrt(max(phat * (1.0 - phat), 0.0) / TRIALS)
    pa = analytic_p(p, n)
    return {"p_hat": phat, "se": se, "abs_error": abs(phat - pa), "signed_error": phat - pa, "analytic": pa}


def compute() -> dict[str, Any]:
    grid_rows: list[dict[str, Any]] = []
    for p in P_GRID:
        for n in N_GRID:
            mc = simulate_point(p, n)
            covered = abs(mc["analytic"] - mc["p_hat"]) <= 1.96 * mc["se"]
            grid_rows.append({
                "p": p, "n": n, "seed": seed_for(p, n), "trials": TRIALS,
                "analytic_p": mc["analytic"], "mc_p_hat": mc["p_hat"], "mc_se": mc["se"],
                "abs_error": mc["abs_error"], "signed_error": mc["signed_error"],
                "ci95_low": max(0.0, mc["p_hat"] - 1.96 * mc["se"]),
                "ci95_high": min(1.0, mc["p_hat"] + 1.96 * mc["se"]),
                "ci_covers_analytic": bool(covered),
            })

    abs_errors = np.array([r["abs_error"] for r in grid_rows])
    signed_errors = np.array([r["signed_error"] for r in grid_rows])
    coverage = float(np.mean([r["ci_covers_analytic"] for r in grid_rows]))
    max_row = max(grid_rows, key=lambda r: r["abs_error"])
    validation = {
        "grid_points": len(grid_rows),
        "trials_per_point": TRIALS,
        "max_abs_error": float(abs_errors.max()),
        "rmse": float(np.sqrt(np.mean(signed_errors ** 2))),
        "mean_abs_error": float(abs_errors.mean()),
        "max_abs_error_point": {"p": max_row["p"], "n": max_row["n"], "analytic": max_row["analytic_p"], "mc": max_row["mc_p_hat"]},
        "ci95_coverage_fraction": coverage,
        "ci95_coverage_count": int(sum(1 for r in grid_rows if r["ci_covers_analytic"])),
    }

    # Source report example verification.
    p_ex, n_ex = REPORT_EXAMPLE["p"], REPORT_EXAMPLE["n"]
    analytic_ex = analytic_p(p_ex, n_ex)
    mc_ex = simulate_point(p_ex, n_ex)
    smallest_n = None
    n_probe = 1
    while n_probe <= 100_000:
        if analytic_p(p_ex, n_probe) >= REPORT_EXAMPLE["claimed_exceeds"]:
            smallest_n = n_probe
            break
        n_probe += 1
    example_neighborhood = [
        {"n": nn, "analytic_p": analytic_p(p_ex, nn), "meets_99_8pct": analytic_p(p_ex, nn) >= 0.998}
        for nn in range(198, 207)
    ]
    example = {
        "p": p_ex, "n": n_ex,
        "analytic_probability": analytic_ex,
        "analytic_percent": analytic_ex * 100.0,
        "mc_p_hat": mc_ex["p_hat"], "mc_se": mc_ex["se"],
        "claimed_threshold": REPORT_EXAMPLE["claimed_exceeds"],
        "claimed_threshold_percent": REPORT_EXAMPLE["claimed_exceeds"] * 100.0,
        "claimed_exceeds_threshold": analytic_ex > REPORT_EXAMPLE["claimed_exceeds"],
        "shortfall_below_claim": REPORT_EXAMPLE["claimed_exceeds"] - analytic_ex,
        "shortfall_in_percentage_points": (REPORT_EXAMPLE["claimed_exceeds"] - analytic_ex) * 100.0,
        "smallest_n_reaching_99_8pct": smallest_n,
        "neighborhood": example_neighborhood,
        "note": "The source report states the p=0.03, n=200 case 'exceeds 99.8%'; exact evaluation gives 99.7739%, which is below 99.8%. The threshold is first reached at n=205.",
    }

    # Expected loss across c at reference p, n, I.
    loss_c_rows: list[dict[str, Any]] = []
    for c in C_GRID:
        p_any = analytic_p(REFERENCE["p"], REFERENCE["n"])
        loss = p_any * REFERENCE["I"] * (1.0 - c)
        loss_c_rows.append({
            "p": REFERENCE["p"], "n": REFERENCE["n"], "I": REFERENCE["I"], "c": c,
            "P_at_least_one": p_any, "expected_loss": loss,
        })

    # Control comparison scenarios.
    scenario_rows: list[dict[str, Any]] = []
    for sc in CONTROL_SCENARIOS:
        p_any = analytic_p(sc["p"], REFERENCE["n"])
        loss = p_any * REFERENCE["I"] * (1.0 - sc["c"])
        scenario_rows.append({
            "scenario": sc["name"], "meaning": sc["meaning"],
            "p": sc["p"], "n": REFERENCE["n"], "I": REFERENCE["I"], "c": sc["c"],
            "P_at_least_one": p_any, "expected_loss": loss,
        })

    # Tornado sensitivity around base (c=0.5).
    def loss_of(params: dict[str, float]) -> float:
        return analytic_p(params["p"], int(params["n"])) * params["I"] * (1.0 - params["c"])

    base_loss = loss_of(TORNADO_BASE)
    tornado_rows: list[dict[str, Any]] = []
    for name, low, high in TORNADO_VARS:
        lo_params = dict(TORNADO_BASE); lo_params[name] = low
        hi_params = dict(TORNADO_BASE); hi_params[name] = high
        loss_low = loss_of(lo_params)
        loss_high = loss_of(hi_params)
        tornado_rows.append({
            "parameter": name, "base_value": TORNADO_BASE[name],
            "low_value": low, "high_value": high,
            "loss_at_low": loss_low, "loss_at_high": loss_high,
            "swing": abs(loss_high - loss_low),
            "delta_from_base_low": loss_low - base_loss,
            "delta_from_base_high": loss_high - base_loss,
        })
    tornado_rows.sort(key=lambda r: r["swing"], reverse=True)

    return {
        "experiment": "E4",
        "protocol_version": "1.0",
        "grid": {
            "p_grid": P_GRID, "n_grid": N_GRID, "trials_per_point": TRIALS,
            "seed_formula": "seed(p,n) = 20261224 + round(p*100000)*1000 + n; numpy.random.default_rng(seed).binomial(n, p, TRIALS)",
            "rows": grid_rows,
        },
        "validation": validation,
        "report_example": example,
        "expected_loss": {
            "formula": "E[Loss] = P(at_least_one) * I * (1 - c); P = 1 - (1-p)^n",
            "reference_scenario": {"p": REFERENCE["p"], "n": REFERENCE["n"], "I": REFERENCE["I"]},
            "c_grid_rows": loss_c_rows,
            "control_scenarios": scenario_rows,
            "tornado_base": TORNADO_BASE,
            "tornado_base_loss": base_loss,
            "tornado": tornado_rows,
            "assumptions_note": "All I, p, c values are illustrative scenario parameters, not measured organizational values.",
        },
        "optional_e3_integration": {
            "performed": False,
            "reason": "E3's layered detector attains TPR=1.0 on the synthetic test corpus; mapping a saturated detector performance into the susceptibility/loss model would conflate detection with individual susceptibility. Kept as a qualitative recommendation in E7 instead.",
        },
    }


def write_csvs(result: dict[str, Any]) -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    with open(GRID_CSV, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(result["grid"]["rows"][0].keys()))
        w.writeheader(); w.writerows(result["grid"]["rows"])
    with open(SCEN_CSV, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["record_type", "name", "p", "n", "I", "c", "P_at_least_one", "expected_loss", "note"])
        w.writeheader()
        for r in result["expected_loss"]["control_scenarios"]:
            w.writerow({"record_type": "control_scenario", "name": r["scenario"], "p": r["p"], "n": r["n"], "I": r["I"], "c": r["c"],
                        "P_at_least_one": r["P_at_least_one"], "expected_loss": r["expected_loss"], "note": r["meaning"]})
        for r in result["expected_loss"]["c_grid_rows"]:
            w.writerow({"record_type": "c_grid_reference", "name": "c_grid", "p": r["p"], "n": r["n"], "I": r["I"], "c": r["c"],
                        "P_at_least_one": r["P_at_least_one"], "expected_loss": r["expected_loss"], "note": ""})
    with open(TORNADO_CSV, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(result["expected_loss"]["tornado"][0].keys()))
        w.writeheader(); w.writerows(result["expected_loss"]["tornado"])


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    first = compute()
    # Determinism check: recompute and compare canonical JSON (without timestamps).
    second = compute()
    h1 = hashlib.sha256(json.dumps(first, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    h2 = hashlib.sha256(json.dumps(second, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    first["determinism"] = {
        "recomputed_in_process": True,
        "recompute_hash_equal": h1 == h2,
        "canonical_content_sha256": h1,
        "note": "Two independent in-process computations with the same seeds produced byte-identical canonical results.",
    }
    first["generated_at_utc"] = utc_iso()
    if h1 != h2:
        raise SystemExit("E4 determinism check failed")
    write_csvs(first)
    first["files"] = {
        "grid_csv": str(GRID_CSV.relative_to(ROOT)),
        "scenarios_csv": str(SCEN_CSV.relative_to(ROOT)),
        "tornado_csv": str(TORNADO_CSV.relative_to(ROOT)),
    }
    RESULTS_PATH.write_text(json.dumps(first, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "validation": first["validation"],
        "report_example": {k: first["report_example"][k] for k in ("analytic_probability", "analytic_percent", "claimed_exceeds_threshold", "shortfall_in_percentage_points", "smallest_n_reaching_99_8pct")},
        "base_loss_c50": first["expected_loss"]["tornado_base_loss"],
        "tornado": [(r["parameter"], round(r["swing"], 2)) for r in first["expected_loss"]["tornado"]],
        "determinism": first["determinism"]["recompute_hash_equal"],
    }, indent=2))


if __name__ == "__main__":
    main()
