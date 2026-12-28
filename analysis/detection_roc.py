#!/usr/bin/env python3
"""E3 — detection performance, ROC, and cost-sensitive thresholds.

Protocol: docs/experiment-protocol.md §3 (frozen v1.0).

Usage:
  python analysis/detection_roc.py lock-dev   # dev-only threshold selection -> evidence/raw/e3/thresholds.json
  python analysis/detection_roc.py evaluate   # held-out test evaluation once, using frozen thresholds

Scores (higher = more suspicious), from delivered-message features only:
  D1 = 1 if dmarc != pass else 0               (operating threshold fixed: 0.5)
  D2 = rspamd_score
  D3 = rspamd_score + 5*dmarc_fail + 1.5*spf_fail + 1.5*dkim_fail
       + 4*lookalike_from_domain + 3*display_brand_mismatch + 2*link_mismatch
Decision rule: quarantine if score > threshold, else allow.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
from scipy.stats import rankdata

ROOT = Path(__file__).resolve().parent.parent
EVID = ROOT / "evidence"
EVENTS_PATH = EVID / "raw" / "events" / "email_events.jsonl"
DEV_MANIFEST = EVID / "raw" / "e3" / "corpus" / "dev" / "manifest.jsonl"
TEST_MANIFEST = EVID / "raw" / "e3" / "corpus" / "test" / "manifest.jsonl"
THRESHOLDS_PATH = EVID / "raw" / "e3" / "thresholds.json"
ANALYSIS_DIR = EVID / "analysis"
RESULTS_PATH = ANALYSIS_DIR / "e3_results.json"
COST_CSV = ANALYSIS_DIR / "e3_cost_curve.csv"
ROC_CSV = ANALYSIS_DIR / "e3_roc_curves.csv"
FAMILY_CSV = ANALYSIS_DIR / "e3_family_errors.csv"

DETECTORS = ("D1", "D2", "D3")
DETECTOR_LABEL = {
    "D1": "D1 auth-only (dmarc != pass)",
    "D2": "D2 Rspamd score",
    "D3": "D3 layered policy",
}
C_FN = 10.0
C_FP = 1.0
BOOTSTRAP_RESAMPLES = 2000
BOOTSTRAP_SEED = 20261224
PREVALENCES = (0.01, 0.05)
COST_PREVALENCE = 0.05
FPROCH_TARGETS = (0.01, 0.05)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def load_split(split: str, manifest_path: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    manifest = read_jsonl(manifest_path)
    events = [e for e in read_jsonl(EVENTS_PATH) if e.get("phase") == "e3"]
    # Events do not carry split names; map by artifact id joined to the split manifest.
    by_id: dict[str, dict[str, Any]] = {}
    for e in events:
        by_id.setdefault(e.get("artifact_id", ""), e)
    rows: list[dict[str, Any]] = []
    missing: list[str] = []
    label_mismatch = 0
    hash_mismatch = 0
    corpus_dir = EVID / "raw" / "e3" / "corpus" / split / "artifacts"
    for m in manifest:
        aid = m["artifact_id"]
        ev = by_id.get(aid)
        if ev is None:
            missing.append(aid)
            continue
        if m["label"] not in ("ham", "phish"):
            label_mismatch += 1
        eml = corpus_dir / f"{aid}.eml"
        if not eml.exists() or sha256_file(eml) != m["sha256"]:
            hash_mismatch += 1
        rows.append({
            "artifact_id": aid,
            "label": m["label"],
            "y": 1 if m["label"] == "phish" else 0,
            "family": m["family"],
            "split": split,
            "D1": float(ev["d1_risk"]),
            "D2": float(ev["d2_risk"]) if ev.get("d2_risk") is not None else float("nan"),
            "D3": float(ev["d3_risk"]),
            "spf": ev.get("spf"),
            "dkim": ev.get("dkim"),
            "dmarc": ev.get("dmarc"),
            "rspamd_score": ev.get("rspamd_score"),
            "flags": ev.get("policy", {}).get("flags", []),
        })
    integrity = {
        "split": split,
        "manifest_total": len(manifest),
        "events_joined": len(rows),
        "missing_events": len(missing),
        "missing_examples": missing[:10],
        "manifest_sha256": sha256_file(manifest_path),
        "corpus_hash_mismatches": hash_mismatch,
        "invalid_labels": label_mismatch,
    }
    return rows, integrity


def scores_for(rows: list[dict[str, Any]], det: str) -> np.ndarray:
    return np.asarray([r[det] for r in rows], dtype=float)


def auc_score(scores: np.ndarray, y: np.ndarray) -> float:
    """Mann-Whitney AUC with average ranks for ties."""
    y = np.asarray(y, dtype=int)
    scores = np.asarray(scores, dtype=float)
    n1 = int(y.sum())
    n0 = int(len(y) - n1)
    if n1 == 0 or n0 == 0:
        raise ValueError("AUC requires both classes")
    ranks = rankdata(scores, method="average")
    return float((ranks[y == 1].sum() - n1 * (n1 + 1) / 2.0) / (n1 * n0))


def confusion_at(scores: np.ndarray, y: np.ndarray, threshold: float) -> dict[str, Any]:
    pred = scores > threshold
    yb = y == 1
    tp = int(np.sum(pred & yb))
    fp = int(np.sum(pred & ~yb))
    tn = int(np.sum(~pred & ~yb))
    fn = int(np.sum(~pred & yb))
    tpr = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    tnr = tn / (tn + fp) if (tn + fp) else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    f1 = (2 * precision * tpr / (precision + tpr)) if (precision + tpr) else 0.0
    accuracy = (tp + tn) / len(y) if len(y) else 0.0
    return {
        "threshold": float(threshold),
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "tpr": tpr, "fpr": fpr, "tnr": tnr,
        "precision": precision, "recall": tpr, "f1": f1,
        "balanced_accuracy": (tpr + tnr) / 2.0,
        "accuracy": accuracy,
        "youden_j": tpr - fpr,
    }


def candidate_thresholds(scores: np.ndarray) -> list[float]:
    uniq = sorted({float(s) for s in scores})
    if not uniq:
        return [0.0]
    return [round(uniq[0] - 1e-6, 6)] + uniq


def select_thresholds_dev(scores: np.ndarray, y: np.ndarray) -> dict[str, Any]:
    best_j: tuple[float, float] | None = None  # (J, -threshold) -> maximize J, tie lower threshold
    best_c: tuple[float, float] | None = None  # (cost, -threshold) -> minimize cost, tie lower threshold
    eval_rows = []
    for t in candidate_thresholds(scores):
        m = confusion_at(scores, y, t)
        cost = C_FN * m["fn"] + C_FP * m["fp"]
        eval_rows.append((t, m["youden_j"], cost))
        if best_j is None or m["youden_j"] > best_j[0] or (m["youden_j"] == best_j[0] and t < -best_j[1]):
            best_j = (m["youden_j"], -t)
        if best_c is None or cost < best_c[0] or (cost == best_c[0] and t < -best_c[1]):
            best_c = (cost, -t)
    assert best_j is not None and best_c is not None
    primary = -best_j[1]
    cost_opt = -best_c[1]
    return {
        "primary_threshold": float(primary),
        "cost_optimal_threshold": float(cost_opt),
        "selection_rule": "primary: maximize Youden's J (TPR-FPR), ties -> lower threshold; cost: minimize C=10*FN+1*FP, ties -> lower threshold",
        "candidate_count": len(eval_rows),
        "dev_primary_metrics": confusion_at(scores, y, primary),
        "dev_cost_optimal_metrics": confusion_at(scores, y, cost_opt),
        "dev_cost_at_cost_threshold": float(C_FN * confusion_at(scores, y, cost_opt)["fn"] + C_FP * confusion_at(scores, y, cost_opt)["fp"]),
    }


def partial_tpr(scores: np.ndarray, y: np.ndarray, target_fpr: float) -> dict[str, float]:
    """TPR at fixed FPR by linear interpolation on the ROC curve."""
    y = np.asarray(y, dtype=int)
    P = int(y.sum())
    N = len(y) - P
    uniq = np.unique(scores)[::-1]  # descending
    fprs = [0.0]
    tprs = [0.0]
    thrs = [float(scores.max()) + 1.0]
    for t in uniq:
        pred = scores > t
        fp = int(np.sum(pred & (y == 0)))
        tp = int(np.sum(pred & (y == 1)))
        fprs.append(fp / N)
        tprs.append(tp / P)
        thrs.append(float(t))
    fprs.append(1.0)
    tprs.append(1.0)
    thrs.append(float(scores.min() - 1e-6))
    # Deduplicate FPR values, keeping maximum TPR (and its threshold) for each FPR.
    best: dict[float, tuple[float, float]] = {}
    for f, tpr, thr in zip(fprs, tprs, thrs):
        key = round(f, 12)
        if key not in best or tpr > best[key][0]:
            best[key] = (tpr, thr)
    xs = sorted(best.keys())
    ys = [best[x][0] for x in xs]
    ts = [best[x][1] for x in xs]
    tpr = float(np.interp(target_fpr, xs, ys))
    thr = float(np.interp(target_fpr, xs, ts))
    return {"target_fpr": target_fpr, "tpr": tpr, "interpolated_threshold": thr}


def roc_points(scores: np.ndarray, y: np.ndarray) -> list[tuple[float, float, float]]:
    y = np.asarray(y, dtype=int)
    P = int(y.sum())
    N = len(y) - P
    uniq = np.unique(scores)[::-1]
    pts: list[tuple[float, float, float]] = [(0.0, 0.0, float(scores.max()) + 1.0)]
    for t in uniq:
        pred = scores > t
        fp = int(np.sum(pred & (y == 0)))
        tp = int(np.sum(pred & (y == 1)))
        pts.append((fp / N, tp / P, float(t)))
    pts.append((1.0, 1.0, float(scores.min() - 1e-6)))
    return pts


def metrics_block(scores: np.ndarray, y: np.ndarray, threshold: float) -> dict[str, Any]:
    return confusion_at(scores, y, threshold)


def operational_precision(tpr: float, fpr: float, prevalence: float) -> float:
    d = prevalence * tpr + (1 - prevalence) * fpr
    return float(prevalence * tpr / d) if d > 0 else 0.0


def cmd_lock_dev() -> None:
    dev, integ = load_split("dev", DEV_MANIFEST)
    if integ["missing_events"] or integ["corpus_hash_mismatches"] or integ["invalid_labels"]:
        raise SystemExit(f"dev integrity failure: {json.dumps(integ)}")
    y = np.asarray([r["y"] for r in dev], dtype=int)
    out: dict[str, Any] = {
        "protocol_version": "1.0",
        "locked_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "split_used_for_selection": "dev",
        "dev_manifest_sha256": integ["manifest_sha256"],
        "events_file_sha256": sha256_file(EVENTS_PATH),
        "cost_matrix": {"C_FN": C_FN, "C_FP": C_FP},
        "decision_rule": "quarantine if score > threshold else allow",
        "detectors": {},
        "integrity": {"dev": integ},
    }
    # D1: natural threshold fixed by protocol.
    out["detectors"]["D1"] = {
        "score": "d1_risk",
        "primary_threshold": 0.5,
        "cost_optimal_threshold": 0.5,
        "note": "natural binary threshold fixed by protocol (score=1 if dmarc != pass)",
        "dev_primary_metrics": metrics_block(scores_for(dev, "D1"), y, 0.5),
    }
    for det in ("D2", "D3"):
        sel = select_thresholds_dev(scores_for(dev, det), y)
        out["detectors"][det] = {"score": "rspamd_score" if det == "D2" else "d3_risk", **sel}
    THRESHOLDS_PATH.parent.mkdir(parents=True, exist_ok=True)
    THRESHOLDS_PATH.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "locked_at_utc": out["locked_at_utc"],
        "dev_n": len(dev),
        "D1_threshold": 0.5,
        "D2_primary": out["detectors"]["D2"]["primary_threshold"],
        "D2_cost_optimal": out["detectors"]["D2"]["cost_optimal_threshold"],
        "D3_primary": out["detectors"]["D3"]["primary_threshold"],
        "D3_cost_optimal": out["detectors"]["D3"]["cost_optimal_threshold"],
        "dev_D2_primary": {k: out["detectors"]["D2"]["dev_primary_metrics"][k] for k in ("tp", "fp", "tn", "fn", "tpr", "fpr")},
        "dev_D3_primary": {k: out["detectors"]["D3"]["dev_primary_metrics"][k] for k in ("tp", "fp", "tn", "fn", "tpr", "fpr")},
    }, indent=2))


def cmd_evaluate() -> None:
    if not THRESHOLDS_PATH.exists():
        raise SystemExit("thresholds.json missing: run lock-dev first")
    th = json.loads(THRESHOLDS_PATH.read_text(encoding="utf-8"))
    thresholds = {det: float(th["detectors"][det]["primary_threshold"]) for det in DETECTORS}
    cost_thresholds = {det: float(th["detectors"][det]["cost_optimal_threshold"]) for det in DETECTORS}

    dev, dev_int = load_split("dev", DEV_MANIFEST)
    test, test_int = load_split("test", TEST_MANIFEST)
    if test_int["missing_events"] or test_int["corpus_hash_mismatches"] or test_int["invalid_labels"]:
        raise SystemExit(f"test integrity failure: {json.dumps(test_int)}")
    y = np.asarray([r["y"] for r in test], dtype=int)
    n = len(test)
    n_phish = int(y.sum())
    n_ham = n - n_phish

    # Sanity: NaN scores impossible for D2 on our pipeline (rejection rule: reported, not silently dropped).
    nan_counts = {det: int(np.isnan(scores_for(test, det)).sum()) for det in DETECTORS}
    if any(nan_counts.values()):
        raise SystemExit(f"NaN detector scores present: {nan_counts}")

    det_scores = {det: scores_for(test, det) for det in DETECTORS}

    aucs = {det: auc_score(det_scores[det], y) for det in DETECTORS}

    # Stratified bootstrap by class, 2,000 resamples, fixed seed.
    rng = np.random.default_rng(BOOTSTRAP_SEED)
    idx_ham = np.where(y == 0)[0]
    idx_phish = np.where(y == 1)[0]
    boot = {det: np.empty(BOOTSTRAP_RESAMPLES) for det in DETECTORS}
    for b in range(BOOTSTRAP_RESAMPLES):
        h = idx_ham[rng.integers(0, len(idx_ham), size=len(idx_ham))]
        p = idx_phish[rng.integers(0, len(idx_phish), size=len(idx_phish))]
        idx = np.concatenate([h, p])
        yb = y[idx]
        for det in DETECTORS:
            boot[det][b] = auc_score(det_scores[det][idx], yb)

    auc_ci = {
        det: {
            "auc": aucs[det],
            "ci95_low": float(np.percentile(boot[det], 2.5)),
            "ci95_high": float(np.percentile(boot[det], 97.5)),
            "bootstrap_mean": float(boot[det].mean()),
        }
        for det in DETECTORS
    }
    diffs: dict[str, Any] = {}
    for a, b in (("D3", "D2"), ("D3", "D1"), ("D2", "D1")):
        d = boot[a] - boot[b]
        diffs[f"{a}_minus_{b}"] = {
            "point": float(aucs[a] - aucs[b]),
            "ci95_low": float(np.percentile(d, 2.5)),
            "ci95_high": float(np.percentile(d, 97.5)),
            "bootstrap_mean": float(d.mean()),
            "prob_diff_gt_zero": float(np.mean(d > 0)),
        }

    # Operating metrics at frozen primary thresholds (test).
    primary = {}
    cost_opt = {}
    for det in DETECTORS:
        m = metrics_block(det_scores[det], y, thresholds[det])
        primary[det] = m
        cost_opt[det] = metrics_block(det_scores[det], y, cost_thresholds[det])

    # Partial operating points.
    partial = {det: [partial_tpr(det_scores[det], y, tf) for tf in FPROCH_TARGETS] for det in DETECTORS}

    # Prevalence-adjusted precision/recall at primary thresholds.
    prevalence_metrics: dict[str, Any] = {}
    for prev in PREVALENCES:
        prevalence_metrics[f"{int(round(prev * 100))}pct"] = {}
        for det in DETECTORS:
            tpr = primary[det]["tpr"]
            fpr = primary[det]["fpr"]
            prevalence_metrics[f"{int(round(prev * 100))}pct"][det] = {
                "prevalence": prev,
                "tpr_recall": tpr,
                "fpr": fpr,
                "precision": operational_precision(tpr, fpr, prev),
                "expected_tp_per_1000": 1000 * prev * tpr,
                "expected_fp_per_1000": 1000 * (1 - prev) * fpr,
                "expected_fn_per_1000": 1000 * prev * (1 - tpr),
            }

    # Cost curve over thresholds on the test score distribution (descriptive);
    # marked at frozen primary and cost-optimal thresholds from dev.
    ANALYSIS_DIR.mkdir(parents=True, exist_ok=True)
    cost_rows: list[dict[str, Any]] = []
    cost_marks: dict[str, Any] = {}
    for det in DETECTORS:
        sc = det_scores[det]
        for t in candidate_thresholds(sc):
            m = metrics_block(sc, y, t)
            cost_per_1000 = 1000.0 * (
                COST_PREVALENCE * (1 - m["tpr"]) * C_FN + (1 - COST_PREVALENCE) * m["fpr"] * C_FP
            )
            cost_rows.append({
                "detector": det, "threshold": float(t), "tpr": m["tpr"], "fpr": m["fpr"],
                "cost_per_1000": cost_per_1000,
            })
        m_primary = primary[det]
        m_cost = cost_opt[det]
        cost_marks[det] = {
            "primary_threshold": thresholds[det],
            "primary_cost_per_1000": 1000.0 * (COST_PREVALENCE * (1 - m_primary["tpr"]) * C_FN + (1 - COST_PREVALENCE) * m_primary["fpr"] * C_FP),
            "dev_cost_optimal_threshold": cost_thresholds[det],
            "dev_cost_optimal_cost_per_1000": 1000.0 * (COST_PREVALENCE * (1 - m_cost["tpr"]) * C_FN + (1 - COST_PREVALENCE) * m_cost["fpr"] * C_FP),
        }
    with open(COST_CSV, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["detector", "threshold", "tpr", "fpr", "cost_per_1000"])
        w.writeheader()
        w.writerows(cost_rows)

    # ROC curve CSV (test).
    with open(ROC_CSV, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["detector", "fpr", "tpr", "threshold"])
        w.writeheader()
        for det in DETECTORS:
            for fpr, tpr, thr in roc_points(det_scores[det], y):
                w.writerow({"detector": det, "fpr": fpr, "tpr": tpr, "threshold": thr})

    # Per-family error analysis on test at primary thresholds.
    fam_rows: list[dict[str, Any]] = []
    families = sorted({r["family"] for r in test})
    for det in DETECTORS:
        sc = det_scores[det]
        pred = sc > thresholds[det]
        for fam in families:
            idxs = [i for i, r in enumerate(test) if r["family"] == fam]
            labs = [test[i]["y"] for i in idxs]
            pr = [int(pred[i]) for i in idxs]
            if labs[0] == 1:
                tp = sum(1 for a, b in zip(pr, labs) if a == 1 and b == 1)
                fn = sum(1 for a, b in zip(pr, labs) if a == 0 and b == 1)
                fam_rows.append({
                    "detector": det, "label": "phish", "family": fam, "n": len(idxs),
                    "tp": tp, "fp": 0, "tn": 0, "fn": fn, "tpr": tp / len(idxs), "fpr": None,
                })
            else:
                tn = sum(1 for a, b in zip(pr, labs) if a == 0 and b == 0)
                fp = sum(1 for a, b in zip(pr, labs) if a == 1 and b == 0)
                fam_rows.append({
                    "detector": det, "label": "ham", "family": fam, "n": len(idxs),
                    "tp": 0, "fp": fp, "tn": tn, "fn": 0, "tpr": None, "fpr": fp / len(idxs),
                })
    with open(FAMILY_CSV, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["detector", "label", "family", "n", "tp", "fp", "tn", "fn", "tpr", "fpr"])
        w.writeheader()
        w.writerows(fam_rows)

    # Dev-set metrics for transparency (at the same frozen thresholds).
    y_dev = np.asarray([r["y"] for r in dev], dtype=int)
    dev_metrics = {}
    for det in DETECTORS:
        sc = scores_for(dev, det)
        dev_metrics[det] = {
            "auc": auc_score(sc, y_dev),
            "primary": metrics_block(sc, y_dev, thresholds[det]),
            "cost_optimal": metrics_block(sc, y_dev, cost_thresholds[det]),
        }
    dev_thresholds = {
        det: {"primary_threshold": thresholds[det], "cost_optimal_threshold": cost_thresholds[det]}
        for det in DETECTORS
    }

    result = {
        "experiment": "E3",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "protocol_version": "1.0",
        "thresholds_file": str(THRESHOLDS_PATH.relative_to(ROOT)),
        "thresholds_sha256": sha256_file(THRESHOLDS_PATH),
        "thresholds": dev_thresholds,
        "cost_matrix": {"C_FN": C_FN, "C_FP": C_FP, "prevalence_for_cost_curve": COST_PREVALENCE},
        "evaluation_policy": "test evaluated once with thresholds frozen on dev; no tuning on test",
        "data": {
            "dev": {"n": len(dev), "ham": int((y_dev == 0).sum()), "phish": int((y_dev == 1).sum()), **dev_int},
            "test": {"n": n, "ham": n_ham, "phish": n_phish, **test_int},
            "nan_scores_test": nan_counts,
        },
        "test": {
            "auc": auc_ci,
            "auc_differences_paired_bootstrap": diffs,
            "bootstrap": {"resamples": BOOTSTRAP_RESAMPLES, "seed": BOOTSTRAP_SEED, "stratified_by_class": True},
            "primary_confusion": primary,
            "cost_optimal_confusion": cost_opt,
            "partial_operating_points": partial,
            "prevalence_metrics": prevalence_metrics,
            "cost_marks": cost_marks,
            "per_family_errors": fam_rows,
        },
        "dev": {
            "metrics_at_frozen_thresholds": dev_metrics,
            "threshold_selection": th.get("detectors"),
        },
        "files": {
            "cost_curve_csv": str(COST_CSV.relative_to(ROOT)),
            "roc_curves_csv": str(ROC_CSV.relative_to(ROOT)),
            "family_errors_csv": str(FAMILY_CSV.relative_to(ROOT)),
        },
    }
    RESULTS_PATH.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "n_test": n,
        "auc": {det: round(auc_ci[det]["auc"], 4) for det in DETECTORS},
        "auc_ci": {det: [round(auc_ci[det]["ci95_low"], 4), round(auc_ci[det]["ci95_high"], 4)] for det in DETECTORS},
        "diff_D3_D2": diffs["D3_minus_D2"],
        "primary": {det: {k: primary[det][k] for k in ("threshold", "tp", "fp", "tn", "fn", "tpr", "fpr", "precision", "f1")} for det in DETECTORS},
        "cost_marks": cost_marks,
    }, indent=2))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("command", choices=["lock-dev", "evaluate"])
    args = ap.parse_args()
    if args.command == "lock-dev":
        cmd_lock_dev()
    else:
        cmd_evaluate()


if __name__ == "__main__":
    main()
