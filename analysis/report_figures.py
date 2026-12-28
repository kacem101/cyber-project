#!/usr/bin/env python3
"""Generate report figures from evidence/analysis outputs only.

Outputs: report/figures/*.png and report/figures/manifest.json
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.patches import Rectangle

ROOT = Path(__file__).resolve().parent.parent
EVID = ROOT / "evidence"
AN = EVID / "analysis"
OUT = ROOT / "report" / "figures"

# Case-file palette (Social Engineering Research File template): ink and tan carry
# the data; violet marks the point; figures sit on the cream plate of the report.
INK = "#141414"
TAN = "#c2a98a"
TAN_DEEP = "#a98c66"
VIOLET = "#8a6bb9"
VIOLET_DEEP = "#6d51a0"
RED = "#a33b2e"
GREEN = "#5d7a52"
GRAY = "#6f6250"
LIGHT = "#f1eee7"
CREAM = "#f1eee7"
BLUE = INK      # legacy alias: primary data series
ORANGE = TAN    # legacy alias: secondary data series
PURPLE = VIOLET_DEEP
GOLD = TAN_DEEP

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 8.5,
    "axes.titlesize": 10,
    "axes.titleweight": "bold",
    "axes.labelsize": 8.5,
    "axes.edgecolor": "#141414",
    "axes.linewidth": 0.7,
    "axes.grid": True,
    "grid.color": "#d8d2c4",
    "grid.linewidth": 0.6,
    "xtick.labelsize": 8,
    "ytick.labelsize": 8,
    "xtick.color": "#141414",
    "ytick.color": "#141414",
    "text.color": "#141414",
    "axes.labelcolor": "#141414",
    "legend.fontsize": 8,
    "legend.frameon": False,
    "figure.dpi": 200,
    "figure.facecolor": CREAM,
    "axes.facecolor": CREAM,
    "savefig.dpi": 200,
    "savefig.bbox": "tight",
    "savefig.facecolor": CREAM,
    "savefig.pad_inches": 0.08,
})


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load_json(rel: str) -> Any:
    return json.loads((EVID / rel).read_text(encoding="utf-8"))


def read_jsonl(rel: str) -> list[dict[str, Any]]:
    return [json.loads(x) for x in (EVID / rel).read_text(encoding="utf-8").splitlines() if x.strip()]


FIGURES: list[dict[str, Any]] = []


def register(name: str, sources: list[str], description: str) -> None:
    p = OUT / name
    FIGURES.append({
        "file": f"figures/{name}",
        "sha256": sha256_file(p),
        "bytes": p.stat().st_size,
        "description": description,
        "sources": sources,
    })


# ---------------------------------------------------------------------------
# Figure 1: E2 canonical-case matrix
# ---------------------------------------------------------------------------
def fig_e2() -> None:
    e2 = load_json("analysis/e2_results.json")
    order = e2["case_order"]
    labels = {"e2-a-valid": "A  valid", "e2-b-direct-spoof": "B  direct spoof", "e2-c-forged-dkim": "C  forged DKIM",
              "e2-d-lookalike": "D  look-alike", "e2-e-partner": "E  partner"}
    cols = ["SPF", "DKIM", "DMARC", "D1 auth-only", "D2 content", "D3 layered"]
    colors = {
        "pass": "#d9ead3", "fail": "#f4cccc", "none": "#fce5cd",
        "allow": "#e6eef5", "quarantine": "#f4cccc",
    }
    text_colors = {
        "pass": GREEN, "fail": RED, "none": "#8a5a00", "allow": BLUE, "quarantine": RED,
    }
    header_labels = ["SPF", "DKIM", "DMARC", "D1\nauth-only", "D2\ncontent", "D3\nlayered"]
    fig, ax = plt.subplots(figsize=(7.0, 2.9))
    ax.set_xlim(0, len(cols) + 1.45)
    ax.set_ylim(0, len(order) + 1.25)
    ax.axis("off")
    ax.add_patch(Rectangle((0, len(order) + 0.18), len(cols) + 1.45, 0.85, facecolor=LIGHT, edgecolor="none"))
    ax.text(0.12, len(order) + 0.60, "Case", fontsize=8.5, fontweight="bold", va="center")
    for j, c in enumerate(header_labels):
        ax.text(1.45 + j + 0.46, len(order) + 0.60, c, fontsize=7.6, fontweight="bold", ha="center", va="center", linespacing=1.05)
    for i, cid in enumerate(order):
        row_y = len(order) - i - 1
        c = e2["cases"][cid]
        ax.text(0.12, row_y + 0.5, labels[cid], fontsize=8.3, va="center")
        obs = c["observed"]
        dec = c["decisions"]
        vals = [
            obs.get("spf", "?"),
            obs.get("dkim", "?"),
            obs.get("dmarc", "?"),
            dec["D1_auth_only"],
            dec["D2_rspamd_only"],
            dec["D3_layered"],
        ]
        for j, v in enumerate(vals):
            v = str(v)
            ax.add_patch(Rectangle((1.45 + j, row_y + 0.08), 0.92, 0.84, facecolor=colors.get(v, "#eeeeee"), edgecolor="white", linewidth=1.4))
            ax.text(1.45 + j + 0.46, row_y + 0.50, v, ha="center", va="center", fontsize=7.7, color=text_colors.get(v, "#111111"), fontweight="bold" if v in ("fail", "quarantine") else "normal")
    ax.set_title("E2 canonical cases: authentication outcomes and detector decisions (live gateway)", pad=6)
    fig.text(0.5, -0.015, "Green = pass, red = fail/quarantine, amber = none, blue = allow.  Case D passes its own SPF/DKIM/DMARC but is quarantined only by layered D3.",
             ha="center", fontsize=7.2, color="#333333")
    fig.savefig(OUT / "fig_e2_auth_matrix.png")
    plt.close(fig)
    register("fig_e2_auth_matrix.png", ["evidence/analysis/e2_results.json"], "E2 canonical cases: SPF/DKIM/DMARC outcomes and D1/D2/D3 decisions.")


# ---------------------------------------------------------------------------
# Figure 2: E3 ROC curves
# ---------------------------------------------------------------------------
def fig_e3_roc() -> None:
    roc = pd.read_csv(AN / "e3_roc_curves.csv")
    e3 = load_json("analysis/e3_results.json")
    auc = e3["test"]["auc"]
    fig, ax = plt.subplots(figsize=(4.6, 4.1))
    styles = {
        "D1": dict(color=INK, linestyle="--", marker="o", markersize=3.5, label=f"D1 auth-only  AUC {auc['D1']['auc']:.3f} [{auc['D1']['ci95_low']:.3f}, {auc['D1']['ci95_high']:.3f}]"),
        "D2": dict(color=TAN_DEEP, linestyle=":", marker="s", markersize=3.2, label=f"D2 content  AUC {auc['D2']['auc']:.3f} [{auc['D2']['ci95_low']:.3f}, {auc['D2']['ci95_high']:.3f}]"),
        "D3": dict(color=VIOLET_DEEP, linestyle="-", marker="^", markersize=4, label=f"D3 layered  AUC {auc['D3']['auc']:.3f} [{auc['D3']['ci95_low']:.3f}, {auc['D3']['ci95_high']:.3f}]"),
    }
    for det in ("D1", "D2", "D3"):
        d = roc[roc["detector"] == det].sort_values(["fpr", "tpr"])
        ax.step(d["fpr"], d["tpr"], where="post", linewidth=1.6, **styles[det])
        ax.plot(d["fpr"], d["tpr"], linestyle="none", marker=styles[det]["marker"], color=styles[det]["color"], markersize=styles[det]["markersize"])
    ax.plot([0, 1], [0, 1], color=GRAY, linewidth=0.8, linestyle="-", alpha=0.6)
    ax.set_xlim(-0.02, 1.02)
    ax.set_ylim(-0.02, 1.02)
    ax.set_xlabel("False positive rate (FPR)")
    ax.set_ylabel("True positive rate (TPR)")
    ax.set_title("E3 held-out test ROC (n = 500: 250 phish, 250 ham)")
    ax.legend(loc="lower right", fontsize=7.1)
    ax.text(0.03, 0.97, "D1 and D2 curves overlap exactly\n(identical scores on this corpus)", fontsize=7, color="#333333", va="top")
    fig.savefig(OUT / "fig_e3_roc.png")
    plt.close(fig)
    register("fig_e3_roc.png", ["evidence/analysis/e3_roc_curves.csv", "evidence/analysis/e3_results.json"], "E3 ROC curves for detectors D1-D3 on the held-out synthetic test split.")


# ---------------------------------------------------------------------------
# Figure 3: E3 cost at primary vs dev cost-optimal thresholds
# ---------------------------------------------------------------------------
def fig_e3_cost() -> None:
    e3 = load_json("analysis/e3_results.json")
    t = e3["test"]
    dets = ["D1", "D2", "D3"]
    primary = [t["cost_marks"][d]["primary_cost_per_1000"] for d in dets]
    costopt = [t["cost_marks"][d]["dev_cost_optimal_cost_per_1000"] for d in dets]
    x = np.arange(len(dets))
    w = 0.36
    fig, ax = plt.subplots(figsize=(5.8, 3.45))
    b1 = ax.bar(x - w / 2, primary, width=w, color=INK, label="Primary threshold (frozen on dev)")
    b2 = ax.bar(x + w / 2, costopt, width=w, color=TAN, label="Dev cost-optimal threshold")
    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax.text(bar.get_x() + bar.get_width() / 2, h + 18, f"{h:,.0f}", ha="center", va="bottom", fontsize=8)
    ax.set_xticks(x)
    ax.set_xticklabels(["D1 auth-only\n(0.5 / 0.5)", "D2 content\n(0.1 / 0.099999)", "D3 layered\n(0.1 / 0.1)"])
    # Short two-line y-label so it is not clipped; the cost-model parameters live on the second line.
    ax.set_ylabel("Cost per 1,000 messages\n(C = 10·FN + FP at 5% prevalence)")
    ax.set_ylim(0, 1080)
    ax.set_title("E3 test cost by decision threshold", pad=30)
    # Legend above the axes, outside the plot area, so it cannot collide with bars or the note.
    ax.legend(loc="lower left", bbox_to_anchor=(0.0, 1.01), ncol=2, fontsize=7.4, frameon=False,
              borderaxespad=0.0, handlelength=1.4, columnspacing=1.4)
    # Note below the axes as a caption line (violet marks the point), so it cannot overlap bars or legend.
    fig.text(0.5, -0.01,
             "D2's dev-selected cost-optimal threshold is quarantine-all on dev and test alike (TPR 1.0, FPR 1.0, 250 FP);\n"
             "its 950 vs 252 per 1,000 test cost reflects selecting at 50% dev prevalence and scoring at 5% prevalence.",
             ha="center", va="top", fontsize=6.9, color=VIOLET_DEEP, linespacing=1.4)
    fig.savefig(OUT / "fig_e3_cost.png")
    plt.close(fig)
    register("fig_e3_cost.png", ["evidence/analysis/e3_results.json"], "E3 cost per 1,000 messages at primary and dev cost-optimal thresholds on test.")


# ---------------------------------------------------------------------------
# Figure 4: E3 per-family TPR
# ---------------------------------------------------------------------------
def fig_e3_family() -> None:
    fe = pd.read_csv(AN / "e3_family_errors.csv")
    ph = fe[fe["label"] == "phish"]
    fams = ["P1_direct_spoof", "P2_forged_dkim", "P3_lookalike_domain", "P4_brand_mismatch_legit_sender"]
    fam_labels = ["P1 direct\nspoof", "P2 forged\nDKIM", "P3 look-alike\ndomain", "P4 brand mismatch\n(valid auth)"]
    x = np.arange(len(fams))
    w = 0.26
    fig, ax = plt.subplots(figsize=(6.5, 3.1))
    for k, (det, color) in enumerate([("D1", INK), ("D2", TAN_DEEP), ("D3", VIOLET_DEEP)]):
        vals = [float(ph[(ph["detector"] == det) & (ph["family"] == f)]["tpr"].iloc[0]) for f in fams]
        bars = ax.bar(x + (k - 1) * w, vals, width=w, color=color, label=det)
        for bar, v in zip(bars, vals):
            if v == 0:
                ax.text(bar.get_x() + bar.get_width() / 2, 0.02, "0.0", ha="center", va="bottom", fontsize=7, color=RED, fontweight="bold")
    ax.set_xticks(x)
    ax.set_xticklabels(fam_labels)
    ax.set_ylim(0, 1.34)
    ax.set_ylabel("TPR (detection rate)")
    ax.set_title("E3 test TPR by phishing family at frozen primary thresholds")
    ax.legend(loc="upper center", ncol=3)
    ax.text(0.5, 0.885, "Authentication-only D1 and content-only D2 miss every P3/P4 message;\nlayered D3 detects all four families on the synthetic test set.", transform=ax.transAxes, fontsize=7.1, color="#333333", ha="center", va="top")
    fig.savefig(OUT / "fig_e3_family.png")
    plt.close(fig)
    register("fig_e3_family.png", ["evidence/analysis/e3_family_errors.csv"], "E3 per-family TPR for P1-P4 phishing families by detector.")


# ---------------------------------------------------------------------------
# Figure 5: E4 analytic vs Monte Carlo grid + 99.8% claim
# ---------------------------------------------------------------------------
def fig_e4_grid() -> None:
    g = pd.read_csv(AN / "e4_grid.csv")
    p_vals = [0.005, 0.01, 0.03, 0.05, 0.1]
    colors = {0.005: "#cdbba7", 0.01: "#b39a7c", 0.03: INK, 0.05: TAN_DEEP, 0.1: VIOLET_DEEP}
    fig, ax = plt.subplots(figsize=(6.4, 3.6))
    for p in p_vals:
        sub = g[g["p"] == p].sort_values("n")
        ax.plot(sub["n"], sub["analytic_p"], color=colors[p], linewidth=1.5, label=f"p = {p:g} (analytic)")
        ax.plot(sub["n"], sub["mc_p_hat"], linestyle="none", marker="o", markersize=3.2, markerfacecolor="white", markeredgecolor=colors[p], markeredgewidth=1.0)
    ax.axhline(0.998, color=GRAY, linestyle="--", linewidth=1.0)
    ax.text(1.12, 0.9992, "99.8% threshold", fontsize=7.3, color="#333333", va="bottom")
    ax.axhline(0.9977387589900042, color=VIOLET, linestyle=":", linewidth=1.0)
    ax.annotate("p=0.03, n=200: 99.7739%\n(below 99.8%; n=205 first reaches it)", xy=(200, 0.99773875899), xytext=(260, 0.56),
                fontsize=7.2, color="#333333", ha="left", arrowprops=dict(arrowstyle="->", color=GRAY, lw=0.8))
    ax.plot([200, 205], [0.99773875899, 0.9980581954], linestyle="none", marker="o", markersize=5, markerfacecolor=VIOLET, markeredgecolor="black", markeredgewidth=0.6)
    ax.set_xscale("log")
    ax.set_xlim(0.85, 620)
    ax.set_xticks([1, 5, 10, 25, 50, 100, 200, 300, 500])
    ax.get_xaxis().set_major_formatter(matplotlib.ticker.ScalarFormatter())
    ax.set_xlabel("Number of targeted employees n (log scale)")
    ax.set_ylabel("P(at least one compromise)")
    ax.set_ylim(0, 1.07)
    ax.set_title("E4 analytic curves and Monte Carlo estimates (50,000 trials/point, 72 grid points)")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.19), ncol=3, fontsize=6.9)
    fig.text(0.5, -0.045, "Open circles = Monte Carlo; lines = 1-(1-p)^n. Max |error| 0.00585; 60/72 95% CIs cover the analytic value.",
             ha="center", fontsize=6.9, color="#333333")
    fig.savefig(OUT / "fig_e4_grid.png")
    plt.close(fig)
    register("fig_e4_grid.png", ["evidence/analysis/e4_grid.csv", "evidence/analysis/e4_results.json"], "E4 analytic vs Monte Carlo P(at least one compromise) with the 99.8% claim annotation.")


# ---------------------------------------------------------------------------
# Figure 6: E4 expected loss scenarios + tornado
# ---------------------------------------------------------------------------
def fig_e4_loss() -> None:
    e4 = load_json("analysis/e4_results.json")
    sc = e4["expected_loss"]["control_scenarios"]
    names = [s["scenario"] for s in sc]
    vals = [s["expected_loss"] for s in sc]
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.2, 3.25), gridspec_kw={"width_ratios": [1, 1.08]})
    colors = [INK, TAN, VIOLET_DEEP, GRAY]
    bars = ax1.barh(range(len(names))[::-1], vals, color=colors, height=0.62)
    ax1.set_yticks(range(len(names))[::-1])
    ax1.set_yticklabels(["Baseline\n(p=0.03, c=0)", "Training\n(p=0.02, c=0)", "MFA-like\n(p=0.03, c=0.9)", "Combined\n(p=0.02, c=0.9)"], fontsize=7.4)
    for bar, v in zip(bars, vals):
        ax1.text(bar.get_width() + 1800, bar.get_y() + bar.get_height() / 2, f"{v:,.0f}", va="center", fontsize=7.4)
    ax1.set_xlim(0, 122000)
    ax1.set_xlabel("Expected loss (I = 100,000; illustrative)")
    ax1.set_title("Illustrative control scenarios")
    ax1.grid(axis="y", visible=False)

    tor = sorted(e4["expected_loss"]["tornado"], key=lambda r: r["swing"])
    tnames = [r["parameter"] for r in tor]
    swings = [r["swing"] / 1000.0 for r in tor]
    bars2 = ax2.barh(range(len(tnames)), swings, color=[GRAY, GOLD, ORANGE, BLUE][:len(tnames)][::-1][:len(tnames)], height=0.6)
    # assign consistent colors by parameter
    cmap = {"I": INK, "c": TAN_DEEP, "n": VIOLET_DEEP, "p": GRAY}
    for bar, r in zip(bars2, tor):
        bar.set_color(cmap[r["parameter"]])
        ax2.text(bar.get_width() + 4, bar.get_y() + bar.get_height() / 2, f"{r['swing']/1000:,.0f}k", va="center", fontsize=7.4)
    ax2.set_yticks(range(len(tnames)))
    ax2.set_yticklabels([f"{r['parameter']}  ({r['low_value']:g} to {r['high_value']:g})" for r in tor], fontsize=7.4)
    ax2.set_xlim(0, 265)
    ax2.set_xlabel("Swing in expected loss (thousands)")
    ax2.set_title("Tornado sensitivity (base loss 49,887 at c=0.5)")
    ax2.grid(axis="y", visible=False)
    fig.suptitle("E4 expected-loss model (illustrative parameters, not measurements)", fontsize=10, fontweight="bold", y=1.02)
    fig.tight_layout()
    fig.savefig(OUT / "fig_e4_loss.png")
    plt.close(fig)
    register("fig_e4_loss.png", ["evidence/analysis/e4_results.json"], "E4 illustrative expected-loss control scenarios and tornado sensitivity.")


# ---------------------------------------------------------------------------
# Figure 7: E5 CTR and reporting rate by cycle
# ---------------------------------------------------------------------------
def fig_e5() -> None:
    df = pd.read_csv(AN / "e5_arm_cycle_rates.csv")
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(7.2, 3.25), sharex=True)
    styles = {"control": dict(color=GRAY, marker="o", linestyle="--"), "training": dict(color=VIOLET_DEEP, marker="s", linestyle="-")}
    for ax, col, title in [(ax1, "ctr", "Click-through rate (CTR)"), (ax2, "reporting_rate", "Reporting rate")]:
        for arm in ("control", "training"):
            d = df[df["arm"] == arm].sort_values("cycle")
            ax.errorbar(d["cycle"], d[f"{col}_mean"], yerr=[d[f"{col}_mean"] - d[f"{col}_ci95_low"], d[f"{col}_ci95_high"] - d[f"{col}_mean"]],
                        capsize=2.5, linewidth=1.5, markersize=4.2, label=arm, **styles[arm])
        ax.set_xticks([1, 2, 3, 4, 5, 6])
        ax.set_xlabel("Cycle")
        ax.set_title(title)
        ax.set_ylim(0, 0.56)
    ax1.set_ylabel("Proportion of recipients")
    ax1.legend(loc="upper right", fontsize=7.4)
    ax1.text(0.97, 0.03, "Synthetic agents (60/arm/replication, 30 replications)", transform=ax1.transAxes, fontsize=6.6, color="#333333", ha="right")
    ax2.text(0.03, 0.93, "Cycle 6 training-control:\nCTR -10.39 pp; reporting +20.72 pp\n(both 95% CIs exclude 0)", transform=ax2.transAxes, fontsize=6.9, color="#333333", va="top")
    fig.suptitle("E5 synthetic-agent telemetry: mean rates with 95% t-CIs (NOT human-subject data)", fontsize=10, fontweight="bold", y=1.02)
    fig.tight_layout()
    fig.savefig(OUT / "fig_e5_rates.png")
    plt.close(fig)
    register("fig_e5_rates.png", ["evidence/analysis/e5_arm_cycle_rates.csv", "evidence/analysis/e5_results.json"], "E5 synthetic-agent CTR and reporting rate by cycle and arm with 95% CIs.")


# ---------------------------------------------------------------------------
# Figure 8: E6 latency decomposition
# ---------------------------------------------------------------------------
def parse_ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def fig_e6() -> None:
    acts = read_jsonl("raw/e6/action_events.jsonl")
    acts = sorted(acts, key=lambda a: a["alert"])
    labels = {
        "LiveDmarcFailure": "LiveDmarcFailure\n(source_ip 10.77.0.99)",
        "LiveLookalikeDomain": "LiveLookalikeDomain\n(lookalike_domain acme-l4b.test)",
    }
    fig, ax = plt.subplots(figsize=(6.8, 2.65))
    seg_colors = [INK, TAN_DEEP, VIOLET_DEEP]
    seg_names = ["First Loki ingest -> webhook received (alert eval + delivery)", "Webhook received -> quarantine requested (Loki lookup)", "Quarantine requested -> verified (POST + GET /check)"]
    for i, a in enumerate(acts):
        t0 = parse_ts(a["first_live_event_utc"])
        t1 = parse_ts(a["webhook_received_at_utc"])
        t2 = parse_ts(a["quarantine_requested_at_utc"])
        t3 = parse_ts(a["action_verified_at_utc"])
        segs = [(t1 - t0).total_seconds(), (t2 - t1).total_seconds(), (t3 - t2).total_seconds()]
        left = 0.0
        for k, (s, c) in enumerate(zip(segs, seg_colors)):
            ax.barh(i, s, left=left, color=c, height=0.48, label=seg_names[k] if i == 0 else None, edgecolor="white", linewidth=0.8)
            left += s
        ax.text(left + 0.5, i, f"{left:.2f} s total", va="center", fontsize=7.8, fontweight="bold")
    ax.set_yticks([0, 1])
    ax.set_yticklabels([labels[a["alert"]] for a in acts], fontsize=7.6)
    ax.set_xlim(0, 42)
    ax.set_xlabel("Seconds from first Loki ingest of the live batch (2026-12-24T01:45:24.766Z)")
    ax.set_title("E6 live trigger: measured detection-to-verified-quarantine latency (two indicators)")
    ax.legend(loc="lower center", bbox_to_anchor=(0.42, -0.62), ncol=2, fontsize=6.8, frameon=True, facecolor=CREAM, edgecolor="#d8d2c4")
    ax.grid(axis="y", visible=False)
    fig.savefig(OUT / "fig_e6_timeline.png")
    plt.close(fig)
    register("fig_e6_timeline.png", ["evidence/raw/e6/action_events.jsonl"], "E6 latency decomposition for the two verified quarantine actions.")


# ---------------------------------------------------------------------------
# Conceptual figures (redrawn in house style from the source report's
# Figures 2.1, 5.1, and 7.1, plus the implemented laboratory architecture).
# These are diagrams, not data plots: they carry no measured values.
# ---------------------------------------------------------------------------
def _cbox(ax, x, y, w, h, text, fc, ec=INK, fontsize=7.6, weight="normal", lw=1.1, tc=None):
    """Rounded conceptual box with centered text."""
    from matplotlib.patches import FancyBboxPatch
    box = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.06",
                         linewidth=lw, edgecolor=ec, facecolor=fc, zorder=3)
    ax.add_patch(box)
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fontsize,
            fontweight=weight, color=tc or INK, zorder=4, linespacing=1.25)


def _carrow(ax, x1, y1, x2, y2, color=INK, lw=1.3, style="-|>", ls="solid", connectionstyle=None):
    from matplotlib.patches import FancyArrowPatch
    a = FancyArrowPatch((x1, y1), (x2, y2), arrowstyle=style, mutation_scale=11,
                        linewidth=lw, color=color, linestyle=ls, zorder=2,
                        connectionstyle=connectionstyle or "arc3,rad=0")
    ax.add_patch(a)


def fig_se_lifecycle() -> None:
    """Source report Fig. 2.1 redrawn: four-phase attack lifecycle with feedback loop."""
    fig, ax = plt.subplots(figsize=(7.0, 2.45))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 3.1)
    ax.axis("off")
    phases = [
        ("1. Reconnaissance", "(OSINT\ngathering)", TAN),
        ("2. Hook", "(Pretext &\ncontact)", VIOLET),
        ("3. Play", "(Manipulation\n& exploitation)", TAN),
        ("4. Exit", "(Disengage-\nment)", VIOLET),
    ]
    w, h, y0 = 2.05, 1.3, 1.15
    xs = [0.25 + i * 2.5 for i in range(4)]
    for (title, sub, color), x in zip(phases, xs):
        _cbox(ax, x, y0, w, h, f"{title}\n{sub}", color, fontsize=7.2, weight="bold")
    for i in range(3):
        _carrow(ax, xs[i] + w + 0.03, y0 + h / 2, xs[i + 1] - 0.03, y0 + h / 2, lw=1.5)
    # feedback loop from Exit back to Reconnaissance
    fx0, fx1 = xs[3] + w / 2, xs[0] + w / 2
    _carrow(ax, fx0, y0 - 0.06, fx1, y0 - 0.06, color=GRAY, lw=1.2, ls=(0, (4, 3)),
            connectionstyle="arc3,rad=0.30")
    ax.text(5.0, 0.14, "Feedback to future campaigns", ha="center", fontsize=7.4, color=GRAY, style="italic")
    ax.set_title("The social engineering attack lifecycle (four-phase model [1])", fontsize=9.5)
    fig.savefig(OUT / "fig_se_lifecycle.png")
    plt.close(fig)
    register("fig_se_lifecycle.png", ["Social_Engineering_Report.pdf Figure 2.1 (conceptual, redrawn)"],
             "Four-phase social engineering attack lifecycle with campaign feedback loop (conceptual diagram redrawn from the source report, Figure 2.1).")


def fig_lab_conceptual() -> None:
    """Source report Fig. 5.1 redrawn: conceptual isolated VM laboratory."""
    fig, ax = plt.subplots(figsize=(6.6, 2.9))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 4.4)
    ax.axis("off")
    _cbox(ax, 0.2, 0.2, 9.6, 4.0, "", LIGHT, ec=INK, lw=1.3)
    ax.text(5.0, 3.85, "Hypervisor host (no bridged / WAN access)", ha="center", fontsize=8.2, fontweight="bold")
    _cbox(ax, 1.0, 2.0, 3.4, 1.35, "Attacker VM\n(Kali Linux)\nauthorized simulation tooling", VIOLET, fontsize=7.6)
    _cbox(ax, 5.6, 2.0, 3.4, 1.35, "Target VM\n(victim OS)\nsynthetic test data only", TAN, fontsize=7.6)
    _cbox(ax, 1.0, 0.62, 8.0, 0.78, "Isolated virtual switch (host-only / internal network)", "#e8dcc4", fontsize=7.8, weight="bold")
    _carrow(ax, 2.7, 2.0, 3.6, 1.44, lw=1.3)
    _carrow(ax, 7.3, 2.0, 6.4, 1.44, lw=1.3)
    _carrow(ax, 4.4, 2.68, 5.6, 2.68, lw=1.3)
    ax.text(5.0, 0.28, "No route to external networks; traffic cannot leave the lab environment",
            ha="center", fontsize=7.2, color=GRAY, style="italic")
    ax.set_title("Conceptual isolated laboratory architecture using virtualization (source Figure 5.1, redrawn)", fontsize=9.0)
    fig.savefig(OUT / "fig_lab_conceptual.png")
    plt.close(fig)
    register("fig_lab_conceptual.png", ["Social_Engineering_Report.pdf Figure 5.1 (conceptual, redrawn)"],
             "Conceptual isolated VM laboratory: attacker and target VMs on a host-only virtual switch with no bridged or WAN path (conceptual diagram redrawn from the source report, Figure 5.1).")


def fig_lab_architecture() -> None:
    """Implemented laboratory: Compose project se-lab + k3d cluster se-soc (actual topology)."""
    fig, ax = plt.subplots(figsize=(7.4, 4.9))
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 8.2)
    ax.axis("off")
    _cbox(ax, 0.15, 0.15, 11.7, 7.9, "", LIGHT, ec=INK, lw=1.3)
    ax.text(6.0, 7.72, "Single Windows 11 host - Docker Desktop (no published host ports; pre-existing workloads untouched)",
            ha="center", fontsize=7.8, fontweight="bold")
    # --- left panel: Compose lab
    _cbox(ax, 0.45, 1.9, 5.5, 5.55, "", "#efe6d4", ec=TAN_DEEP, lw=1.1)
    ax.text(3.2, 7.14, "Compose project se-lab", ha="center", fontsize=8.0, fontweight="bold")
    ax.text(3.2, 6.78, "internal bridge se-lab-net 10.77.0.0/24 (internal: true)", ha="center", fontsize=6.8, color=GRAY)
    services = [
        ("dns\n10.77.0.53", 0.7, 5.55), ("mail-gateway\n10.77.0.25", 2.62, 5.55), ("rspamd\n10.77.0.27", 4.54, 5.55),
        ("mailpit\n10.77.0.26", 0.7, 4.35), ("policy-engine\n10.77.0.70", 2.62, 4.35), ("portal\n10.77.0.80", 4.54, 4.35),
        ("sender-legit\n10.77.0.40", 0.7, 3.15), ("sender-sim\n10.77.0.99", 2.62, 3.15),
    ]
    for label, x, y in services:
        _cbox(ax, x, y, 1.72, 0.92, label, "#f7f2e7", ec=TAN_DEEP, fontsize=6.3)
    ax.text(5.12, 3.61, "capture\ncontainer", ha="center", fontsize=6.3, color=GRAY, style="italic")
    _cbox(ax, 0.7, 2.15, 5.0, 0.75, "evidence mount (append-only)\nevidence/raw/events/email_events.jsonl", "#e8dcc4", ec=TAN_DEEP, fontsize=6.6)
    _carrow(ax, 3.4, 4.35, 3.4, 2.9, color=TAN_DEEP, lw=1.2)
    ax.text(3.75, 3.6, "email_event\nJSONL", ha="center", fontsize=6.2, color=GRAY)
    ax.text(3.2, 2.02, "public egress, external DNS, host ingress: blocked (E1: 35/35 as expected)",
            ha="center", fontsize=6.4, color=RED)
    # --- right panel: k3d SOC cluster
    _cbox(ax, 6.25, 1.9, 5.45, 5.55, "", "#ece4f0", ec=VIOLET_DEEP, lw=1.1)
    ax.text(8.97, 7.14, "k3d cluster se-soc (k3s, 1 server)", ha="center", fontsize=8.0, fontweight="bold")
    ax.text(8.97, 6.78, "default-deny NetworkPolicies in both namespaces", ha="center", fontsize=6.8, color=GRAY)
    _cbox(ax, 6.5, 5.15, 4.95, 1.35, "", "#f4eff8", ec=VIOLET_DEEP, lw=1.0)
    ax.text(8.97, 6.36, "namespace: soc", ha="center", fontsize=7.0, fontweight="bold", color=VIOLET_DEEP)
    soc = [("Alloy\n(DaemonSet)", 6.62, 5.3), ("Loki + ruler\n(Deployment)", 8.28, 5.3), ("Grafana\n(Deployment)", 9.94, 5.3)]
    for label, x, y in soc:
        _cbox(ax, x, y, 1.5, 0.82, label, "#f7f2e7", ec=VIOLET_DEEP, fontsize=6.3)
    _cbox(ax, 6.62, 4.0, 1.5, 0.82, "Alertmanager", "#f7f2e7", ec=VIOLET_DEEP, fontsize=6.3)
    _cbox(ax, 8.32, 4.0, 1.5, 0.82, "responder", "#f7f2e7", ec=VIOLET_DEEP, fontsize=6.3)
    _cbox(ax, 10.02, 4.0, 1.4, 0.82, "enforcement\nAPI", "#f7f2e7", ec=VIOLET_DEEP, fontsize=6.3)
    _carrow(ax, 8.4, 5.3, 7.4, 4.82, lw=1.2)   # Loki ruler -> Alertmanager
    _carrow(ax, 8.12, 4.41, 8.32, 4.41, lw=1.2)  # Alertmanager -> responder
    _carrow(ax, 9.82, 4.41, 10.02, 4.41, lw=1.2)  # responder -> enforcement
    _carrow(ax, 9.6, 5.15, 9.3, 4.82, lw=1.0, ls=(0, (3, 2)))  # responder -> Loki (query /check source)
    _cbox(ax, 6.5, 2.5, 4.95, 1.05, "", "#f4eff8", ec=VIOLET_DEEP, lw=1.0)
    ax.text(8.97, 3.28, "namespace: sim-untrusted", ha="center", fontsize=7.0, fontweight="bold", color=VIOLET_DEEP)
    _cbox(ax, 8.1, 2.62, 1.75, 0.62, "busybox\nprobe pod", "#f7f2e7", ec=VIOLET_DEEP, fontsize=6.3)
    ax.text(8.97, 2.2, "non-DNS egress blocked; external DNS via CoreDNS = documented residual (R9)",
            ha="center", fontsize=6.4, color=RED)
    # --- cross-panel flow
    _carrow(ax, 5.95, 6.3, 6.5, 6.3, color=VIOLET_DEEP, lw=1.4)
    ax.text(6.22, 6.52, "tail", ha="center", fontsize=6.4, color=VIOLET_DEEP)
    ax.text(6.0, 0.72, "Email events flow: senders -> gateway (Postfix/Rspamd/SPF/DKIM/DMARC) -> Mailpit -> policy engine",
            ha="center", fontsize=6.6, color=INK)
    ax.text(6.0, 0.42, "-> evidence log -> Alloy -> Loki -> alerts -> responder -> enforcement -> verification",
            ha="center", fontsize=6.6, color=INK)
    ax.set_title("Implemented laboratory architecture: Docker Compose detection lab (se-lab) + k3s SOC cluster (se-soc)", fontsize=8.8)
    fig.savefig(OUT / "fig_lab_architecture.png")
    plt.close(fig)
    register("fig_lab_architecture.png", ["lab/compose.yaml", "k3s/manifests/ (implemented topology)"],
             "Implemented laboratory topology: Docker Compose project se-lab on an internal-only bridge and the k3d-managed se-soc cluster with default-deny namespaces, showing the email-event pipeline from senders through the gateway and policy engine to Alloy, Loki, Alertmanager, responder, and enforcement (architecture diagram, not a measured result).")


def fig_layered_defense() -> None:
    """Source report Fig. 7.1 redrawn: layered detection and prevention architecture."""
    fig, ax = plt.subplots(figsize=(6.6, 4.15))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 7.6)
    ax.axis("off")
    layers = [
        ("Inbound email / web traffic", LIGHT, 6.55),
        ("Secure email gateway\n(SPF / DKIM / DMARC checks)", TAN, 5.15),
        ("Content & URL filtering", TAN, 3.95),
        ("SIEM correlation", VIOLET, 2.75),
        ("Automated response\n(quarantine / block)", VIOLET, 1.55),
    ]
    w, h = 5.6, 0.95
    x0 = 1.4
    for title, color, y in layers:
        _cbox(ax, x0, y, w, h, title, color, fontsize=7.8, weight="bold" if color == VIOLET else "normal")
    ys = [6.55, 5.15, 3.95, 2.75, 1.55]
    for i in range(4):
        _carrow(ax, 5.0, ys[i] - 0.02, 5.0, ys[i + 1] + h + 0.02, lw=1.5)
    _cbox(ax, 7.6, 2.75, 2.3, 0.95, "SOC analyst\nreview", "#f4eff8", ec=VIOLET_DEEP, fontsize=7.4)
    _carrow(ax, 7.6, 3.22, 7.0, 3.22, lw=1.1)
    _carrow(ax, 7.6, 3.05, 7.0, 2.95, lw=1.1)
    _cbox(ax, 1.4, 0.25, 5.6, 0.85, "User reporting & awareness feedback loop", "#e8dcc4", fontsize=7.6, weight="bold")
    _carrow(ax, 4.2, 1.55, 4.2, 1.10, lw=1.3)
    _carrow(ax, 1.75, 1.10, 1.75, 2.75, color=GRAY, lw=1.2, ls=(0, (4, 3)),
            connectionstyle="arc3,rad=-0.30")
    ax.text(0.78, 4.42, "feedback to\ngateway\n& training", ha="center", fontsize=6.4, color=GRAY, style="italic")
    ax.set_title("Layered detection and prevention architecture (source Figure 7.1, redrawn)", fontsize=9.0)
    fig.savefig(OUT / "fig_layered_defense.png")
    plt.close(fig)
    register("fig_layered_defense.png", ["Social_Engineering_Report.pdf Figure 7.1 (conceptual, redrawn)"],
             "Layered detection and prevention architecture: email-gateway authentication, content and URL filtering, SIEM correlation with analyst review, automated response, and the user-reporting feedback loop (conceptual diagram redrawn from the source report, Figure 7.1).")


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    fig_se_lifecycle()
    fig_lab_conceptual()
    fig_lab_architecture()
    fig_layered_defense()
    fig_e2()
    fig_e3_roc()
    fig_e3_cost()
    fig_e3_family()
    fig_e4_grid()
    fig_e4_loss()
    fig_e5()
    fig_e6()
    manifest = {
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "generator": "analysis/report_figures.py",
        "figures": FIGURES,
    }
    (OUT / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    for f in FIGURES:
        print(f"{f['file']}  {f['bytes']} bytes  {f['sha256'][:16]}...")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
