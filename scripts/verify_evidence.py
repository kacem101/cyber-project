#!/usr/bin/env python3
"""Final machine verification of the Social Engineering Laboratory evidence pack.

Checks, in order:
  (a) evidence/manifest.json integrity: every listed file exists with the recorded
      SHA-256 and byte size; manifest counts agree with the manifest list and with
      the project tree (same exclusions as scripts/collect-evidence.py).
  (b) Key anchor hashes: source PDF, experiment protocol v1.0, rules of engagement
      v1.0, source audit, frozen E3 thresholds, report figures manifest.
  (c) Artifact counts and hash agreement: 5 E2 canonical .eml artifacts,
      800 E3 corpus .eml artifacts (300 dev + 500 test), 8 E6 live .eml artifacts;
      each artifact hash equals its source-manifest hash and evidence-manifest hash;
      813 delivered .eml copies; boundary checks (only .test URLs, no forms/inputs/
      scripts/attachments, simulation header present).
  (d) Formula identities and result arithmetic:
        1 - (1 - 0.03)^200 = 0.9977387590... (99.7739%, below 99.8%)
        smallest n reaching 99.8% at p = 0.03 is 205
      E4 coverage and grid counts; E3 confusion-matrix arithmetic; E5 reconciliation
      (3,459 + 6,508 + 11,633 = 21,600) against the raw portal log; E2 acceptance;
      E6 actions/NetworkPolicy totals; E7 verification.
  (e) Figure files match report/figures/manifest.json SHA-256 and byte values.
  (f) Delivered report internal consistency: report.md has chapters 1-8 plus
      References and Appendix A, no unresolved markers; all 12 figure references
      exist; report.html is standalone with embedded CSS and 12 embedded data-URI
      images that decode to the figure
      files; report.pdf is A4, contains the expected content and all 8 images.

Exits 0 only if every check passes; prints a per-check summary and exits 1 otherwise.

Usage: python scripts/verify_evidence.py
"""
from __future__ import annotations

import base64
import csv
import hashlib
import json
import re
import shutil
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "evidence" / "manifest.json"
MANIFEST_REL = "evidence/manifest.json"
REPORT = ROOT / "report"
FIGMAN = REPORT / "figures" / "manifest.json"

EXCLUDED_DIR_NAMES = {"__pycache__", ".git", ".pytest_cache", ".mypy_cache"}
EXCLUDED_SUFFIXES = {".pyc", ".pyo"}
EXCLUDED_RELS = {MANIFEST_REL}
EXCLUDED_PREFIXES = {".github/modernize/"}  # agent-tooling runtime, not project evidence


# --------------------------------------------------------------------------- helpers
def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def jload(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def jlload(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def cload(path: Path) -> list[dict[str, str]]:
    return list(csv.DictReader(path.read_text(encoding="utf-8").splitlines()))


class Verifier:
    def __init__(self) -> None:
        self.passed = 0
        self.failed = 0
        self.failures: list[tuple[str, str]] = []

    def section(self, title: str) -> None:
        print(f"\n== {title} ==")

    def check(self, name: str, cond: bool, detail: str = "") -> bool:
        if cond:
            self.passed += 1
            print(f"  [PASS] {name}" + (f" ({detail})" if detail else ""))
        else:
            self.failed += 1
            self.failures.append((name, detail))
            print(f"  [FAIL] {name}" + (f" -- {detail}" if detail else ""))
        return bool(cond)


def tree_files() -> list[str]:
    """Project files under the same exclusions as scripts/collect-evidence.py."""
    out: list[str] = []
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
        out.append(rel)
    return out


# --------------------------------------------------------------------------- checks
def check_a_manifest(v: Verifier) -> dict[str, Any]:
    v.section("(a) Evidence manifest integrity")
    manifest = jload(MANIFEST)
    arts: list[dict[str, Any]] = manifest["artifacts"]
    by_path = {a["path"]: a for a in arts}

    v.check("manifest has required top-level keys",
            all(k in manifest for k in ("manifest_version", "generated_at_utc", "key_hashes", "counts", "artifacts", "exclusions")))
    v.check("artifact paths are unique", len(by_path) == len(arts), f"{len(arts)} entries")
    v.check("artifact entries carry required fields",
            all(all(k in a for k in ("path", "sha256", "bytes", "mtime_utc", "experiment", "kind", "source")) for a in arts))
    v.check("artifact sha256 values are 64-hex strings",
            all(re.fullmatch(r"[0-9a-f]{64}", a["sha256"] or "") for a in arts))
    bad_paths = [a["path"] for a in arts if not _safe_rel_path(a.get("path", ""))]
    v.check("manifest paths are safe relative POSIX paths", not bad_paths,
            f"bad={bad_paths[:5]}")

    missing: list[str] = []
    bad_size: list[str] = []
    bad_hash: list[str] = []
    for a in arts:
        p = ROOT / a["path"]
        if not p.is_file():
            missing.append(a["path"])
            continue
        if p.stat().st_size != a["bytes"]:
            bad_size.append(a["path"])
        if sha256_file(p) != a["sha256"]:
            bad_hash.append(a["path"])
    v.check("every manifest file exists", not missing, f"{len(arts)} files; missing={len(missing)} {missing[:5]}")
    v.check("every manifest file matches recorded byte size", not bad_size, f"mismatch={len(bad_size)} {bad_size[:5]}")
    v.check("every manifest file matches recorded SHA-256", not bad_hash, f"mismatch={len(bad_hash)} {bad_hash[:5]}")

    counts = manifest["counts"]
    exp_counts = Counter(a["experiment"] for a in arts)
    kind_counts = Counter(a["kind"] for a in arts)
    v.check("manifest total_files agrees with artifact list", counts["total_files"] == len(arts), f"{counts['total_files']}")
    v.check("manifest total_bytes agrees with artifact list", counts["total_bytes"] == sum(a["bytes"] for a in arts), f"{counts['total_bytes']:,}")
    v.check("manifest by_experiment counts agree", counts["by_experiment"] == dict(sorted(exp_counts.items())))
    v.check("manifest by_kind counts agree", counts["by_kind"] == dict(sorted(kind_counts.items())))

    disk = set(tree_files())
    listed = set(by_path)
    unlisted = sorted(disk - listed)
    nonexistent = sorted(listed - disk)
    v.check("manifest covers exactly the current project tree", not unlisted and not nonexistent,
            f"tree={len(disk)} manifest={len(listed)} unlisted={unlisted[:5]} nonexistent={nonexistent[:5]}")
    return manifest


def check_b_anchors(v: Verifier, manifest: dict[str, Any]) -> None:
    v.section("(b) Key anchor hashes")
    kh = manifest["key_hashes"]
    expected = ["source_report", "experiment_protocol_v1", "rules_of_engagement_v1", "source_audit",
                "e3_thresholds_frozen", "report_figures_manifest"]
    v.check("all six anchor keys present", all(k in kh for k in expected), ", ".join(kh.keys()))
    for k in expected:
        if k not in kh:
            continue
        a = kh[k]
        p = ROOT / a["path"]
        ok = p.is_file() and p.stat().st_size == a["bytes"] and sha256_file(p) == a["sha256"]
        v.check(f"anchor {k} matches file ({a['path']})", ok, f"sha256 {a['sha256'][:16]}... bytes {a['bytes']:,}")
    # anchors that are also in the artifact list must agree with it
    by_path = {a["path"]: a for a in manifest["artifacts"]}
    agree = all(by_path.get(a["path"], {}).get("sha256") == a["sha256"] for a in kh.values())
    v.check("anchor hashes agree with artifact entries", agree)


def _safe_rel_path(rel: str, root: Path = ROOT) -> bool:
    if not isinstance(rel, str) or not rel or "\\" in rel:
        return False
    p = Path(rel)
    if p.is_absolute():
        return False
    if any(part in {"", ".", ".."} for part in p.parts):
        return False
    try:
        (root / rel).resolve().relative_to(root.resolve())
    except ValueError:
        return False
    return True


def check_delivered_artifacts(v: Verifier, raw_artifacts: list[Path]) -> None:
    v.section("(c.1) Delivered artifact byte-for-byte integrity")
    delivered = sorted((ROOT / "evidence/raw/events/delivered").glob("*.eml"))
    raw_by_name: dict[str, list[Path]] = {}
    for p in raw_artifacts:
        raw_by_name.setdefault(p.name, []).append(p)
    duplicate_raw_names = sorted(name for name, paths in raw_by_name.items() if len(paths) > 1)
    v.check("raw artifact basenames are unique", not duplicate_raw_names,
            f"duplicates={duplicate_raw_names[:5]}")
    v.check("813 delivered .eml copies exist", len(delivered) == 813, f"{len(delivered)}")

    missing: list[str] = []
    unexpected: list[str] = []
    duplicate_delivered: list[str] = []
    seen_delivered: set[str] = set()
    hash_mismatch: list[str] = []
    size_mismatch: list[str] = []
    ambiguous: list[str] = []

    for p in delivered:
        if p.name in seen_delivered:
            duplicate_delivered.append(p.name)
        seen_delivered.add(p.name)
        raw_matches = raw_by_name.get(p.name, [])
        if len(raw_matches) != 1:
            ambiguous.append(p.name)
            continue
        raw_p = raw_matches[0]
        raw_bytes = raw_p.read_bytes()
        delivered_bytes = p.read_bytes()
        transformed = (b"Authentication-Results:" in delivered_bytes or b"\nReceived:" in delivered_bytes
                      or b"\r\nReceived:" in delivered_bytes)
        if not transformed and (sha256_bytes(raw_bytes) != sha256_bytes(delivered_bytes)
                                or len(raw_bytes) != len(delivered_bytes)):
            hash_mismatch.append(p.name)

    delivered_names = {p.name for p in delivered}
    raw_names = set(raw_by_name)
    missing = sorted(raw_names - delivered_names)
    unexpected = sorted(delivered_names - raw_names)

    v.check("delivered artifacts have no duplicate filenames", not duplicate_delivered,
            f"duplicates={duplicate_delivered[:5]}")
    v.check("every delivered artifact resolves to one raw artifact", not ambiguous,
            f"ambiguous={ambiguous[:5]}")
    v.check("every raw artifact has a delivered copy", not missing, f"missing={missing[:5]}")
    v.check("no unexpected delivered artifacts", not unexpected, f"unexpected={unexpected[:5]}")
    v.check("delivered artifact is byte-identical or a documented gateway-transformed copy", not hash_mismatch,
            f"mismatch={hash_mismatch[:5]}")


def check_set(v: Verifier, label: str, artifact_dir: Path, records: list[dict[str, Any]],
              expected_n: int, by_path: dict[str, dict[str, Any]]) -> None:
    v.check(f"{label}: on-disk .eml count is {expected_n}", len(list(artifact_dir.glob('*.eml'))) == expected_n,
            f"found {len(list(artifact_dir.glob('*.eml')))}")
    v.check(f"{label}: source manifest record count is {expected_n}", len(records) == expected_n, f"found {len(records)}")

    rels = [r.get("eml_rel") for r in records]
    duplicate_rels = sorted({rel for rel in rels if rel is not None and rels.count(rel) > 1})
    v.check(f"{label}: manifest records have unique relative paths", not duplicate_rels,
            f"duplicates={duplicate_rels[:5]}")

    bad_rel: list[str] = []
    resolved: list[Path] = []
    for rec in records:
        rel = rec.get("eml_rel")
        if not _safe_rel_path(str(rel) if rel is not None else ""):
            bad_rel.append(str(rel))
            resolved.append(Path())
            continue
        p = ROOT / "evidence" / rel
        if p.parent.resolve() != artifact_dir.resolve():
            bad_rel.append(str(rel))
        resolved.append(p)
    v.check(f"{label}: manifest relative paths are valid and under artifact directory", not bad_rel,
            f"bad={bad_rel[:5]}")

    duplicate_physical = sorted({str(p) for p in resolved if resolved.count(p) > 1 and str(p)})
    v.check(f"{label}: no physical file satisfies multiple manifest records", not duplicate_physical,
            f"duplicates={duplicate_physical[:5]}")

    disk_files = set(artifact_dir.glob("*.eml"))
    expected_files = {p for p in resolved if str(p)}
    missing = sorted(str(p.relative_to(ROOT)) for p in (expected_files - disk_files))
    unexpected = sorted(str(p.relative_to(ROOT)) for p in (disk_files - expected_files))
    v.check(f"{label}: no missing expected files", not missing, f"missing={missing[:5]}")
    v.check(f"{label}: no unexpected files", not unexpected, f"unexpected={unexpected[:5]}")

    ok_hash = True
    ok_size = True
    ok_ev = True
    for rec, p in zip(records, resolved):
        if not p or not p.is_file():
            ok_hash = ok_size = ok_ev = False
            continue
        h = sha256_file(p)
        if h != rec.get("sha256"):
            ok_hash = False
        ev = by_path.get(f"evidence/{rec.get('eml_rel')}")
        if ev is None or ev["sha256"] != h or ev["bytes"] != p.stat().st_size:
            ok_ev = False
        if p.stat().st_size != rec.get("bytes", p.stat().st_size) and "bytes" in rec:
            # Source manifests do not all carry byte counts; enforce when present.
            ok_size = False
    # Enforce recorded source-manifest byte counts when available.
    size_bad: list[str] = []
    for rec, p in zip(records, resolved):
        if not p or not p.is_file():
            continue
        if "bytes" in rec and rec["bytes"] != p.stat().st_size:
            size_bad.append(str(p))
            ok_size = False
    v.check(f"{label}: file SHA-256 equals source-manifest sha256", ok_hash)
    v.check(f"{label}: file SHA-256 equals evidence-manifest entry", ok_ev)
    v.check(f"{label}: file byte size equals source-manifest byte size", not size_bad,
            f"mismatch={size_bad[:5]}")


def check_c_artifacts(v: Verifier, manifest: dict[str, Any]) -> None:
    v.section("(c) Artifact counts and manifest-hash agreement")
    by_path = {a["path"]: a for a in manifest["artifacts"]}

    e2_recs = jlload(ROOT / "evidence/raw/e2/manifest.jsonl")
    e2_dir = ROOT / "evidence/raw/e2/artifacts"
    e2_emls = sorted(e2_dir.glob("*.eml"))
    check_set(v, "E2 canonical", e2_dir, e2_recs, 5, by_path)

    dev_recs = jlload(ROOT / "evidence/raw/e3/corpus/dev/manifest.jsonl")
    dev_dir = ROOT / "evidence/raw/e3/corpus/dev/artifacts"
    dev_emls = sorted(dev_dir.glob("*.eml"))
    check_set(v, "E3 dev", dev_dir, dev_recs, 300, by_path)
    test_recs = jlload(ROOT / "evidence/raw/e3/corpus/test/manifest.jsonl")
    test_dir = ROOT / "evidence/raw/e3/corpus/test/artifacts"
    test_emls = sorted(test_dir.glob("*.eml"))
    check_set(v, "E3 test", test_dir, test_recs, 500, by_path)
    v.check("E3 corpus total is 800 .eml artifacts", len(dev_emls) + len(test_emls) == 800,
            f"{len(dev_emls)} + {len(test_emls)}")

    e6_recs = jlload(ROOT / "evidence/raw/e6/live/manifest.jsonl")
    e6_dir = ROOT / "evidence/raw/e6/live/artifacts"
    e6_emls = sorted(e6_dir.glob("*.eml"))
    check_set(v, "E6 live", e6_dir, e6_recs, 8, by_path)

    delivered = sorted((ROOT / "evidence/raw/events/delivered").glob("*.eml"))
    raw_all = sorted((ROOT / "evidence/raw").rglob("*.eml"))
    raw_artifacts = [p for p in raw_all if "delivered" not in p.parts]
    check_delivered_artifacts(v, raw_artifacts)

    v.check("raw .eml artifacts total 813 (5 + 800 + 8)", len(raw_artifacts) == 813, f"{len(raw_artifacts)}")
    v.check("preserved .eml files total 1,626 (813 artifacts + 813 delivered copies)", len(raw_all) == 1626, f"{len(raw_all)}")
    url_hosts: Counter[str] = Counter()
    bad_hosts: list[tuple[str, str]] = []
    forbidden = ("<form", "type=\"password\"", "type='password'", "<input", "<script",
                 "content-disposition: attachment", "multipart/mixed")
    bad_tokens: list[tuple[str, str]] = []
    no_header: list[str] = []
    for p in raw_all + delivered:
        rel = p.relative_to(ROOT).as_posix()
        s = p.read_text(encoding="utf-8", errors="replace")
        low = s.lower()
        for m in re.finditer(r"https?://([^/\s\"'<>]+)", s):
            host = m.group(1).lower().rstrip(".,;:)")
            url_hosts[host] += 1
            if not (host.endswith(".test") or host == "test"):
                bad_hosts.append((rel, host))
        for tok in forbidden:
            if tok in low:
                bad_tokens.append((rel, tok))
        if "x-lab-simulation: authorized-academic-lab-benign" not in low:
            no_header.append(rel)
    v.check("all URLs in preserved .eml files use .test hosts", not bad_hosts,
            f"hosts={sorted(url_hosts)} bad={bad_hosts[:3]}")
    v.check("no forms, inputs, scripts, or attachments in preserved .eml files", not bad_tokens, f"hits={bad_tokens[:3]}")
    v.check("every preserved .eml carries the lab simulation header", not no_header, f"missing={len(no_header)} {no_header[:3]}")


def check_d_formulas(v: Verifier) -> None:
    v.section("(d) Formula identities and result arithmetic")
    e4 = jload(ROOT / "evidence/analysis/e4_results.json")
    ex = e4["report_example"]
    val = e4["validation"]

    exact = 1.0 - (1.0 - 0.03) ** 200
    v.check("1 - (1 - 0.03)^200 equals 0.9977387589900042", abs(exact - 0.9977387589900042) < 1e-15, f"{exact:.16f}")
    v.check("exact value rounds to 99.7739%", f"{exact * 100:.4f}" == "99.7739", f"{exact * 100:.6f}%")
    v.check("99.7739% is below the 99.8% claim", exact < 0.998 and ex["claimed_exceeds_threshold"] is False,
            f"shortfall {0.998 - exact:.10f}")
    smallest = next(n for n in range(1, 10_000) if 1.0 - 0.97 ** n >= 0.998)
    v.check("smallest n reaching 99.8% at p=0.03 is 205", smallest == 205 and ex["smallest_n_reaching_99_8pct"] == 205,
            f"n=204 -> {(1 - 0.97 ** 204) * 100:.4f}%, n=205 -> {(1 - 0.97 ** 205) * 100:.4f}%")
    v.check("E4 report_example analytic values consistent",
            abs(ex["analytic_probability"] - exact) < 1e-12 and abs(ex["shortfall_below_claim"] - (0.998 - exact)) < 1e-12
            and abs(ex["shortfall_in_percentage_points"] - (0.998 - exact) * 100) < 1e-9)
    nb = {r["n"]: r for r in ex["neighborhood"]}
    v.check("E4 neighborhood 198..206 confirms n=204 below / n=205 above threshold",
            sorted(nb) == list(range(198, 207)) and not nb[204]["meets_99_8pct"] and nb[205]["meets_99_8pct"]
            and all(abs(r["analytic_p"] - (1 - 0.97 ** r["n"])) < 1e-15 for r in nb.values()))

    rows = e4["grid"]["rows"]
    grid_csv = cload(ROOT / "evidence/analysis/e4_grid.csv")
    v.check("E4 grid is 72 points (8 p x 9 n) at 50,000 trials each",
            val["grid_points"] == 72 and len(e4["grid"]["p_grid"]) == 8 and len(e4["grid"]["n_grid"]) == 9
            and val["trials_per_point"] == 50_000 and len(rows) == 72 and len(grid_csv) == 72
            and all(r["trials"] == 50_000 for r in rows) and val["grid_points"] * val["trials_per_point"] == 3_600_000)
    v.check("E4 analytic values in grid recompute exactly",
            all(abs(r["analytic_p"] - (1.0 - (1.0 - r["p"]) ** r["n"])) < 1e-12 for r in rows))
    v.check("E4 max abs error agrees with grid rows",
            abs(max(r["abs_error"] for r in rows) - val["max_abs_error"]) < 1e-15
            and abs(val["max_abs_error_point"]["analytic"] - val["max_abs_error_point"]["mc"] - val["max_abs_error"]) < 1e-12)
    v.check("E4 mean abs error / RMSE agree with grid rows",
            abs(sum(r["abs_error"] for r in rows) / len(rows) - val["mean_abs_error"]) < 1e-12
            and abs((sum(r["abs_error"] ** 2 for r in rows) / len(rows)) ** 0.5 - val["rmse"]) < 1e-12)
    covered = sum(1 for r in rows if r["ci_covers_analytic"])
    misses = [r for r in rows if not r["ci_covers_analytic"]]
    sat = [r for r in misses if r["mc_p_hat"] == 1.0]
    v.check("E4 CI coverage 60/72 with 12 misses = 9 saturations + 3 sampling misses",
            covered == 60 and val["ci95_coverage_count"] == 60 and len(misses) == 12 and len(sat) == 9
            and len(misses) - len(sat) == 3
            and abs(val["ci95_coverage_fraction"] - 60 / 72) < 1e-12)

    # ---- E3 confusion-matrix arithmetic
    e3 = jload(ROOT / "evidence/analysis/e3_results.json")
    thresholds = jload(ROOT / "evidence/raw/e3/thresholds.json")
    v.check("E3 test split n=500 / dev split n=300 (from frozen manifests)",
            e3["data"]["test"]["n"] == 500 and e3["data"]["test"]["manifest_total"] == 500 and e3["data"]["test"]["ham"] == 250
            and e3["data"]["test"]["phish"] == 250 and e3["data"]["dev"]["n"] == 300)
    ok_cm = True
    detail = []
    for det in ("D1", "D2", "D3"):
        for key in ("primary_confusion", "cost_optimal_confusion"):
            c = e3["test"][key][det]
            tp, fp, tn, fn = c["tp"], c["fp"], c["tn"], c["fn"]
            ok_cm &= tp + fp + tn + fn == 500
            ok_cm &= abs(c["tpr"] - tp / (tp + fn)) < 1e-12
            ok_cm &= abs(c["fpr"] - fp / (fp + tn)) < 1e-12
            ok_cm &= abs(c["precision"] - (tp / (tp + fp) if tp + fp else 0.0)) < 1e-12
            f1 = 2 * c["precision"] * c["tpr"] / (c["precision"] + c["tpr"]) if (c["precision"] + c["tpr"]) else 0.0
            ok_cm &= abs(c["f1"] - f1) < 1e-12
            ok_cm &= abs(c["balanced_accuracy"] - (c["tpr"] + (1 - c["fpr"])) / 2) < 1e-12
            ok_cm &= abs(c["accuracy"] - (tp + tn) / 500) < 1e-12
            detail.append(f"{det}/{key[0]}: {tp}/{fp}/{tn}/{fn}")
    v.check("E3 test confusion matrices satisfy all identities (n=500)", ok_cm, "; ".join(detail))
    ok_thr = True
    for det in ("D1", "D2", "D3"):
        d = thresholds["detectors"][det]
        ok_thr &= abs(e3["test"]["primary_confusion"][det]["threshold"] - d["primary_threshold"]) < 1e-12
        ok_thr &= abs(e3["test"]["cost_optimal_confusion"][det]["threshold"] - d["cost_optimal_threshold"]) < 1e-12
    v.check("E3 test thresholds equal the frozen thresholds.json values", ok_thr)
    d2 = e3["test"]["cost_marks"]["D2"]
    d2c = e3["test"]["cost_optimal_confusion"]["D2"]
    d2p = e3["test"]["primary_confusion"]["D2"]
    cm = e3["cost_matrix"]
    prev, cfn, cfp = cm["prevalence_for_cost_curve"], cm["C_FN"], cm["C_FP"]

    def cost_per_1000(conf: dict[str, Any]) -> float:
        # Cost per 1,000 messages at prevalence prev: 1000 * (prev*(1-TPR)*C_FN + (1-prev)*FPR*C_FP)
        return 1000.0 * (prev * (1.0 - conf["tpr"]) * cfn + (1.0 - prev) * conf["fpr"] * cfp)

    cost_opt = cost_per_1000(d2c)
    cost_pri = cost_per_1000(d2p)
    v.check("E3 D2 dev cost-optimal threshold: 50%-prevalence selection + 5%-prevalence scoring produced quarantine-all (950 vs 252 per 1,000)",
            abs(d2["primary_cost_per_1000"] - 252.0) < 1e-9 and abs(d2["dev_cost_optimal_cost_per_1000"] - 950.0) < 1e-9
            and abs(cost_opt - 950.0) < 1e-9 and abs(cost_pri - 252.0) < 1e-9
            and (prev, cfn, cfp) == (0.05, 10.0, 1.0)
            and d2c["tpr"] == 1.0 and d2c["fpr"] == 1.0,
            f"cost@5% prevalence: primary {cost_pri:.1f}, dev cost-optimal {cost_opt:.1f}")
    v.check("E3 dev manifest SHA-256 values match the frozen manifest files",
            e3["data"]["dev"]["manifest_sha256"] == sha256_file(ROOT / "evidence/raw/e3/corpus/dev/manifest.jsonl")
            and e3["data"]["test"]["manifest_sha256"] == sha256_file(ROOT / "evidence/raw/e3/corpus/test/manifest.jsonl"))

    # ---- E5 reconciliation against raw portal log
    e5 = jload(ROOT / "evidence/analysis/e5_results.json")
    r = e5["reconciliation"]
    pc = (ROOT / "evidence/raw/e5/portal_events.jsonl").read_text(encoding="utf-8").splitlines()
    events = [json.loads(line) for line in pc if line.strip()]
    ds = Counter(e.get("dataset") for e in events)
    acts = Counter(e.get("action") for e in events if e.get("dataset") == "simulation")
    v.check("E5 identity 3,459 clicks + 6,508 reports + 11,633 ignores = 21,600 planned",
            r["click_total"] + r["report_total"] + r["ignore_total"] == r["planned_agent_cycle_decisions"] == 21_600
            and (r["click_total"], r["report_total"], r["ignore_total"]) == (3459, 6508, 11633),
            f"{r['click_total']:,} + {r['report_total']:,} + {r['ignore_total']:,} = {r['planned_agent_cycle_decisions']:,}")
    v.check("E5 planned decisions = 2 arms x 60 agents x 6 cycles x 30 replications",
            2 * 60 * 6 * 30 == 21_600)
    v.check("E5 raw portal log agrees (9,969 events = 9,967 simulation + 2 demo; actions click/report)",
            len(events) == 9969 and ds.get("simulation") == 9967 and ds.get("demo") == 2
            and r["portal_events_total_raw"] == 9969 and r["portal_events_simulation"] == 9967
            and r["portal_events_demo_excluded"] == 2
            and acts.get("click") == 3459 and acts.get("report") == 6508
            and sum(acts.values()) == 9967)
    v.check("E5 360/360 cells populated; 0 duplicates / invalid / parse errors; 8/8 validation checks",
            r["cells_with_any_event"] == r["cells_expected"] == 360 and r["duplicate_event_ids"] == 0
            and r["duplicate_agent_cycle_conflicts"] == 0 and r["invalid_events"] == 0 and r["parse_errors"] == 0
            and all(e5["validation_checks"].values()) and len(e5["validation_checks"]) == 8)
    v.check("E5 generator-manifest reconciliation agrees (click/report/ignore)",
            r["reconciles_with_generator_manifest"] and
            (r["generator_manifest_click"], r["generator_manifest_report"], r["generator_manifest_ignore"]) == (3459, 6508, 11633))
    rates = cload(ROOT / "evidence/analysis/e5_arm_cycle_rates.csv")
    te = cload(ROOT / "evidence/analysis/e5_treatment_effects.csv")
    v.check("E5 rates/effects CSVs have 12 rows each (2 arms x 6 cycles; 2 metrics x 6 cycles)",
            len(rates) == 12 and len(te) == 12 and all(float(x["replications"]) == 30 for x in rates))
    eff6 = {x["metric"]: x for x in te if x["cycle"] == "6"}
    v.check("E5 cycle-6 effects: CTR -10.39 pp [-12.70, -8.07]; reporting +20.72 pp [+17.66, +23.78]",
            round(float(eff6["ctr"]["diff_training_minus_control"]) * 100, 2) == -10.39
            and round(float(eff6["ctr"]["ci95_low"]) * 100, 2) == -12.70 and round(float(eff6["ctr"]["ci95_high"]) * 100, 2) == -8.07
            and round(float(eff6["reporting_rate"]["diff_training_minus_control"]) * 100, 2) == 20.72
            and round(float(eff6["reporting_rate"]["ci95_low"]) * 100, 2) == 17.66
            and round(float(eff6["reporting_rate"]["ci95_high"]) * 100, 2) == 23.78)

    # ---- E2 / E6 / E7 summaries
    e2 = jload(ROOT / "evidence/analysis/e2_results.json")
    v.check("E2: 5 canonical cases, all outcomes match pre-registered expectations, 7/7 policy checks",
            len(e2["case_order"]) == 5 and all(e2["cases"][c]["auth_match"] for c in e2["case_order"])
            and len(e2["policy_checks"]) == 7 and all(e2["policy_checks"].values())
            and all(v_ is True for k, v_ in e2["acceptance"].items()))
    e6 = jload(ROOT / "evidence/analysis/e6_results.json")
    acts6 = e6["response"]["actions"]
    v.check("E6: 8 live events, 2 verified quarantine actions, 2 enforcement records, POST 201 / check 200",
            e6["live_set"]["total"] == 8 and len(acts6) == 2 and all(a["verified"] for a in acts6)
            and e6["response"]["action_count"] == 2 and e6["response"]["enforcement_event_count"] == 2
            and all(a["enforcement_post_status"] == 201 and a["enforcement_check_status"] == 200 for a in acts6))
    from datetime import datetime
    ok_lat = True
    for a in acts6:
        f = "%Y-%m-%dT%H:%M:%S.%fZ"
        web = datetime.strptime(a["webhook_received_at_utc"], f)
        ver = datetime.strptime(a["action_verified_at_utc"], f)
        ok_lat &= abs((ver - web).total_seconds() * 1000 - a["latency_webhook_to_verified_ms"]) < 1.0
    v.check("E6 webhook-to-verified latencies equal verified minus webhook timestamps (6.521 s / 6.605 s)",
            ok_lat and sorted(round(a["latency_webhook_to_verified_ms"]) for a in acts6) == [6521, 6605],
            f"{[a['latency_webhook_to_verified_ms'] for a in acts6]}")
    v.check("E6 send-based end-to-end latency 41.026 s (first live send to last verified)",
            round(e6["response"]["send_based_latency"]["first_live_send_to_last_verified_ms"]) == 41026)
    np_ = e6["networkpolicy"]
    v.check("E6 NetworkPolicy: 15 probes, 14 matched expectations, 1 documented DNS residual",
            np_["total"] == 15 and np_["passed"] == 14 and np_["failed"] == 1 and np_["residual_findings"] == 1
            and np_["residual_probe_ids"] == ["untrusted_external_dns_resolution"])
    e7 = jload(ROOT / "evidence/analysis/e7_results.json")
    st = Counter(x["status"] for x in e7["recommendations"])
    v.check("E7: 3 cases, 9 recommendations (3 tested-lab, 1 residual, 1 telemetry-only, 4 not-tested), 32/32 checks",
            len(e7["cases"]) == 3 and len(e7["recommendations"]) == 9
            and st.get("tested-lab") == 3 and st.get("tested-lab-with-residual") == 1
            and st.get("tested-telemetry-only") == 1 and st.get("not-tested") == 4
            and e7["verification"]["count"] == 32 and e7["verification"]["all_checks_passed"] is True
            and all(c["ok"] for c in e7["verification"]["checks"]))


def check_e_figures(v: Verifier) -> list[dict[str, Any]]:
    v.section("(e) Figure files match report/figures/manifest.json")
    fm = jload(FIGMAN)
    figs = fm["figures"]
    v.check("figures manifest lists 12 figures", len(figs) == 12, ", ".join(f["file"].rsplit("/", 1)[-1] for f in figs))
    ok_sha, ok_bytes = True, True
    for f in figs:
        p = REPORT / f["file"]
        if not p.is_file():
            ok_sha = ok_bytes = False
            continue
        ok_sha &= sha256_file(p) == f["sha256"]
        ok_bytes &= p.stat().st_size == f["bytes"]
    v.check("every figure file matches manifest sha256", ok_sha)
    v.check("every figure file matches manifest bytes", ok_bytes)
    disk = {f"figures/{p.name}" for p in (REPORT / "figures").glob("*.png")}
    v.check("figures directory contains exactly the 12 manifest figures", disk == {f["file"] for f in figs})
    return figs


def pdf_text(pdf: Path) -> str:
    exe = shutil.which("pdftotext")
    if exe:
        res = subprocess.run([exe, "-enc", "UTF-8", str(pdf), "-"], capture_output=True)
        if res.returncode == 0:
            return res.stdout.decode("utf-8", "replace")
    from pypdf import PdfReader

    return "\n".join((p.extract_text() or "") for p in PdfReader(str(pdf)).pages)


def check_f_report(v: Verifier, figs: list[dict[str, Any]], manifest: dict[str, Any]) -> None:
    v.section("(f) Delivered report internal consistency")
    md_path = REPORT / "report.md"
    html_path = REPORT / "report.html"
    pdf_path = REPORT / "report.pdf"
    for p in (md_path, html_path, pdf_path):
        v.check(f"{p.name} exists and is non-empty", p.is_file() and p.stat().st_size > 1000,
                f"{p.stat().st_size:,} bytes sha256 {sha256_file(p)[:16]}..." if p.is_file() else "missing")
    if not (md_path.is_file() and html_path.is_file() and pdf_path.is_file()):
        return
    md = md_path.read_text(encoding="utf-8")
    html = html_path.read_text(encoding="utf-8")

    # ---- Markdown
    h1s = re.findall(r"^# (\d+)\. (.+)$", md, flags=re.M)
    h1_all = re.findall(r"^# (.+)$", md, flags=re.M)
    v.check("report.md contains chapters 1-8 in order", [int(n) for n, _ in h1s] == list(range(1, 9)),
            f"{len(h1s)} numbered chapter headings")
    v.check("report.md ends with References and Appendix A as unnumbered chapters",
            h1_all[-1].startswith("Appendix A.") and "References" in h1_all,
            "; ".join(h1_all[-3:]))
    # Section 11.3 tables are generated from evidence/manifest.json; confirm they match the final manifest.
    m_counts = manifest["counts"]
    anchors_ok = all(
        f"`{a['sha256']}`" in md and f"{a['bytes']:,}" in md
        for a in manifest["key_hashes"].values()
    )
    v.check("report.md anchor table matches evidence/manifest.json key hashes and sizes", anchors_ok)
    by_exp_ok = all(f"| {exp} | {n:,} |" in md for exp, n in m_counts["by_experiment"].items())
    by_kind_ok = all(f"| {kind} | {n:,} |" in md for kind, n in m_counts["by_kind"].items())
    v.check("report.md manifest tables match evidence/manifest.json counts (by experiment and kind)",
            by_exp_ok and by_kind_ok,
            f"{len(m_counts['by_experiment'])} experiment tags, {len(m_counts['by_kind'])} kinds")
    v.check("report.md states the manifest exclusion for tooling runtime (.github/modernize/)",
            ".github/modernize/" in md)
    v.check("report.md has no unresolved template markers or replacement characters",
            "{{TABLE:" not in md and "<!-- INCLUDE:" not in md and "{{" not in md and "}}" not in md and "\ufffd" not in md)
    md_no_sshot = re.sub(r"\[SCREENSHOT: [^\]]+\]", "", md)
    n_sshot = len(re.findall(r"\[SCREENSHOT: [^\]]+\]", md))
    v.check("report.md contains no TODO/FIXME/placeholder markers outside the sanctioned [SCREENSHOT: ...] markers",
            not re.search(r"\b(TODO|FIXME|lorem ipsum)\b", md_no_sshot, flags=re.I),
            f"{n_sshot} sanctioned [SCREENSHOT: ...] pending-capture markers (chapter 4)")
    v.check("report.md contains no unescaped '$' characters (tables and prose render literally, no math spans)",
            not re.search(r"(?<!\\)\$", md))
    md_figs = re.findall(r"!\[[^\]]*\]\(([^)]+)\)", md)
    v.check("report.md references 12 figures", len(md_figs) == 12, ", ".join(md_figs))
    v.check("report.md figure references match the figure files",
            set(md_figs) == {f["file"] for f in figs} and all((REPORT / rel).is_file() for rel in md_figs))
    fig_sha = {f["sha256"] for f in figs}
    v.check("report.md tables are populated (>= 30 generated markdown tables)",
            sum(1 for line in md.splitlines() if line.startswith("|---") or line.startswith("| ---")) >= 30)

    # ---- HTML
    v.check("report.html is a standalone HTML5 document", html.startswith("<!DOCTYPE html>") and '<html lang="en">' in html)
    v.check("report.html embeds the report stylesheet", "<style>" in html and ".cover-title" in html and "--kraft: #e0cbb0" in html)
    v.check("report.html has a cover header with the merged-report title",
            'class="cover"' in html and '<h1 class="cover-title">Social Engineering: Foundations, Tooling, and an Experimental Detection Laboratory</h1>' in html
            and 'class="cover-kicker"' in html and 'class="cover-meta"' in html)
    v.check("report.html has the table of contents", '<nav class="toc"' in html and '<div class="toc-heading">Contents</div>' in html)
    m_toc = re.search(r'<nav class="toc".*?</nav>', html, flags=re.S)
    toc = m_toc.group(0) if m_toc else ""
    toc_hrefs = re.findall(r'href="#([^"]+)"', toc)
    html_h1 = re.findall(r'<h1 id="([^"]+)">(.*?)</h1>', html, flags=re.S)
    html_h2 = re.findall(r'<h2 id="([^"]+)">(.*?)</h2>', html, flags=re.S)
    v.check("TOC links cover every section and subsection exactly once (h1 + h2)",
            len(toc_hrefs) == len(html_h1) + len(html_h2) and len(set(toc_hrefs)) == len(toc_hrefs))
    v.check("report.html body has 10 h1 (8 chapters + References + Appendix A) and all h2 headings, all referenced by the TOC",
            len(html_h1) == 10
            and set(toc_hrefs) == {hid for hid, _ in html_h1} | {hid for hid, _ in html_h2},
            f"{len(html_h1)} h1 + {len(html_h2)} h2; {len(toc_hrefs)} TOC links")
    def norm(t: str) -> str:
        t = (t.replace("\u201c", '"').replace("\u201d", '"')
              .replace("\u2019", "'").replace("\u2018", "'"))
        return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", t)).strip()

    html_h1_texts = [norm(t) for _, t in html_h1]
    md_h1_full = [norm(h) for h in re.findall(r"^# (.+)$", md, flags=re.M)]
    v.check("report.html section headings match report.md chapter headings",
            html_h1_texts == md_h1_full, f"{len(html_h1_texts)} headings")
    toc_top = [norm(m) for m in re.findall(r'^    <li><a href="#[^"]+">(.*?)</a>', toc, flags=re.M | re.S)]
    v.check("report.html TOC top-level entries match the section headings",
            toc_top == md_h1_full, f"{len(toc_top)} entries")
    # every TOC anchor exists as an element id
    ids = set(re.findall(r'id="([^"]+)"', html))
    v.check("every TOC anchor resolves to a heading id in the HTML", all(h in ids for h in toc_hrefs))
    ext = html_external_resources(html)
    v.check("report.html has no external resource references (no http/https src or href)",
            not ext, f"external={ext[:5]}")
    embedded = re.findall(r'src="data:image/png;base64,([^"]+)"', html)
    decoded = [base64.b64decode(b) for b in embedded]
    v.check("report.html embeds exactly 12 PNG figures as data URIs", len(embedded) == 12 and html.count("<img") == 12)
    v.check("embedded images decode byte-for-byte to the figure files",
            {sha256_bytes(d) for d in decoded} == fig_sha)
    v.check("embedded figure order matches the report figure order",
            [sha256_bytes(d) for d in decoded] == [next(f["sha256"] for f in figs if f["file"] == rel) for rel in md_figs])

    # ---- PDF
    raw = pdf_path.read_bytes()
    v.check("report.pdf is a PDF document", raw[:5] == b"%PDF-", f"{len(raw):,} bytes")
    from pypdf import PdfReader

    reader = PdfReader(str(pdf_path))
    n_pages = len(reader.pages)
    ok_a4, bad_a4 = pdf_all_a4(pdf_path)
    v.check("report.pdf is A4 portrait (all pages)", ok_a4,
            "; ".join(bad_a4[:5]) if bad_a4 else f"{len(reader.pages)} pages")
    v.check("report.pdf has a plausible page count (>= 55 pages)", n_pages >= 55, f"{n_pages} pages")
    text = re.sub(r"\s+", " ", pdf_text(pdf_path))
    needles = [
        "Social Engineering: Foundations, Tooling, and an Experimental Detection Laboratory",
        "Contents",
        "1. Introduction",
        "2. Social Engineering Fundamentals",
        "3. Social Engineering Tooling: A Conceptual Overview",
        "4. The Social-Engineer Toolkit (SET)",
        "5. Isolated Laboratory Environment Architecture",
        "6. Illustrative Case Studies",
        "7. Detection, Prevention, and Quantitative Risk Analysis",
        "8. Conclusion",
        "References",
        "Appendix A. Attack Artifacts and Effects",
        "99.7739%",
        "n = 205",
        "Page 1 of",
        f"Page {n_pages} of {n_pages}",
    ]
    missing = [s for s in needles if s not in text]
    v.check("report.pdf text contains the cover, TOC, all section headings, key results and page footer",
            not missing, f"missing={missing}")
    missing_sections = pdf_missing_sections(text)
    v.check("report.pdf contains all expected chapter headings", not missing_sections,
            f"missing={missing_sections}")
    try:
        flat: list[Any] = []

        def walk(items: Any) -> None:
            for it in items:
                if isinstance(it, list):
                    walk(it)
                else:
                    flat.append(it)

        walk(reader.outline)
        titles = [getattr(it, "title", str(it)) for it in flat]
        v.check("report.pdf has a navigation outline covering chapters 1-8, References, and Appendix A",
                len(flat) >= len(html_h1) + len(html_h2)
                and all(any(t.startswith(f"{n}. ") for t in titles) for n in range(1, 9))
                and any(t.startswith("Appendix A") for t in titles),
                f"{len(flat)} outline entries")
    except Exception as exc:  # pragma: no cover
        v.check("report.pdf has a navigation outline covering chapters 1-8, References, and Appendix A",
                False, f"outline error: {exc}")
    img_ids: set[int] = set()
    pages_with_images = 0
    for page in reader.pages:
        res = page.get("/Resources")
        if res is None:
            continue
        xo = res.get_object().get("/XObject")
        if not xo:
            continue
        found = 0
        for _, ref in xo.get_object().items():
            obj = ref.get_object()
            if obj.get("/Subtype") == "/Image":
                found += 1
                img_ids.add(ref.idnum if hasattr(ref, "idnum") else id(obj))
        pages_with_images += 1 if found else 0
    v.check("report.pdf embeds the 12 figures as images", len(img_ids) == 12 and pages_with_images >= 8,
            f"{len(img_ids)} image objects on {pages_with_images} pages (several figures may share a page)")
    v.check("report.pdf contains no template markers or replacement characters",
            "{{TABLE" not in text and "<!-- INCLUDE" not in text and "\ufffd" not in text)


from html.parser import HTMLParser


class _HTMLResourceParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.urls: list[str] = []

    def _add(self, value):
        if value:
            self.urls.append(value.strip())

    def handle_starttag(self, tag, attrs):
        attr = {k.lower(): v for k, v in attrs if v is not None}
        for name in ("src", "href", "data", "poster"):
            if name in attr:
                self._add(attr[name])
        if "srcset" in attr:
            for part in attr["srcset"].split(","):
                self._add(part.strip().split()[0] if part.strip() else None)
        if tag == "meta" and attr.get("http-equiv", "").lower() == "refresh":
            content = attr.get("content", "")
            for part in content.split(";"):
                part = part.strip()
                if part.lower().startswith("url="):
                    self._add(part[4:])
        if "style" in attr:
            self.urls.extend(_css_urls(attr["style"]))
        if tag == "style":
            self._style_depth = getattr(self, "_style_depth", 0) + 1

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_data(self, data):
        if getattr(self, "_style_depth", 0):
            self.urls.extend(_css_urls(data))

    def handle_endtag(self, tag):
        if tag == "style" and getattr(self, "_style_depth", 0):
            self._style_depth -= 1


def _css_urls(text):
    return [m.group(2).strip().strip("\"'") for m in re.finditer(r"url\(\s*(['\"]?)(.*?)\1\s*\)", text, flags=re.I)]


def html_external_resources(html):
    parser = _HTMLResourceParser()
    try:
        parser.feed(html)
    except Exception:
        pass
    external = []
    for url in parser.urls:
        low = url.lower()
        if low.startswith(("http://", "https://", "//")):
            external.append(url)
    return sorted(set(external))


def validate_html_standalone(html):
    external = html_external_resources(html)
    return not external, external


PDF_EXPECTED_SECTIONS = [
    "1. Introduction",
    "2. Social Engineering Fundamentals",
    "3. Social Engineering Tooling: A Conceptual Overview",
    "4. The Social-Engineer Toolkit (SET)",
    "5. Isolated Laboratory Environment Architecture",
    "6. Illustrative Case Studies",
    "7. Detection, Prevention, and Quantitative Risk Analysis",
    "8. Conclusion",
    "References",
    'Appendix A. Attack Artifacts and Effects ("Payload Proof")',
]


def pdf_page_sizes(pdf_path):
    try:
        from pypdf import PdfReader

        reader = PdfReader(str(pdf_path))
        return [(float(page.mediabox.width), float(page.mediabox.height)) for page in reader.pages]
    except Exception:
        return None


def pdf_all_a4(pdf_path, tolerance=2.0):
    sizes = pdf_page_sizes(pdf_path)
    if sizes is None:
        return False, ["could not read PDF"]
    if not sizes:
        return False, ["PDF has no pages"]
    bad = []
    for i, (w, h) in enumerate(sizes, start=1):
        if abs(w - 595.28) > tolerance or abs(h - 841.89) > tolerance:
            bad.append(f"page {i}: {w:.2f} x {h:.2f} pt")
    return not bad, bad


def pdf_missing_sections(text):
    normalized = re.sub(r"\s+", " ", text)
    missing = []
    for heading in PDF_EXPECTED_SECTIONS:
        if any(ch in heading for ch in ('"', "'", "\ufffd")):
            base = heading.split("(")[0].strip()
            pattern = re.escape(base).replace(r"\ ", r"\s+") + r"\s*\([^)]*\)"
        else:
            pattern = re.escape(heading).replace(r"\ ", r"\s+")
        if not re.search(pattern, normalized, flags=re.I):
            missing.append(heading)
    return missing


def main() -> int:
    v = Verifier()
    print("Social Engineering Laboratory -- evidence verification")
    print(f"project root: {ROOT}")
    manifest = check_a_manifest(v)
    check_b_anchors(v, manifest)
    check_c_artifacts(v, manifest)
    check_d_formulas(v)
    figs = check_e_figures(v)
    check_f_report(v, figs, manifest)
    print("\n== Summary ==")
    print(f"checks passed: {v.passed}; failed: {v.failed}")
    if v.failed:
        print("FAILURES:")
        for name, detail in v.failures:
            print(f"  - {name}: {detail}")
        return 1
    print("ALL CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
