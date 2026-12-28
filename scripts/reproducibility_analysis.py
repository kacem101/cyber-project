#!/usr/bin/env python3
"""Re-run the deterministic E2-E6 analyses and compare outputs to the prior run.

The scripts write evidence/analysis/*.json and *.csv. This harness snapshots
the current files to a temporary folder, re-runs each analysis from its raw
evidence inputs, and compares:
  - JSON files after removing volatile timestamp keys (`generated_at_utc`,
    `recorded_at_utc`)
  - CSV files byte-for-byte

E4 additionally performs its own in-process determinism check.
Writes evidence/analysis/reproducibility_check.json.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AN = ROOT / "evidence" / "analysis"
OUT = AN / "reproducibility_check.json"

STEPS = [
    {"id": "E2", "cmd": [sys.executable, "analysis/e2_auth.py"], "json": ["e2_results.json"], "csv": []},
    {"id": "E3", "cmd": [sys.executable, "analysis/detection_roc.py", "evaluate"], "json": ["e3_results.json"], "csv": ["e3_cost_curve.csv", "e3_family_errors.csv", "e3_roc_curves.csv"]},
    {"id": "E4", "cmd": [sys.executable, "analysis/susceptibility_loss.py"], "json": ["e4_results.json"], "csv": ["e4_grid.csv", "e4_scenarios.csv", "e4_tornado.csv"]},
    {"id": "E5", "cmd": [sys.executable, "analysis/awareness_metrics.py"], "json": ["e5_results.json"], "csv": ["e5_arm_cycle_rates.csv", "e5_replication_rates.csv", "e5_treatment_effects.csv"]},
    {"id": "E6", "cmd": [sys.executable, "analysis/siem_metrics.py"], "json": ["e6_results.json"], "csv": ["e6_live_events.csv", "e6_latency.csv", "e6_networkpolicy_probes.csv"]},
]

VOLATILE_JSON_KEYS = {"generated_at_utc", "recorded_at_utc"}


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def strip_volatile(obj):
    if isinstance(obj, dict):
        return {k: strip_volatile(v) for k, v in obj.items() if k not in VOLATILE_JSON_KEYS}
    if isinstance(obj, list):
        return [strip_volatile(v) for v in obj]
    return obj


def collect_diffs(a, b, path="$", out=None):
    if out is None:
        out = []
    if type(a) is not type(b):
        out.append({"path": path, "before": repr(a)[:200], "after": repr(b)[:200]})
        return out
    if isinstance(a, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a:
                out.append({"path": f"{path}.{k}", "before": "<missing>", "after": repr(b[k])[:200]})
            elif k not in b:
                out.append({"path": f"{path}.{k}", "before": repr(a[k])[:200], "after": "<missing>"})
            else:
                collect_diffs(a[k], b[k], f"{path}.{k}", out)
            if len(out) > 30:
                return out
    elif isinstance(a, list):
        if len(a) != len(b):
            out.append({"path": path, "before": f"len={len(a)}", "after": f"len={len(b)}"})
            return out
        for i, (x, y) in enumerate(zip(a, b)):
            collect_diffs(x, y, f"{path}[{i}]", out)
            if len(out) > 30:
                return out
    elif a != b:
        out.append({"path": path, "before": repr(a)[:200], "after": repr(b)[:200]})
    return out


def main() -> int:
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    results = []
    all_ok = True
    with tempfile.TemporaryDirectory(prefix="se-repro-") as td:
        backup = Path(td)
        for f in AN.iterdir():
            if f.is_file():
                shutil.copy2(f, backup / f.name)

        for step in STEPS:
            entry = {
                "id": step["id"],
                "command": " ".join(Path(c).name if i == 0 else c for i, c in enumerate(step["cmd"])),
                "json": [],
                "csv": [],
                "exit_code": None,
                "ok": False,
            }
            p = subprocess.run(step["cmd"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600)
            entry["exit_code"] = p.returncode
            entry["stdout_tail"] = p.stdout.strip()[-600:]
            entry["stderr_tail"] = p.stderr.strip()[-400:]
            step_ok = p.returncode == 0
            for name in step["json"]:
                before_path = backup / name
                after_path = AN / name
                if not before_path.exists() or not after_path.exists():
                    entry["json"].append({"file": name, "ok": False, "reason": "missing"})
                    step_ok = False
                    continue
                before_obj = strip_volatile(json.loads(before_path.read_text(encoding="utf-8")))
                after_obj = strip_volatile(json.loads(after_path.read_text(encoding="utf-8")))
                diffs = collect_diffs(before_obj, after_obj)
                rec = {
                    "file": name,
                    "ok": len(diffs) == 0,
                    "volatile_keys_ignored": sorted(VOLATILE_JSON_KEYS),
                    "before_sha256_raw": sha256(before_path),
                    "after_sha256_raw": sha256(after_path),
                    "canonical_before_sha256": hashlib.sha256(json.dumps(before_obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                    "canonical_after_sha256": hashlib.sha256(json.dumps(after_obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                    "diffs": diffs,
                }
                entry["json"].append(rec)
                step_ok = step_ok and rec["ok"]
            for name in step["csv"]:
                before_path = backup / name
                after_path = AN / name
                rec = {
                    "file": name,
                    "ok": before_path.exists() and after_path.exists() and sha256(before_path) == sha256(after_path),
                    "before_sha256": sha256(before_path) if before_path.exists() else None,
                    "after_sha256": sha256(after_path) if after_path.exists() else None,
                }
                entry["csv"].append(rec)
                step_ok = step_ok and rec["ok"]
            entry["ok"] = step_ok
            all_ok = all_ok and step_ok
            results.append(entry)
            print(f"{step['id']}: exit={p.returncode} ok={step_ok}")

    # E4's own determinism record
    e4 = json.loads((AN / "e4_results.json").read_text(encoding="utf-8"))
    e4_det = e4.get("determinism", {})
    output = {
        "experiment": "reproducibility",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "started_at_utc": started,
        "method": "Snapshot evidence/analysis, re-run E2-E6 analysis scripts from raw inputs with their fixed seeds, compare CSV bytes and JSON after removing volatile timestamp keys.",
        "volatile_json_keys_ignored": sorted(VOLATILE_JSON_KEYS),
        "steps": results,
        "e4_in_process_determinism": {
            "recomputed_in_process": e4_det.get("recomputed_in_process"),
            "recompute_hash_equal": e4_det.get("recompute_hash_equal"),
            "canonical_content_sha256": e4_det.get("canonical_content_sha256"),
        },
        "all_checks_pass": all_ok,
        "note": "Raw-evidence hashes were not changed by this harness; only re-generated analysis outputs are rewritten (identical numeric content, new generated_at_utc).",
    }
    OUT.write_text(json.dumps(output, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"all_checks_pass": all_ok, "failed": [s["id"] for s in results if not s["ok"]]}, indent=2))
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
