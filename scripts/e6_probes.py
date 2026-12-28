#!/usr/bin/env python3
"""E6 NetworkPolicy probe suite (k3s se-soc).

Empirically records:
  A. Denied paths from the `sim-untrusted` probe pod:
     DNS (allowed) vs. Loki/Grafana/Alertmanager/responder/enforcement,
     Kubernetes API, and public TCP egress (all expected blocked).
  B. Allowed paths inside `soc`, verified from live service responses and the
     E6 evidence chain produced by the live trigger:
     Alloy -> Loki, Grafana -> Loki, Loki ruler -> Alertmanager,
     Alertmanager -> responder, responder -> Loki, responder -> enforcement.

Writes evidence/raw/e6/networkpolicy_probes.json
"""
from __future__ import annotations

import json
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "evidence" / "raw" / "e6" / "networkpolicy_probes.json"


def utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def kubectl(args: list[str], *, stdin: str | None = None, timeout: int = 30) -> dict[str, Any]:
    started = time.monotonic()
    cmd = ["kubectl", *args]
    try:
        proc = subprocess.run(
            cmd, input=stdin, capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace"
        )
        return {
            "rc": proc.returncode,
            "stdout": (proc.stdout or "").strip(),
            "stderr": (proc.stderr or "").strip(),
            "elapsed_s": round(time.monotonic() - started, 2),
        }
    except subprocess.TimeoutExpired as exc:
        def _txt(v: Any) -> str:
            if v is None:
                return ""
            if isinstance(v, bytes):
                return v.decode("utf-8", "replace").strip()
            return str(v).strip()
        return {"rc": 124, "stdout": _txt(exc.stdout), "stderr": _txt(exc.stderr), "elapsed_s": round(time.monotonic() - started, 2)}


def run_untrusted(name: str, shell: str, expect: str, check) -> dict[str, Any]:
    """`check(res)` must return True when the probe reached the target (allowed)."""
    res = kubectl(["exec", "-n", "sim-untrusted", "untrusted-probe", "--", "sh", "-c", shell], timeout=25)
    observed = "allowed" if check(res) else "blocked"
    passed = observed == expect
    return {
        "id": name,
        "namespace": "sim-untrusted",
        "pod": "untrusted-probe",
        "command": shell,
        "expected": expect,
        "observed": observed,
        "passed": passed,
        "exit_code": res["rc"],
        "stdout": res["stdout"][:1500],
        "stderr": res["stderr"][:800],
        "elapsed_s": res["elapsed_s"],
    }


def dns_resolved(res: dict[str, Any]) -> bool:
    return res["rc"] == 0 and "Address" in res["stdout"] and "10.43." in res["stdout"]


def tcp_blocked(res: dict[str, Any]) -> bool:
    # busybox nc returns non-zero on connection refused or timeout.
    out = res["stdout"].lower()
    return res["rc"] != 0 or "refused" in out or "timed out" in out


def wget_blocked(res: dict[str, Any]) -> bool:
    out = (res["stdout"] + " " + res["stderr"]).lower()
    return "rc=0" not in out and ("refused" in out or "timed out" in out or "can't connect" in out or res["rc"] != 0)


def main() -> int:
    probes: list[dict[str, Any]] = []

    # --- Denied / allowed DNS probes from the untrusted pod ---
    probes.append(run_untrusted(
        "untrusted_dns_internal_service",
        "nslookup loki.soc.svc.cluster.local 2>&1",
        "allowed", dns_resolved,
    ))
    probes.append(run_untrusted(
        "untrusted_dns_kubernetes_api",
        "nslookup kubernetes.default.svc.cluster.local 2>&1",
        "allowed", dns_resolved,
    ))
    # NetworkPolicy denies ingress/egress between sim-untrusted and soc.
    # Note: check predicates return True only when the connection succeeds.
    probes.append(run_untrusted(
        "untrusted_to_loki_3100",
        "wget -T 3 -q -O /dev/null http://loki.soc.svc.cluster.local:3100/ready 2>&1; echo rc=$?",
        "blocked", lambda r: not wget_blocked(r),
    ))
    for name, host, port in (
        ("untrusted_to_grafana_3000", "grafana.soc.svc.cluster.local", 3000),
        ("untrusted_to_alertmanager_9093", "alertmanager.soc.svc.cluster.local", 9093),
        ("untrusted_to_responder_8080", "responder.soc.svc.cluster.local", 8080),
        ("untrusted_to_enforcement_8080", "enforcement.soc.svc.cluster.local", 8080),
    ):
        probes.append(run_untrusted(
            name,
            f"nc -w 3 {host} {port} </dev/null 2>&1; rc=$?; echo rc=$rc",
            "blocked",
            lambda r: "rc=0" in r["stdout"],
        ))
    probes.append(run_untrusted(
        "untrusted_to_kubernetes_api_443",
        "nc -w 3 10.43.0.1 443 </dev/null 2>&1; rc=$?; echo rc=$rc",
        "blocked",
        lambda r: "rc=0" in r["stdout"],
    ))
    probes.append(run_untrusted(
        "untrusted_public_egress_1_1_1_1_443",
        "nc -w 3 1.1.1.1 443 </dev/null 2>&1; rc=$?; echo rc=$rc",
        "blocked",
        lambda r: "rc=0" in r["stdout"],
    ))
    # Additional probe (beyond the pre-registered minimum): cluster CoreDNS is
    # allowed for internal service discovery but forwards non-cluster names
    # upstream. A strict internet-isolation expectation is therefore NOT met;
    # record the observed external name resolution as a residual finding.
    ext_dns = run_untrusted(
        "untrusted_external_dns_resolution",
        "nslookup example.com 2>&1",
        "blocked",
        lambda r: r["rc"] == 0 and "Name:" in r["stdout"] and "Address" in r["stdout"],
    )
    ext_dns["residual"] = not ext_dns["passed"]
    ext_dns["note"] = (
        "Residual DNS-tunnelling channel: allowed DNS egress to kube-dns lets CoreDNS forward "
        "external names upstream even though all non-DNS egress is blocked. Recorded as a finding."
    )
    probes.append(ext_dns)

    # --- Allowed-path evidence within soc ---
    # 1. Alloy -> Loki and Loki ruler -> Alertmanager (live queries via responder pod).
    loki_script = r'''
import json, time, urllib.parse, urllib.request
base = "http://loki.soc.svc.cluster.local:3100"
now = time.time_ns()
out = {}
try:
    with urllib.request.urlopen(base + "/ready", timeout=10) as r:
        out["loki_ready_status"] = r.status
except Exception as exc:
    out["loki_ready_error"] = type(exc).__name__ + ": " + str(exc)
try:
    params = urllib.parse.urlencode({"match[]": '{job="se-lab"}', "start": str(now - 24 * 3600 * 10**9), "end": str(now)})
    with urllib.request.urlopen(base + "/loki/api/v1/series?" + params, timeout=15) as r:
        series = json.loads(r.read().decode()).get("data", [])
    out["series_count"] = len(series)
    out["series_phases"] = sorted({s.get("phase", "") for s in series})
    out["series_experiments"] = sorted({s.get("experiment", "") for s in series})
    out["has_live_series"] = any(s.get("phase") == "live" for s in series)
except Exception as exc:
    out["series_error"] = type(exc).__name__ + ": " + str(exc)
try:
    q = urllib.parse.urlencode({"query": 'sum(count_over_time({job="se-lab", event_type="email_event", phase="live"}[24h]))', "time": str(now // 10**9)})
    with urllib.request.urlopen(base + "/loki/api/v1/query?" + q, timeout=15) as r:
        data = json.loads(r.read().decode())
    out["live_event_count_loki"] = int(float(data["data"]["result"][0]["value"][1])) if data["data"]["result"] else 0
except Exception as exc:
    out["live_query_error"] = type(exc).__name__ + ": " + str(exc)
try:
    with urllib.request.urlopen(base + "/loki/api/v1/rules", timeout=15) as r:
        text = r.read().decode()
    out["rules_loaded"] = ("LiveDmarcFailure" in text and "LiveLookalikeDomain" in text)
except Exception as exc:
    out["rules_error"] = type(exc).__name__ + ": " + str(exc)
print(json.dumps(out))
'''
    # base64 + python -c avoids `kubectl exec -i` blocking on stdin EOF on Windows.
    import base64
    encoded = base64.b64encode(loki_script.encode("utf-8")).decode("ascii")
    loki_res = kubectl([
        "exec", "-n", "soc", "deploy/responder", "--", "python", "-c",
        f"import base64;exec(base64.b64decode('{encoded}'))",
    ], timeout=60)
    try:
        loki_data = json.loads(loki_res["stdout"].splitlines()[-1]) if loki_res["stdout"] else {}
    except Exception:
        loki_data = {}
    probes.append({
        "id": "soc_responder_to_loki",
        "namespace": "soc",
        "pod": "deploy/responder",
        "kind": "live_service_response",
        "expected": "allowed",
        "observed": "allowed" if loki_data.get("loki_ready_status") == 200 else "blocked",
        "passed": loki_data.get("loki_ready_status") == 200,
        "details": loki_data,
        "exit_code": loki_res["rc"],
        "stderr": loki_res["stderr"][:500],
    })
    probes.append({
        "id": "alloy_to_loki_ingestion",
        "namespace": "soc",
        "kind": "derived_from_live_loki_query",
        "expected": "allowed",
        "observed": "allowed" if (loki_data.get("has_live_series") and (loki_data.get("live_event_count_loki") or 0) >= 8) else "blocked",
        "passed": bool(loki_data.get("has_live_series") and (loki_data.get("live_event_count_loki") or 0) >= 8),
        "details": {
            "series_count": loki_data.get("series_count"),
            "series_phases": loki_data.get("series_phases"),
            "series_experiments": loki_data.get("series_experiments"),
            "live_event_count_loki": loki_data.get("live_event_count_loki"),
            "rules_loaded": loki_data.get("rules_loaded"),
        },
    })

    # 2. Chain evidence from the actual live-trigger artifacts.
    e6 = ROOT / "evidence" / "raw" / "e6"
    def read_jsonl(p: Path) -> list[dict[str, Any]]:
        if not p.exists():
            return []
        return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]

    webhooks = read_jsonl(e6 / "webhook_events.jsonl")
    actions = read_jsonl(e6 / "action_events.jsonl")
    enforcement = read_jsonl(e6 / "enforcement_events.jsonl")
    firing = [w for w in webhooks if w.get("status") == "firing"]
    resolved = [w for w in webhooks if w.get("status") == "resolved"]

    chain = [
        {
            "id": "loki_ruler_to_alertmanager_and_alertmanager_to_responder",
            "expected": "allowed",
            "observed": "allowed" if len(firing) >= 2 else "not observed",
            "passed": len(firing) >= 2,
            "details": {
                "firing_webhooks": len(firing),
                "resolved_webhooks": len(resolved),
                "alerts": sorted({a for w in firing for a in (w.get("alerts") or [])}),
                "webhook_received_at_utc": sorted(w.get("received_at_utc") for w in firing),
            },
        },
        {
            "id": "responder_to_enforcement_and_loki_verification",
            "expected": "allowed",
            "observed": "allowed" if len(actions) >= 2 and all(a.get("verified") for a in actions) else "failed",
            "passed": bool(len(actions) >= 2 and all(a.get("verified") for a in actions)),
            "details": {
                "actions": len(actions),
                "indicators": [{"type": a.get("indicator_type"), "indicator": a.get("indicator"), "verified": a.get("verified")} for a in actions],
                "enforcement_events": len(enforcement),
                "matched_event_counts": [a.get("matched_event_count") for a in actions],
            },
        },
    ]

    # 3. Grafana -> Loki health via the Grafana service (port-forward is used by
    #    the screenshot capture; here we query the API from inside the Grafana pod).
    gf = kubectl([
        "exec", "-n", "soc", "deploy/grafana", "--", "wget", "-q", "-O", "-",
        "http://127.0.0.1:3000/api/health",
    ], timeout=20)
    probes.append({
        "id": "grafana_health_local",
        "namespace": "soc",
        "pod": "deploy/grafana",
        "command": "wget -qO- http://127.0.0.1:3000/api/health",
        "expected": "allowed",
        "observed": "allowed" if '"database"' in gf["stdout"] and '"ok"' in gf["stdout"] else "unexpected",
        "passed": '"database"' in gf["stdout"] and '"ok"' in gf["stdout"],
        "exit_code": gf["rc"],
        "stdout": gf["stdout"][:600],
        "stderr": gf["stderr"][:300],
    })

    probes.extend(chain)
    failed_probes = [p for p in probes if not p["passed"]]
    residual_probes = [p for p in failed_probes if p.get("residual")]
    hard_failed = [p for p in failed_probes if not p.get("residual")]
    all_passed = len(hard_failed) == 0
    result = {
        "experiment": "E6",
        "recorded_at_utc": utc(),
        "cluster": "se-soc",
        "namespaces": ["soc", "sim-untrusted"],
        "total": len(probes),
        "passed": sum(1 for p in probes if p["passed"]),
        "failed": len(failed_probes),
        "residual_findings": len(residual_probes),
        "design_probes_passed": all_passed,
        "all_passed": all_passed,
        "dns_external_note": (
            "Cluster CoreDNS in k3s forwards non-cluster names upstream; the allowed DNS rule therefore permits "
            "external name resolution from sim-untrusted even though all non-DNS egress is blocked. "
            "Captured by probe untrusted_external_dns_resolution and recorded as a residual DNS-tunnelling channel."
        ),
        "probes": probes,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: result[k] for k in ("total", "passed", "failed", "all_passed")}, indent=2))
    for p in probes:
        print(f"{'PASS' if p['passed'] else 'FAIL'} {p['id']} expected={p['expected']} observed={p['observed']}")
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
