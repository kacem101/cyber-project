#!/usr/bin/env python3
"""E5 synthetic-agent runner: declared behavioral model -> live portal HTTP API.

Model (pre-registered in docs/experiment-protocol.md §5):
  U_ignore = 0
  U_click  = -1.10 + u_i + (-0.18) * I(arm=training) * (cycle - 1)
  U_report = -0.80 + v_i + (+0.15) * I(arm=training) * (cycle - 1)
  P(action) = softmax(U_ignore, U_click, U_report)
  u_i, v_i ~ Normal(0, 0.5^2) independent

Agents: 60 per arm per replication (C-001..C-060 control, T-001..T-060 training),
6 cycles, 30 replications, seed = 20261224 + replication.
Every active action (click/report) is POSTed to the live portal /api/event.
Ignores produce no event but remain in the 60-recipient denominator.

This is a synthetic model validation, NOT a human-subject experiment.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import sys
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

SEED_BASE = 20261224
AGENTS_PER_ARM = 60
CYCLES = 6
REPLICATIONS = 30
MODEL_VERSION = "e5-synthetic-softmax-1.0"
PORTAL_URL = os.environ.get("PORTAL_URL", "http://10.77.0.80:8080").rstrip("/")
EVIDENCE = Path(os.environ.get("EVIDENCE_DIR", "/evidence"))


def utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def agent_ids() -> list[str]:
    return [f"C-{i:03d}" for i in range(1, AGENTS_PER_ARM + 1)] + [
        f"T-{i:03d}" for i in range(1, AGENTS_PER_ARM + 1)
    ]


def arms() -> list[str]:
    return ["control"] * AGENTS_PER_ARM + ["training"] * AGENTS_PER_ARM


def softmax3(u_ignore: np.ndarray, u_click: np.ndarray, u_report: np.ndarray) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    m = np.maximum(np.maximum(u_ignore, u_click), u_report)
    e_i = np.exp(u_ignore - m)
    e_c = np.exp(u_click - m)
    e_r = np.exp(u_report - m)
    z = e_i + e_c + e_r
    return e_i / z, e_c / z, e_r / z


def simulate_replication(replication: int) -> list[dict[str, Any]]:
    """Return active actions for one replication (deterministic given seed)."""
    rng = np.random.default_rng(SEED_BASE + replication)
    ids = agent_ids()
    arm_list = arms()
    n_agents = len(ids)
    # Latent traits drawn once per replication; agents persist across cycles.
    u = rng.normal(0.0, 0.5, size=n_agents)
    v = rng.normal(0.0, 0.5, size=n_agents)
    is_training = np.array([1.0 if a == "training" else 0.0 for a in arm_list])
    active: list[dict[str, Any]] = []
    for cycle in range(1, CYCLES + 1):
        u_ignore = np.zeros(n_agents)
        u_click = -1.10 + u + (-0.18) * is_training * (cycle - 1)
        u_report = -0.80 + v + (+0.15) * is_training * (cycle - 1)
        p_ignore, p_click, p_report = softmax3(u_ignore, u_click, u_report)
        draws = rng.random(n_agents)
        # Draw one categorical action per agent in fixed agent order.
        c1 = p_ignore
        c2 = p_ignore + p_click
        for idx in range(n_agents):
            d = draws[idx]
            if d < c1[idx]:
                continue  # ignore: no event
            action = "click" if d < c2[idx] else "report"
            active.append({
                "agent_id": ids[idx],
                "arm": arm_list[idx],
                "cycle": cycle,
                "replication": replication,
                "action": action,
                "event_id": f"sim-r{replication:02d}-{ids[idx]}-c{cycle}",
            })
    return active


class PortalClient:
    def __init__(self, base_url: str, timeout: float = 15.0) -> None:
        parsed = urllib.parse.urlparse(base_url)
        self.host = parsed.hostname or "10.77.0.80"
        self.port = parsed.port or 80
        self.timeout = timeout
        self.conn: http.client.HTTPConnection | None = None

    def _connect(self) -> http.client.HTTPConnection:
        if self.conn is None:
            self.conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        return self.conn

    def post_event(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        last_err: Exception | None = None
        for attempt in range(4):
            try:
                conn = self._connect()
                conn.request(
                    "POST",
                    "/api/event",
                    body=body,
                    headers={"Content-Type": "application/json", "Content-Length": str(len(body)), "Connection": "keep-alive"},
                )
                resp = conn.getresponse()
                data = resp.read()
                if resp.status in (200, 201):
                    return resp.status, json.loads(data.decode("utf-8"))
                last_err = RuntimeError(f"HTTP {resp.status}: {data[:200]!r}")
            except Exception as exc:  # reconnect and retry
                last_err = exc
                try:
                    if self.conn is not None:
                        self.conn.close()
                except Exception:
                    pass
                self.conn = None
            time.sleep(0.2 * (attempt + 1))
        raise RuntimeError(f"portal POST failed after retries: {last_err}")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--portal", default=PORTAL_URL)
    ap.add_argument("--manifest", default=str(EVIDENCE / "raw" / "e5" / "run_manifest.json"))
    ap.add_argument("--replications", type=int, default=REPLICATIONS)
    args = ap.parse_args()

    started = utc_iso()
    t0 = time.perf_counter()
    client = PortalClient(args.portal)
    total_decisions = 0
    active_sent = 0
    accepted_true = 0
    accepted_duplicate = 0
    gen_counts = {"click": 0, "report": 0, "ignore": 0}
    per_arm_cycle: dict[str, dict[str, int]] = {}
    ids = agent_ids()
    arm_list = arms()

    for replication in range(1, args.replications + 1):
        actives = simulate_replication(replication)
        cells = len(ids) * CYCLES
        total_decisions += cells
        gen_counts["ignore"] += cells - len(actives)
        for act in actives:
            gen_counts[act["action"]] += 1
            key = f"{act['arm']}|c{act['cycle']}"
            per_arm_cycle.setdefault(key, {"click": 0, "report": 0, "ignore": 0})
            per_arm_cycle[key][act["action"]] += 1
            payload = {
                "event_id": act["event_id"],
                "agent_id": act["agent_id"],
                "arm": act["arm"],
                "cycle": act["cycle"],
                "replication": act["replication"],
                "action": act["action"],
                "dataset": "simulation",
            }
            status, resp = client.post_event(payload)
            active_sent += 1
            if resp.get("accepted"):
                accepted_true += 1
            else:
                accepted_duplicate += 1
        if replication % 5 == 0 or replication == args.replications:
            elapsed = time.perf_counter() - t0
            print(f"replication {replication}/{args.replications} active_sent={active_sent} elapsed={elapsed:.1f}s", flush=True)

    # Any agent decision not active is an ignore (derived).
    for arm in ("control", "training"):
        for cycle in range(1, CYCLES + 1):
            key = f"{arm}|c{cycle}"
            cell = per_arm_cycle.setdefault(key, {"click": 0, "report": 0, "ignore": 0})
            cell["ignore"] = args.replications * AGENTS_PER_ARM - cell["click"] - cell["report"]

    finished = utc_iso()
    manifest = {
        "experiment": "E5",
        "dataset": "simulation",
        "model_version": MODEL_VERSION,
        "synthetic_agents_not_humans": True,
        "portal": args.portal,
        "started_utc": started,
        "finished_utc": finished,
        "duration_seconds": round(time.perf_counter() - t0, 3),
        "arms": ["control", "training"],
        "agents_per_arm_per_replication": AGENTS_PER_ARM,
        "cycles": CYCLES,
        "replications_requested": args.replications,
        "replications_expected": REPLICATIONS,
        "seed_policy": "seed = 20261224 + replication (numpy.random.default_rng)",
        "model": {
            "U_ignore": 0.0,
            "U_click": "-1.10 + u_i + (-0.18) * I(arm=training) * (cycle - 1)",
            "U_report": "-0.80 + v_i + (+0.15) * I(arm=training) * (cycle - 1)",
            "u_i_v_i": "Normal(0, 0.5^2) independent, drawn once per replication per agent",
            "decision": "softmax categorical; one action per agent per cycle",
            "rng_order": "latent traits (120) then per-cycle uniform (120) in agent order control C-001..C-060, training T-001..T-060",
        },
        "planned_agent_cycle_decisions": 2 * AGENTS_PER_ARM * CYCLES * args.replications,
        "generator_active_actions": gen_counts,
        "http": {"active_posts": active_sent, "accepted_new": accepted_true, "accepted_duplicate": accepted_duplicate},
        "generator_per_arm_cycle_counts_not_used_for_metrics": per_arm_cycle,
    }
    out_path = Path(args.manifest)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({k: manifest[k] for k in ("started_utc", "finished_utc", "duration_seconds", "planned_agent_cycle_decisions", "generator_active_actions", "http")}, indent=2))
    return 0 if accepted_duplicate == 0 else 3


if __name__ == "__main__":
    sys.exit(main())
