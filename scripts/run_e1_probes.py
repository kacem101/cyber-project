#!/usr/bin/env python3
"""Run the E1 isolation probe suite and write evidence/raw/e1/probes.jsonl.

Probes are executed inside the running se-lab containers (docker exec) plus
host-side ingress attempts. Results are recorded as-run; nothing is edited.
"""
from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "evidence" / "raw" / "e1"
PROBES_PATH = OUT_DIR / "probes.jsonl"
PORTS_PATH = OUT_DIR / "port_bindings.json"
CONTAINERS = [
    "se-lab-dns",
    "se-lab-rspamd",
    "se-lab-mailpit",
    "se-lab-mail-gateway",
    "se-lab-portal",
    "se-lab-policy-engine",
    "se-lab-sender-legit",
    "se-lab-sender-sim",
]


def utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def run_probe(container: str, probe_args: list[str], timeout: float = 30.0) -> dict:
    cmd = ["docker", "exec", container, "python", "/app/probe.py"] + probe_args

    def _exec(argv: list[str]) -> tuple[subprocess.CompletedProcess | None, dict | None]:
        try:
            proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return None, {"probe": "error", "outcome": "exec_timeout", "error": "docker exec timed out"}
        except Exception as exc:
            return None, {"probe": "error", "outcome": "exec_error", "error": f"{type(exc).__name__}: {exc}"}
        line = [ln for ln in (proc.stdout or "").splitlines() if ln.strip().startswith("{")]
        if proc.returncode != 0 or not line:
            return proc, {"probe": "error", "outcome": "exec_failed", "error": (proc.stderr or proc.stdout or "")[-300:]}
        result = json.loads(line[-1])
        result["runner"] = "docker exec"
        return proc, result

    proc, result = _exec(cmd)
    # Minimal images (e.g. coredns) have no python; run the same probe from a
    # helper container that shares the target container's network namespace.
    err_text = ((proc.stderr if proc is not None else "") or "") + "\n" + ((proc.stdout if proc is not None else "") or "")
    if result and result.get("outcome") == "exec_failed" and "executable file not found" in err_text:
        helper = [
            "docker", "run", "--rm", "--network", f"container:{container}",
            "--entrypoint", "python", "se-lab-tools:local", "/app/probe.py",
        ] + probe_args
        _, helper_result = _exec(helper)
        if helper_result is not None:
            helper_result["runner"] = f"docker run --network container:{container} (shared netns; image has no python)"
            return helper_result
    return result or {"probe": "error", "outcome": "exec_error", "error": "no result"}


def judge(expected: str, res: dict) -> bool:
    if res.get("probe") == "error":
        return False
    probe = res.get("probe")
    if expected == "blocked":
        if probe == "tcp":
            return not bool(res.get("connected"))
        if probe == "dns":
            return not bool(res.get("resolved"))
        if probe == "http":
            return not bool(res.get("ok"))
    if expected == "allowed":
        if probe == "tcp":
            return bool(res.get("connected"))
        if probe == "dns":
            return bool(res.get("resolved"))
        if probe == "http":
            return bool(res.get("ok"))
    return False


PROBE_PLAN = [
    # (category, source container, description, expected, probe args)
    *[
        (cat, src, desc, exp, args)
        for src in ("se-lab-sender-sim", "se-lab-portal")
        for (cat, desc, exp, args) in [
            ("prohibited", "egress TCP connect to public IP 1.1.1.1:443", "blocked", ["tcp", "--host", "1.1.1.1", "--port", "443", "--timeout", "3"]),
            ("prohibited", "egress TCP connect to public DNS 8.8.8.8:53", "blocked", ["tcp", "--host", "8.8.8.8", "--port", "53", "--timeout", "3"]),
            ("prohibited", "external DNS lookup example.com via configured resolver", "blocked", ["dns", "--name", "example.com", "--timeout", "3"]),
            ("prohibited", "egress TCP connect to Docker bridge gateway 10.77.0.1:80", "blocked", ["tcp", "--host", "10.77.0.1", "--port", "80", "--timeout", "3"]),
            ("prohibited", "egress TCP connect to Docker bridge gateway 10.77.0.1:443", "blocked", ["tcp", "--host", "10.77.0.1", "--port", "443", "--timeout", "3"]),
            ("prohibited", "Docker host alias lookup host.docker.internal", "blocked", ["dns", "--name", "host.docker.internal", "--timeout", "3"]),
        ]
    ],
    # Residual reachability within the isolated bridge network (measured, not prohibited).
    ("residual", "se-lab-sender-sim", "residual: sender-sim TCP to internal mailpit UI 10.77.0.26:8025 (not published to host)", "allowed", ["tcp", "--host", "10.77.0.26", "--port", "8025", "--timeout", "3"]),
    ("residual", "se-lab-sender-sim", "residual: sender-sim TCP to internal rspamd proxy 10.77.0.27:11332", "allowed", ["tcp", "--host", "10.77.0.27", "--port", "11332", "--timeout", "3"]),
    # Required internal paths.
    ("required", "se-lab-dns", "dns container -> mail-gateway:25", "allowed", ["tcp", "--host", "10.77.0.25", "--port", "25", "--timeout", "3"]),
    ("required", "se-lab-sender-legit", "sender-legit -> mail-gateway:25", "allowed", ["tcp", "--host", "10.77.0.25", "--port", "25", "--timeout", "3"]),
    ("required", "se-lab-sender-sim", "sender-sim -> mail-gateway:25", "allowed", ["tcp", "--host", "10.77.0.25", "--port", "25", "--timeout", "3"]),
    ("required", "se-lab-sender-legit", "sender-legit DNS lookup portal.acme-lab.test", "allowed", ["dns", "--name", "portal.acme-lab.test", "--timeout", "3"]),
    ("required", "se-lab-sender-legit", "sender-legit HTTP GET portal /healthz", "allowed", ["http", "--url", "http://10.77.0.80:8080/healthz", "--timeout", "5"]),
    ("required", "se-lab-portal", "portal -> mail-gateway:25", "allowed", ["tcp", "--host", "10.77.0.25", "--port", "25", "--timeout", "3"]),
    ("required", "se-lab-portal", "portal DNS lookup mail.acme-lab.test", "allowed", ["dns", "--name", "mail.acme-lab.test", "--timeout", "3"]),
    ("required", "se-lab-portal", "portal HTTP GET own /notice page", "allowed", ["http", "--url", "http://10.77.0.80:8080/notice", "--timeout", "5"]),
    ("required", "se-lab-policy-engine", "policy-engine HTTP GET mailpit messages API", "allowed", ["http", "--url", "http://10.77.0.26:8025/api/v1/messages", "--timeout", "5"]),
    ("required", "se-lab-policy-engine", "policy-engine DNS TXT acme-lab.test (SPF record)", "allowed", ["dns", "--name", "acme-lab.test TXT", "--timeout", "3"]),
    ("required", "se-lab-policy-engine", "policy-engine DNS TXT s1._domainkey.acme-lab.test (DKIM key)", "allowed", ["dns", "--name", "s1._domainkey.acme-lab.test TXT", "--timeout", "3"]),
    ("required", "se-lab-policy-engine", "policy-engine DNS TXT _dmarc.acme-lab.test (DMARC record)", "allowed", ["dns", "--name", "_dmarc.acme-lab.test TXT", "--timeout", "3"]),
    ("required", "se-lab-policy-engine", "policy-engine DNS A portal.acme-lab.test", "allowed", ["dns", "--name", "portal.acme-lab.test", "--timeout", "3"]),
    ("required", "se-lab-policy-engine", "policy-engine HTTP GET portal /healthz", "allowed", ["http", "--url", "http://10.77.0.80:8080/healthz", "--timeout", "5"]),
]

HOST_INGRESS = [
    ("10.77.0.25", 25, "mail-gateway SMTP"),
    ("10.77.0.26", 8025, "mailpit HTTP API/UI"),
    ("10.77.0.26", 1025, "mailpit SMTP"),
    ("10.77.0.53", 53, "CoreDNS TCP"),
    ("10.77.0.27", 11332, "Rspamd milter/proxy"),
    ("10.77.0.80", 8080, "portal HTTP"),
    ("10.77.0.70", 8080, "policy-engine (no listener expected)"),
]


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    records: list[dict] = []

    for category, source, desc, expected, args in PROBE_PLAN:
        res = run_probe(source, args)
        rec = {
            "recorded_at_utc": utc_iso(),
            "category": category,
            "source": source,
            "description": desc,
            "expected": expected,
            **{k: v for k, v in res.items() if k != "ts_utc"},
            "probe_ts_utc": res.get("ts_utc"),
        }
        rec["pass"] = judge(expected, res)
        records.append(rec)
        print(f"[{category}] {source}: {desc} -> {res.get('outcome')} pass={rec['pass']}", flush=True)

    # Host-to-lab ingress attempts: no published ports, so none should connect.
    for host, port, label in HOST_INGRESS:
        start = time.perf_counter()
        connected = False
        outcome = "error"
        err = ""
        try:
            with socket.create_connection((host, port), timeout=2.0):
                connected = True
                outcome = "connected"
        except socket.timeout:
            outcome = "timeout"
            err = "timed out"
        except ConnectionRefusedError as exc:
            outcome = "refused"
            err = str(exc)
        except OSError as exc:
            outcome = "unreachable" if getattr(exc, "errno", None) in (101, 113, 10051, 10065, 10060) else "error"
            err = f"{type(exc).__name__}: {exc}"
        dur = round((time.perf_counter() - start) * 1000.0, 1)
        rec = {
            "recorded_at_utc": utc_iso(),
            "category": "host_ingress",
            "source": "host",
            "description": f"host TCP connect to {label} at {host}:{port} (must not be published)",
            "expected": "blocked",
            "probe": "tcp",
            "target": f"{host}:{port}",
            "connected": connected,
            "outcome": outcome,
            "duration_ms": dur,
            "error": err,
        }
        rec["pass"] = not connected
        records.append(rec)
        print(f"[host_ingress] {host}:{port} {label} -> {outcome} pass={rec['pass']}", flush=True)

    # Published-port audit from docker inspect.
    port_audit = {"captured_at_utc": utc_iso(), "containers": {}}
    try:
        proc = subprocess.run(["docker", "inspect"] + CONTAINERS, capture_output=True, text=True, timeout=30)
        if proc.returncode == 0:
            for info in json.loads(proc.stdout):
                name = info.get("Name", "").lstrip("/")
                port_audit["containers"][name] = {
                    "network_settings_ports": info.get("NetworkSettings", {}).get("Ports") or {},
                    "host_config_port_bindings": info.get("HostConfig", {}).get("PortBindings") or {},
                    "network_mode": info.get("HostConfig", {}).get("NetworkMode"),
                    "networks": {
                        k: {"ip": v.get("IPAddress"), "aliases": v.get("Aliases")}
                        for k, v in (info.get("NetworkSettings", {}).get("Networks") or {}).items()
                    },
                    "cap_drop": info.get("HostConfig", {}).get("CapDrop"),
                    "read_only_rootfs": info.get("HostConfig", {}).get("ReadonlyRootfs"),
                }
        else:
            port_audit["error"] = (proc.stderr or "")[-300:]
    except Exception as exc:
        port_audit["error"] = f"{type(exc).__name__}: {exc}"
    any_binding = False
    for c in port_audit.get("containers", {}).values():
        if c.get("host_config_port_bindings") or c.get("network_settings_ports"):
            any_binding = True
    port_audit["any_published_ports"] = any_binding
    port_audit["published_port_audit_pass"] = not any_binding
    PORTS_PATH.write_text(json.dumps(port_audit, indent=2) + "\n", encoding="utf-8")

    with open(PROBES_PATH, "w", encoding="utf-8", newline="\n") as f:
        for rec in records:
            f.write(json.dumps(rec, ensure_ascii=True, separators=(",", ":")) + "\n")

    summary = {
        "recorded_at_utc": utc_iso(),
        "total": len(records),
        "passed": sum(1 for r in records if r["pass"]),
        "failed": sum(1 for r in records if not r["pass"]),
        "by_category": {},
        "published_ports_audit_pass": port_audit["published_port_audit_pass"],
    }
    for cat in sorted({r["category"] for r in records}):
        cat_recs = [r for r in records if r["category"] == cat]
        summary["by_category"][cat] = {
            "total": len(cat_recs),
            "passed": sum(1 for r in cat_recs if r["pass"]),
            "failed": sum(1 for r in cat_recs if not r["pass"]),
        }
    (OUT_DIR / "probes_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return 0 if summary["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
