#!/usr/bin/env python3
"""Policy engine: normalize delivered lab mail into structured email_event JSONL.

Polls the Mailpit API, fetches the raw delivered message, extracts
authentication results, the Rspamd score, and the pre-registered D1/D2/D3
features/scores. Emits one JSON line per delivered message to
/evidence/raw/events/email_events.jsonl and saves the delivered raw message.

Ground-truth labels never enter this service; features come only from the
delivered message headers/body. Idempotent across restarts via state file.
"""
from __future__ import annotations

import email
import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from email import policy as email_policy
from email.utils import getaddresses, parseaddr
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

PORTAL_EVIDENCE = Path(os.environ.get("EVIDENCE_DIR", "/evidence"))
EVIDENCE = PORTAL_EVIDENCE
MAILPIT_URL = os.environ.get("MAILPIT_URL", "http://10.77.0.26:8025").rstrip("/")
POLICY_CONFIG = Path(os.environ.get("POLICY_CONFIG", "/config/policy.json"))
EVENTS_DIR = EVIDENCE / "raw" / "events"
EVENTS_PATH = EVENTS_DIR / "email_events.jsonl"
STATE_PATH = EVENTS_DIR / ".state.json"
DELIVERED_DIR = EVENTS_DIR / "delivered"
POLL_INTERVAL = float(os.environ.get("POLL_INTERVAL", "0.5"))
PROTECTED_DOMAIN = "acme-lab.test"
LAB_NET_PREFIX = "10.77.0."
GATEWAY_IPS = {"10.77.0.25", "10.77.0.26"}  # gateway/mailpit hops excluded from source_ip

DEFAULT_POLICY = {
    "version": "policy-1",
    "note": "Provisional default thresholds; D2/D3 operational thresholds are locked on the E3 dev split.",
    "d1_threshold": 0.5,
    "d2_threshold": 5.0,
    "d3_threshold": 5.0,
    "weights": {
        "dmarc_fail": 5.0,
        "spf_fail": 1.5,
        "dkim_fail": 1.5,
        "lookalike_from_domain": 4.0,
        "display_brand_mismatch": 3.0,
        "link_mismatch": 2.0,
    },
}


def utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def load_policy() -> dict[str, Any]:
    pol = json.loads(json.dumps(DEFAULT_POLICY))
    if POLICY_CONFIG.exists():
        try:
            override = json.loads(POLICY_CONFIG.read_text(encoding="utf-8"))
            if isinstance(override, dict):
                for k, v in override.items():
                    if k == "weights" and isinstance(v, dict):
                        pol["weights"].update(v)
                    else:
                        pol[k] = v
        except (OSError, json.JSONDecodeError) as exc:
            print(f"policy config load error, using defaults: {exc}", flush=True)
    return pol


def normalize_auth(value: str | None) -> str:
    if value is None:
        return "none"
    v = value.strip().lower()
    if v == "pass":
        return "pass"
    if v == "fail":
        return "fail"
    if v in ("none", ""):
        return "none"
    return "other"


def parse_auth_results(header_value: str) -> dict[str, str]:
    out = {"spf": "none", "dkim": "none", "dmarc": "none"}
    if not header_value:
        return out
    found: dict[str, str] = {}
    for m in re.finditer(r"\b(spf|dkim|dmarc)\s*=\s*([A-Za-z]+)", header_value):
        key = m.group(1).lower()
        if key not in found:
            found[key] = m.group(2)
    for k in out:
        out[k] = normalize_auth(found.get(k))
    return out


def parse_rspamd_score(msg: email.message.Message) -> tuple[float | None, str, list[str]]:
    score: float | None = None
    action = str(msg.get("X-Rspamd-Action", "") or "").strip()
    symbols: list[str] = []
    res = str(msg.get("X-Spamd-Result", "") or "")
    if res:
        m = re.search(r"default:\s*(?:False|True)\s*\[\s*([-+]?\d+(?:\.\d+)?)\s*/", res)
        if m:
            score = float(m.group(1))
        symbols = [sm.group(1) for sm in re.finditer(r"([A-Z][A-Z0-9_]+)\(\s*[-+]?\d+(?:\.\d+)?\s*\)", res)]
    if score is None:
        st = str(msg.get("X-Spam-Status", "") or "")
        m2 = re.search(r"score\s*=\s*([-+]?\d+(?:\.\d+)?)", st)
        if m2:
            score = float(m2.group(1))
    return score, action, symbols


def parse_source_ip(msg: email.message.Message) -> str | None:
    received = msg.get_all("Received") or []
    for hdr in received:
        text = str(hdr)
        if "by mail.acme-lab.test" in text or "Postfix" in text:
            for m in re.finditer(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]", text):
                ip = m.group(1)
                if ip not in GATEWAY_IPS:
                    return ip
    # Fallback: look for a non-gateway lab IP in any Received header.
    for hdr in received:
        for m in re.finditer(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]", str(hdr)):
            ip = m.group(1)
            if ip.startswith(LAB_NET_PREFIX) and ip not in GATEWAY_IPS:
                return ip
    return None


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
HREF_RE = re.compile(r"href\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)


def extract_link_hosts(msg: email.message.Message) -> list[str]:
    hosts: set[str] = set()
    texts: list[tuple[str, str]] = []
    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            ctype = part.get_content_type()
            if ctype not in ("text/plain", "text/html"):
                continue
            try:
                content = part.get_content()
            except Exception:
                payload = part.get_payload(decode=True) or b""
                content = payload.decode("utf-8", "replace")
            texts.append((ctype, str(content)))
    else:
        try:
            content = msg.get_content()
        except Exception:
            payload = msg.get_payload(decode=True) or b""
            content = payload.decode("utf-8", "replace")
        texts.append((msg.get_content_type(), str(content)))

    candidates: list[str] = []
    for ctype, content in texts:
        if ctype == "text/html":
            candidates.extend(HREF_RE.findall(content))
        candidates.extend(URL_RE.findall(content))
    for cand in candidates:
        try:
            u = urlsplit(cand.strip().rstrip(".,;"))
            if u.scheme.lower() in ("http", "https") and u.hostname:
                hosts.add(u.hostname.lower().rstrip("."))
        except ValueError:
            continue
    return sorted(hosts)


def _header_str(msg: email.message.Message, name: str) -> str:
    try:
        value = msg.get(name)
    except Exception:
        value = None
    return str(value).strip() if value is not None else ""


def feature_record(raw: bytes, mailpit_id: str, mailpit_meta: dict[str, Any], policy_cfg: dict[str, Any]) -> dict[str, Any]:
    msg = email.message_from_bytes(raw, policy=email_policy.default)
    auth_raw = _header_str(msg, "Authentication-Results")
    auth = parse_auth_results(auth_raw)
    score, rspamd_action, symbols = parse_rspamd_score(msg)

    from_header = _header_str(msg, "From")
    display_name, from_addr = parseaddr(from_header)
    from_domain = from_addr.rsplit("@", 1)[1].lower() if "@" in from_addr else ""
    display_name = display_name or ""
    msg_id = _header_str(msg, "Message-ID").strip("<>").strip()
    artifact_id = msg_id.split("@", 1)[0] if "@" in msg_id else msg_id
    subject = _header_str(msg, "Subject")
    return_path = _header_str(msg, "Return-Path").strip("<>").strip()
    to_addrs = [addr for _, addr in getaddresses(msg.get_all("To", [])) if addr]
    source_ip = parse_source_ip(msg)
    link_hosts = extract_link_hosts(msg)

    dmarc_fail = 0 if auth["dmarc"] == "pass" else 1
    spf_fail = 0 if auth["spf"] == "pass" else 1
    dkim_fail = 0 if auth["dkim"] == "pass" else 1

    lookalike = 0
    if from_domain and from_domain != PROTECTED_DOMAIN:
        if levenshtein(from_domain, PROTECTED_DOMAIN) <= 2 or "acme-lab" in from_domain:
            lookalike = 1
    display_mismatch = 1 if ("acme" in display_name.lower() and from_domain != PROTECTED_DOMAIN) else 0
    link_mismatch = 0
    for host in link_hosts:
        if not from_domain:
            continue
        if host != from_domain and not host.endswith("." + from_domain):
            link_mismatch = 1
            break

    w = policy_cfg["weights"]
    d1_score = 1.0 if auth["dmarc"] != "pass" else 0.0
    d2_score = float(score) if score is not None else None
    d3_score = (
        (float(score) if score is not None else 0.0)
        + w["dmarc_fail"] * dmarc_fail
        + w["spf_fail"] * spf_fail
        + w["dkim_fail"] * dkim_fail
        + w["lookalike_from_domain"] * lookalike
        + w["display_brand_mismatch"] * display_mismatch
        + w["link_mismatch"] * link_mismatch
    )

    if artifact_id.startswith("e2-"):
        phase, experiment = "e2", "E2"
    elif artifact_id.startswith("e3-dev-"):
        phase, experiment = "e3", "E3"
    elif artifact_id.startswith("e3-test-"):
        phase, experiment = "e3", "E3"
    elif artifact_id.startswith("e6-live-"):
        phase, experiment = "live", "E6"
    else:
        phase, experiment = "e3", "E3"

    thresholds = {
        "d1_threshold": float(policy_cfg["d1_threshold"]),
        "d2_threshold": float(policy_cfg["d2_threshold"]),
        "d3_threshold": float(policy_cfg["d3_threshold"]),
    }
    d2_decision = "unknown" if d2_score is None else ("quarantine" if d2_score > thresholds["d2_threshold"] else "allow")
    flags: list[str] = []
    if dmarc_fail:
        flags.append("dmarc_fail")
    if dkim_fail and auth["dkim"] != "none":
        flags.append("dkim_fail")
    if lookalike:
        flags.append("lookalike_from_domain")
    if display_mismatch:
        flags.append("display_brand_mismatch")
    if link_mismatch:
        flags.append("link_mismatch")

    now = utc_iso()
    ev: dict[str, Any] = {
        "event_id": f"evt-{mailpit_id}",
        "event_type": "email_event",
        "experiment": experiment,
        "phase": phase,
        "timestamp_utc": now,
        "received_at_utc": now,
        "mailpit_id": mailpit_id,
        "mailpit_created": mailpit_meta.get("Created"),
        "message_id": msg_id,
        "artifact_id": artifact_id,
        "subject": subject,
        "from_header": from_header,
        "from_domain": from_domain,
        "display_name": display_name,
        "envelope_from": return_path,
        "rcpt_to": to_addrs,
        "source_ip": source_ip,
        "spf": auth["spf"],
        "dkim": auth["dkim"],
        "dmarc": auth["dmarc"],
        "authentication_results_raw": auth_raw.replace("\n", " ").replace("\t", " ").strip(),
        "rspamd_score": score,
        "rspamd_action": rspamd_action,
        "rspamd_symbols": symbols,
        "lookalike_from_domain": lookalike,
        "display_brand_mismatch": display_mismatch,
        "link_mismatch": link_mismatch,
        "dmarc_fail": dmarc_fail,
        "spf_fail": spf_fail,
        "dkim_fail": dkim_fail,
        "link_hosts": link_hosts,
        "d1_risk": d1_score,
        "d2_risk": d2_score,
        "d3_risk": round(d3_score, 4),
        "policy": {
            "policy_version": policy_cfg.get("version", "policy"),
            "thresholds": thresholds,
            "weights": w,
            "d1_decision": "quarantine" if d1_score > thresholds["d1_threshold"] else "allow",
            "d2_decision": d2_decision,
            "d3_decision": "quarantine" if d3_score > thresholds["d3_threshold"] else "allow",
            "flags": flags,
        },
        "headers": {
            "x_lab_simulation": _header_str(msg, "X-Lab-Simulation"),
            "dkim_signature_present": bool(_header_str(msg, "DKIM-Signature")),
            "rspamd_action": rspamd_action,
        },
    }
    return {"event": ev, "msg": msg}


def http_get(url: str, timeout: float = 10.0) -> bytes:
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def list_mailpit_messages() -> list[dict[str, Any]]:
    """Return every message in Mailpit, paginating past the API's default page size."""
    msgs: list[dict[str, Any]] = []
    start = 0
    page_size = 500
    while True:
        try:
            raw = http_get(f"{MAILPIT_URL}/api/v1/messages?start={start}&limit={page_size}", timeout=10.0)
            data = json.loads(raw.decode("utf-8"))
        except (urllib.error.URLError, OSError, json.JSONDecodeError):
            return msgs
        page = data.get("messages", [])
        if not isinstance(page, list) or not page:
            return msgs
        msgs.extend(page)
        total = int(data.get("total", 0) or 0)
        start += len(page)
        if start >= total or len(page) < page_size:
            return msgs


def load_state() -> set[str]:
    if STATE_PATH.exists():
        try:
            data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
            ids = data.get("processed_mailpit_ids", [])
            if isinstance(ids, list):
                return set(str(x) for x in ids)
        except (OSError, json.JSONDecodeError):
            pass
    # Fall back to scanning the event log for mailpit ids.
    seen: set[str] = set()
    if EVENTS_PATH.exists():
        try:
            with open(EVENTS_PATH, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    mid = ev.get("mailpit_id")
                    if mid:
                        seen.add(str(mid))
        except OSError:
            pass
    return seen


def save_state(seen: set[str]) -> None:
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps({"processed_mailpit_ids": sorted(seen)}, indent=2) + "\n", encoding="utf-8")
    tmp.replace(STATE_PATH)


def append_event(ev: dict[str, Any]) -> None:
    EVENTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps(ev, ensure_ascii=True, separators=(",", ":"))
    with open(EVENTS_PATH, "a", encoding="utf-8", newline="\n") as f:
        f.write(line + "\n")
        f.flush()
        os.fsync(f.fileno())


def process_new_messages(policy_cfg: dict[str, Any], seen: set[str]) -> int:
    count = 0
    for meta in list_mailpit_messages():
        mid = str(meta.get("ID", ""))
        if not mid or mid in seen:
            continue
        try:
            raw = http_get(f"{MAILPIT_URL}/api/v1/message/{urllib.parse.quote(mid)}/raw", timeout=10.0)
        except (urllib.error.URLError, OSError):
            continue
        try:
            built = feature_record(raw, mid, meta, policy_cfg)
        except Exception as exc:  # keep daemon alive on malformed mail
            print(f"parse error for mailpit message {mid}: {type(exc).__name__}: {exc}", flush=True)
            continue
        ev = built["event"]
        DELIVERED_DIR.mkdir(parents=True, exist_ok=True)
        safe_id = re.sub(r"[^A-Za-z0-9_.-]+", "_", ev.get("artifact_id") or mid)[:120]
        (DELIVERED_DIR / f"{safe_id}.eml").write_bytes(raw)
        append_event(ev)
        seen.add(mid)
        save_state(seen)
        count += 1
        print(
            f"event {ev['artifact_id']} phase={ev['phase']} spf={ev['spf']} dkim={ev['dkim']} dmarc={ev['dmarc']} "
            f"score={ev['rspamd_score']} d3={ev['d3_risk']} flags={ev['policy']['flags']}",
            flush=True,
        )
    return count


def main() -> None:
    EVENTS_DIR.mkdir(parents=True, exist_ok=True)
    DELIVERED_DIR.mkdir(parents=True, exist_ok=True)
    policy_cfg = load_policy()
    seen = load_state()
    print(
        f"se-lab policy-engine started; mailpit={MAILPIT_URL} seen={len(seen)} "
        f"thresholds d1={policy_cfg['d1_threshold']} d2={policy_cfg['d2_threshold']} d3={policy_cfg['d3_threshold']}",
        flush=True,
    )
    while True:
        try:
            process_new_messages(policy_cfg, seen)
        except Exception as exc:
            print(f"loop error: {type(exc).__name__}: {exc}", flush=True)
        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
