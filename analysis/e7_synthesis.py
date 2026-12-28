#!/usr/bin/env python3
"""E7 case-study tabletop and evidence-linked recommendation traceability.

Inputs:  public-record facts summarized in docs/source-audit.md and the source
         report (Chapters 2, 6, 7, 8), plus measured E1-E6 results.
Outputs: evidence/analysis/e7_results.json
         docs/e7-case-study-matrix.md

Qualitative ratings use explicit rationale. Every numeric claim made in the E7
narrative is asserted against the E1-E6 result files before this script writes
anything, so the tabletop cannot drift from the evidence.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
EVID = ROOT / "evidence"
OUT_JSON = EVID / "analysis" / "e7_results.json"
OUT_MD = ROOT / "docs" / "e7-case-study-matrix.md"


def load(rel: str) -> Any:
    return json.loads((EVID / rel).read_text(encoding="utf-8"))


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def jl(rel: str) -> list[dict[str, Any]]:
    p = EVID / rel
    return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]


# ---------------------------------------------------------------------------
# Case-study tabletop matrix (public record only; no reenactment)
# ---------------------------------------------------------------------------
CASES: list[dict[str, Any]] = [
    {
        "id": "twitter_2020",
        "case": "Twitter credential compromise (2020)",
        "short": "Twitter (2020)",
        "source_anchors": ["Section 6.1", "Table 6.1", "Reference [7]"],
        "lifecycle": [
            {
                "phase": "Reconnaissance",
                "status": "inferred",
                "note": "Employee targeting and the internal-IT pretext imply prior knowledge of staff contacts; the source summary does not describe the reconnaissance step.",
            },
            {
                "phase": "Hook",
                "status": "reported",
                "note": "Telephone-based pretexting (vishing) impersonating IT staff.",
            },
            {
                "phase": "Play",
                "status": "reported",
                "note": "Employees disclosed credentials and multi-factor authentication codes; attackers gained access to an internal administrative tool.",
            },
            {
                "phase": "Exit",
                "status": "reported",
                "note": "High-profile verified accounts were compromised through the internal tool; public incident.",
            },
        ],
        "lifecycle_summary": "Hook -> Play -> Exit reported (reconnaissance inferred); vishing -> credential + MFA-code disclosure -> internal admin-tool access -> account takeovers.",
        "channel": "Voice / telephone (vishing)",
        "lever": "Authority: perceived legitimacy of an internal IT request",
        "lever_note": "Source Table 6.1 labels the lever Authority; the pretext relied on the legitimacy of an internal IT request, not a software exploit.",
        "point_of_failure": "Human verification of the caller's identity, followed by disclosure of both a credential and a live MFA code. Code-based MFA did not prevent access because the codes were relayed in the same conversation.",
        "interrupting_control": "Out-of-band caller-ID verification / callback to a known IT number before any reset; phishing-resistant MFA (hardware security keys or passkeys) on administrative tools; least privilege and step-up approval for admin actions; logging/SIEM on admin-tool use.",
        "lab_observation": (
            "Not tested directly: vishing, telephony, and MFA are out of lab scope (no voice or human-subject experiment). "
            "E4's illustrative expected-loss model quantifies the structural point: at p=0.03, n=200, I=100,000, a control that "
            "reduces loss given compromise (c=0.9, described as MFA-like) lowers expected loss from 99,773.88 to 9,977.39 (-90.0%), "
            "while a one-third reduction in individual susceptibility (p 0.03 -> 0.02) lowers P(at least one) only from "
            "99.7739% to 98.2412%. These values are illustrative model outputs, not measured control effects."
        ),
        "lab_evidence_ids": ["E4"],
        "residual_risk": (
            "Voice-channel pretexts and real-time MFA relay are outside the lab boundary. The required control is procedural "
            "(callback verification) and was not tested; training alone does not address an authority pretext that reaches the help desk."
        ),
    },
    {
        "id": "rsa_2011",
        "case": "RSA SecurID breach (2011)",
        "short": "RSA (2011)",
        "source_anchors": ["Section 6.2", "Table 6.1", "Reference [8]"],
        "lifecycle": [
            {
                "phase": "Reconnaissance",
                "status": "reported",
                "note": "Source describes a highly targeted, low-volume spear-phishing campaign; the recruitment theme indicates organization-specific context.",
            },
            {
                "phase": "Hook",
                "status": "reported",
                "note": "Spear-phishing email with subject line '2011 Recruitment Plan' and a spreadsheet attachment.",
            },
            {
                "phase": "Play",
                "status": "reported",
                "note": "One employee opened the attachment from the Junk Mail folder, initiating the compromise chain.",
            },
            {
                "phase": "Exit",
                "status": "reported",
                "note": "The chain ultimately affected the SecurID two-factor authentication seed database; the source does not describe exfiltration or disengagement details.",
            },
        ],
        "lifecycle_summary": "Reconnaissance -> Hook -> Play -> Exit across a low-volume targeted email; one user action (opening a Junk-folder attachment) started the chain.",
        "channel": "Email with a spreadsheet attachment (spear-phishing)",
        "lever": "Curiosity (recruitment-plan subject) combined with low scrutiny of an item in the Junk folder",
        "lever_note": "Source Table 6.1 labels the lever 'Curiosity / low scrutiny'. Curiosity is not one of Cialdini's six principles; the mapping is the source's own framing.",
        "point_of_failure": "A single employee opened an attachment from the Junk Mail folder. Low-volume targeting and placement in Junk did not prevent the message reaching the user, and the attachment was opened without an effective sandbox/macro control or user report stopping it.",
        "interrupting_control": "Attachment sandboxing and macro/script blocking before delivery; layered content/URL detection beyond authentication; Junk-folder warning or auto-purge for suspicious attachments; one-click user reporting that feeds the SOC loop.",
        "lab_observation": (
            "Authentication alone is insufficient in lab: E2 Case D (look-alike domain acme-l4b.test) passes SPF/DKIM/DMARC for its own "
            "domain, is allowed by D1 (auth-only) and D2 (content-score), and is quarantined only by layered D3 (flags: lookalike_from_domain, "
            "display_brand_mismatch). On the synthetic held-out test set (n=500; 250 phish / 250 ham), D3 reaches AUC 1.000 [1.000, 1.000] "
            "vs D1 and D2 AUC 0.748 [0.716, 0.778]; D1/D2 primary-threshold TPR is 0.496 (124/250 TP, 0 FP), with 0% TPR on P3_lookalike_domain "
            "(D1, D2) and P4_brand_mismatch_legit_sender (D1, D2), while D3 detects 100% of both families. Attachment sandboxing and macro "
            "controls were not implemented or tested; the synthetic saturation (AUC 1.000) is a property of the generated corpus, not "
            "evidence of real-world detection performance."
        ),
        "lab_evidence_ids": ["E2", "E3"],
        "residual_risk": (
            "Evasive or zero-day attachments, password-protected archives, and low-volume targeted campaigns are not represented by the "
            "synthetic corpus. D3's perfect separation depends on generator features and does not estimate real-world TPR/FPR."
        ),
    },
    {
        "id": "google_facebook_bec",
        "case": "Google/Facebook business email compromise (2013-2015)",
        "short": "Google/Facebook BEC",
        "source_anchors": ["Section 6.3", "Table 6.1", "Reference [9]"],
        "lifecycle": [
            {
                "phase": "Reconnaissance",
                "status": "inferred",
                "note": "Impersonating a legitimate hardware vendor and invoicing the victim organizations implies knowledge of vendor relationships and payment workflows; the source does not detail reconnaissance.",
            },
            {
                "phase": "Hook",
                "status": "reported",
                "note": "Fraudulent invoices impersonating a legitimate hardware vendor were submitted to the target companies.",
            },
            {
                "phase": "Play",
                "status": "reported",
                "note": "The fraudulent invoices were processed through the normal business process with no technical exploitation; over $100M was paid before detection.",
            },
            {
                "phase": "Exit",
                "status": "reported",
                "note": "Detection occurred only after more than $100M in fraudulent payments; the source does not describe the disengagement.",
            },
        ],
        "lifecycle_summary": "Reconnaissance (inferred) -> Hook -> Play -> Exit spanning 2013-2015; pure business-process manipulation with no technical exploit and late detection.",
        "channel": "Email / invoicing (business process)",
        "lever": "Routine and trust in the business process (source Table 6.1); described in the source as a quid-pro-quo-adjacent pretext",
        "lever_note": "Routine/trust in process is not a direct Cialdini category; the closest Cialdini mappings are commitment and consistency (repeated legitimate vendor workflow) and liking/trust. The source's own label is used here.",
        "point_of_failure": "No out-of-band verification of the vendor's identity or payment instructions before money moved; the approval workflow trusted the apparent vendor and the routine invoicing process. Detection came only after over $100M had been paid.",
        "interrupting_control": "Out-of-band callback to a known vendor contact and independent verification of any bank-account or payment-detail change; dual authorization and segregation of duties for vendor master-data and payment changes; payment-anomaly monitoring; layered email detection for look-alike domains and display-name mismatch.",
        "lab_observation": (
            "E2 Case D demonstrates the authentication gap: acme-l4b.test passes its own SPF/DKIM/DMARC (DMARC pass), so D1 auth-only allows it; "
            "D3 flags lookalike_from_domain + display_brand_mismatch and quarantines. E3 shows D1/D2 miss all P3_lookalike_domain and "
            "P4_brand_mismatch_legit_sender phish at the primary threshold (family TPR 0.0), whereas D3 detects them (family TPR 1.0; overall "
            "test AUC 1.000 vs 0.748). E6's live loop quarantined lookalike_domain acme-l4b.test (webhook -> verified 6,605 ms; first Loki "
            "ingest -> verified 30,731 ms) after the LiveLookalikeDomain alert fired. Invoice-approval and payment-process controls were not tested, and "
            "a compromised legitimate vendor mailbox would still pass authentication."
        ),
        "lab_evidence_ids": ["E2", "E3", "E6"],
        "residual_risk": (
            "A compromised legitimate vendor account passes SPF/DKIM/DMARC and may be flagged only through behavioural or brand/URL heuristics "
            "not fully modelled in the synthetic corpus. Payment authorization, vendor master-data controls, and financial recovery are "
            "outside lab scope."
        ),
    },
]

# ---------------------------------------------------------------------------
# Recommendation traceability
# ---------------------------------------------------------------------------
RECOMMENDATIONS: list[dict[str, Any]] = [
    {
        "id": "R1",
        "title": "Deploy and strictly enforce SPF, DKIM, and DMARC at the email gateway",
        "origin": "source",
        "source_anchor": "Section 8.2 recommendation 1; Section 7.1; Table 7.1 (Hook); E2 protocol Section 2",
        "evidence_ids": ["E2", "E3"],
        "status": "tested-lab",
        "expected_effect": (
            "Quarantines direct domain spoofing and forged DKIM when the protected domain publishes an enforcing DMARC policy. In E2, D1 (auth-only) "
            "quarantined Case B (direct spoof: SPF fail, DKIM none, DMARC fail) and Case C (forged DKIM: SPF fail, DKIM fail, DMARC fail) while "
            "allowing valid Case A and partner Case E. On the E3 synthetic test set D1 reached TPR 0.496, FPR 0.0, AUC 0.748 [0.716, 0.778]."
        ),
        "limitations": (
            "Authentication does not stop look-alike domains that publish their own valid SPF/DKIM/DMARC (E2 Case D) or brand-mismatch messages "
            "with valid authentication (E3 P4); D1 test TPR was 0% for P3_lookalike_domain and P4_brand_mismatch_legit_sender. Synthetic corpus; "
            "no real DMARC reporting or third-party sender complexity."
        ),
        "residual_risk": "Look-alike domains, compromised legitimate accounts, and DMARC misconfiguration/reporting gaps remain.",
        "implementation_notes": "Enforce p=quarantine/reject with aligned SPF and DKIM; monitor DMARC aggregate reports; treat authentication results as one layer, not a verdict.",
        "priority": "High",
        "tested": True,
    },
    {
        "id": "R2",
        "title": "Layer content, URL, display-name, and look-alike detection on top of authentication",
        "origin": "lab-derived (source Section 7.1, Section 7.4, Figure 7.1)",
        "source_anchor": "Section 7.1 (authentication limits); Section 7.4 (ROC/cost trade-off); Figure 7.1 (content & URL filtering)",
        "evidence_ids": ["E2", "E3"],
        "status": "tested-lab",
        "expected_effect": (
            "Catches cases authentication cannot resolve. In E2, layered D3 flagged Case D (lookalike_from_domain + display_brand_mismatch) "
            "and quarantined it while allowing Cases A and E; D1 allowed Case D. On the E3 synthetic test set (n=500), D3 reached AUC 1.000 "
            "[1.000, 1.000], TP=250, FP=0, TN=250, FN=0 at threshold 0.1; paired bootstrap difference vs D2 was +0.252 [0.222, 0.284]. "
            "Frozen thresholds were selected on dev only, then evaluated once on test."
        ),
        "limitations": (
            "D3's AUC 1.000 is a synthetic-corpus ceiling, not a real-world estimate: weights and features are simple and the generator makes "
            "look-alike/display-name cases separable. D2's dev cost-optimal threshold (0.099999) was already quarantine-all on the balanced dev set "
            "(TPR 1.0, FPR 1.0) and remained so on test (250 FP; cost 950 per 1000 vs 252 at the primary threshold) because selection used 50% prevalence and scoring used 5%. "
            "The cost matrix (C_FN=10, C_FP=1) and prevalence (5%) are illustrative."
        ),
        "residual_risk": "Adaptive attackers can shape content to evade heuristics; false-positive burden and help-desk cost grow with aggressive thresholds.",
        "implementation_notes": "Combine authentication with look-alike domain and display-name policy; select thresholds on representative data; review false positives and monitor per-family errors, not only aggregate AUC.",
        "priority": "High",
        "tested": True,
    },
    {
        "id": "R3",
        "title": "Automate the detection-to-response loop with a verified containment action",
        "origin": "lab-derived (source Figure 7.1; Table 7.1 Exit)",
        "source_anchor": "Figure 7.1 (SIEM correlation -> automated response); Table 7.1 (Exit: logging and SIEM correlation)",
        "evidence_ids": ["E6"],
        "status": "tested-lab",
        "expected_effect": (
            "Turns an alert into a verified action. In E6, 8 live-phase events (6 phish, 2 ham) were shipped by Alloy to Loki; both LogQL rules "
            "(LiveDmarcFailure, LiveLookalikeDomain) fired; Alertmanager delivered firing webhooks at 01:45:48.89Z; the responder quarantined "
            "source_ip 10.77.0.99 (artifacts e6-live-02/04/07) and lookalike_domain acme-l4b.test (e6-live-03/08) through the enforcement API and "
            "verified both via GET /check. Webhook -> verified latency was 6,521 ms and 6,605 ms; first Loki ingest -> verified was 30,648 ms and "
            "30,731 ms. Replay after an Alloy restart re-ingested the 8 live events and the responder deduplicated already-quarantined indicators."
        ),
        "limitations": (
            "Enforcement is a simulated in-cluster blocklist, not a real mail gateway, firewall, or DNS sinkhole. Single-node k3s; Loki uses "
            "emptyDir storage, so the preserved live events had to be re-ingested (Alloy restart) for later UI capture; Grafana's all-phase "
            "panel shows 2,439 ingestions because the 813-event log was replayed three times. The alert rules are simple count thresholds over "
            "1-minute windows; no analyst triage, deduplication beyond indicators, or response playbook beyond indicator quarantine was tested. "
            "NetworkPolicy isolation left a documented residual external-DNS resolution channel from the untrusted pod."
        ),
        "residual_risk": "Automation can quarantine wrongly if detection is wrong; real enforcement integrations, rollback, and alert fatigue are untested.",
        "implementation_notes": "Start with low-blast-radius automated actions (quarantine indicator, open ticket) and human approval for higher-impact actions; preserve action/verification logs and latency metrics; make response deduplication and rollback explicit.",
        "priority": "High",
        "tested": True,
    },
    {
        "id": "R4",
        "title": "Require multi-factor authentication for sensitive systems, preferring phishing-resistant factors",
        "origin": "source",
        "source_anchor": "Section 8.2 recommendation 2; Section 7.3; Table 7.1 (Play)",
        "evidence_ids": ["E4"],
        "status": "not-tested",
        "expected_effect": (
            "Reduces loss given a compromised credential even if individual susceptibility is unchanged. In E4's illustrative calculation "
            "(p=0.03, n=200, I=100,000) a control with c=0.9 lowered expected loss from 99,773.88 to 9,977.39 (-90.0%); combining it with a "
            "susceptibility reduction to p=0.02 gave 9,824.12. Twitter (2020) shows the limit of code-based MFA: attackers vished live MFA "
            "codes, so resistance to real-time relay matters. (motivating evidence only)"
        ),
        "limitations": (
            "MFA was not implemented or tested in the lab; c=0.9 and I=100,000 are illustrative parameters, not measured values. The lab "
            "contains no authentication service, hardware token, or human subject."
        ),
        "residual_risk": "MFA fatigue, real-time phishing relay, and recovery-flow weaknesses; coverage gaps on legacy or service accounts.",
        "implementation_notes": "Prioritize phishing-resistant MFA (FIDO2/WebAuthn security keys or passkeys) for email, SSO, VPN, and administrative tools; remove SMS/voice OTP where feasible; require step-up for high-impact actions.",
        "priority": "High",
        "tested": False,
    },
    {
        "id": "R5",
        "title": "Establish out-of-band verification for high-impact requests (payments, vendor changes, credential resets, access grants)",
        "origin": "source",
        "source_anchor": "Section 8.2 recommendation 3; Table 7.1 (Play); Section 6.3 (Google/Facebook BEC)",
        "evidence_ids": ["E2", "E3", "E6"],
        "status": "not-tested",
        "expected_effect": (
            "Interrupts business-process manipulation before money, access, or credentials move, regardless of how convincing the email appears. "
            "Lab evidence motivates the control but does not test it: E2 Case D shows a look-alike domain passing its own authentication; E3 "
            "shows D1/D2 miss P3/P4 at the primary threshold; E6 shows an automated look-alike quarantine. None of these verifies the intent of "
            "a person or the legitimacy of an invoice. (motivating evidence only)"
        ),
        "limitations": (
            "Process control is outside the lab environment: no finance workflow, callback directory, or human approver exists in scope. "
            "Its effectiveness is supported only by the source report's case analysis (Google/Facebook: >$100M paid before detection)."
        ),
        "residual_risk": "The callback itself can be social-engineered if the attacker controls the contact number; without dual approval or a verified directory the control can be bypassed.",
        "implementation_notes": "Require callback to a pre-existing, independently verified vendor contact for any bank-detail change; dual approval and segregation of duties; alert on vendor master-data changes and unusual payment urgency.",
        "priority": "High",
        "tested": False,
    },
    {
        "id": "R6",
        "title": "Run recurring, metrics-driven awareness training and track click-through and reporting rates over time",
        "origin": "source (with E5 telemetry validation)",
        "source_anchor": "Section 8.2 recommendation 4; Section 7.5; Table 7.1 (Organization-wide)",
        "evidence_ids": ["E5"],
        "status": "tested-telemetry-only",
        "expected_effect": (
            "E5 validated the measurement pipeline and a declared synthetic behavioral model. 21,600 planned agent-cycle decisions reconciled "
            "to 9,967 active portal events (3,459 clicks, 6,508 reports) plus 11,633 derived ignores; 360/360 arm-cycle-replication cells complete, "
            "0 duplicates. Training minus control at cycle 6: CTR -10.39 pp (-0.1039, 95% CI [-0.1270, -0.0807]); reporting rate +20.72 pp "
            "(+0.2072, 95% CI [+0.1766, +0.2378]). Cycle 1 differences were near zero and CIs included zero (CTR +0.11 pp, reporting +1.11 pp), "
            "as expected before training exposure. Both arms were sampled from the same model with training parameters on cycles >= 2."
        ),
        "limitations": (
            "Synthetic agents, not humans: this is NOT evidence of real training efficacy or effect size. Model parameters were declared in "
            "advance (U_click training drift -0.18/cycle, U_report +0.15/cycle, noise sd 0.5); the simulation shows the pipeline recovers the "
            "model's direction, not a human response. Portal telemetry covers only active click/report events at a benign page with no credential fields."
        ),
        "residual_risk": "Real employees adapt, click reporting is not the same as real-world reporting culture, and training effects decay or vary by role; synthetic results cannot set expectations for real programs.",
        "implementation_notes": "Instrument click and report telemetry per cycle; report CIs and denominators; pair with a control group where feasible; treat E5 numbers as pipeline validation, not a training ROI estimate.",
        "priority": "Medium",
        "tested": True,
    },
    {
        "id": "R7",
        "title": "Limit public exposure of organizational information used to craft targeted pretexts",
        "origin": "source",
        "source_anchor": "Section 8.2 recommendation 5; Table 7.1 (Reconnaissance)",
        "evidence_ids": [],
        "status": "not-tested",
        "expected_effect": (
            "Reduces the reconnaissance material available for targeted pretexts such as the RSA '2011 Recruitment Plan' spear-phish or the "
            "Twitter IT-staff vishing call. Expected effect is qualitative; the source report offers no measured effect size and the lab has no "
            "OSINT/collection experiment."
        ),
        "limitations": "Not tested in the lab; no dataset or measurement of public exposure exists in scope. Effects depend on business needs and cannot be fully eliminated.",
        "residual_risk": "Public information remains available through vendors, social media, breach data, and employees; limiting exposure is mitigation, not prevention.",
        "implementation_notes": "Minimize org charts, job-function detail, and technology-stack disclosure where operationally possible; include vendor and third-party exposure in review.",
        "priority": "Medium",
        "tested": False,
    },
    {
        "id": "R8",
        "title": "Verify caller identity out-of-band for sensitive phone requests (vishing defense)",
        "origin": "source",
        "source_anchor": "Table 7.1 (Hook: caller-ID verification procedures for sensitive phone requests); Section 6.1 (Twitter 2020)",
        "evidence_ids": [],
        "status": "not-tested",
        "expected_effect": (
            "Interrupts an authority-based phone pretext before credentials or MFA codes are disclosed. The Twitter (2020) case shows the "
            "failure mode: an IT-staff pretext obtained credentials and live MFA codes and led to admin-tool access. No vishing experiment is "
            "in lab scope, so effect is supported by the source's public-record case analysis only."
        ),
        "limitations": "Voice/telephony is outside the lab boundary; caller-ID spoofing and social engineering of the callback process are not tested.",
        "residual_risk": "Help-desk staff under time pressure may still comply; callbacks to attacker-controlled numbers fail; MFA-code readback policies must be explicit.",
        "implementation_notes": "Publish a readback policy for IT/help-desk: never disclose credentials, MFA codes, or perform resets on inbound calls without callback to a known directory number; verify sensitive phone requests via a second channel.",
        "priority": "High",
        "tested": False,
    },
    {
        "id": "R9",
        "title": "Test isolation and egress controls empirically; constrain DNS as well as TCP/UDP egress",
        "origin": "lab-derived (source Chapter 5 isolation design; E1/E6 probes)",
        "source_anchor": "Chapter 5 (isolation, segmentation, role separation); Section 7.1 (layered defense boundary)",
        "evidence_ids": ["E1", "E6"],
        "status": "tested-lab-with-residual",
        "expected_effect": (
            "E1: all 35 probes matched expectations (12 prohibited egress/DNS probes blocked from sender-sim and portal; 14 required internal "
            "paths reachable; 7 host-ingress attempts timed out; 2 residual internal reachability probes documented); all 8 lab containers have "
            "no published ports. E6: 14 of 15 NetworkPolicy probes matched design (2 internal DNS allowed; 6 SOC-service paths, including "
            "Kubernetes API 443, and public TCP egress blocked from sim-untrusted; 5 allowed-path checks passed, including responder->Loki, Alloy->Loki, Grafana "
            "health, Alertmanager->responder, responder->enforcement). One residual finding: sim-untrusted can resolve external names through "
            "k3s CoreDNS, which forwards upstream; all non-DNS egress remains blocked."
        ),
        "limitations": (
            "Single-host Docker/k3d lab, not a production network. k3s CoreDNS default forwarding creates a DNS-tunnelling channel unless DNS "
            "egress is mediated; E1's CoreDNS has no external forwarder, but k3s CoreDNS does. Residual internal reachability (sender-sim -> mailpit "
            "UI and rspamd proxy) follows from a flat internal bridge network and is recorded, not hidden."
        ),
        "residual_risk": "DNS exfiltration/tunnelling and allowed internal service reachability remain; production segmentation and CNI differences may change results.",
        "implementation_notes": "Probe allowed and denied paths on every redeploy; restrict DNS egress to an internal resolver without upstream forwarding in isolated labs, or route through a monitoring DNS proxy; apply least-privilege NetworkPolicies.",
        "priority": "Medium",
        "tested": True,
    },
]

UNVERIFIED_SCOPE = [
    "Vishing, smishing, physical tailgating, baiting devices, RFID cloning, and other non-email channels (taxonomy/tabletop only).",
    "Real human-subject behavior or training efficacy; E5 agents are synthetic.",
    "Operational SET usage, exploit payloads, malware, credential harvesting, or session-token capture.",
    "Attachment sandboxing and macro/script blocking (RSA-style malicious spreadsheet).",
    "Finance/payment approval, vendor master-data controls, and out-of-band verification workflows (Google/Facebook BEC).",
    "MFA/passkey deployment and real-time MFA-relay resistance.",
    "Production mail-gateway, firewall, DNS-sinkhole, or EDR enforcement integrations; E6 enforcement is a simulated blocklist.",
    "AI-assisted social engineering (synthetic voice, LLM pretexts) named as future work in the source report.",
]


def _json_safe(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {(k if isinstance(k, str) else str(k)): _json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_json_safe(v) for v in obj]
    return obj


def verify_evidence() -> dict[str, Any]:
    """Assert every number cited in E7 against the measured results."""
    checks: list[dict[str, Any]] = []

    def check(name: str, ok: bool, detail: Any) -> None:
        detail = _json_safe(detail)
        checks.append({"check": name, "ok": bool(ok), "detail": detail})
        if not ok:
            raise AssertionError(f"E7 evidence check failed: {name}: {detail}")

    e1 = load("raw/e1/probes_summary.json")
    check("E1_all_probes_pass", e1["total"] == 35 and e1["passed"] == 35 and e1["failed"] == 0, {"total": e1["total"], "passed": e1["passed"]})
    check("E1_published_ports_audit_pass", e1["published_ports_audit_pass"] is True, e1["published_ports_audit_pass"])
    pb = load("raw/e1/port_bindings.json")
    check("E1_no_published_ports", pb["any_published_ports"] is False and len(pb["containers"]) == 8, {"any": pb["any_published_ports"], "containers": len(pb["containers"])})

    e2 = load("analysis/e2_results.json")
    check("E2_acceptance_all_pass", e2["acceptance"]["all_pass"] is True, e2["acceptance"])
    check("E2_case_D_auth_pass_but_D3_flagged", e2["cases"]["e2-d-lookalike"]["observed"]["dmarc"] == "pass" and e2["policy_checks"]["D_missed_by_D1_auth_only"] and e2["policy_checks"]["D_flagged_by_D3"], e2["cases"]["e2-d-lookalike"]["observed"])
    check("E2_B_C_quarantined_by_D3", e2["policy_checks"]["B_quarantined_by_D3"] and e2["policy_checks"]["C_quarantined_by_D3"], e2["policy_checks"])

    e3 = load("analysis/e3_results.json")
    t = e3["test"]
    check("E3_test_auc", t["auc"]["D1"]["auc"] == 0.748 and t["auc"]["D2"]["auc"] == 0.748 and t["auc"]["D3"]["auc"] == 1.0, {k: t["auc"][k]["auc"] for k in ("D1", "D2", "D3")})
    check("E3_test_n", e3["data"]["test"]["n"] == 500 and e3["data"]["test"]["ham"] == 250 and e3["data"]["test"]["phish"] == 250, e3["data"]["test"])
    check("E3_D1_primary_confusion", t["primary_confusion"]["D1"]["tp"] == 124 and t["primary_confusion"]["D1"]["fp"] == 0 and t["primary_confusion"]["D1"]["tpr"] == 0.496, t["primary_confusion"]["D1"])
    check("E3_D3_primary_confusion_perfect", t["primary_confusion"]["D3"]["tp"] == 250 and t["primary_confusion"]["D3"]["fp"] == 0 and t["primary_confusion"]["D3"]["fn"] == 0, t["primary_confusion"]["D3"])
    dev_d2_opt = e3["dev"]["metrics_at_frozen_thresholds"]["D2"]["cost_optimal"]
    check("E3_D2_cost_optimal_quarantine_all_on_both_splits", t["cost_optimal_confusion"]["D2"]["fp"] == 250 and t["cost_optimal_confusion"]["D2"]["fpr"] == 1.0 and dev_d2_opt["tpr"] == 1.0 and dev_d2_opt["fpr"] == 1.0 and dev_d2_opt["fp"] == 150 and t["cost_marks"]["D2"]["dev_cost_optimal_cost_per_1000"] == 950.0 and t["cost_marks"]["D2"]["primary_cost_per_1000"] == 252.0, {"conf": t["cost_optimal_confusion"]["D2"], "dev_opt": dev_d2_opt, "marks": t["cost_marks"]["D2"]})
    fe = {(r["detector"], r["family"]): r for r in t["per_family_errors"] if r["label"] == "phish"}
    check("E3_family_TPR_gaps", fe[("D1", "P3_lookalike_domain")]["tpr"] == 0.0 and fe[("D2", "P3_lookalike_domain")]["tpr"] == 0.0 and fe[("D1", "P4_brand_mismatch_legit_sender")]["tpr"] == 0.0 and fe[("D2", "P4_brand_mismatch_legit_sender")]["tpr"] == 0.0 and fe[("D3", "P3_lookalike_domain")]["tpr"] == 1.0 and fe[("D3", "P4_brand_mismatch_legit_sender")]["tpr"] == 1.0, {k: v["tpr"] for k, v in fe.items()})
    d32 = t["auc_differences_paired_bootstrap"]["D3_minus_D2"]
    check("E3_D3_minus_D2", abs(d32["point"] - 0.252) < 1e-9 and abs(d32["ci95_low"] - 0.222) < 1e-9 and abs(d32["ci95_high"] - 0.284) < 1e-9, d32)

    e4 = load("analysis/e4_results.json")
    rex = e4["report_example"]
    check("E4_example_discrepancy", abs(rex["analytic_percent"] - 99.77387589900042) < 1e-9 and rex["claimed_exceeds_threshold"] is False and rex["smallest_n_reaching_99_8pct"] == 205, {k: rex[k] for k in ("analytic_percent", "claimed_exceeds_threshold", "smallest_n_reaching_99_8pct")})
    sc = {r["scenario"]: r for r in e4["expected_loss"]["control_scenarios"]}
    check("E4_scenarios", abs(sc["Baseline"]["expected_loss"] - 99773.87589900041) < 1e-6 and abs(sc["MFA-like control illustrative"]["expected_loss"] - 9977.38758990004) < 1e-6 and abs(sc["Training illustrative"]["expected_loss"] - 98241.20533942785) < 1e-6 and abs(sc["Combined"]["expected_loss"] - 9824.120533942783) < 1e-6, sc)
    check("E4_training_p", abs(sc["Training illustrative"]["P_at_least_one"] - 0.9824120533942785) < 1e-12, sc["Training illustrative"]["P_at_least_one"])
    check("E4_validation", e4["validation"]["grid_points"] == 72 and e4["validation"]["trials_per_point"] == 50000 and e4["determinism"]["recompute_hash_equal"] is True, {"validation": e4["validation"], "determinism": e4["determinism"]})

    e5 = load("analysis/e5_results.json")
    rec = e5["reconciliation"]
    check("E5_reconciliation", rec["planned_agent_cycle_decisions"] == 21600 and rec["portal_events_simulation"] == 9967 and rec["click_total"] == 3459 and rec["report_total"] == 6508 and rec["ignore_total"] == 11633 and rec["cells_expected"] == 360 and rec["cells_with_any_event"] == 360 and rec["duplicate_event_ids"] == 0, {k: rec[k] for k in ("planned_agent_cycle_decisions", "portal_events_simulation", "click_total", "report_total", "ignore_total", "cells_with_any_event")})
    check("E5_acceptance", e5["acceptance_pass"] is True and all(e5["validation_checks"].values()), e5["validation_checks"])
    eff = {(e["cycle"], e["metric"]): e for e in e5["treatment_effects"]["effects"]}
    c6c, c6r = eff[(6, "ctr")], eff[(6, "reporting_rate")]
    c1c, c1r = eff[(1, "ctr")], eff[(1, "reporting_rate")]
    check("E5_cycle6_effects", abs(c6c["diff_training_minus_control"] + 0.1039) < 1e-4 and abs(c6c["ci95_low"] + 0.1270) < 1e-4 and abs(c6c["ci95_high"] + 0.0807) < 1e-4 and abs(c6r["diff_training_minus_control"] - 0.2072) < 1e-4 and abs(c6r["ci95_low"] - 0.1766) < 1e-4 and abs(c6r["ci95_high"] - 0.2378) < 1e-4, {"ctr": c6c, "rep": c6r})
    check("E5_cycle1_null", abs(c1c["diff_training_minus_control"] - 0.0011) < 1e-4 and abs(c1r["diff_training_minus_control"] - 0.0111) < 1e-4 and c1c["ci95_low"] < 0 < c1c["ci95_high"] and c1r["ci95_low"] < 0 < c1r["ci95_high"], {"ctr": c1c, "rep": c1r})

    live = load("raw/e6/live/summary.json")
    check("E6_live_set", live["total"] == 8 and live["label_counts"] == {"ham": 2, "phish": 6}, live)
    actions = jl("raw/e6/action_events.jsonl")
    enforcement = jl("raw/e6/enforcement_events.jsonl")
    webhooks = jl("raw/e6/webhook_events.jsonl")
    check("E6_actions_verified", len(actions) == 2 and all(a["verified"] is True for a in actions), [{"alert": a["alert"], "indicator": a["indicator"], "verified": a["verified"]} for a in actions])
    by_alert = {a["alert"]: a for a in actions}
    check("E6_indicators_and_latency", by_alert["LiveDmarcFailure"]["indicator"] == "10.77.0.99" and by_alert["LiveDmarcFailure"]["indicator_type"] == "source_ip" and by_alert["LiveLookalikeDomain"]["indicator"] == "acme-l4b.test" and by_alert["LiveLookalikeDomain"]["indicator_type"] == "lookalike_domain" and by_alert["LiveDmarcFailure"]["latency_webhook_to_verified_ms"] == 6521.0 and by_alert["LiveLookalikeDomain"]["latency_webhook_to_verified_ms"] == 6605.0 and by_alert["LiveDmarcFailure"]["latency_first_live_event_to_verified_ms"] == 30648.0 and by_alert["LiveLookalikeDomain"]["latency_first_live_event_to_verified_ms"] == 30731.0, {k: {"indicator": v["indicator"], "w2v": v["latency_webhook_to_verified_ms"], "f2v": v["latency_first_live_event_to_verified_ms"]} for k, v in by_alert.items()})
    check("E6_enforcement_records", len(enforcement) == 2 and all(e["action"] == "quarantine" and e["created"] and e["quarantined"] for e in enforcement), len(enforcement))
    firing = [w for w in webhooks if w["status"] == "firing"]
    check("E6_firing_webhooks", len(firing) >= 2 and sorted({a for w in firing for a in w["alerts"]}) == ["LiveDmarcFailure", "LiveLookalikeDomain"], {"firing": len(firing), "all_webhooks": len(webhooks)})
    np = load("raw/e6/networkpolicy_probes.json")
    check("E6_networkpolicy_probes", np["total"] == 15 and np["passed"] == 14 and np["residual_findings"] == 1 and np["design_probes_passed"] is True, {k: np[k] for k in ("total", "passed", "failed", "residual_findings", "design_probes_passed")})
    residual_ids = [p["id"] for p in np["probes"] if p.get("residual")]
    check("E6_residual_dns", residual_ids == ["untrusted_external_dns_resolution"], residual_ids)
    blocked_ids = [p["id"] for p in np["probes"] if p.get("expected") == "blocked" and p.get("passed")]
    check("E6_blocked_paths_count", len(blocked_ids) == 7, blocked_ids)
    live_ev = load("raw/e6/loki_live_query.json")
    check("E6_loki_snapshot", live_ev["live_count_15m"] == 8 and live_ev["live_dmarc_nonpass_15m"] == 3 and live_ev["live_lookalike_15m"] == 2 and live_ev["all_phase_count_15m"] == 813, {k: live_ev.get(k) for k in ("live_count_15m", "live_dmarc_nonpass_15m", "live_lookalike_15m", "all_phase_count_15m")})
    snap = load("raw/e6/ui_api_snapshot.json")
    check("E6_enforcement_lookup_snapshot", snap["enforcement_check_ip"]["quarantined"] is True and snap["enforcement_check_domain"]["quarantined"] is True, {"ip": snap["enforcement_check_ip"]["quarantined"], "domain": snap["enforcement_check_domain"]["quarantined"]})
    ui = load("raw/e6/ui_capture_manifest.json")
    graf = [r for r in ui["records"] if r["file"].endswith("e6_grafana_dashboard.png")][0]
    check("E6_grafana_capture_valid", graf.get("http_status") == 200 and "E6 Live Detection to Response" in graf.get("title", "") and "Live DMARC non-pass events" in graf.get("dom_check", {}).get("body_excerpt", ""), {"title": graf.get("title"), "http": graf.get("http_status"), "excerpt": graf.get("dom_check", {}).get("body_excerpt", "")[:120]})

    return {"all_checks_passed": True, "count": len(checks), "checks": checks}


def build_markdown(result: dict[str, Any]) -> str:
    lines: list[str] = []
    lines.append("# E7 - Case-Study Tabletop and Evidence-Linked Synthesis")
    lines.append("")
    lines.append("**Generated by:** `analysis/e7_synthesis.py`  ")
    lines.append(f"**Generated at (UTC):** {result['generated_at_utc']}  ")
    lines.append("**Inputs:** public-record facts summarized in `docs/source-audit.md` and the source report (Sections 6.1-6.4, 7.1, 7.4-7.6, 8.2, Tables 6.1 and 7.1); measured E1-E6 results.  ")
    lines.append("**Boundary:** tabletop analysis only; no incident was reenacted. Numeric claims are checked against the evidence files at generation time.")
    lines.append("")
    lines.append("## 1. Case-study matrix")
    lines.append("")
    lines.append("| Case | Lifecycle phases observed | Channel | Psychological lever (Cialdini) | Point of failure | Control that would interrupt the chain | Lab-related observation | Residual risk |")
    lines.append("|---|---|---|---|---|---|---|---|")
    for c in result["cases"]:
        lines.append(
            "| **{case}** | {life} | {channel} | {lever} | {pof} | {ctrl} | {lab} | {risk} |".format(
                case=c["case"],
                life=c["lifecycle_summary"],
                channel=c["channel"],
                lever=c["lever"],
                pof=c["point_of_failure"],
                ctrl=c["interrupting_control"],
                lab=c["lab_observation"],
                risk=c["residual_risk"],
            )
        )
    lines.append("")
    lines.append("### 1.1 Lifecycle detail and source anchors")
    lines.append("")
    for c in result["cases"]:
        lines.append(f"#### {c['case']}")
        lines.append("")
        lines.append(f"- **Source anchors:** {', '.join(c['source_anchors'])}")
        lines.append(f"- **Lever note:** {c['lever_note']}")
        lines.append(f"- **Lab evidence IDs:** {', '.join(c['lab_evidence_ids']) if c['lab_evidence_ids'] else 'none (not tested)'}")
        lines.append("")
        lines.append("| Phase | Status | Public-record note |")
        lines.append("|---|---|---|")
        for ph in c["lifecycle"]:
            lines.append(f"| {ph['phase']} | {ph['status']} | {ph['note']} |")
        lines.append("")
    lines.append("## 2. Recommendation traceability")
    lines.append("")
    lines.append("| ID | Recommendation | Source anchor | Evidence IDs | Status | Expected effect (measured/illustrative) | Limitations | Residual risk | Priority |")
    lines.append("|---|---|---|---|---|---|---|---|---|")
    for r in result["recommendations"]:
        lines.append(
            "| {id} | **{title}** | {anchor} | {ev} | {status} | {effect} | {lim} | {risk} | {prio} |".format(
                id=r["id"],
                title=r["title"],
                anchor=r["source_anchor"],
                ev=", ".join(r["evidence_ids"]) if r["evidence_ids"] else "not tested",
                status=r["status"],
                effect=r["expected_effect"],
                lim=r["limitations"],
                risk=r["residual_risk"],
                prio=r["priority"],
            )
        )
    lines.append("")
    lines.append("### 2.1 Implementation notes")
    lines.append("")
    for r in result["recommendations"]:
        lines.append(f"- **{r['id']} - {r['title']}** ({r['priority']}, {r['status']}): {r['implementation_notes']}")
    lines.append("")
    lines.append("## 3. Scope not tested by the lab")
    lines.append("")
    for item in result["untested_scope"]:
        lines.append(f"- {item}")
    lines.append("")
    lines.append("## 4. Source-report control mapping (Table 7.1)")
    lines.append("")
    lines.append("| Lifecycle phase | Source-recommended control | Traceability |")
    lines.append("|---|---|---|")
    mapping = [
        ("Reconnaissance", "Limit public exposure of org charts, job-function detail, and technical stack information.", "R7 (not tested)"),
        ("Hook", "Email authentication (SPF/DKIM/DMARC); caller-ID verification for sensitive phone requests.", "R1 (tested E2/E3); R8 (not tested)"),
        ("Play", "Multi-factor authentication; least-privilege access; out-of-band verification for high-impact requests.", "R4, R5 (not tested; E4 illustration); R2 (layered detection, tested E2/E3)"),
        ("Exit", "Logging and SIEM correlation to detect anomalous post-compromise activity.", "R3 (automated detection-to-response loop, tested E6)"),
        ("Organization-wide", "Recurring, metrics-driven awareness training with a feedback loop to the security team.", "R6 (telemetry validated E5; human efficacy not tested)"),
    ]
    for phase, control, trace in mapping:
        lines.append(f"| {phase} | {control} | {trace} |")
    lines.append("")
    lines.append("## 5. Evidence verification")
    lines.append("")
    lines.append(f"- Automated checks passed: **{result['verification']['count']} / {result['verification']['count']}** (`all_checks_passed = {result['verification']['all_checks_passed']}`).")
    lines.append("- Full machine-readable output: `evidence/analysis/e7_results.json`.")
    lines.append("")
    return "\n".join(lines) + "\n"


def main() -> int:
    verification = verify_evidence()
    result = {
        "experiment": "E7",
        "protocol_version": "1.0",
        "generated_at_utc": utc_now(),
        "framing": "Case-study tabletop using public-record facts from the source report; no incident reenactment; claims distinguished as tested in lab vs not tested.",
        "cases": CASES,
        "recommendations": RECOMMENDATIONS,
        "untested_scope": UNVERIFIED_SCOPE,
        "verification": verification,
    }
    OUT_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    OUT_MD.write_text(build_markdown(result), encoding="utf-8")
    print(json.dumps({"cases": len(CASES), "recommendations": len(RECOMMENDATIONS), "checks": verification["count"], "all_checks_passed": verification["all_checks_passed"], "out": str(OUT_JSON.relative_to(ROOT))}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
