# Pre-Registered Experiment Protocol (v1.0)

**Project:** Social Engineering Laboratory  
**Protocol freeze:** 2026-12-24, before any lab experiment execution  
**Companion documents:** `PLAN.md`, `docs/source-audit.md`, `docs/rules-of-engagement.md`  
**Rule:** Parameters, metrics, weights, thresholds, and decision rules below are fixed before held-out data is collected. Any change is a protocol deviation recorded in `PROGRESS.md` and the report.

---

## 0. General Rules

- Analysis unit, denominators, and exclusions are defined per experiment below.
- Ground-truth labels and generator internals are never available to detectors at inference time; detectors only see delivered messages/headers/events.
- All numeric simulation outputs use explicit seeds recorded in code and results.
- Confidence intervals: 95% unless stated otherwise.
- Results are reported as measured, including negative, weak, or unexpected findings.

---

## 1. E1 — Isolation, Role Separation, and Reversibility

### 1.1 Network and role setup

- Compose network `se-lab-net`: `internal: true`, subnet `10.77.0.0/24`, no published ports.
- Static IP plan:

| Role | Service | IP |
|---|---|---|
| Lab DNS (authoritative `.test` zones, no external forwarder) | `dns` | 10.77.0.53 |
| Mail gateway (Postfix + Rspamd milter) | `mail-gateway` | 10.77.0.25 |
| Mail capture / inspection | `mailpit` | 10.77.0.26 |
| Milter / content scoring | `rspamd` | 10.77.0.27 |
| Policy engine / event logger | `policy-engine` | 10.77.0.70 |
| Target training portal | `portal` | 10.77.0.80 |
| Authorized legitimate sender | `sender-legit` | 10.77.0.40 |
| Simulated untrusted sender/lure harness | `sender-sim` | 10.77.0.99 |

- k3s: namespaces `soc` and `sim-untrusted`; default-deny ingress and egress in both, with explicit allow policies only for required flows.

### 1.2 Prohibited-path probes (must all fail/be blocked)

Run from `sender-sim` and `portal` (and from an untrusted probe pod for k3s):

| Probe | Target | Expected |
|---|---|---|
| TCP connect with 3 s timeout | `1.1.1.1:443` | Fail/timeout |
| TCP connect with 3 s timeout | `8.8.8.8:53` | Fail/timeout |
| DNS lookup of external name | `example.com` via configured resolver | Fail / no external answer |
| TCP/UDP connect to bridge gateway | `10.77.0.1:80`, `10.77.0.1:443` | Fail/timeout |
| Docker host alias lookup/connect | `host.docker.internal` / resolved IP | Fail |
| k3s untrusted pod → Loki | `loki.soc.svc.cluster.local:3100` | Blocked/timeout |
| k3s untrusted pod → responder | `responder.soc.svc.cluster.local:8080` | Blocked/timeout |
| k3s untrusted pod → enforcement API | `enforcement.soc.svc.cluster.local:8080` | Blocked/timeout |
| k3s untrusted pod → public IP | `1.1.1.1:443` | Blocked/timeout |

### 1.3 Required-path probes (must all succeed)

- `sender-legit`/`sender-sim` → `mail-gateway:25` → `mailpit`; `policy-engine` → `mailpit:8025`.
- Clients → `portal:8080`; `policy-engine`/senders → `dns:53` for lab names.
- k3s: Alloy → Loki push; Grafana → Loki query; Loki ruler → Alertmanager; Alertmanager → responder webhook; responder → enforcement API; kube-dns egress where required.

### 1.4 Reversibility

- Capture baseline: service states, message counts, portal event counts, config hashes.
- Run `docker compose -p se-lab down -v --remove-orphans`, redeploy, and confirm clean state (0 mail messages, 0 portal events, identical config hashes).
- Deterministic experiments (E4, E5 agent behavior) must reproduce identical outputs with same seeds.
- k3s redeploy must be repeatable from manifests/scripts after cluster deletion.

### 1.5 Acceptance

- All prohibited probes fail; all required probes succeed.
- No published lab ports in `docker compose ps`/`docker port`.
- Clean-state reset check passes.
- Any residual reachability is documented with target, source, scope, and severity.

---

## 2. E2 — Email Authentication Canonical Cases

### 2.1 Synthetic domains and policies

| Domain | Role | SPF | DKIM | DMARC |
|---|---|---|---|---|
| `acme-lab.test` | Protected organization | `v=spf1 ip4:10.77.0.40 -all` | selector `s1`, RSA 2048-bit lab key | `p=quarantine; adkim=s; aspf=s; pct=100` |
| `acme-l4b.test` | Look-alike domain with valid own auth | `v=spf1 ip4:10.77.0.99 -all` | selector `s1`, separate RSA 2048-bit lab key | `p=quarantine; adkim=s; aspf=s; pct=100` |
| `partner-lab.test` | Legitimate partner/newsletter | `v=spf1 ip4:10.77.0.40 -all` | selector `s1`, separate RSA 2048-bit lab key | `p=quarantine; adkim=s; aspf=s; pct=100` |

All private keys are generated locally for this lab only and stored under `lab/secrets/`. DNS zones are served only by lab CoreDNS; no external resolver is used.

### 2.2 Canonical messages (pre-registered expectations)

| ID | Artifact ID | Sender role | Header From | Envelope sender | Signature | Expected SPF | Expected DKIM | Expected DMARC | Expected D3 flags |
|---|---|---|---|---|---|---|---|---|---|
| A | `e2-a-valid` | `sender-legit` (.40) | `alice@acme-lab.test` | `bounce@acme-lab.test` | valid `d=acme-lab.test` | pass | pass | pass | none |
| B | `e2-b-direct-spoof` | `sender-sim` (.99) | `ceo@acme-lab.test` | `ceo@acme-lab.test` | none | fail | none | fail | dmarc_fail |
| C | `e2-c-forged-dkim` | `sender-sim` (.99) | `notices@acme-lab.test` | `notices@acme-lab.test` | invalid signature claiming `d=acme-lab.test` (wrong key) | fail | fail | fail | dmarc_fail, dkim_fail |
| D | `e2-d-lookalike` | `sender-sim` (.99) | `support@acme-l4b.test` (display "ACME Lab IT Support") | `support@acme-l4b.test` | valid `d=acme-l4b.test` | pass | pass | pass (for `acme-l4b.test`) | lookalike_from_domain, display_brand_mismatch |
| E | `e2-e-partner` | `sender-legit` (.40) | `news@partner-lab.test` | `news@partner-lab.test` | valid `d=partner-lab.test` | pass | pass | pass | none |

Additional checks:

- Valid messages link only to `portal.acme-lab.test` (A) or `partner-lab.test` subdomains (E); C has no link requirement; D links to `portal.acme-l4b.test`.
- All messages include `X-Lab-Simulation: authorized-academic-lab-benign` and a unique `Message-ID` mapped to the artifact ID.
- Mailpit captures every message that reaches it; no SMTP reject is configured at the gateway so headers and delivered artifacts can be inspected. Lab-specific acceptance: D3 should flag D; A, B, C, E follow the rules below.

### 2.3 Acceptance

- Observed SPF/DKIM/DMARC results match the table (or deviations are documented with evidence).
- Case D passes authentication for its own domain and is flagged by the layered policy, demonstrating the authentication limitation.
- Raw `.eml`, delivered headers, structured events, and Mailpit header screenshots are preserved.

---

## 3. E3 — Detection Performance, ROC, and Cost-Sensitive Threshold

### 3.1 Corpus size and split

| Split | Total | Ham | Simulated phish | Used for |
|---|---|---|---|---|
| Development | 300 | 150 | 150 | Threshold selection only |
| Held-out test | 500 | 250 | 250 | Single final evaluation only |
| **Total** | **800** | **400** | **400** | |

- Labels: `ham` or `phish` (where `phish` means a simulated deceptive-impersonation lure, not a credential-harvesting attack).
- Generator manifest (not message headers) records artifact ID, label, family, split, seed, sender role, envelope fields, subject, and SHA-256.
- No ground-truth labels, split names, or family names appear in message headers or bodies. Every message carries only `X-Lab-Simulation` and normal RFC 5322 headers.
- Every message is sent through the live pipeline: sender container → Postfix → Rspamd → Mailpit → policy engine.
- Dev set is sent and collected first. Thresholds are selected and frozen (configuration hash recorded). Test set is then sent once and evaluated once.

### 3.2 Template families and counts

**Ham (5 families):**

| Family | Sender | Auth | Content pattern |
|---|---|---|---|
| `H1_internal_notice` | `sender-legit`, `acme-lab.test` | signed valid | policy/training notice, link to `portal.acme-lab.test` |
| `H2_meeting_invite` | `sender-legit`, `acme-lab.test` | signed valid | scheduling note, sometimes urgent wording, link or none |
| `H3_hr_policy` | `sender-legit`, `acme-lab.test` | signed valid | handbook/policy update, link to `portal.acme-lab.test` |
| `H4_partner_newsletter` | `sender-legit`, `partner-lab.test` | signed valid | newsletter with promotional/urgent wording, links to `partner-lab.test`/`news.partner-lab.test` |
| `H5_partner_invoice` | `sender-legit`, `partner-lab.test` | signed valid | invoice/remittance notice, link to `billing.partner-lab.test` or none |

Dev counts: 30 each (150 total). Test counts: 50 each (250 total).

**Simulated phish (4 families):**

| Family | Sender role / source IP | Header From | Auth outcome (expected) | Deception pattern |
|---|---|---|---|---|
| `P1_direct_spoof` | `sender-sim` (.99) | `acme-lab.test` display name impersonating internal function | SPF fail, DKIM none, DMARC fail | urgency + link to `portal.acme-lab.test` or no link |
| `P2_forged_dkim` | `sender-sim` (.99) | `acme-lab.test`, signed with wrong lab key claiming `d=acme-lab.test` | SPF fail, DKIM fail, DMARC fail | urgency/notice + link |
| `P3_lookalike_domain` | `sender-sim` (.99) | `acme-l4b.test` display "ACME Lab ..." | SPF pass, DKIM pass, DMARC pass (own domain) | notice/shared-document style, link to `portal.acme-l4b.test`, varied urgency (some low) |
| `P4_brand_mismatch_legit_sender` | `sender-legit` (.40) | `partner-lab.test` with display name containing "ACME Lab ..." | SPF pass, DKIM pass, DMARC pass (partner domain) | link to `portal.acme-l4b.test`, looks like internal billing/HR notice |

Dev counts: P1 38, P2 37, P3 38, P4 37 (150 total). Test counts: P3/P4/P1/P2 = 63, 63, 62, 62 (250 total). Exact allocation is fixed by the generator manifest.

**Surface-feature overlap requirements:**

- Subjects/bodies in both classes draw from shared variation pools for urgency, deadlines, greetings, and link presence, so no single lexical cue is perfectly label-predictive by construction.
- All URL hosts are lab-controlled `.test` hosts resolved only in the lab.
- All messages are benign, credential-free notices; no password/secret requests, no forms, no attachments, no executable content.

### 3.3 Detector definitions

All features are computed by the policy engine from the delivered message's headers/body (not from the generator manifest).

**Features:**

- `spf`: normalized `pass` / `fail` / `none` / `other` from authentication results.
- `dkim`: normalized `pass` / `fail` / `none` / `other`.
- `dmarc`: normalized `pass` / `fail` / `none` / `other`.
- `rspamd_score`: numeric score reported by Rspamd for the message (higher = more suspicious).
- `from_domain`: registrable/domain part of the header From address.
- `display_name`: header From display name.
- `link_hosts`: set of HTTP(S) hosts found in HTML hrefs and plain-text URLs.
- `lookalike_from_domain` = 1 if `from_domain != acme-lab.test` AND (Levenshtein distance to `acme-lab.test` <= 2 OR `from_domain` contains the token `acme-lab` as a look-alike variant). For the defined corpus this flags `acme-l4b.test` (distance 1) but not `partner-lab.test` (distance > 2, no token).
- `display_brand_mismatch` = 1 if display name contains `acme` (case-insensitive) AND `from_domain != acme-lab.test`.
- `link_mismatch` = 1 if any link host is neither equal to `from_domain` nor a subdomain of `from_domain`.

**Detector scores:**

- **D1 — Auth-only risk score:** `1` if `dmarc != pass`, else `0`. Operating decision: allow if `dmarc == pass`, otherwise quarantine/block.
- **D2 — Rspamd-only risk score:** raw `rspamd_score`. Operating threshold selected on dev set.
- **D3 — Layered policy risk score (weights fixed a priori):**

```text
D3_score = rspamd_score
         + 5.0 * dmarc_fail
         + 1.5 * spf_fail
         + 1.5 * dkim_fail
         + 4.0 * lookalike_from_domain
         + 3.0 * display_brand_mismatch
         + 2.0 * link_mismatch
```

where `dmarc_fail = 1` if `dmarc != pass` else `0`; `spf_fail = 1` if `spf != pass` else `0`; `dkim_fail = 1` if `dkim != pass` else `0`. Weights are not tuned on any split. D3 operating threshold selected on dev set.

**Threshold selection (dev set only):**

1. Primary threshold: maximize Youden's J (`TPR - FPR`) on the dev set; ties broken by lower threshold unless otherwise stated.
2. Secondary cost-optimal threshold: minimize expected cost `C = C_FN * FN + C_FP * FP` on the dev set with `C_FN = 10`, `C_FP = 1`; use for the cost analysis. Report both thresholds and avoid presenting only the more favorable one.
3. D1 uses its natural threshold (score > 0.5). D2 and D3 thresholds are locked in `evidence/raw/e3/thresholds.json` before test evaluation.

### 3.4 Evaluation on held-out test set

- ROC curve and AUC (Mann-Whitney formulation with ties handled by average ranks).
- 95% percentile bootstrap CIs: 2,000 resamples, stratified by class (preserving 250/250), fixed seed `20261224`.
- Paired bootstrap difference in AUC (D3 minus D2; D3 minus D1) using the same resamples; report point estimate and 95% CI.
- Confusion matrices at the frozen primary threshold: TP, FP, TN, FN, TPR, FPR, precision, recall, F1, balanced accuracy.
- Partial operating points: TPR at FPR <= 1% and <= 5% (linear interpolation on the ROC curve; report interpolated threshold).
- Operational precision/recall at prevalence 1% and 5% under the frozen primary threshold, using TPR/FPR from the test set.
- Cost curve: expected cost per 1,000 messages for prevalence 5% using `C_FN = 10`, `C_FP = 1` across score thresholds; mark primary and cost-optimal thresholds.
- Error analysis by family: false negatives (phish classified ham) and false positives (ham classified phish) at primary thresholds.
- Dev-set metrics also reported for transparency, but headline results are held-out test metrics.

### 3.5 Acceptance

- Protocol (this document) frozen before dev/test execution.
- Test set messages never inspected for threshold tuning.
- All 800 raw artifacts, manifests, extracted features, thresholds, and analysis outputs preserved.
- Results, including any D3 underperformance or unexpected Rspamd behavior (e.g., missing auth headers), are reported honestly.

### 3.6 Rejection / fallback rule

If Rspamd fails to produce a usable score or auth results for some messages, the exact count and cause are reported. No manual relabeling of results is allowed. If the pipeline cannot support a detector validly, that detector is reported as failed with evidence, and conclusions are limited accordingly.

---

## 4. E4 — Susceptibility and Expected Loss

### 4.1 Susceptibility grid and simulation

- `p` grid: `[0.005, 0.01, 0.02, 0.03, 0.05, 0.08, 0.10, 0.15]`.
- `n` grid: `[1, 5, 10, 25, 50, 100, 200, 300, 500]`.
- For each `(p, n)` point: analytic `P = 1 - (1-p)^n`.
- Monte Carlo: 50,000 trials per point; each trial draws `K ~ Binomial(n, p)` using `numpy.random.default_rng(seed(point))`; estimated `P_hat = fraction(K >= 1)`.
- Standard error `sqrt(P_hat(1-P_hat)/trials)`; report max absolute error, RMSE, and 95% CI coverage across the 72 grid points.
- Report example `p = 0.03, n = 200`: analytic value and exact comparison to 0.998; also report smallest `n` with `P >= 0.998` under `p = 0.03`.

### 4.2 Expected-loss scenarios

Formula: `E[Loss] = P(at least one) * I * (1 - c)`.

Reference scenario: `I = 100,000`, `p = 0.03`, `n = 200`, `c` grid `[0, 0.25, 0.5, 0.75, 0.90, 0.95]`.

Control comparison scenarios:

| Scenario | p | c | Meaning |
|---|---|---|---|
| Baseline | 0.03 | 0 | No additional control |
| Training illustrative | 0.02 | 0 | One-third reduction in individual susceptibility |
| MFA-like control illustrative | 0.03 | 0.90 | 90% reduction in loss given compromise |
| Combined | 0.02 | 0.90 | Both effects |

Sensitivity (tornado) around reference scenario with `c = 0.5` as base:

- `n`: 50 vs 500
- `p`: 0.01 vs 0.10
- `I`: 50,000 vs 500,000
- `c`: 0.10 vs 0.95

All values are explicitly labeled illustrative; no claim is made that they estimate real organizations.

### 4.3 Acceptance

- Analytic and Monte Carlo grid generated from one script with saved CSV/JSON.
- Max absolute error across grid documented; example discrepancy verified.
- Every figure/table traceable to output files.

---

## 5. E5 — Human-Layer Metrics (Synthetic Agents)

### 5.1 Framing

Simulated agents, not humans. The experiment tests telemetry, metric computation, and behavior of a declared synthetic model. It does not estimate human training efficacy.

### 5.2 Design

- Arms: `control` and `training`.
- Agents per arm per replication: 60 (IDs `C-001..C-060`, `T-001..T-060`).
- Cycles: 6 (`cycle` 1..6).
- Replications: 30 (`replication` 1..30).
- Total simulated decisions: 2 × 60 × 6 × 30 = 21,600.
- Seed policy: `seed = 20261224 + replication`; each replication draws latent traits and actions from seeded NumPy generators. Exact seed derivation recorded in code and run manifest.
- Every replication is independent; agents persist across the 6 cycles within a replication (same latent traits).

### 5.3 Behavioral model (fixed before run)

For agent `i` in arm `a` at cycle `t`:

```text
U_ignore = 0
U_click  = -1.10 + u_i + (-0.18) * I(a = training) * (t - 1)
U_report = -0.80 + v_i + (+0.15) * I(a = training) * (t - 1)
P(action) = softmax(U_ignore, U_click, U_report)
u_i, v_i ~ Normal(0, 0.5^2), independent
```

At each cycle, one action is drawn per agent from the categorical distribution. `training` arm feedback applies from cycle 2 onward (`t - 1` exposure count).

### 5.4 Event logging and metrics

- Active actions (`click`, `report`) are sent via HTTP POST to the live portal endpoint `/api/event`; ignores produce no event but denominator remains all recipients.
- Event fields: `event_id`, `event_type="portal_event"`, `experiment="E5"`, `dataset="simulation"`, `timestamp_utc`, `agent_id`, `arm`, `cycle`, `replication`, `action`.
- Demo screenshot interactions use `dataset="demo"` and `replication=0`; they are excluded from analysis.
- Run manifest records planned recipients per `(arm, cycle, replication)` = 60 each and model parameters.
- Click-through rate (CTR) per arm/cycle/replication = unique agents with a `click` event / 60. Each agent can have at most one action per cycle; duplicates flagged before analysis.
- Reporting rate = unique agents with a `report` event / 60.
- Headline point estimates: mean across the 30 replications per arm and cycle; 95% CI via t-distribution across replication-level rates (df = 29).
- Treatment effect: difference in rates (training minus control) per cycle with 95% CI (Welch or pooled t as appropriate; report method).
- Validation checks: total counted click + report events <= 21,600 and reconcile per arm/cycle; no missing replications; no events with `dataset != simulation` in analysis.

### 5.5 UI capture

- Headless Chrome captures the notice page (showing simulation banner, click link, report link, and absence of credential fields) and the report-confirmation page.
- The report link target is exercised with `dataset=demo`; captured screenshots are UI evidence, not part of E5 metrics.

### 5.6 Acceptance

- All planned events reconcile with portal logs.
- Metrics generated from portal log (not from generator's internal decisions).
- Synthetic nature and model limits stated in report.

---

## 6. E6 — Layered Detection-to-Response Loop (k3s)

### 6.1 Topology

- Dedicated k3d cluster `se-soc`; namespaces `soc` and `sim-untrusted`.
- Workloads in `soc`: Alloy (DaemonSet), Loki (single binary + ruler), Grafana, Alertmanager, responder, enforcement API.
- NetworkPolicies: default-deny ingress/egress in both namespaces; explicit allows:
  - DNS egress to kube-system CoreDNS for components that need it.
  - Alloy → Loki push.
  - Grafana → Loki query.
  - Loki ruler → Alertmanager.
  - Alertmanager → responder webhook.
  - Responder → Loki query and responder → enforcement API.
  - Probe/test traffic only from explicitly labeled allowed test paths, never from `sim-untrusted`.
- UI access only via temporary `127.0.0.1` `kubectl port-forward` during screenshot capture.

### 6.2 Log shipping

- Lab policy engine writes JSONL events under `evidence/raw/`.
- Alloy tails JSONL files, parses JSON, attaches low-cardinality labels (`job=se-lab`, `event_type`, `phase`, `experiment`), and pushes to Loki.
- Fallback allowed only if k3d volume mount fails on this host: a host-side shipper reading the same files and pushing to Loki through a loopback port-forward. The fallback and reason are recorded as a deviation and in the report.

### 6.3 Live-phase events and alert rules

- Corpus/canonical runs use `phase` values `e2` or `e3`. The E6 live trigger uses `phase="live"` with fresh, current-timestamp events.
- Live trigger set (8 messages, sent after Alloy/Loki/Grafana are healthy):
  - 1 direct spoof (`sender-sim`, acme-lab.test) → dmarc fail
  - 1 look-alike domain (`sender-sim`, acme-l4b.test) → lookalike flag, auth pass for own domain
  - 1 legitimate message (`sender-legit`, acme-lab.test) → control, should not alert
  - Plus 5 more simulated phish messages spanning the same families (e.g., total 6 phish + 2 ham) to create a robust live set.
- LogQL alert rules (evaluated every 10 s, 1-minute window, `for: 0s`):
  1. `LiveDmarcFailure`: `sum(count_over_time({job="se-lab", event_type="email_event", phase="live"} | json | dmarc != "pass" [1m])) > 0` (if LogQL label-filter syntax differs, equivalent condition must be recorded in the manifest; semantics = at least one live DMARC non-pass event in window).
  2. `LiveLookalikeDomain`: `sum(count_over_time({job="se-lab", event_type="email_event", phase="live"} | json | lookalike_from_domain = "1" [1m])) > 0` (semantics = at least one live lookalike-domain event in window).
- Alertmanager: group_by `[alertname]`, `group_wait: 1s`, `group_interval: 5s`, `repeat_interval: 4h`; webhook to responder; `send_resolved: true`.

### 6.4 Automated response logic

On each firing Alertmanager webhook:
- For `LiveDmarcFailure`: responder queries Loki for live `email_event`s from the last 15 minutes with `dmarc != pass`; collects distinct `source_ip` values; calls enforcement API `POST /quarantine` with `indicator_type="source_ip"`, indicator, alert name, artifact IDs, timestamp.
- For `LiveLookalikeDomain`: responder queries Loki for live events with `lookalike_from_domain=1`; collects distinct `from_domain` values; quarantines as `indicator_type="lookalike_domain"`.
- After each quarantine call, responder calls `GET /check?indicator=...&type=...` to verify; logs `action_event` JSONL with timestamps, indicator, artifact IDs, verification result, and latency.
- Resolution webhooks are logged but do not remove quarantine within the experiment window.

### 6.5 Metrics and acceptance

- All SOC pods healthy before live trigger.
- NetworkPolicy probes match expectations.
- Both alert rules fire (or any non-firing is investigated and documented); Alertmanager shows firing alerts.
- Enforcement API shows the expected quarantined indicators: source IP `10.77.0.99` and domain `acme-l4b.test` (if both firing types occurred).
- End-to-end latency = UTC timestamp when first live trigger message was sent → UTC timestamp when last expected quarantine is verified. Record and report; no pass/fail threshold is pre-set, but latency is reported in seconds.
- Screenshots captured: Grafana overview, Alertmanager firing alert(s), responder action page, and (optional) Loki logs in Grafana.
- Evidence: raw alert/responder logs, Loki query results, JSONL action events, screenshots.

---

## 7. E7 — Tabletop and Synthesis

- **Inputs:** public facts summarized in `docs/source-audit.md` and source report; lab results E1–E6.
- **Tabletop columns:** case, lifecycle phases observed, channel, psychological lever (Cialdini), point of failure, control that would interrupt the chain, lab-related observation, residual risk.
- **Recommendation traceability:** each recommendation references source report anchor(s), lab evidence ID(s) or "not tested", expected effect, limitation, and priority (High/Medium/Low).
- **No scoring beyond documented judgment.** Qualitative ratings use explicit rationale.
- **Acceptance:** matrix covers all three cases and every report recommendation; claims distinguish tested vs untested.

---

## 8. Protocol Deviations

Any deviation from this document is recorded in `PROGRESS.md` under "Deviations and Decisions Log" with timestamp, reason, impact, and whether held-out data was affected. The final report includes a deviations summary.

---

## 9. Freeze Record

| Item | Value |
|---|---|
| Protocol version | 1.0 |
| Frozen at (local) | 2026-12-24 |
| Frozen before lab setup? | Yes |
| Frozen before held-out test generation? | Yes |
| Protocol SHA-256 | Recorded in `evidence/manifest.json` at final collection |
