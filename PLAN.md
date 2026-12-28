# Social Engineering Laboratory — Master Plan

**Project:** Experimental validation and defensive simulation derived from `Social_Engineering_Report.pdf`  
**Working directory:** `C:\Users\dellL\OneDrive\Documents\cyber-project`  
**Companion tracker:** [`PROGRESS.md`](PROGRESS.md)  
**Plan date:** 2026-12-24  
**Status:** Approved scope; implementation not yet started

---

## 1. Purpose and Source-Document Finding

The source document is a 27-page conceptual research report titled **"Social Engineering: Principles, Attack Lifecycle, Tooling Context, and Defensive Architecture"**. It contains no lab guide, datasets, commands, or executable experiments. It explicitly excludes operational attack procedures, payload content, and phishing/cloning steps (Abstract; Section 1.4; Section 4.3).

The project therefore converts the report's testable claims, models, and architectures into a pre-registered experimental program:

- **Isolation architecture** (Chapter 5, Figure 5.1, Table 5.1) becomes a real, tested Docker Compose lab plus Kubernetes NetworkPolicy tests.
- **Email authentication and layered defense** (Section 7.1, Figure 7.1) become live SPF, DKIM, and DMARC checks through a local mail gateway, plus a k3s-based detection-to-response loop.
- **Quantitative models** (Equations 7.1, 7.2, and 7.3) become analytical checks, seeded Monte Carlo simulation, ROC analysis, and cost-sensitive threshold evaluation.
- **Human-layer metrics** (Section 7.5) become a synthetic-user click/report telemetry study using a portal with no credential fields.
- **Case studies and recommendations** (Chapters 6 and 8) become a tabletop failure-chain analysis and evidence-linked control recommendations.

### 1.1 Source audit item already identified

The report states that for `p = 0.03` and `n = 200`, the probability of at least one compromise "exceeds 99.8%". Exact evaluation gives:

```text
P(at least one) = 1 - (1 - 0.03)^200 = 0.9977387590 = 99.7739%
```

This does **not** exceed 99.8%. Experiment E4 will reproduce the calculation, document the discrepancy, and assess whether it changes the report's qualitative conclusion. No other source claim is assumed correct until tested or verified.

---

## 2. Scope, Authorization, and Safety Boundary

### 2.1 Operating assumption

This is an **authorized academic laboratory**. All work stays inside the local lab environment and uses only synthetic data. A rules-of-engagement (RoE) document will be written in Phase 0 and referenced in the final report.

### 2.2 Allowed

- Synthetic organizations, users, and domains using reserved `.test` names (RFC 2606).
- Private lab IP addresses (RFC 1918) on an internal Docker network.
- Benign, clearly simulated email messages and link-only training notices generated from scratch.
- Local mail authentication services, detection logic, logging, dashboards, alerting, and simulated quarantine actions.
- Full preservation of every simulated artifact we create: subject, sender, recipient, headers, body, URLs, timing, and generator version.
- Measured effects of those artifacts: SPF/DKIM/DMARC outcomes, detector scores, clicks/reports, alerts, response actions, and latency.

### 2.3 Not allowed

- Real phishing against real people, real domains, real brands, or real mail infrastructure.
- Credential-harvesting pages or any password/secret collection, even inside the lab.
- Malware, exploit payloads, weaponized attachments, or operational Social-Engineer Toolkit (SET) procedures.
- Outbound internet, institutional network, or host-LAN access from lab workloads.
- Modifying or deleting existing work outside this project (notably the existing `k3d` cluster `eh-range` and existing containers).
- Presenting simulated results as human-subject or real-world measurements.

### 2.4 Meaning of "payload proof"

For this project, **"attack artifact / payload proof"** means the exact, reproducible simulated lure or message used in the lab, preserved verbatim in an appendix, together with proof of what it caused. It does **not** mean malware, exploit code, credential theft, or reusable real-world attack material.

Each artifact record will include:

1. Artifact ID, experiment ID, generator/template version, random seed, UTC timestamp.
2. Raw message file (`.eml`) or HTTP request/response transcript.
3. Sender, recipient, display name, subject, headers, body, and URLs (all `.test` domains).
4. Ground-truth label and which detector/control saw it.
5. Observed effect: authentication results, score, decision, click/report event, alert, quarantine action, and timing.
6. SHA-256 hash linking the artifact to the evidence manifest and final report.

SET is **not installed or operated**, consistent with Section 4.3 of the source report. Its documented architecture is analyzed; any harness components are our own benign stand-ins.

---

## 3. Environment Constraints

Baseline observed on 2026-12-24 before implementation:

| Item | Observed value | Planning consequence |
|---|---|---|
| Docker Engine | 28.3.2, Docker Desktop on Windows, overlay2 | Use Compose for the isolated lab |
| Docker memory limit | 7.485 GiB usable | Lean, resource-capped stack; no ELK/Wazuh |
| Host | 15.5 GiB RAM, 22 logical CPUs | Sufficient CPU; memory is the constraint |
| Free disk on `C:` | ~34.6 GiB | Avoid multi-GB images; clean unused build layers |
| k3d / kubectl / Helm | Installed (`kubectl` v1.32.2 client) | Use k3d to run k3s locally |
| Existing k3d cluster | `eh-range` present, using ~1 GiB | Do not touch; create a dedicated cluster |
| Existing containers | `opencode-litellm`, `ctf-northbridge-*`, others | Do not stop or modify |
| Browser/tooling | Chrome and Edge installed; Python 3.10 with numpy/pandas/matplotlib/python-docx | Use for screenshot capture, analysis, report generation |
| PDF tooling | `pdftotext`, `pdfinfo` available | Source already extracted for planning |

### 3.1 Resource strategy

- New Compose project name: `se-lab`.
- New k3d cluster name: `se-soc`.
- Disable unused k3s add-ons (Traefik, ServiceLB, metrics-server) and access UIs only through temporary `127.0.0.1` port-forwards.
- Keep the k3s stack to: Alloy, Loki, Grafana, Alertmanager, responder service, enforcement API.
- Prefer slim/alpine images where possible; pin image tags and record versions.
- Set conservative memory limits per service and monitor `docker stats` during runs.
- If memory pressure occurs, reduce worker count before reducing experimental coverage; document any resource-driven changes.

---

## 4. Experimental Program

Each experiment has a protocol, raw data, analysis script, and evidence. Results are reported as measured, including negative or non-significant findings.

### Traceability matrix

| PDF anchor | Workstream | Nature of work |
|---|---|---|
| Chapter 5, Fig. 5.1, Table 5.1 | E1 Isolation and reversibility | Live infrastructure test |
| Sections 7.1 and 7.6 | E2 Email authentication | Live protocol test |
| Section 7.4, Eq. 7.3 | E3 Detection performance and ROC | Live corpus + statistical evaluation |
| Sections 7.2–7.3, Eq. 7.1–7.2 | E4 Susceptibility and expected loss | Analytical + Monte Carlo simulation |
| Section 7.5 | E5 Human-layer metrics | Live synthetic-user telemetry |
| Section 7.1, Fig. 7.1 | E6 Layered detection/response loop | Live k3s SOC workflow |
| Chapters 2, 6, 8 | E7 Tabletop and synthesis | Qualitative analysis |

---

### E1 — Isolation, Role Separation, and Reversibility

**Source basis:** Chapter 5; Figure 5.1; Table 5.1.  
**Question:** Does the implemented lab enforce isolation, role separation, and restore-to-clean-state properties?

**Setup**

- Compose network `se-lab-net` with `internal: true`; static lab subnet `10.77.0.0/24`; no published host ports.
- Services with separate roles and least privilege:
  - `dns` — authoritative CoreDNS for lab `.test` zones, no external recursion.
  - `mail-gateway` — Postfix plus Rspamd milter.
  - `mailpit` — internal mail capture/inspection UI for evidence.
  - `sender-legit` — synthetic authorized sender (for valid mail).
  - `sender-sim` — untrusted simulated sender/lure harness; restricted capabilities.
  - `portal` — target training portal with click/report endpoints only.
  - `browser-capture` — isolated Playwright/Chromium capture client (no host ports).
  - `policy-engine` — our decision/scoring service and event logger, where applicable.
- Synthetic domains (reserved `.test`):
  - `acme-lab.test` — protected victim organization.
  - `acme-l4b.test` — look-alike domain with its own valid SPF/DKIM/DMARC.
  - `partner-lab.test` — legitimate external partner/newsletter sender.
- Named volumes are avoided where possible; disposable bind outputs go only to the evidence directory.

**Tests**

1. Egress probes from lab containers: public IP (e.g., `1.1.1.1`), public DNS resolution, and host/LAN reachability must fail or time out.
2. Ingress probes from host to lab service addresses/ports must not connect (no published ports).
3. Required internal channels work: sender to gateway, gateway to Mailpit, clients to portal/DNS.
4. k3s NetworkPolicy probes:
   - `soc` namespace starts with default-deny ingress/egress plus narrow allows.
   - A pod in `sim-untrusted` cannot reach Loki, Alertmanager, responder, or enforcement API.
   - Responder can reach enforcement API; Alloy can reach Loki; DNS egress works where required.
5. Reversibility:
   - Run `down -v`, redeploy, and confirm clean baseline state.
   - Confirm deterministic experiments reproduce identical results with the same seeds.
   - Record teardown time and post-reset state.
6. Role separation mapping against Table 5.1 of the report.

**Metrics / acceptance**

- 100% of prohibited probes blocked.
- 100% of required internal flows operational.
- Clean-state check passes after reset; deterministic outputs match.
- Evidence: raw probe outputs, NetworkPolicy YAML, `kubectl exec` transcripts, baseline and post-reset hashes, rendered topology/evidence sheets.

**Known caveat to measure, not assume:** any residual reachability (for example, to a Docker bridge gateway) must be reported explicitly with its scope and risk.

---

### E2 — Email Authentication and Look-Alike Limits

**Source basis:** Section 7.1 (SPF/DKIM/DMARC), Section 7.6, and Section 4.4's claim about authentication.  
**Question:** How do SPF, DKIM, and DMARC behave against direct spoofing versus look-alike domains and forged signatures?

**Setup**

- CoreDNS zone files with:
  - SPF TXT records for `acme-lab.test`, `acme-l4b.test`, `partner-lab.test`.
  - DKIM public keys for each signing domain and selector.
  - DMARC records: strict alignment for `acme-lab.test`; valid policy for the other domains.
- Postfix + Rspamd milter performs authentication and content/URL checks; Mailpit captures every message; policy engine records structured results.
- All lab domains are reserved `.test` names; no external delivery path exists.

**Canonical test cases (minimum)**

| Case | Description | Expected authentication behavior |
|---|---|---|
| A | Properly authenticated internal message | SPF pass, DKIM pass, DMARC pass |
| B | Direct spoof of `acme-lab.test` from unauthorized lab IP | SPF fail, no DKIM, DMARC fail |
| C | Forged DKIM signature plus unaligned envelope | DKIM fail, DMARC fail |
| D | Look-alike domain with its own valid SPF/DKIM/DMARC | Passes authentication for its own domain; must be caught by look-alike/URL/display-name policy |
| E | Legitimate partner newsletter | Authentication passes; should not be falsely flagged |

Additional sub-cases may be added if needed for DMARC alignment clarity, but all will be pre-registered before execution.

**Metrics**

- Per-case SPF, DKIM, DMARC, and alignment outcomes.
- Policy decision (allow/quarantine/block) for each case.
- Screenshot of Mailpit showing headers for the look-alike and direct-spoof cases.
- Structured event records for each message.

**Acceptance**

- Observed protocol outcomes match expected outcomes for all canonical cases, or deviations are documented and explained.
- Case D demonstrates the stated limitation of authentication alone.
- Evidence includes raw `.eml` files, Mailpit screenshots, and gateway/policy logs.

---

### E3 — Detection Performance, ROC, and Cost-Sensitive Threshold

**Source basis:** Section 7.4; Equation 7.3; ROC trade-off discussion.  
**Question:** What TPR/FPR trade-off do the lab detectors exhibit, and how does a layered policy compare with a single-signal detector?

**Corpus design**

- Target size: approximately 800 synthetic messages total.
  - Development set: for locking policy weights and thresholds.
  - Held-out test set: evaluated once; no weight tuning afterward.
- Two classes: legitimate ham and simulated phishing lures (benign URL-only; no credential capture).
- Generator varies both classes across shared surface features (urgency language, links, display names, formatting) so the task is not trivially "spot one keyword".
- Every message is saved with a unique ID, ground-truth label, template family, seed, and SHA-256 hash.
- Messages are sent through the same live Postfix/Rspamd/Mailpit/policy pipeline as E2.

**Detectors compared**

1. **D1 — Auth-only policy:** decision based on SPF/DKIM/DMARC alignment outcome.
2. **D2 — Rspamd score:** content/URL score threshold alone.
3. **D3 — Layered policy:** pre-registered combination of authentication status, Rspamd score, and look-alike/display-name/URL-mismatch signals.

D3's weights and thresholds are chosen only on the development set; D2's operating thresholds come from the development set as well. The test set is evaluated once. The report will state the test-set results regardless of which detector performs best.

**Metrics**

- Confusion matrix at the selected operating threshold for each detector.
- ROC curve, AUC, and 95% bootstrap confidence intervals on the held-out test set.
- TPR at fixed low FPR targets (e.g., 1% and 5%), with confidence intervals where meaningful.
- Precision/recall under explicit prevalence assumptions (e.g., 1% and 5% phishing base rates).
- Cost-sensitive threshold using a documented cost matrix (cost of false negative vs. false positive) and sensitivity over plausible costs.
- Per-family error analysis (which lure families are missed; which ham families cause false positives).
- Paired bootstrap comparison of D3 vs. D2/D1 without assuming a winner in advance.

**Acceptance**

- Pre-registration document exists before the held-out test run.
- Test set is not used for tuning.
- All scores, labels, and analysis code are retained; every figure can be regenerated from raw files.
- Negative or mixed results are reported without reframing.

**Limitations to state in the report**

- Synthetic corpus and synthetic URL/domain setup limit external validity.
- Lab domain names and message templates may not represent real-world distribution.
- Prevalence and cost assumptions are illustrative, not measured organizational values.

---

### E4 — Phishing Susceptibility and Expected Loss Models

**Source basis:** Sections 7.2–7.3; Equations 7.1 and 7.2.  
**Question:** Do the analytical models reproduce under simulation, and how sensitive are the results to inputs?

**Method**

1. **Equation 7.1 simulation**
   - Analytic evaluation over a grid: `p` from 0.005 to 0.15; `n` from 1 to 500 (selected points for tables/figures).
   - Monte Carlo simulation of independent groups with seeded trials (e.g., 100,000 groups per parameter point, exact number chosen for runtime and precision).
   - Compare analytic and simulated probabilities; check coverage of 95% intervals.
   - Reproduce the report's `p = 0.03`, `n = 200` example; record the discrepancy (99.7739% vs. "exceeds 99.8%").
2. **Equation 7.2 expected loss**
   - Parameterized scenarios for impact `I` and control effectiveness `c` in `[0, 1]`.
   - Compare illustrative controls: e.g., training that reduces `p`, versus a control that discounts loss by `c` (such as MFA in the report's discussion).
   - Sensitivity/tornado analysis across `n`, `p`, `I`, and `c`.
3. **Optional integration**
   - Where defensible, connect measured E2/E3 observations (e.g., detector performance at a threshold) to the loss model as an explicitly labeled scenario input, without conflating susceptibility with detection.

**Deliverables**

- Validation table with maximum absolute error between analytic and Monte Carlo results.
- Heatmap of `P(at least one compromise)` over `(p, n)`.
- Expected-loss curves and sensitivity chart.
- Reproducible CSV/JSON outputs and code.
- Written interpretation tied back to the report's claims and recommendations.

**Acceptance**

- Monte Carlo estimates agree with analytic values within documented sampling error.
- The report's numeric discrepancy is verified and explained.
- Every figure is generated from saved data, not hand-entered.

---

### E5 — Human-Layer Metrics and Feedback Loop

**Source basis:** Section 7.5 (click-through rate and reporting rate over successive training cycles).  
**Question:** Can the lab reliably capture click-through and reporting rates over training cycles, and what does the feedback loop show under a transparent synthetic behavioral model?

**Important framing:** simulated users are synthetic agents, not humans. E5 validates telemetry, metric definitions, and the effect of a declared behavioral model; it does **not** claim to measure real training efficacy in people.

**Setup**

- Target portal (`portal`) with benign pages:
  - A training notice containing a "Open training module" link and a "Report to security" action.
  - No username field, no password field, no credential capture, no file upload, no external redirect.
- Simulated populations: Control arm and Training arm, each with multiple synthetic agents (exact counts fixed in the protocol; e.g., 60 agents per arm).
- Multiple cycles (e.g., 6). Training arm receives a simulated awareness feedback/training step after each cycle; control arm does not.
- Agent behavior is a pre-registered stochastic model with heterogeneity and documented parameters (baseline click and report propensities; training effect sizes). Replicated runs (e.g., 30) with recorded seeds provide confidence intervals.
- All interaction events are logged by the portal with agent ID, arm, cycle, replication, timestamp, and action.
- A single browser automation flow captures the portal UI (notice page and report confirmation) as screenshot evidence; no credentials are entered anywhere.

**Metrics**

- Click-through rate = unique clicking agents / recipients per arm and cycle.
- Reporting rate = agents reporting / recipients per arm and cycle.
- Between-arm differences by cycle with 95% confidence intervals across replications.
- Mention and, if useful, measure time-to-first-report or report-after-click behavior only if pre-defined before data collection.

**Acceptance**

- Portal logs complete, deduplicated events; counts reconcile with generation manifest.
- Metrics computed directly from portal event logs, not from generator internals.
- Synthetic nature and model assumptions are explicit; no causal claims about real employees.
- Screenshots show the benign portal with no credential fields.

---

### E6 — Layered Detection-to-Response Loop on k3s

**Source basis:** Section 7.1; Figure 7.1 (email gateway → content/URL filtering → SIEM correlation → analyst/automated response → user reporting feedback).  
**Question:** Can lab events be shipped to a Kubernetes-hosted SOC stack, correlated into an alert, and drive a verified automated containment action?

**k3s setup**

- Create dedicated k3d cluster `se-soc` (1 server + 1 agent if resources allow; resource-capped), without touching `eh-range`.
- Disable unused add-ons; no public Ingress; no host-published dashboards except temporary `127.0.0.1` port-forward during capture.
- Workloads:
  - **Alloy** — tails structured lab event logs from the read-only evidence mount and ships them to Loki.
  - **Loki** — single-binary deployment with filesystem storage and retention.
  - **Grafana** — provisioned Loki datasource and dashboards as code.
  - **Loki ruler / Alertmanager** — LogQL alert rules and Alertmanager routing to a webhook.
  - **Responder** — receives Alertmanager webhooks, selects the indicator, calls the enforcement API, logs action and latency.
  - **Enforcement API** — in-cluster simulated quarantine store; records blocked indicators and supports lookup for verification.
- NetworkPolicies: default-deny with narrow allows (DNS, Alloy → Loki, responder → enforcement API, required monitoring paths).

**Live-loop procedure**

1. Start Alloy/Loki/Grafana/Alertmanager/responder/enforcement API and confirm healthy state.
2. Generate fresh live lab events with current timestamps (e.g., a small controlled subset of E2/E3 message classes tagged as the live phase) while Alloy is tailing logs. Batch/corpus events are labeled separately and not used to trigger the live alert.
3. Verify Loki receives events and Grafana panels update.
4. Pre-registered alert rule fires (e.g., a threshold of DMARC failures/look-alike detections within a window).
5. Alertmanager sends the webhook; responder quarantines the matching indicator through the enforcement API.
6. Verify quarantine via enforcement API lookup and logs; record end-to-end latency.
7. Capture genuine browser screenshots of Grafana, Alertmanager, and action evidence via temporary loopback port-forward.
8. Let the alert resolve or close cleanly; preserve alert lifecycle evidence.

**Acceptance**

- All SOC pods healthy; NetworkPolicy probes pass (allowed flows work, disallowed flows fail).
- A live event-triggered alert is observed in Alertmanager.
- The responder executes the correct action and the enforcement API reflects it.
- End-to-end latency is measured and reported.
- Screenshots are timestamped and linked in the evidence manifest.

---

### E7 — Case-Study Tabletop and Evidence-Linked Synthesis

**Source basis:** Chapters 2, 6, and 8; Tables 2.1, 6.1, 7.1.  
**Question:** How do the three publicly documented incidents map to the report's lifecycle, taxonomy, and recommended controls, and which controls did our lab actually validate?

**Activities**

- Tabletop failure-chain analysis for:
  1. Twitter credential compromise (2020)
  2. RSA SecurID breach (2011)
  3. Google/Facebook business email compromise (2013–2015)
- Map each case across lifecycle phase, delivery channel, psychological lever, point of failure, and candidate controls (using only public-record facts cited in the source report).
- No live reenactment of any incident.
- Build a traceability matrix: each final recommendation cites either measured lab evidence, the source report, or both, with residual risk and implementation notes.
- Reconcile case-study insight with lab findings (e.g., look-alike domains passing their own authentication; process controls for out-of-band verification).

**Deliverables**

- Tabletop matrix and narrative.
- Control recommendation table with evidence links, expected effect, limitations, and priority.
- Explicit list of claims the lab did not test (e.g., vishing, physical tailgating).

---

## 5. Technical Architecture

### 5.1 Docker Compose lab (`se-lab`)

```text
                        se-lab-net (internal: true, no published ports)
                        subnet 10.77.0.0/24 (static lab IPs)
   +-----------------------------------------------------------------------------+
   |                                                                             |
   |  [dns / CoreDNS] <---------- DNS queries (authoritative .test zones)       |
   |        ^                                                                    |
   |        |                                                                    |
   |  [sender-legit] ----SMTP----> [mail-gateway: Postfix + Rspamd] ----SMTP----> [mailpit]
   |  (authorized IP)                    |                                       (capture UI/API)
   |                                     | logs/headers/events                        |
   |  [sender-sim] ------SMTP---->       v                                            v
   |  (untrusted IP)              [policy-engine] ----structured events----> evidence/raw/*.jsonl
   |                                                                             |
   |  [browser-capture] ---HTTP---> [portal] ----click/report events-------> evidence/raw/*.jsonl
   |   (isolated Chromium)         (no credential fields)                         |
   +-----------------------------------------------------------------------------+
                                      |
                                      | read-only host mount to k3d nodes
                                      v
```

Planned service responsibilities:

| Service | Responsibility | Notes |
|---|---|---|
| `dns` | Authoritative `.test` zones: A, MX, SPF, DKIM, DMARC records | CoreDNS; no external forwarding |
| `mail-gateway` | SMTP receipt, authentication checks, content/URL scoring, header stamping | Postfix + Rspamd milter; lab-only policy |
| `mailpit` | Capture and inspect messages and headers | Internal UI/API; screenshots via capture browser |
| `sender-legit` | Send authorized, valid lab messages | Authorized IP in SPF |
| `sender-sim` | Send simulated lures/spoof cases | Unauthorized IP for spoof cases; restricted container |
| `portal` | Benign training notice + click/report endpoints | No credential inputs; synthetic users only |
| `policy-engine` | Normalize auth results/scores, apply lab decision policy, emit JSONL events | Also supports ROC/corpus capture mode |
| `browser-capture` | Playwright/Chromium UI interactions and screenshots | No host ports; writes PNG/JSON to evidence |

Exact implementation details (base images, pinned versions, health checks, read-only filesystems where feasible, dropped capabilities) will be recorded in `lab/README.md`.

### 5.2 k3s SOC environment (`se-soc`)

```text
Evidence mount (read-only) ──> Alloy (DaemonSet)
                                     │ push logs
                                     v
                                  Loki <──── Grafana (dashboards)
                                     │ ruler evaluates LogQL alert rules
                                     v
                                Alertmanager ──webhook──> Responder ──> Enforcement API
                                     │                          │             │
                                     └─────────────── action + latency logs ─┘
```

- Separate namespace for SOC workloads; separate namespace for untrusted probes (`sim-untrusted`).
- NetworkPolicy default-deny; explicit allows documented in YAML.
- No permanent host-published dashboards; temporary `kubectl port-forward ... 127.0.0.1:<port>:<port>` only during capture.
- All manifests/configs stored in `k3s/` with pinned image tags.

### 5.3 Proposed repository structure

```text
cyber-project/
├── PLAN.md                       # this document
├── PROGRESS.md                   # checkpoint/progress tracker
├── README.md                     # overview + quick start
├── docs/
│   ├── rules-of-engagement.md
│   ├── experiment-protocol.md    # pre-registered hypotheses, parameters, thresholds
│   ├── architecture.md
│   ├── runbook.md
│   └── source-audit.md           # PDF claim-to-experiment traceability + discrepancy
├── lab/                          # Docker Compose isolated lab
│   ├── compose.yaml
│   ├── configs/                  # CoreDNS, Postfix, Rspamd, policy config
│   ├── services/                 # portal, policy-engine, sender scripts
│   ├── corpus/                   # generator, templates, manifests (no real brands)
│   └── scripts/
├── k3s/
│   ├── k3d.yaml or create script
│   ├── manifests/                # namespaces, workloads, policies, alert rules
│   └── deploy.ps1
├── analysis/
│   ├── susceptibility_loss.py    # E4
│   ├── detection_roc.py          # E3
│   ├── awareness_metrics.py      # E5
│   ├── siem_metrics.py           # E6
│   └── figures/
├── scripts/
│   ├── run-all.ps1               # orchestrated full run
│   ├── collect-evidence.py
│   ├── verify-evidence.py
│   └── reset-lab.ps1
├── evidence/                     # generated, never hand-edited
│   ├── raw/                      # JSONL/CSV/logs/.eml
│   ├── screenshots/              # real browser captures
│   ├── transcripts/              # rendered command transcripts
│   └── manifest.json             # path, sha256, bytes, utc, experiment, source
├── report/
│   ├── report.md
│   ├── report.html
│   ├── report.pdf
│   ├── figures/
│   └── appendix-artifacts.md     # "payload proof": exact artifacts + effects
└── tests/                        # schema, formula, probe, and manifest checks
```

---

## 6. Evidence and Reproducibility Standards

1. **Single source of truth:** raw outputs live under `evidence/raw/`; all tables and figures are generated from them.
2. **Evidence manifest:** every artifact gets path, byte size, UTC creation time, experiment ID, source command, and SHA-256 hash. The report references artifact IDs.
3. **No hand-typed numbers:** analysis scripts emit result JSON/CSV; the report generator reads those files. Any manually written summary number must cite its source JSON path and be checked by a verification script.
4. **Determinism:** all simulations use recorded seeds; the same seed must reproduce identical numeric output. Live network events are preserved as-run.
5. **Screenshots:** genuine browser captures via headless Chrome/Playwright, paired with the matching raw log/JSON file. Rendered command transcripts are clearly labeled as rendered from captured output, not as live terminal screenshots.
6. **Pinned environment:** record OS, Docker, Compose, k3d/k3s, kubectl, Python package versions, and image tags/digests.
7. **Pre-registration:** thresholds, weights, metrics, and acceptance criteria for E2–E5 are written before held-out execution. Deviations are logged in `PROGRESS.md` and in the report's limitations.
8. **Verification:** automated checks confirm formulas, schema, counts, evidence hashes, and report references. A final fresh-eyes review compares every report claim against evidence.

---

## 7. Delivery Phases and Checkpoints

The authoritative checkbox tracker is [`PROGRESS.md`](PROGRESS.md). High-level checkpoints:

| Checkpoint | Name | Definition of done |
|---|---|---|
| C0 | Plan and tracking established | `PLAN.md` and `PROGRESS.md` exist; scope confirmed |
| C1 | Governance and protocol | RoE + pre-registered experiment protocol + source audit written; baseline versions recorded |
| C2 | Lab infrastructure complete | Compose lab boots cleanly; services healthy; no published ports; reset script works |
| C3 | Isolation verified | E1 probes + k3s NetworkPolicy tests pass; baseline/reset evidence recorded |
| C4 | Email/auth experiments complete | E2 canonical cases and E3 corpus executed; raw captures, labels, scores preserved |
| C5 | Behavioral telemetry complete | E5 portal/agents run; events reconcile; screenshots captured |
| C6 | k3s SOC loop verified | Cluster deployed; policies tested; live alert → webhook → quarantine verified; screenshots captured |
| C7 | Modeling and tabletop complete | E4 Monte Carlo/analytic validation, loss analysis, E7 tabletop and traceability matrix done |
| C8 | Report and evidence pack complete | Markdown/HTML/PDF generated; artifact appendix includes exact payload proofs + effects; hashes verified; QA passed; clean reset proof recorded |

Execution order: C0 → C1 → C2 → C3 → C4 → C5 → C6 → C7 → C8. E4 code can be developed in parallel once C1 is done, but final numbers must use the frozen protocol.

---

## 8. Risks and Mitigations

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Docker 8 GiB memory pressure with k3s + existing workloads | Medium | High | Lean stack; resource limits; monitor; single agent or reduced workers if needed; no heavy SIEM |
| Rspamd/Postfix SPF-DKIM-DMARC behavior differs from expectation in containers | Medium | Medium | Build minimal test case first; inspect logs/headers; adjust local configs, not expected outcomes; document deviations |
| Log volume or timestamp issues break Loki shipping/alerting | Medium | Medium | Structured JSONL with UTC timestamps; low volume; dedicated `phase=live` tag; verify ingestion before triggering |
| NetworkPolicy not enforced as assumed | Low–Medium | High | Empirically probe allowed and denied paths; record actual results; if CNI limitation exists, report and add compensating isolation |
| Synthetic corpus too easy or biased | Medium | Medium | Shared surface features across classes; held-out test set; per-family error analysis; explicit limitation |
| Overfitting combined detector | Medium | Medium | Lock weights on dev set; evaluate once on test; report all detectors |
| E5 results misinterpreted as human evidence | Medium | High | Explicitly label synthetic agents; validate telemetry, not human efficacy |
| Screenshot/evidence mismatch | Low | High | Capture from same run; manifest hashes; timestamps; verify script |
| Windows path / CRLF / k3d mount quirks | Medium | Low–Medium | Use container-internal paths and explicit mounts; verify read-only evidence mount; fallback to job-based ingest if needed |
| Scope creep toward real offensive tooling | Low | High | Enforce Section 2 boundary; SET architecture only; no credential capture |

---

## 9. Final Report Outline

1. Cover page (clean English cover; no unfinished placeholders)
2. Executive summary
3. Source report audit and scope (including the 99.8% discrepancy and SET exclusion)
4. Authorization, safety boundary, and rules of engagement
5. Methodology and pre-registration
6. Architecture and implementation
   - 6.1 Isolated Compose lab
   - 6.2 k3s SOC environment
   - 6.3 Evidence and reproducibility pipeline
7. Results
   - 7.1 E1 Isolation and reversibility
   - 7.2 E2 Email authentication and look-alike limits
   - 7.3 E3 Detection ROC and error-cost trade-off
   - 7.4 E4 Susceptibility and expected-loss models
   - 7.5 E5 Awareness telemetry
   - 7.6 E6 Detection-to-response loop
   - 7.7 E7 Case-study tabletop and synthesis
8. Attack Artifacts and Effects appendix ("payload proof" per Section 2.4)
9. Discussion, limitations, and threats to validity
10. Recommendations mapped to evidence
11. Conclusion
12. Appendices: reproduction steps, environment versions, evidence manifest summary, screenshot index

The report will be produced in Markdown, styled HTML, and PDF.

---

## 10. Definitions of Done (Project-Level)

The project is complete only when all of the following are true:

- [ ] All checkpoints C0–C8 in `PROGRESS.md` are checked with evidence paths.
- [ ] E1–E7 have raw evidence and a results section; any deviation from protocol is documented.
- [ ] Every simulated artifact used in E2/E3/E5/E6 has a preserved copy, hash, and measured effect.
- [ ] Every figure/table in the report regenerates from `evidence/` and `analysis/` outputs.
- [ ] Evidence manifest hashes verify; screenshots exist and match their run timestamps.
- [ ] A clean reset and redeploy is demonstrated; reproducible numeric outputs match.
- [ ] Markdown, HTML, and PDF report versions exist and agree.
- [ ] A final QA review confirms no unsupported claims, no fabricated data, no real-world attack material, and no credential capture.

---

## 11. Out of Scope and Limitations (Planned)

- No live vishing/telephony, SMS/smishing, physical tailgating, baiting devices, or RFID cloning; these are covered only in taxonomy/tabletop discussion.
- No real human-subject experiment; E5 uses synthetic agents.
- No operational SET usage, exploit payloads, malware, or credential-harvesting assets.
- Synthetic corpus and illustrative cost/prevalence assumptions limit external validity.
- Lab environment is single-host Docker/k3d, not a production network or multi-tenant cluster.
