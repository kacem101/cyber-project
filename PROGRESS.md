# Progress Tracker — Social Engineering Laboratory

**Companion plan:** [`PLAN.md`](PLAN.md)  
**Last updated:** 2026-12-28 16:05 +01:00  
**Current phase:** Phase 8 complete (C8); program complete  
**Overall progress:** 9 / 9 checkpoints complete (C0–C8)

> Update rule: only tick a box when the deliverable exists and its path is recorded. Record every run, deviation, and blocker in the logs at the bottom. Never delete history; strike through or annotate superseded items.

---

## 1. Status Legend

| Symbol | Meaning |
|---|---|
| `[ ]` | Not started |
| `[~]` | In progress |
| `[x]` | Complete; evidence path recorded |
| `[!]` | Blocked or needs decision |

In tables: `DONE`, `WIP`, `TODO`, `BLOCKED`, `N/A`.

---

## 2. Locked Decisions

| Date | Decision | Source |
|---|---|---|
| 2026-12-24 | Run full derived program E1–E7 with Docker Compose + k3s (k3d), evidence pack, and professional report | User approval |
| 2026-12-24 | Academic-lab boundary: synthetic `.test` domains, internal-only network, no real users/domains/brands, no credential capture, no malware, no operational SET | User approval + plan |
| 2026-12-24 | "Payload proof" = preserve exact simulated attack artifacts (subject, headers, body, URLs, timing, generator version) and their measured effects; not harmful payloads or credential-harvesting pages | Clarified interpretation recorded in `PLAN.md` §2.4 |
| 2026-12-24 | Report formats: PDF + HTML + Markdown | User choice |
| 2026-12-24 | Cover: clean English cover, no unfinished placeholders | User choice |
| 2026-12-24 | Existing `eh-range` cluster and existing containers remain untouched; use Compose project `se-lab` and k3d cluster `se-soc` | Environment baseline |
| 2026-12-24 | No operational SET; architecture-only review | Source report §4.3 + plan |
| 2026-12-24 | Resource caps: 8 GiB Docker memory ceiling, lean stack, no ELK/Wazuh (`se-soc`: 1 server, 0 agents, Traefik/ServiceLB/metrics-server disabled) | Environment baseline + plan |
| 2026-12-24 | E5 uses synthetic agents, not human subjects; explicitly labeled in the report | Protocol + report |
| 2026-12-24 | Protocol v1.0 frozen before any experiment execution; thresholds frozen before held-out test evaluation | `docs/experiment-protocol.md`, `evidence/raw/e3/thresholds.json` |
| 2026-12-24 | Source claim audit: `1 − (1 − 0.03)^200 = 99.7739%`, below the claimed 99.8%; smallest `n` reaching 99.8% is 205 | `docs/source-audit.md`, `evidence/analysis/e4_results.json` |
| 2026-12-24 | Evidence manifest excludes only itself, Python bytecode caches, and the agent-tooling runtime directory `.github/modernize/` | `scripts/collect-evidence.py` |

---

## 3. Checkpoint Board

| ID | Checkpoint | Status | Completed (UTC/local) | Evidence / notes |
|---|---|---|---|---|
| C0 | Plan and tracking established | **DONE** | 2026-12-24 01:31 +01:00 | `PLAN.md`, `PROGRESS.md` |
| C1 | Governance, protocol, source audit, baseline | **DONE** | 2026-12-24 | `docs/rules-of-engagement.md` v1.0, `docs/source-audit.md`, `docs/experiment-protocol.md` v1.0, `evidence/raw/env/baseline.json` |
| C2 | Compose lab built and healthy | **DONE** | 2026-12-24 | `lab/compose.yaml` (project `se-lab`, internal-only network `10.77.0.0/24`, no published ports), services and tool sources under `lab/` |
| C3 | Isolation and reversibility verified | **DONE** | 2026-12-24 | `evidence/raw/e1/` (35/35 probes, published-ports audit, 13/13 reset/redeploy checks) |
| C4 | E2 auth and E3 detection corpus complete | **DONE** | 2026-12-24 | `evidence/raw/e2/`, `evidence/raw/e3/`, `evidence/analysis/e2_results.json`, `evidence/analysis/e3_results.json` |
| C5 | E5 awareness telemetry complete | **DONE** | 2026-12-24 | `evidence/raw/e5/` (9,969 raw events; 360/360 cells), `evidence/analysis/e5_results.json`, E5 screenshots |
| C6 | k3s SOC detection-to-response loop verified | **DONE** | 2026-12-24 | `evidence/raw/e6/`, `evidence/analysis/e6_results.json`, 4 E6 replay screenshots, 15 NetworkPolicy probes (14 pass, 1 documented DNS residual) |
| C7 | E4 models and E7 tabletop complete | **DONE** | 2026-12-24 | `evidence/analysis/e4_results.json`, `evidence/analysis/e7_results.json`, `docs/e7-case-study-matrix.md` (32/32 checks) |
| C8 | Report, evidence pack, QA complete | **DONE** | 2026-12-24 | `report/report.md`, `report/report.html`, `report/report.pdf`; `evidence/manifest.json`; `report/appendix-artifacts.md`; `scripts/verify_evidence.py`; `README.md` |

---

## 4. Detailed Checklist

### Phase 0 — C0: Plan and Tracking

- [x] C0.1 Read all 27 pages of `Social_Engineering_Report.pdf` and inventory testable claims
- [x] C0.2 Record source finding: report has no executable labs; derive experiments E1–E7; flag 99.8% discrepancy
- [x] C0.3 Confirm scope, boundary, formats, cover style with user
- [x] C0.4 Write `PLAN.md` (architecture, experiments, evidence standards, risks, acceptance)
- [x] C0.5 Create `PROGRESS.md` with checkpoint tracker and logs

### Phase 1 — C1: Governance and Pre-Registration

- [x] C1.1 `docs/rules-of-engagement.md` v1.0 (academic authorization, synthetic-only boundary, allowed/prohibited actions, teardown rules)
- [x] C1.2 `docs/source-audit.md` (claim → experiment traceability, SET exclusion, 99.8% numerical discrepancy)
- [x] C1.3 `docs/experiment-protocol.md` v1.0 (E1–E7 pre-registration, thresholds, seeds, metrics, acceptance)
- [x] C1.4 `evidence/raw/env/baseline.json` (tool versions, existing container/cluster inventory, Docker memory)
- [x] C1.5 Project scaffold and exclusion policy recorded in `scripts/collect-evidence.py`
- [x] C1.6 Protocol v1.0 frozen and hashed in `evidence/manifest.json` before execution

### Phase 2 — C2: Compose Lab Build (`se-lab`)

- [x] C2.1 `lab/compose.yaml`: internal-only `se-lab-net` (`10.77.0.0/24`), static IP plan, no `ports:` mappings, resource limits
- [x] C2.2 `dns` (CoreDNS) authoritative zones for `acme-lab.test`, `acme-l4b.test`, `partner-lab.test`; no external forwarder
- [x] C2.3 `mailpit` internal SMTP/API reachability verified
- [x] C2.4 `mail-gateway` (Postfix + Rspamd milter), local relay only
- [x] C2.5 SPF/DKIM/DMARC records and locally generated synthetic keys in `lab/configs/` and `lab/secrets/`
- [x] C2.6 `sender-legit` (10.77.0.40) and `sender-sim` (10.77.0.99) fixtures
- [x] C2.7 `portal` benign click/report endpoints with no credential fields
- [x] C2.8 `policy-engine`: auth header parsing, Rspamd score extraction, D1/D2/D3 decisions, JSONL event log
- [x] C2.9 `browser-capture` Playwright helper
- [x] C2.10 Clean reset/redeploy proof implemented as `scripts/reset_redeploy.py` (13/13 checks; adapted name from draft plan)
- [x] C2.11 Baseline and lab state recorded under `evidence/raw/env/` and `evidence/raw/e1/`

### Phase 3 — C3: E1 Isolation and Reversibility

- [x] C3.1 Egress probes from untrusted/portal roles recorded in `evidence/raw/e1/probes.jsonl`
- [x] C3.2 Host-to-lab ingress probes on all lab IPs/ports (no published ports)
- [x] C3.3 Required internal flows verified: sender → gateway → mailpit, clients → portal, all → DNS
- [x] C3.4 Role-separation mapping vs source Table 5.1 documented in the report
- [x] C3.5 E1 probe matrix rendered from `evidence/raw/e1/probes.jsonl` in the report
- [x] C3.6 Clean reset and redeploy verified (`evidence/raw/e1/reset_redeploy_check.json`)
- [x] C3.7 Residual observations recorded and classified

### Phase 4 — C4: E2 Authentication and E3 Detection

- [x] C4.1 Strict DMARC/alignment and look-alike/partner domain policies verified
- [x] C4.2 E2 canonical cases A–E sent through the live gateway; raw `.eml`, delivered copies, gateway events preserved
- [x] C4.3 Mailpit screenshots captured for direct spoof and look-alike cases
- [x] C4.4 All 5 E2 cases match pre-registered expectations; 7/7 policy checks pass
- [x] C4.5 Synthetic corpus generator implemented in `lab/tools/app/builder.py` (adapted path from draft `lab/corpus/`)
- [x] C4.6 Development (300) and held-out test (500) corpora generated, hashed, and frozen before tuning
- [x] C4.7 Development set evaluated; D1/D2/D3 primary and cost-optimal thresholds frozen in `evidence/raw/e3/thresholds.json`
- [x] C4.8 Held-out test set sent/evaluated once against frozen thresholds
- [x] C4.9 `analysis/detection_roc.py`: AUC, bootstrap CIs, partial TPR, confusion matrices, cost curve, per-family errors, prevalence metrics
- [x] C4.10 `evidence/analysis/e2_results.json`, `evidence/analysis/e3_results.json`, CSVs, and report figures generated

### Phase 5 — C5: E5 Awareness Telemetry

- [x] C5.1 Portal pages finalized (notice with click/report actions, training module, report confirmation; no input fields or credential prompts)
- [x] C5.2 Synthetic-agent runner (`lab/tools/app/bots.py`) with seeds, arms, cycles, replications; every action posted through portal HTTP endpoints
- [x] C5.3 Full matrix executed (2 arms × 60 agents × 6 cycles × 30 replications = 21,600 planned decisions)
- [x] C5.4 Raw portal log (`evidence/raw/e5/portal_events.jsonl`): 9,969 events (9,967 simulation + 2 demo), 360/360 cells populated, no duplicates/dropouts
- [x] C5.5 Playwright screenshots captured (`evidence/screenshots/e5_*`; transcript `evidence/transcripts/ui_capture_20261224T012845Z.json`)
- [x] C5.6 `analysis/awareness_metrics.py`: per-arm/cycle rates, replication rates, Welch treatment effects, figures/tables

### Phase 6 — C6: k3s SOC Loop (`se-soc`)

- [x] C6.1 k3d cluster `se-soc` created (1 server, 0 agents; Traefik/ServiceLB/metrics-server disabled); existing `eh-range` untouched
- [x] C6.2 Namespaces `soc` and `sim-untrusted`; default-deny NetworkPolicies with narrow allows
- [x] C6.3 Alloy, Loki, Grafana, Alertmanager, responder, enforcement API deployed with resource limits
- [x] C6.4 Pod readiness/state captured in `evidence/raw/e6/`
- [x] C6.5 NetworkPolicy probes: 14/15 pass; one documented residual (untrusted pod DNS resolution of external names via cluster CoreDNS)
- [x] C6.6 Alloy → Loki log shipping verified; replay confirmed 8 live-phase events in Loki (`live_count_15m = 8`)
- [x] C6.7 LogQL alert rules (`LiveDmarcFailure`, `LiveLookalikeDomain`), Alertmanager route, and responder logic frozen
- [x] C6.8 Live trigger: 8 fresh events (`phase=live`) → Loki ingestion → both alert rules fired → webhook → responder quarantine
- [x] C6.9 Enforcement API lookup verified quarantine for `10.77.0.99` and `acme-l4b.test`; end-to-end latency measured
- [x] C6.10 Four replay screenshots captured via temporary `127.0.0.1` port-forwards (Grafana, Alertmanager, responder, enforcement)
- [x] C6.11 Probe evidence and replay manifests recorded in `evidence/raw/e6/`

### Phase 7 — C7: E4 Models and E7 Tabletop

- [x] C7.1 `analysis/susceptibility_loss.py` with frozen seeds/parameters
- [x] C7.2 Analytic grid and Monte Carlo validation (72 points × 50,000 trials; max abs error 0.00585) and 99.7739% discrepancy verified
- [x] C7.3 Expected-loss scenarios, control comparisons, and tornado sensitivity in `evidence/analysis/e4_*`
- [x] C7.4 E4 report section tables generated from result JSON only
- [x] C7.5 E7 case-study tabletop matrix completed (Twitter 2020, RSA 2011, Google/Facebook BEC)
- [x] C7.6 Recommendation traceability table completed (9 recommendations with evidence/status)
- [x] C7.7 E4/E7 numbers and citations verified (`evidence/analysis/e7_results.json`: 32/32 checks)

### Phase 8 — C8: Report, Evidence Pack, Verification

- [x] C8.1 `scripts/collect-evidence.py` → `evidence/manifest.json`
- [x] C8.2 `scripts/build_appendices.py` → `report/appendix-artifacts.md` (E2 all 5, E3 9 representatives, E6 all 8)
- [x] C8.3 Report figures generated from evidence (`analysis/report_figures.py`, 8 PNGs + `report/figures/manifest.json`)
- [x] C8.4 `report/report.md` built from `report/report.src.md` + appendix (`scripts/build_report.py`)
- [x] C8.5 `report/report.html` and `report/report.pdf` rendered (`scripts/render_report.py`; pandoc 3.8.3 + Playwright Chromium)
- [x] C8.6 `scripts/verify_evidence.py` built and passing
- [x] C8.7 Reproducibility verified (`scripts/reproducibility_analysis.py` → `evidence/analysis/reproducibility_check.json`; reset/redeploy 13/13)
- [x] C8.8 Fresh-eyes QA pass: traceability, limitations, benign boundary checks
- [x] C8.9 Final `README.md` and demo/reproduction runbook written
- [x] C8.10 All checkpoints complete; final session log entry and handoff summary recorded below

---

## 5. Experiment Tracker

| ID | Experiment | Protocol frozen | Run complete | Analysis complete | Evidence hashed | Report written |
|---|---|---|---|---|---|---|
| E1 | Isolation, role separation, reversibility | DONE | DONE | DONE | DONE | DONE |
| E2 | Email authentication canonical cases | DONE | DONE | DONE | DONE | DONE |
| E3 | Detection ROC / cost trade-off | DONE | DONE | DONE | DONE | DONE |
| E4 | Susceptibility + expected loss | DONE | DONE | DONE | DONE | DONE |
| E5 | Awareness telemetry | DONE | DONE | DONE | DONE | DONE |
| E6 | k3s detection-to-response loop | DONE | DONE | DONE | DONE | DONE |
| E7 | Case-study tabletop + synthesis | DONE | DONE | DONE | DONE | DONE |

---

## 6. Simulated Artifact ("Payload Proof") Tracker

Full verbatim artifacts and measured effects are in `report/appendix-artifacts.md` and `report/report.md` §7; raw files are under `evidence/raw/`; all hashes are in `evidence/manifest.json`.

| Artifact set | Exp. | Count | Raw artifact path | Measured effect | In appendix |
|---|---|---|---|---|---|
| Canonical authentication messages A–E | E2 | 5 `.eml` | `evidence/raw/e2/artifacts/` | Pre-registered SPF/DKIM/DMARC and D1/D2/D3 decisions matched 5/5; 7/7 policy checks | §7.2 (all 5, verbatim) |
| Development corpus | E3 | 300 `.eml` | `evidence/raw/e3/corpus/dev/artifacts/` | Threshold selection only (ham 150 / phish 150) | Summary; thresholds derived |
| Held-out test corpus | E3 | 500 `.eml` | `evidence/raw/e3/corpus/test/artifacts/` | D3 AUC 1.000; D1/D2 AUC 0.748; family errors, cost curve | §7.3 (9 representative, verbatim) |
| Benign portal pages | E5 | 3 page types | `lab/tools/app/portal.py`; `evidence/screenshots/e5_*` | Synthetic-agent click/report decisions across 360 cells; no credential fields | §7.4 |
| Live-phase trigger messages | E6 | 8 `.eml` | `evidence/raw/e6/live/artifacts/` | Both LogQL alerts fired; 2 verified quarantines; latencies 6.5 s webhook→verified / 41.0 s send→verified | §7.5 (all 8, verbatim) |
| E1, E4, E7 | — | — | `evidence/raw/e1/`, `evidence/analysis/e4_results.json`, `evidence/analysis/e7_results.json` | No attack artifacts (isolation probes, numeric models, tabletop analysis) | Summary table |

---

## 7. Environment Baseline (pre-implementation)

Recorded 2026-12-24; full machine-readable baseline in `evidence/raw/env/baseline.json`.

| Item | Value |
|---|---|
| Working directory | `C:\Users\dellL\OneDrive\Documents\cyber-project` |
| Source PDF | `Social_Engineering_Report.pdf` (27 pages, 210,869 bytes, LaTeX/pdfTeX, created 2026-12-20) |
| OS shell | Windows, PowerShell (`pwsh`) |
| Docker client/server | 28.3.2 / 28.3.2 (Docker Desktop, overlay2) |
| Docker resources | 22 CPUs, 7.485 GiB memory visible |
| Host resources | 15.5 GiB RAM, 22 logical CPUs, ~34.6 GiB free on `C:` |
| kubectl client | v1.32.2 |
| k3d | Installed; existing cluster `eh-range` (1 server, 0 agents) |
| Helm | Installed |
| Compose | `docker compose` / `docker-compose` installed |
| Python | 3.10 with numpy, pandas, matplotlib, python-docx |
| Node.js | Installed; Playwright browsers used for report rendering |
| Browsers | Chrome and Edge installed; Playwright Chromium available |
| PDF tools | `pdftotext`, `pdfinfo` installed |
| SET | Not installed; architecture-analysis only, no operational use |
| Existing containers | `k3d-eh-range-*`, `opencode-litellm`, etc. — not modified |

Known baseline observations:

- Existing containers use roughly 2+ GiB of Docker memory (including `k3d-eh-range-server-0` ~990 MiB and `opencode-litellm` ~991 MiB). New stack is resource-capped.
- CoreDNS/k3s DNS: existing Docker/k3d DNS was not reconfigured globally; lab DNS changes remain inside the `se-lab` network and manifests.

---

## 8. Deviations and Decisions Log

| Date / time | Type | Entry | Impact / follow-up |
|---|---|---|---|
| 2026-12-24 01:13 | Source audit | PDF read in full; contains no executable labs or lab guide | Derived experiments E1–E7; documented in `PLAN.md` |
| 2026-12-24 ~01:25 | Source audit | Eq. 7.1 with p=0.03, n=200 gives 99.7739%, which does not exceed 99.8% | Verified in E4; documented with exact calculation and smallest `n` reaching 99.8% = 205 |
| 2026-12-24 01:30 | Scope | User approved full program, PDF+HTML+MD, clean English cover | Locked in `PLAN.md` |
| 2026-12-24 01:30 | Scope | User requested proof of attacks/payloads and effects; interpreted as exact synthetic artifacts + measured effects, within no-credential/no-malware boundary | `PLAN.md` §2.4; artifact appendix |
| 2026-12-24 01:31 | Tracking | Created `PLAN.md` and `PROGRESS.md`; C0 complete | Begin C1 |
| 2026-12-24 | Architecture | E3 corpus generator implemented at `lab/tools/app/builder.py` rather than draft path `lab/corpus/` | Equivalent function; recorded for traceability |
| 2026-12-24 | Architecture | Clean reset/redeploy implemented as `scripts/reset_redeploy.py` rather than draft PowerShell name | 13/13 checks pass |
| 2026-12-24 | E4 result | Exact `1 − (1 − 0.03)^200 = 99.7739%` is below the 99.8% claim; smallest `n` reaching 99.8% at p=0.03 is 205 | Reported as a numerical correction, not a confirmation |
| 2026-12-24 | E3 result | D2 dev cost-optimal threshold (0.099999) is quarantine-all on dev and on test alike (dev TPR=FPR=1.0; test cost 950 vs 252 per 1,000 at 5% prevalence) | Cause is the prevalence mismatch — selected at the dev split's 50% prevalence, scored at 5% — not a dev-to-test behavior change; frozen thresholds retained |
| 2026-12-24 | E6 result | One NetworkPolicy residual: `sim-untrusted` can resolve external names via cluster CoreDNS | Documented, not hidden; 14/15 probes match expectations |
| 2026-12-24 | E6 observation | Loki single-binary uses emptyDir; 8 live-phase events re-ingested via Alloy pod restart during replay | Replay confirmed `live_count_15m = 8`; preserved live-phase events remain evidence |
| 2026-12-24 | Reporting | Manifest excludes agent-tooling runtime `.github/modernize/` (not project evidence) | `scripts/collect-evidence.py` and `scripts/verify_evidence.py` use identical exclusion |
| 2026-12-24 | Reporting | Report build pipeline: manifest → build_report → render_report → final manifest; §11.3 tables match final manifest | `scripts/verify_evidence.py` checks agreement |

---

## 9. Blockers / Open Questions

| ID | Item | Owner | Status | Notes |
|---|---|---|---|---|
| — | None (as of 2026-12-24 program baseline) | — | — | No blockers in the synthetic-only lab baseline; known limitations are documented in the report |
| PENDING-1 | **Kali SET experiment & Kali Social Engineering Tool** | User | **TODO (NOT DONE)** | Added 2026-12-28: Kali Linux SET (Social-Engineer Toolkit) experiment and Kali Social Engineering Tool demonstrations are **not done yet**. Keep theory/conceptual chapter markers (`[SCREENSHOT: ...]`) clearly noted as pending until completed. |

Documented limitations carried into the report:

- Lab-scale synthetic corpus and deterministic gateway, not a real-world detection benchmark.
- E5 synthetic agents are a behavioural model, not human-subject evidence.
- E6 external-DNS residual and emptyDir Loki store (replay-dependent) are explicitly documented; E6 alert rules ignore D3, so the D3-flagged `e6-live-05` was flagged but not contained.
- E3 D2 cost-optimal threshold is quarantine-all on both splits; its test cost gap illustrates base-rate (prevalence) sensitivity of cost-selected thresholds, not dev-to-test overfitting.

---

## 10. Session Log

### 2026-12-24 — Session 1

- 01:13–01:25 — Read PDF metadata and extracted full text with `pdftotext`; reviewed all 27 pages, references, figures, and equations.
- 01:25 — Checked available tools and environment (Docker, kubectl, k3d, Helm, Python, browser, PDF tools); inventoried existing containers and k3d cluster.
- 01:26–01:31 — Clarified scope with user via questions; locked E1–E7 scope, academic-lab boundary, artifact-proof interpretation, report formats, and cover style.
- 01:31 — Wrote `PLAN.md`; created `PROGRESS.md`; marked C0 complete.

### 2026-12-24 — Sessions 2–final (consolidated)

- Completed C1 governance: rules of engagement v1.0, source audit, experiment protocol v1.0 frozen, environment baseline captured.
- Built `se-lab` Compose stack (8 services, internal-only network, no published ports) and verified E1 isolation: 35/35 probes pass, published-ports audit pass, clean reset/redeploy 13/13 checks.
- Completed E2 (5 canonical cases, 7/7 policy checks, Mailpit screenshots) and E3 (300 dev + 500 held-out `.eml` artifacts; frozen thresholds; held-out ROC/cost/family analysis).
- Completed E5 synthetic-agent telemetry (21,600 planned decisions; 9,967 simulation events + 2 demo events excluded; 360/360 cells; 3 screenshots).
- Built `se-soc` k3d cluster and SOC stack; completed E6 live trigger (8 events → 2 alerts → 2 verified quarantines), latency measurement, 15 NetworkPolicy probes (14 pass, 1 DNS residual), Loki replay, and 4 UI screenshots.
- Completed E4 models (72-point grid × 50,000 Monte Carlo trials; expected-loss scenarios; tornado sensitivity) and E7 tabletop (3 cases, 9 recommendations, 32/32 checks).
- Built appendix, 8 figures, Markdown/HTML/PDF report, evidence manifest, reproducibility checks, and final verification script.
- Finalized `README.md` and this tracker; ran final manifest/build/render/verify pipeline.

### 2026-12-24 — Report regeneration

- 22:20–22:24 — User-requested report regeneration: re-ran `scripts/build_appendices.py`, `analysis/report_figures.py`, `scripts/collect-evidence.py`, `scripts/build_report.py`, `scripts/render_report.py`, `scripts/collect-evidence.py` (final), and `scripts/verify_evidence.py`.
- Regenerated `report/appendix-artifacts.md`, 8 PNG figures + `report/figures/manifest.json`, `report/report.md`, `report/report.html`, and `report/report.pdf`; refreshed `evidence/manifest.json` to match the new report hashes.
- Verification: 113/113 checks pass, exit code 0. Updated report output hashes in §12.

### 2026-12-24 — Review verification, consistency pass, and case-file redesign (latest version)

- Verified the delivered tree against the six review issues. Confirmed present: D2 quarantine-all/prevalence account (§1/§6.3/§8.1), E1 loopback positive-control canary run on `127.0.0.1:18025` with raw output (`evidence/raw/e1/host_ingress_127_probe.json`) and §6.1 text, E6 flagged-but-not-contained account (§6.6), E2 Case D policy-1 threshold wording, and the Figure 3 y-label fix. Verifier baseline: 139/140 (manifest missing the new `tests/test_verify_evidence.py`).
- Closed the remaining consistency gaps: §8.2 E3 ("failed on test" → quarantine-all/prevalence mismatch), §8.2 E6 and §1 E6 bullet (alerts ignore D3; e6-live-05 flagged but not contained), §6.3 dev paragraph (dev TPR = FPR = 1.0 stated), E2 "Thresholds in force" block + §4.3 design note, summary-table E6 row/verdict, README/PROGRESS "collapse" wording, e7 machine-check renamed (`E3_D2_cost_optimal_quarantine_all_on_both_splits`), pandoc provenance made build-time-dynamic.
- Dollar handling hardened: `scripts/build_report.py` escapes `$` in every generated header/cell and in evidence-derived prose; double-escapes removed; `scripts/render_report.py` disables `tex_math_dollars` (this pandoc version pairs even escaped `\$` across pipe-table cells into math spans); `scripts/verify_evidence.py` gained the no-unescaped-`$` check. All tables and prose render literal dollars.
- Document redesign to the "Social Engineering Research File" case-file template: rewrote `report/report.css` (kraft cover `#e0cbb0`, cream pages `#f1eee7`, ink `#141414`, violet `#8a6bb9`, tan `#c2a98a`; C059 serif headlines; letter-spaced small-caps labels; black table header bars; hairline rows; cream figure plates; case-card blockquote; case-file footer) and rebuilt the cover in `scripts/render_report.py` (meta fields, "Synthetic Only" stamp, torn-paper collage plate) plus a dark full-width contents sheet; restyled all 8 figures to the ink/tan/violet palette on cream plates (`analysis/report_figures.py`), including the corrected Figure 2 note re-added below the axes.
- Rebuilt everything (figures → appendices → manifest → report → render → manifest → verify): 141/141 checks pass, exit code 0; visual check of the rebuilt PDF (cover, dark contents, summary/E2/E4 tables, figures, footer) done page by page before delivery. Updated report output hashes in §12.

### 2026-12-25 — Case-file redesign v2 (exact template tokens, square edges)

- User supplied the design as HTML (`Social Engineering Research File (1).html`, a pdf2htmlEX capture of the Canva template) and asked to remove the round edges and re-do the report in that design. The previous pass had approximated the tokens; this pass reads the template's own design-system pages from the captured text layer and follows the exact spec: Sand `#e0cbb0`, Tan `#d3c0a6`, Night `#141416`, Paper `#f2efea`, Ink `#0f0f10`, Violet `#8a6ab8` (accent, sparing); Playfair Display Bold display/headings; Source Sans body with 1.5 leading; bold wide caps field names; TBL-A dark-header / TBL-B tan-header table rules; "two inks and one accent" chart rule.
- New renderer `scripts/casefile_render.py` transforms the pandoc DOM into the case-file anatomy with `border-radius: 0 !important` on every element (all edges square): template cover page (kicker + hairline, five meta fields with hairlines filled from the report's own cover data, rotated square stamp, extracted template collage art, Playfair title, verbatim lede, PRETEXT/CHANNEL/PAYLOAD/OUTCOME tag row), full-night contents sheet with resolved page numbers (`target-counter`), per-section named pages carrying the running kicker + case-file footer, sand body pages, TBL-A/TBL-B table headers, cream figure plates with violet FIG tags, night keycards with violet edge, full-night §11 (Reproduction, Environment, and Evidence Manifest), and a night end sheet (extracted shield art, verbatim §10 closing sentence, sign-off fields).
- Fonts embedded and instanced to static weights with fonttools (`report/fonts/`): Playfair Display 700/900, Source Sans 3 400/600/700 + italics. Template raster art extracted from the design PDF with alpha masks merged (`report/design/collage.png`, `report/design/shield.png`).
- Pipeline re-run end to end (build_report → render_report → casefile_render → collect-evidence → verify_evidence): manifest now 1,805 files (adds the case-file outputs, fonts, design art, and the new renderer); report.md manifest-summary tables refreshed to the new counts; **141/141 checks pass, exit code 0**.
- Visual check of `report/casefile.pdf` (69 pages A4) against the template, page by page: cover, contents, §1 opener with TBL-A summary, §6 opener with TBL-B probe log, figure plates, night §11, end sheet. TOC page numbers, kickers, and footers verified in extracted text; no near-blank pages; no placeholders.
- Contrast pass (user follow-up): template violet `#8a6ab8` measures only 2.76:1 on Sand, so emphasized text moved to contrast-checked shades — `#523c8b` (5.61:1 on Sand/Paper) on light pages and `#b9a1e2` (8.11:1 on Night) on dark pages. All `<strong>` keywords and finding lead-ins now render violet; verdict cells and whole VERDICT columns are wrapped in violet (`span.vf`); list markers and FIG tags use the same shades. Muted text raised for contrast: field labels .6→.82, cover lede .78→.9, TOC lede/end note .72→.88, captions .62→.8, row hairlines .35→.42, running kicker/footer .55→.72. Verified programmatically (violet pixel counts on §1/§6/night pages) and visually on the §1 opener; 141/141 checks re-passed and hashes updated.
- Readability pass (user follow-up): body copy enlarged 10pt→11pt and text pushed to pure black (`#000` for body/headings; muted alphas raised again — captions/figcaptions .8→.92, field labels .82→.95, cover lede .9→.96, TOC/end notes .88→.96, TOC page numbers .8→.92, running kicker/footer .72→.85; code-chip background .12→.16, table hairlines .42→.5). Small text bumped for legibility: table cells 9→9.5px, headers 8→8.5px, captions/figcaptions 8.5→9px, code 8.2→8.8px, pre 8→8.5px, keycard 9.5→10px, cover fields 9.5→10px, TOC titles 12.5→13px. **All table headers now black**: TBL-B long-record tables switched from the tan header band (`Tan` bg / ink text) to a black band (`Night` bg / paper text, 1.5pt Tan bottom edge keeps the template accent; dark-page variant `#1e1d23`). Document reflows 69→76 pages A4; TOC page numbers auto-resolved; no near-blank pages; no placeholders; violet-emphasis pixel checks still present; visual check of the §6 opener (black TBL-B header) and §1 body page; **141/141 checks re-passed** and hashes updated.

### 2026-12-28 — Merged latest changes & pending Kali/SET note

- Copied 44 new/updated files (16 new + 28 changed; 0 deleted) from `C:\Users\dellL\Downloads\cyber-project-latest-merged\cyber-project-latest (1)` into `C:\Users\dellL\OneDrive\Documents\cyber-project` (including `report/casefile.html`, `report/casefile.pdf`, `report/design/`, `report/fonts/`, 4 conceptual figures, `scripts/casefile_render.py`, updated reports/figures/scripts, and `tests/test_verify_evidence.py`).
- **Pending note (not done):** Kali Linux SET (Social-Engineer Toolkit) experiment and Kali Social Engineering Tool are **not done yet**.
- Initialized Git repository on `main`, refreshed `evidence/manifest.json`, ran `scripts/verify_evidence.py`, and committed the current state.

---

## 11. Next Actions (Immediate)

1. **Pending — Not Done:** Complete the **Kali SET experiment** and **Kali Social Engineering Tool** demonstration/screenshots (currently pending; not yet executed in this repository).
2. For any future change, re-run the pipeline in `README.md` and `scripts/verify_evidence.py` before re-delivering.

---

## 12. Handoff / Completion Summary

- **Final report files:** pandoc intermediates `report/report.md` + `report/report.html` + plain render `report/report.pdf`; delivered design outputs `report/casefile.html` + `report/casefile.pdf` (see hashes below; also recorded in `evidence/manifest.json`)
- **Evidence manifest:** `evidence/manifest.json` (generated by `scripts/collect-evidence.py`; 1,805 files; full per-file SHA-256/byte inventory; excludes itself, `.github/modernize/`, and Python bytecode caches)
- **Reproducibility result:** `evidence/analysis/reproducibility_check.json` — E2–E6 re-runs identical after removing volatile timestamp keys; CSV byte-identical; reset/redeploy 13/13; E1 re-probe 35/35 identical outcomes
- **Final verification:** `python scripts/verify_evidence.py` — 141/141 checks pass, exit code 0 (manifest integrity and tree coverage, anchor hashes, artifact counts and `.test`-only/benign-content boundary, E1 loopback canary run, formula arithmetic and the D2 quarantine-all/prevalence account, figures, report Markdown/HTML/PDF consistency, no unescaped `$`)
- **Design system (v2, exact template spec, all edges square):** `report/casefile.html/pdf` built by `scripts/casefile_render.py` in the "Social Engineering Research File" template anatomy — Sand `#e0cbb0` ground, Tan `#d3c0a6` panels/header rows, Night `#141416` dark pages and key blocks, Paper `#f2efea` plates and text on dark, Ink `#0f0f10` headlines/body, Violet `#8a6ab8` accent; Playfair Display Bold display/headings, Source Sans 3 body/field names (bold wide caps); template cover (kicker + hairline, five hairline meta fields, rotated square stamp, template collage art, Playfair title, verbatim lede, four-tag footer row); night contents sheet with page numbers; named-page running kickers + "Social Engineering Research File / Page N" footer; TBL-A dark-header and TBL-B tan-header tables with hairline rows; cream figure plates with violet FIG tags; night keycards with violet edge; night §11; night end sheet with shield art and verbatim closing sentence. `border-radius: 0` enforced globally.
- **Outstanding limitations:** lab-scale synthetic corpus; E5 synthetic agents (not human subjects); documented E6 residuals (external DNS; alert rules ignore D3 so the flagged `e6-live-05` was not contained) and replay-dependent Loki store; E3 D2 quarantine-all cost threshold and its 50%→5% prevalence mismatch; source claim 99.7739% < 99.8%
- **Boundary confirmation:** all domains synthetic `.test`; internal-only lab networks; no real users, brands, or credentials; no harmful payloads or operational SET; existing `eh-range` cluster and unrelated containers untouched
- **Report output hashes:**
  - `report/report.md` — `11d819628ee9d8a821c3586d83f09695f3127f423652c7c378283e4b9aaf3f85` (200,638 bytes)
  - `report/report.html` — `59261063e4ff3eb8ca9cab9e061b8719fc034432d5424b62b92721ae422a7e72` (1,442,357 bytes)
  - `report/report.pdf` — `cd38320aebf89269cb3c5f994a71e174405e76ac393c6ab7646d6ba96a223f8f` (3,274,673 bytes)
  - `report/casefile.html` — `ca4febcbfd1c0944fdc25c5948e85b5c947f451ea681d13cea0c40ad326d990d` (1,440,323 bytes)
  - `report/casefile.pdf` — `ec426db7c8d32eeb84aabdba6adf7edf48754354ea8def4dbdd1b6c68598870d` (2,205,070 bytes)
  - `scripts/casefile_render.py` — `faf28176ae7b08087e597c0cdab09334a899789719c2e0c1bec1ea41d7db280f` (19,486 bytes)
  - `report/figures/manifest.json` — `28267eba24f61f767f447c496295322dc98ad22db21970921666aaa5283e6444` (2,893 bytes)
