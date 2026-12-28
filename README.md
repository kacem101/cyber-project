# Social Engineering Laboratory

Merged course report (theory + experimental halves) and evidence pack for a pre-registered, synthetic-only study of email authentication, detection trade-offs, susceptibility modelling, awareness telemetry, and a detection-to-response loop.

**Boundary:** academic laboratory only. All domains are synthetic `.test` domains, all hosts are on internal lab networks, and no real users, brands, credentials, or operational SET procedures are used. "Payload proof" means the exact preserved synthetic artifacts and their measured effects, not harmful payloads.

## Deliverables

| Path | What it is |
|---|---|
| `report/report.md` | Final Markdown report of the merged submission (chapters 1–8 + References + Appendix A artifact appendix) |
| `report/report.html` | Self-contained styled HTML report with 8 embedded data-URI figures |
| `report/report.pdf` | A4 PDF with cover, table of contents, 8 figures, and page footer |
| `report/figures/manifest.json` | SHA-256, byte size, description, and sources for each figure |
| `report/appendix-artifacts.md` | Generated "Attack Artifacts and Effects" appendix |
| `evidence/manifest.json` | Full SHA-256 inventory of the delivered project tree |
| `evidence/raw/` | Raw evidence (`.eml` artifacts, gateway/portal/SOC events, captures, transcripts) |
| `evidence/analysis/` | Derived JSON/CSV results from the analysis scripts |

## Program at a glance

| Exp. | Topic | Headline result |
|---|---|---|
| E1 | Lab isolation, role separation, reversibility | 35/35 probes pass; published-ports audit passes (8/8 no host ports); loopback positive-control canary run on `127.0.0.1:18025` recorded; clean reset/redeploy 13/13 |
| E2 | Email authentication canonical cases | 5/5 canonical cases match pre-registered SPF/DKIM/DMARC and policy outcomes (provisional `policy-1` thresholds D1 0.5, D2 5.0, D3 5.0) |
| E3 | Detection performance and cost | D3 AUC 1.000; D1/D2 AUC 0.748; D2 dev cost-optimal threshold is quarantine-all on both splits (selected at 50% dev prevalence, scored at 5%) |
| E4 | Susceptibility and expected loss | 72-point grid × 50,000 trials; exact `1 - (1 - 0.03)^200 = 99.7739%`, below the 99.8% claim; smallest `n` reaching 99.8% is 205 |
| E5 | Awareness telemetry (synthetic agents) | 21,600 planned decisions reconciled; cycle-6 treatment minus control: CTR −10.39 pp, reporting +20.72 pp |
| E6 | k3s detection-to-response loop | 8 live events → 2 verified quarantines; 6.5 s webhook→verified / 30.7 s first-Loki-ingest→verified; alert rules ignore D3 (D3-flagged `e6-live-05` flagged but not contained; live decision allow under policy-1); NetworkPolicy 14/15 with one documented external-DNS residual |
| E7 | Case-study tabletop and synthesis | 3 cases, 9 recommendations, 32/32 traceability checks pass |

E5 uses synthetic agents, not human subjects. See `report/report.pdf` for the full narrative, limitations, and evidence references. Chapters 1–4 and 6 carry the conceptual/theory half (including the SET chapter, whose demonstrations are specified with pending `[SCREENSHOT: ...]` markers); chapters 5, 7, and 8 carry the implemented laboratory and its results.

## Repository layout

- `lab/` — Docker Compose project `se-lab` (`lab/compose.yaml`), internal-only network, service configs, mail gateway, portal, policy engine, synthetic agent runner, capture helper, local synthetic DKIM keys.
- `k3s/` — `se-soc` k3d manifests (namespaces, NetworkPolicies, Loki, Alloy, Grafana, Alertmanager, responder, enforcement API) and SOC tool code.
- `analysis/` — deterministic analysis and figure scripts (`e2_auth.py`, `detection_roc.py`, `susceptibility_loss.py`, `awareness_metrics.py`, `siem_metrics.py`, `e7_synthesis.py`, `report_figures.py`).
- `scripts/` — probes, reset/redeploy, UI capture, reproducibility runner, evidence collector, appendix builder, report builder, renderer, and verifier.
- `evidence/` — `raw/` (source of truth), `analysis/` (derived outputs), `screenshots/`, `transcripts/`, and `manifest.json` (report figures live under `report/figures/`).
- `report/` — report source and outputs, stylesheet, generated appendix, and figures.
- `docs/` — rules of engagement, source audit, frozen experiment protocol, and E7 case-study matrix.
- `PLAN.md` / `PROGRESS.md` — master plan and completion tracker.

## Reproduce and verify

Run from the repository root. The Compose stack and `se-soc` cluster are assumed deployed per `lab/compose.yaml` and `k3s/manifests/` (see report §11.2). Existing clusters and containers, including `eh-range`, are never modified.

```text
docker compose -p se-lab up -d
python scripts/run_e1_probes.py           # E1 probe suite -> evidence/raw/e1/
python scripts/reset_redeploy.py          # clean reset/redeploy proof
python analysis/e2_auth.py                # E2 results
python analysis/detection_roc.py evaluate # E3 held-out test evaluation
python analysis/susceptibility_loss.py    # E4 analytic + Monte Carlo + loss model
python analysis/awareness_metrics.py      # E5 reconciliation + rates + effects
python analysis/siem_metrics.py           # E6 metrics from raw evidence
python analysis/e7_synthesis.py           # E7 tabletop + traceability + 32 checks
python scripts/reproducibility_analysis.py
python scripts/collect-evidence.py        # evidence/manifest.json
python scripts/build_appendices.py        # report/appendix-artifacts.md
python analysis/report_figures.py         # report/figures/*.png + manifest.json
python scripts/build_report.py            # report/report.md
python scripts/render_report.py           # report/report.html + report/report.pdf
python scripts/verify_evidence.py         # final machine verification
```

Report rendering requires pandoc 3.8.3 and Playwright with Chromium. `scripts/verify_evidence.py` exits 0 only when all manifest, artifact, formula, figure, and report-consistency checks pass.

## Manifest exclusions

`evidence/manifest.json` records every project file except itself, Python bytecode caches, and the agent-tooling runtime directory `.github/modernize/` (not project evidence).
