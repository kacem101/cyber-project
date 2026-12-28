# Rules of Engagement and Safety Boundary

**Project:** Social Engineering Laboratory — experimental validation of claims in `Social_Engineering_Report.pdf`  
**Version:** 1.0 (frozen 2026-12-24)  
**Environment:** Local Windows host, Docker Desktop, dedicated Compose project `se-lab`, dedicated k3d cluster `se-soc`  
**Authorization basis:** Authorized academic course laboratory. The operator controls all simulated principals, infrastructure, domains, and data.

---

## 1. Authorization Statement

This engagement is an authorized, self-contained academic laboratory. No third-party systems, networks, accounts, or individuals are in scope. All simulated attacks, lures, and defensive controls are created and operated by the project team inside infrastructure owned and controlled by the operator.

Nothing in this project authorizes testing against:
- the host institution's production network or devices;
- public email providers, domains, DNS zones, or brand assets;
- real employees, students, or any other person;
- any system not explicitly created by this project.

## 2. In-Scope Assets

| Asset | Scope |
|---|---|
| Compose project `se-lab` | Internal-only Docker network `se-lab-net` (10.77.0.0/24), no published ports |
| Synthetic domains | `acme-lab.test`, `acme-l4b.test`, `partner-lab.test` (reserved `.test` TLD) |
| Lab services | CoreDNS, Postfix/Rspamd gateway, Mailpit, policy engine, portal, synthetic senders, log/bot tools |
| k3d cluster `se-soc` | Dedicated k3s cluster for Loki, Alloy, Grafana, Alertmanager, responder, enforcement API, and probe pods |
| Evidence and analysis | Local files under `evidence/`, `analysis/`, `report/`, `lab/`, `k3s/` |
| Browser capture | Headless local Chrome accessing only lab services through loopback-only capture paths |

Out of scope and not to be touched: the existing `k3d` cluster `eh-range`, existing `ctf-northbridge-*` containers, `opencode-litellm`, Terraform MCP containers, and any other pre-existing workload on the host.

## 3. Allowed Activities

- Creating synthetic users, email messages, link-only lures, and benign training notices from scratch.
- Sending those messages only inside the internal lab network through the lab's own SMTP gateway.
- Configuring local SPF, DKIM, DMARC, content scoring, look-alike detection, alerting, and simulated quarantine actions.
- Deliberately testing isolation by attempting prohibited network connections from lab containers and observing failures.
- Using trusted `.test` domains whose private DKIM keys are generated locally for this lab only.
- Capturing screenshots, logs, headers, hashes, and timing data as evidence.

## 4. Prohibited Activities

- Real phishing, social engineering, or contact with any real person.
- Real brand, domain, or identity impersonation.
- Credential collection: no password/secret input fields, no credential-harvesting pages, no keyloggers, no session-token capture.
- Malware, exploit code, weaponized attachments, reverse shells, or C2.
- Operational use of the Social-Engineer Toolkit (SET) or similar offensive payload tooling. SET is reviewed conceptually only, per Section 4.3 of the source report.
- Configuring any lab workload to use real external infrastructure as a relay, resolver, target, or exfiltration destination.
- Removing or weakening isolation controls to make an experiment easier. Deviations must be documented and approved in the progress log.

## 5. Data and Privacy Rules

- All data is synthetic. Do not include real names, email addresses, phone numbers, student IDs, or personal data.
- Use role-based synthetic identities such as `agent-c-001` or `it-support@acme-l4b.test`.
- Artifacts are retained only for evidence and reproducibility. They must remain inside the project folder.
- Every simulated artifact included in the report's "Attack Artifacts and Effects" appendix is benign and remains non-functional outside the isolated lab.
- The report must state clearly that E5 synthetic agents are not human subjects and that all findings are lab-bounded.

## 6. Isolation Requirements

1. Docker Compose network must be `internal: true`, with no `ports:` mappings.
2. Lab containers must not reach public IPs, public DNS, the host LAN, or Docker host services. Probes must confirm this before attack-simulation experiments run.
3. k3s workloads must be covered by default-deny NetworkPolicies with narrow allows; untrusted probe pods must not reach SOC services.
4. Reverse DNS, SPF, DKIM, and DMARC resolution must be answered only by the lab CoreDNS server with no external forwarder.
5. If temporary host access is needed for screenshots, it must bind only to `127.0.0.1`, be documented, and be removed immediately after capture. Isolation tests must be conducted without any such capture path active.

## 7. Experiment Controls

- Pre-registered protocol: `docs/experiment-protocol.md` must be frozen before held-out test execution.
- Held-out test data must not be used for feature, weight, or threshold selection.
- All thresholds, weights, generation parameters, and seeds are recorded in the protocol and code.
- The source report's claims are tested, not assumed; discrepancies are reported.
- Raw logs are append-only. Derived files go under clearly separated paths.

## 8. Evidence and Teardown

- Raw output goes to `evidence/raw/<experiment>/`; screenshots to `evidence/screenshots/`; rendered transcripts to `evidence/transcripts/` (clearly labeled as rendered).
- `evidence/manifest.json` records path, size, SHA-256, UTC timestamp, experiment, and source for every artifact.
- Teardown consists of `docker compose -p se-lab down -v --remove-orphans`, `k3d cluster delete se-soc`, and removal of temporary capture processes. Each teardown/reset is logged with UTC time and post-reset verification.
- The existing `eh-range` cluster must still exist and remain unmodified at project completion.

## 9. Incident / Deviation Handling

If any prohibited access, real-world leakage, or unintended host exposure occurs:
1. Stop the affected experiment immediately.
2. Tear down the affected service/network.
3. Record the event, scope, and remediation in `PROGRESS.md` deviations log.
4. Report it in the final report's limitations section.
5. Resume only after the isolation control is verified again.

## 10. Acknowledgement

By executing the protocol, the operator confirms that this is an authorized academic laboratory and agrees to operate only synthetic, internal, defensive-oriented experiments as defined above.
