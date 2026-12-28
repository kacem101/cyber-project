# Source Report Audit and Traceability

**Source:** `Social_Engineering_Report.pdf`  
**Metadata:** 27 pages, 210,869 bytes, PDF 1.5, LaTeX/pdfTeX, created 2026-12-20, 12 references.  
**Audit date:** 2026-12-24

---

## 1. What the Source Contains

The document is a conceptual research report for a Social Engineering course. It contains:

- **Chapter 1:** background, problem statement, six objectives, scope/limitations, structure.
- **Chapter 2:** Cialdini's six principles; four-phase lifecycle (reconnaissance, hook, play, exit, Figure 2.1); attack taxonomy (Table 2.1); threat actor motivations.
- **Chapter 3:** conceptual tooling landscape (OSINT, awareness platforms, page/payload toolkits such as SET, physical kits); governance and PTES/NIST SP 800-115 references; comparison table (Table 3.1).
- **Chapter 4:** SET overview and architecture; explicit exclusion of operational procedures (Section 4.3); defender takeaways (Section 4.4).
- **Chapter 5:** isolated laboratory design principles, network segmentation (Figure 5.1), role separation (Table 5.1), session governance.
- **Chapter 6:** three public case studies (Twitter 2020, RSA 2011, Google/Facebook BEC) and comparison table (Table 6.1).
- **Chapter 7:** layered defense architecture (Figure 7.1); SPF/DKIM/DMARC discussion; susceptibility model (Eq. 7.1); expected-loss model (Eq. 7.2); detection TPR/FPR/ROC discussion (Eq. 7.3); click-through and reporting metrics; controls mapped to lifecycle (Table 7.1).
- **Chapter 8:** findings, five recommendations, limitations and future work; AI-assisted social engineering noted as future work.

### 1.1 Critical finding

The report contains **no executable experiments, lab guide, datasets, commands, or step-by-step exercises**. Its scope is deliberately conceptual, and Section 4.3 explicitly states that operational SET procedures are excluded.

Accordingly, this project does not "run the PDF's experiments"; it builds a pre-registered experimental program that tests the report's formal and architectural claims.

---

## 2. Testable Claims and Experimental Mapping

| ID | Source claim / artifact | Testable form | Experiment | Notes |
|---|---|---|---|---|
| S1 | Isolation requires no path between lab and production/public networks (Ch. 5) | Internal-only network, no published ports, blocked egress/ingress; k3s default-deny policies | E1 | Includes reversibility and role-separation checks |
| S2 | SPF/DKIM/DMARC let a gateway verify authorized sending domains (Section 7.1) | Local gateway outcomes for valid, spoofed, forged-DKIM cases | E2 | Synthetic zones only |
| S3 | Authentication alone does not address look-alike domains or compromised legitimate accounts (Section 7.1) | Look-alike domain with valid own auth passes authentication; needs content/URL/display-name policy | E2, E3 | Case D and P3/P4 corpus families |
| S4 | Section 4.4: because SET emails are operator-authored, header authentication is "disproportionately effective" | Partially testable: effective against direct spoofing, not against valid look-alike/compromised sender auth | E2, E3 | Report nuance documented; see Section 5 below |
| S5 | Detection tuning trades TPR against FPR along an ROC curve (Section 7.4, Eq. 7.3) | ROC/AUC/cost curves for three detectors on a held-out synthetic corpus | E3 | Synthetic data limitation explicit |
| S6 | Eq. 7.1: `P(at least one compromise) = 1 - (1 - p)^n` | Analytical vs Monte Carlo over `(p, n)` grid | E4 | Includes verification of report's numeric example |
| S7 | Eq. 7.2: `E[Loss] = P(at least one) * I * (1 - c)` | Scenario and sensitivity analysis | E4 | `I`, `c` illustrative |
| S8 | Click-through declines and reporting rises over training cycles (Section 7.5) | Telemetry pipeline + synthetic behavioral model with control/training arms | E5 | Not human-subject evidence |
| S9 | Layered defense: gateway auth -> filtering -> SIEM correlation -> response -> feedback (Figure 7.1) | Live k3s log pipeline, LogQL alert, Alertmanager, responder, enforcement API | E6 | Simulated SOC stack |
| S10 | Case studies show failure at human decision points (Ch. 6) | Tabletop mapping to lifecycle, lever, control gaps | E7 | No reenactment |
| S11 | Recommended controls (Table 7.1; Section 8.2) | Evidence-linked traceability and prioritization | E7 | Distinguish tested vs untested controls |

---

## 3. Numerical Audit Items

### 3.1 Susceptibility example (Section 7.2)

Source text: *"for p = 0.03 and n = 200, the probability of at least one successful compromise exceeds 99.8%"*.

Exact calculation:

```text
1 - (1 - 0.03)^200 = 1 - 0.97^200 = 1 - 0.0022612410 = 0.9977387590 = 99.7739%
```

- 99.7739% is less than 99.8%, so the word "exceeds" is incorrect.
- For `p = 0.03`, the smallest integer `n` with `P >= 0.998` is `n = 205` (not 200); E4 computes this programmatically (`report_example.smallest_n_reaching_99_8pct = 205`).
- This is a small numerical/rounding error and does not change the qualitative point that organizational risk rises steeply with headcount.
- E4 verifies the calculation programmatically and reports the finding.

### 3.2 Other formula checks

- Eq. 7.3 definitions: `TPR = TP / (TP + FN)`, `FPR = FP / (FP + TN)` — standard detection-rate and false-positive-rate definitions; implemented directly in E3.
- Eq. 7.2: at `c = 1`, expected loss is zero; at `c = 0`, expected loss equals `P * I`. Model is linear in `c`; E4 explores sensitivity and caveats (real controls are not perfectly independent or uniformly effective).

---

## 4. Case Studies (Public Record Only)

These facts come from the source report and its cited public references; E7 uses only this material.

| Case | Channel | Lever | Outcome per report |
|---|---|---|---|
| Twitter (2020) | Vishing / phone pretext impersonating IT staff | Authority | Credentials and MFA codes disclosed; internal admin tool access; high-profile account takeovers |
| RSA (2011) | Low-volume spear-phishing email with spreadsheet attachment | Curiosity / low scrutiny (subject "2011 Recruitment Plan") | Employee opened attachment from Junk folder; SecurID seed database compromise |
| Google/Facebook (2013–2015) | Business email compromise / fraudulent invoices impersonating vendor | Routine/trust in business process | Over $100M in fraudulent payments before detection |

Source gap: the report provides no controlled data on detection rates, training effect sizes, or control costs. Our experiments use synthetic data and illustrative parameters; they do not estimate real-world effect sizes.

---

## 5. Audit of Section 4.4 and Authentication Claims

Section 4.4 argues that because SET-generated emails are authored by the operator rather than sent from a compromised legitimate mail server, SPF/DKIM/DMARC checks are "disproportionately effective against this class of simulated and real-world attack alike."

Nuance to test in E2/E3:

- Authentication is effective against **direct domain spoofing** from unauthorized infrastructure when the domain publishes an enforcing DMARC policy.
- It does **not** stop a look-alike domain whose own SPF/DKIM/DMARC are valid (Case D), nor a message sent from a compromised legitimate account/domain that passes authentication (corpus family P4).
- The source report partly acknowledges this in Section 7.1 ("they do not address look-alike domains or compromised legitimate accounts"). Our experiments quantify the gap in a lab setting: D1 (auth-only) versus D2 (content score) versus D3 (layered policy).

No source conclusion is treated as established until tested; negative or mixed results will be reported.

---

## 6. SET Handling

- SET is not installed, configured, or operated. Section 4.3 of the source report explicitly excludes operational SET walkthroughs.
- The lab's own synthetic senders and policy engine stand in for the *architectural* pattern only (artifact generation -> delivery -> listener/reporting), with no credential collection and no payloads.
- The only mail artifacts created are benign notification-style messages with `.test` links. They are preserved verbatim in the artifact appendix as "payload proof" with measured effects.

---

## 7. Source Limitations Carried into This Project

1. No primary empirical data in the source; all quantitative examples are illustrative.
2. No cost figures, base rates, or human-subject results in the source.
3. Case-study descriptions are brief and secondary; E7 does not add new incident facts.
4. The source's future-work note on AI-assisted social engineering (synthetic voice, LLM pretexts) is out of scope; no voice or LLM-generated lures are tested.
