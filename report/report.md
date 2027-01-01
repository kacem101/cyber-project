---
title: "Social Engineering: Foundations, Tooling, and an Experimental Detection Laboratory"
date: "1 January 2027"
lang: en
---

# 1. Introduction

## 1.1 Background and motivation

Information security programs have historically concentrated resources on technical controls: firewalls, intrusion detection systems, encryption, and patch management. Yet a substantial share of successful breaches does not originate from a defeated technical control at all, but from a manipulated human decision [1]. Social engineering (SE) is the practice of exploiting psychological tendencies, trust relationships, and organizational routines to induce a target to perform an action, or disclose information, that benefits an attacker [2]. Because SE bypasses technical defenses by operating on the human layer of a system, it is frequently the lowest-cost, highest-yield path into an otherwise well-defended network.

## 1.2 Problem statement

Despite widespread awareness of phishing and pretexting as categories of attack, organizations continue to underestimate the structured, repeatable methodology that underlies most SE campaigns. Treating SE as a collection of ad-hoc tricks, rather than as a lifecycle with identifiable phases, limits the effectiveness of both training programs and technical countermeasures. This report addresses that gap by presenting SE as a formal process grounded in psychological theory, analyzing the tooling and defensive architectures that surround it, and — beyond the purely conceptual treatment — measuring how those architectures actually behave when they are implemented and attacked in a controlled laboratory.

## 1.3 Objectives

This report pursues the following objectives:

1. To describe the psychological principles that make social engineering effective.
2. To formalize the social engineering attack lifecycle and present a taxonomy of attack categories.
3. To situate well-known open-source tooling, such as SET, within the context of authorized, lawful penetration testing, without reproducing operational attack procedures.
4. To describe how isolated laboratory environments are architected for the safe study of these techniques, and to document that architecture at both the conceptual (virtual-machine) and implemented (container) level.
5. To present quantitative models for phishing susceptibility and detection performance.
6. To analyze organizational defenses and derive practical recommendations.
7. To test the testable claims, numerical models, and defensive architecture above by implementing a pre-registered, synthetic-only detection laboratory (experiments E1–E7) and reporting what was measured, including negative and correcting results.

## 1.4 Scope, limitations, and merged components

This report is scoped deliberately to the conceptual, architectural, and defensive dimensions of social engineering. It does not include executable attack payloads, step-by-step exploitation commands, credential-harvesting page templates, or any other artifact that could be used directly to conduct an unauthorized attack. Where tools such as SET are discussed, the treatment is limited to their documented purpose, high-level architecture, and role within a supervised, authorized engagement. Readers seeking hands-on command sequences for a specific course lab should consult their instructor and the course's official lab guide, which is designed to be delivered under direct supervision.

**Team and merged components.** This submission is authored by **Medjitna Belkacem**, **Yakoubi Ahmed Mounssif**, **Harnane Sami Youcef**, **Cherfaoui Abderahim**, **Reffas Chouaib**, and **Bekkas Yahia Abdeldjalil**. It merges a conceptual/theory component (chapters 2, 3, 4, 6, and the conceptual parts of chapters 5 and 7), a pre-registered experimental detection laboratory (E1–E7 of chapters 5 and 7, executed and frozen on 24 December 2026), and a supervised Kali Linux (WSL2) SET session executed on 1 January 2027 (§4.1–§4.6). The merged report was originally assembled on 25 December 2026 and updated on 1 January 2027 to incorporate the Kali/WSL2 SET evidence pack. Chapter 7 keeps the experimental content close to its original form, and the theory chapters were edited only where the merge required it.

**Untested scope (explicit).** The automated detection laboratory (E1–E7) exercises only the email and web channels with synthetic data. Vishing, smishing, physical tailgating, baiting devices, RFID cloning, quid pro quo pretexting, and watering-hole attacks are **not tested**: they appear in the taxonomy of §2.3 and in the case-study tabletop of §7.10 (E7) as untested or tabletop-only entries, never as measured results. The separate supervised Kali/WSL2 SET session of chapter 4 was executed on 1 January 2027 with seven genuine screenshots (`set_01`–`set_07`, §4.6) and one loopback SMTP capture log (`evidence/raw/set/smtp_debug_log.jsonl`); note honestly that `set_05` captures only loopback `GET /` (200) and `GET /favicon.ico` (404) requests with no `POST` credential submission visible in frame, and `set_06` shows the SMTP delivery prompts and completion line with menu selection and body scrolled above the frame.

## 1.5 Report structure

Chapter 2 introduces the psychological foundations and formal lifecycle of social engineering attacks, together with a classification taxonomy. Chapter 3 discusses the landscape of social engineering tooling at a conceptual level. Chapter 4 focuses specifically on SET: its documented architecture, its installation requirements and interface, and two fully specified practical demonstrations in the isolated lab. Chapter 5 describes the isolated laboratory environment — the conceptual virtual-machine design and the implemented container/k3s architecture actually used by the experimental program. Chapter 6 discusses illustrative, publicly documented case studies and maps them honestly to the experiments of this project. Chapter 7 analyzes detection, prevention, and quantitative risk: the conceptual defense architecture and models, followed by the pre-registered experimental program (E1–E7) that tests them, with all results. Chapter 8 concludes with findings, evidence-linked recommendations, limitations, and future work covering both the theory and the experimental halves. Appendix A reproduces every simulated attack artifact verbatim ("payload proof").

---

# 2. Social Engineering Fundamentals

## 2.1 Psychological basis of social engineering

Social engineering attacks succeed because they exploit well-documented cognitive heuristics rather than software vulnerabilities. Cialdini's model of influence identifies six principles that are routinely observed in SE pretexts [3]:

- **Reciprocity** — a target who receives something (even something trivial) feels obliged to return the favor.
- **Commitment and consistency** — once a target has taken a small action, they are more likely to continue a line of behavior consistent with it.
- **Social proof** — targets look to the behavior of others (e.g., "everyone else in the department already filled this out") to decide how to act.
- **Authority** — targets comply more readily with requests that appear to come from a figure of authority (a manager, IT administrator, or auditor).
- **Liking** — targets are more easily persuaded by people they find likable or similar to themselves.
- **Scarcity** — urgency and limited availability ("your account will be locked in 10 minutes") short-circuit deliberate evaluation.

These principles are not mutually exclusive; a single pretext (for example, a spoofed message from "IT Support" warning of imminent account suspension) frequently combines authority and scarcity simultaneously. The experimental program of chapter 7 operationalizes the *scarcity* and *authority* analogues only as surface features of synthetic messages (urgency phrases, deadline language, display-name branding); no psychological principle is measured in humans, because the human-layer experiment (E5) uses synthetic agents, not people.

## 2.2 The social engineering attack lifecycle

Hadnagy's four-phase model formalizes the social engineering process as reconnaissance, hook, play, and exit [1], illustrated in Figure 1.

![Figure 1. The social engineering attack lifecycle: reconnaissance, hook, play, and exit, with a feedback loop into future campaigns. Conceptual diagram redrawn in this project's figure style from the source report's Figure 2.1.](figures/fig_se_lifecycle.png)

1. **Reconnaissance** involves passive and active open-source intelligence (OSINT) gathering: organizational charts, job postings, social media activity, and technical footprinting, to identify plausible pretexts and likely targets.
2. **Hook** is the initial point of contact, where the attacker establishes the pretext and begins building rapport or urgency.
3. **Play** is the exploitation phase, where the target performs the desired action — clicking a link, disclosing a credential, or granting physical access.
4. **Exit** is a controlled disengagement that avoids raising suspicion and, in sophisticated campaigns, preserves the option of returning to the same target later.

The lifecycle is the organizing device used throughout this report: the case studies of chapter 6 are mapped phase by phase, the recommended controls of §7.1 are mapped to the phase they interrupt, and the experimental program tests defenses that act on the email-layer portion of the hook and play phases.

## 2.3 Classification of social engineering attacks

Table 2.1 presents a taxonomy of common SE attack categories, distinguishing the delivery channel from the underlying psychological mechanism. The final column records — honestly and up front — how much of each category this project's laboratory actually covers, so that no reader mistakes the scope of the evidence in chapter 7.

| Category | Description | Primary channel | Coverage in this project's laboratory |
|---|---|---|---|
| Phishing | Mass or semi-targeted fraudulent messages impersonating a trusted sender | Email | **Tested** (synthetic email corpus; E2, E3) |
| Spear phishing | Highly targeted phishing using information specific to the victim | Email | **Email layer only** (partner-sender family P4 in E3); no human targets |
| Whaling | Spear phishing targeting senior executives | Email | Untested (taxonomy/tabletop only) |
| Vishing | Voice-based pretexting, often impersonating support staff or authority | Telephone / VoIP | **Untested** (tabletop only; E7 case analysis) |
| Smishing | Phishing delivered via SMS or messaging apps | SMS / messaging | **Untested** (taxonomy only) |
| Pretexting | Fabricated scenario used to extract information or access | In-person / phone | **Untested** (tabletop only) |
| Baiting | Enticing a victim with a physical or digital lure (e.g., infected media) | Physical / digital | **Untested** (including baiting devices) |
| Tailgating | Following an authorized person through a physical access control point | Physical | **Untested** |
| Quid pro quo | Offering a service or benefit in exchange for information or access | Phone / in-person | **Untested** (taxonomy only) |
| Watering hole | Compromising a site frequented by the target population | Web | **Untested** (taxonomy only) |

Only the first two rows correspond to anything the laboratory exercised, and even there the "victim" is a policy engine and a synthetic-agent population, not a person. Every later chapter that cites a taxonomy category states which rows it is actually using.

## 2.4 Attacker motivation and threat actor profiles

Motivations range from financially driven cybercrime to state-sponsored espionage conducted by advanced persistent threat (APT) groups, as well as insider threats and hacktivism. The sophistication of the pretext, the duration of the campaign, and the selectivity of targeting typically scale with the resources and motivation of the threat actor [4]. The laboratory models none of these actors directly: its synthetic senders are two fixed roles (an authorized sender and a simulated-unauthorized sender), and the case studies of chapter 6 are the report's only window into real actor behavior.

---

# 3. Social Engineering Tooling: A Conceptual Overview

## 3.1 Purpose of tooling in authorized engagements

Social engineering tooling exists to help authorized penetration testers and red teams simulate realistic attack scenarios in a structured, repeatable, and measurable way, under a signed scope of engagement. Tooling does not create new attack techniques; it automates and standardizes delivery mechanisms (crafting messages, cloning page structure, tracking interaction) that a skilled attacker could otherwise perform manually. Understanding the landscape of this tooling at a conceptual level is therefore useful for defenders, because it clarifies what artifacts (headers, URLs, page structure, timing patterns) a detection system should be built to recognize. That framing is exactly how this project uses tooling: chapter 7 measures how well a layered detection pipeline recognizes the artifacts that such tooling would produce.

## 3.2 Categories of tooling

- **Reconnaissance / OSINT frameworks** aggregate publicly available information (employee names, email formats, technology stack) to support pretext design.
- **Campaign management platforms** (including commercial, defensively oriented awareness-training products) schedule simulated phishing sends, track click-through and submission rates, and generate training metrics for employees who interact with a simulated lure. The E5 telemetry pipeline of chapter 7 implements the measurement half of this category — event capture, reconciliation, and rate computation — with synthetic agents.
- **Payload / page-generation toolkits** such as SET, discussed in chapter 4, provide a menu-driven interface for standing up common attack scaffolding (e.g., a cloned login page) inside an authorized lab or engagement.
- **Physical social engineering kits** include tools for lock bypass, RFID cloning, and badge replication, used in authorized physical penetration tests. This category is untested in this project (§1.4).

## 3.3 Governance: why scope and authorization matter

Any tool in this category is dual-use: identical functionality supports either a legitimate, client-authorized security assessment or an unauthorized attack, depending entirely on consent and legal authorization. Industry standards such as the Penetration Testing Execution Standard (PTES) and the authorization requirements embedded in frameworks like the National Institute of Standards and Technology (NIST) SP 800-115 guidance treat written scope authorization as a precondition for any engagement, not a formality [5]. This report accordingly discusses tool architecture and purpose rather than operational command sequences, which fall outside an academic report's legitimate scope and are properly taught, if at all, through direct supervised instruction. Chapter 5 implements the same principle technically: the laboratory's rules of engagement (§5.4) are the academic analogue of a signed scope statement.

## 3.4 Comparison of tool categories

Table 3.1 compares the four tool categories at the conceptual level.

| Category | Primary use | Typical operator |
|---|---|---|
| OSINT frameworks | Target and pretext research | Red team / analyst |
| Awareness-training platforms | Measuring organizational susceptibility | Security / HR team |
| Payload & page toolkits (e.g., SET) | Scaffolding authorized simulations | Authorized pentester |
| Physical SE kits | Physical access testing | Authorized physical tester |

---

# 4. The Social-Engineer Toolkit (SET)

## 4.1 Installation and lab prerequisites

The Social-Engineer Toolkit (SET) is an open-source Python framework first released by TrustedSec, designed to assist authorized penetration testers in simulating social engineering attack vectors [6]. It is distributed with its own documented installer and is available as a package in the Kali Linux penetration-testing distribution's repository [15]. The project's documented installation requirements are: a Linux environment (macOS support is documented as experimental; Windows is supported only through WSL), Python 3.11 through 3.13 for the current documented release, and either the Kali distribution package (`apt install set`) or an install from the source repository into a Python virtual environment; the console is launched with the `setoolkit` command [6]. The toolkit's own documentation states that it is intended for authorized social-engineering assessments only, with explicit permission and scope [6].

The prerequisites used by this project go beyond the package requirements, because the demonstration environment must satisfy the same three design principles as every other exercise in this report (§5.1): **isolation** (no path between the lab and any production or public network), **containment** (any artifact generated in the lab stays inside it), and **reversibility** (the environment is restored to a known-clean state afterwards). Concretely, the demonstration environment is the course's Kali Linux instance running under Windows Subsystem for Linux 2 (WSL2) on the same Windows host as the experimental program of chapter 7, with WSL2 configured in **mirrored networking mode** (`networkingMode=mirrored` in `.wslconfig`). No reinstall and no reconfiguration are required; the session starts from verification:

1. Kali is verified in place — `cat /etc/os-release` shows the Kali release, and `which setoolkit` confirms the SET package (installed only if absent with `sudo apt update && sudo apt install set -y`). The Kali release and SET version are recorded from the `setoolkit` version banner at launch time.
2. Under mirrored networking, Windows and Kali share `localhost`: a listener SET starts on `127.0.0.1` inside Kali is reachable from the Windows browser at `http://localhost` — no `netsh portproxy`, no WSLg, and no WSL IP lookup. Port 80 is freed before launch (a local Apache service, if any, is stopped and `ss -antpl | grep ":80"` must return nothing). If mirrored-mode loopback delivery is blocked by the Hyper-V firewall, exactly one inbound rule allowing TCP/80 for the WSL virtual machine is added (by the supervisor, from an elevated PowerShell) — no other ports are opened and no WSL restart beyond that is needed.
3. The "victim" is the Windows browser on the same host, and the target identity is a local dummy login page created for the exercise and served by Kali itself on `127.0.0.1:8080` — no real brand, domain, or site is ever cloned or contacted, no email leaves the host, and any attempted external connection is blocked or documented and the step stopped (§4.4).
4. Instructor/supervisor sign-off on the configuration before and after the session, mirroring the session governance of §5.4.

**Authorization and execution status.** The rules of engagement that governed the automated experimental program (E1–E7, chapter 7) explicitly prohibited operational offensive tooling, and SET was not installed, configured, or operated during E1–E7 (§5.4). The two demonstrations in §4.3 and §4.4 were run in a separate supervised Kali Linux (WSL2 mirrored networking) session on **1 January 2027**, confirming **Kali GNU/Linux Rolling `2026.2`** (`kali-rolling`), binary `/usr/bin/setoolkit`, and **SET `8.1.3` (codename `'Maverick'`)**. All seven genuine session screenshots (`set_01`–`set_07`) and the loopback SMTP debug capture (`evidence/raw/set/smtp_debug_log.jsonl`) are embedded and indexed in §4.6, with viewport limitations noted accurately wherever a frame omits scrolled prompts, the browser URL bar, or a `POST` submission body.

![Figure S1. Kali (WSL2) verification — `cat /etc/os-release` showing Kali GNU/Linux Rolling 2026.2 (`kali-rolling`) and `which setoolkit` returning `/usr/bin/setoolkit`.](../evidence/screenshots/set_01_os_release_setoolkit.png)

## 4.2 Documented architecture and menu structure

At a high level, SET's publicly documented architecture is organized into attack-vector modules, each addressing a different delivery channel: spear-phishing email generation, web-based page scaffolding, infectious-media generation, and integration hooks for third-party exploitation frameworks [6]. Each module follows a common internal pattern of (1) collecting operator-supplied parameters through its menu interface, (2) generating the relevant artifact (a message, a page, a payload wrapper), and (3) optionally starting a listener process to capture target interaction [6].

SET is organized as a menu-driven console application rather than a single command, reflecting its purpose as a scaffold for many distinct attack-simulation modules rather than one fixed procedure. After launch, the documented top-level menu presents numbered entries of the form: 1) Social-Engineering Attacks, 2) Fast-Track Penetration Testing, 3) Third Party Modules, 4) Update the Social-Engineer Toolkit, 5) Update SET configuration, and 6) Help, credits, and about [6]. The Social-Engineering Attacks collection contains the vector groups relevant to this report — spear-phishing/email delivery and the web-attack vectors that include page cloning — each of which then walks the operator through the collect-parameters → generate-artifact → start-listener pattern described above. The features this report relies on for its demonstrations are exactly two: the page-cloning scaffolding of the web-attack vectors and the email-delivery module of the spear-phishing vector; infectious media and third-party exploitation-framework integration are documented features but are out of scope here (§1.4).

![Figure S2. SET 8.1.3 ('Maverick') main menu in the Kali (WSL2) console after accepting the terms of service, showing top-level entries 1)–6) and 99) Exit (plus a harmless `Can't pickle local object` banner warning).](../evidence/screenshots/set_02_main_menu.png)

## 4.3 Practical demonstration 1: website cloning with the credential harvester (Kali/WSL2)

**Execution status: executed on 1 January 2027 (partial capture in `set_05`).** This demonstration was executed in the supervised Kali/WSL2 mirrored-networking session on 1 January 2027 using synthetic target credentials and the local dummy page (`scripts/set_lab_assets/dummy_login.html`). Captures `set_03`–`set_05` document the session; note explicitly that `set_05` shows only `GET /` (`200`) and `GET /favicon.ico` (`404`) requests and does **not** contain a `POST` request or captured credential body in frame, and `set_04` crops out the browser URL bar.

**Objective.** Show, at an educational level and entirely inside the isolated lab, what SET's page-cloning scaffolding does: it reproduces the visual structure of a page the operator supplies, serves it to a target VM on the internal lab network, and records the interaction — so that defenders can learn what such a page looks and behaves like, and what gives it away.

**Demonstration topology (as actually used).** The Kali (WSL2) instance of §4.1 with mirrored networking: SET runs inside Kali and its credential-harvester listener binds to port 80 on `127.0.0.1`; the "victim" browser is the Windows browser on the same host, which reaches the listener at `http://localhost` because mirrored mode shares localhost between Windows and Kali. The page to be cloned is a local dummy login page (two input fields and a submit button, no real brand, no external content) created for the exercise in Kali's local web root and served by a local static server on `127.0.0.1:8080`; the clone source entered in SET is that local URL only, and the POST-back address for captured submissions is `127.0.0.1`. Nothing external is contacted and no traffic leaves the host.

**Step summary (no live payload content; menu path 1 -> 2 -> 3 -> 2).** The session proceeds at menu level only:

1. Verify Kali and SET, free port 80, and launch `setoolkit` per §4.1, accepting the terms of service and confirming the main menu.
2. In the SET main menu select `1` (Social-Engineering Attacks), then `2` (Website Attack Vectors), then `3` (Credential Harvester Attack Method), then `2` (Site Cloner).
3. Enter the POST-back IP `127.0.0.1` and the clone URL `http://127.0.0.1:8080` (the local dummy page); SET clones the page's front-end assets and starts the harvester listener on port 80.
4. From the Windows browser, open `http://localhost`, inspect the served page, and submit the synthetic test credentials created for the exercise — a non-real username/password pair used nowhere else.
5. Return to the SET terminal, read the captured-submission record, stop the listener, and close the session with the sign-off of §4.1.

![Figure S3. SET credential-harvester terminal showing POST-back `127.0.0.1`, clone target `http://127.0.0.1:8080`, and the harvester listener running on port 80 (earlier `1 -> 2 -> 3 -> 2` menu prompts scrolled above the frame).](../evidence/screenshots/set_03_harvester_path.png)

![Figure S4. Cloned dummy login page (`Acme Lab Portal`, yellow synthetic banner, `test-user@acme-lab.test` in username field, password blank) rendered in the Windows browser via WSL2 mirrored networking (browser URL bar cropped out of frame).](../evidence/screenshots/set_04_cloned_page_browser.png)

![Figure S5. SET credential-harvester terminal on port 80 showing loopback `GET / HTTP/1.1` (200) and `GET /favicon.ico HTTP/1.1` (404) requests at local clock `13:46:54` (UTC+1, i.e., `12:46:54Z`). Partial capture: no `POST` request or captured synthetic credential body appears in this frame.](../evidence/screenshots/set_05_captured_credentials.png)

**Observed result and what a defender should look for.** The session confirmed SET cloning the dummy page's front-end under its own port-80 listener (`set_03`), serving the synthetic `Acme Lab Portal` banner page to the Windows browser over WSL2 mirrored loopback (`set_04`), and logging loopback HTTP requests on port 80 (`set_05`, which captured only `GET /` `200` and `GET /favicon.ico` `404` — no `POST` submission appears in the preserved screenshot or in a saved harvester log). Even without relying on a credential-capture frame, the defensive reading follows §4.2's architecture: cloning any page's front-end is a low-barrier operation, so defenders should not rely on visual fidelity as a signal — what matters is where a form posts (here the harvester's `127.0.0.1` POST-back; on a real look-alike, a domain the user does not own), the absence of the genuine service's backend behavior and certificate details, and the network controls (egress filtering, DNS filtering) that make an off-host listener unreachable in any real deployment. Any credential entered on such a page must be treated as compromised, which is why phishing-resistant multi-factor authentication (§8.2, R4) reduces the value of a captured password.

## 4.4 Practical demonstration 2: phishing email simulation (Kali/WSL2)

**Execution status: executed on 1 January 2027.** This demonstration was executed in the supervised Kali/WSL2 session on 1 January 2027 against the loopback debug SMTP server (`127.0.0.1:25`), preserving both screenshots (`set_06`, `set_07`) and the exact JSONL capture record (`evidence/raw/set/smtp_debug_log.jsonl`).

**Objective.** Demonstrate the email-delivery vector end to end at menu level: an operator-authored message that points to the internally hosted clone page of §4.3, delivered only to a synthetic mailbox inside the lab, with the resulting interaction captured by SET's listener — so that the artifact chain (message → link → page → capture) can be examined the way defenders see it.

**Demonstration topology (as actually used).** The same Kali (WSL2) instance as §4.3. The email path never leaves the host: the message targets the synthetic address `victim@test.local` from the synthetic sender `attacker@test.local`, and delivery is attempted only against a local debug SMTP server started inside Kali on `localhost:25` (a debugging SMTP server that prints every received message to its terminal and delivers nothing). If the installed Python no longer ships the legacy `smtpd` module, the equivalent `aiosmtpd` debugging server is used. No real mailbox, relay, or domain is contacted; if SET attempts any external connection it is blocked, or the attempt is documented and the step stopped (§4.1).

**Step summary (no live payload content; benign spear-phishing path).**

1. Re-verify the §4.1 configuration and start the local debug SMTP server on `localhost:25`.
2. In the SET main menu select `1` (Social-Engineering Attacks), then `1` (Spear-Phishing Attack Vectors), and choose a benign template-generation path — for example the mass-email option selecting a plain, one-time-use template when prompted for a payload, or the payload-free template option. No weaponized payload, attachment, or exploit is created at any point.
3. Fill the template with the synthetic addresses (`attacker@test.local` as sender, `victim@test.local` as target), a subject and body containing no real brand assets, and no link — or only a link to the local dummy page of §4.3.
4. Attempt delivery with `localhost` as the SMTP host; the debug server's terminal output prints the generated message, which is documented (subject, body, and any link field) for the evidence manifest of §4.6.
5. Stop the debug server and the SET session; record the generated template verbatim.

![Figure S6. SET spear-phishing terminal showing `From: attacker@test.local`, display name `Lab Admin`, SMTP host `localhost:25`, no attachments, and `[*] SET has finished sending the emails` (menu selection `1 -> 1` and message body scrolled above the frame).](../evidence/screenshots/set_06_phish_template.png)

![Figure S7. Loopback debug SMTP server output on `127.0.0.1:25` showing capture `[2027-01-01T12:57:26Z]` (`MAIL FROM: <attacker@test.local> size=786`, `RCPT TO: <victim@test.local>`, SHA-256 `03f7ad8b6cd2f609ef097f42853fe2e46df6d6fe3bb896f1c3e2703456437e4c`). Startup banner shows local clock `13:50:32` (UTC+1, no `Z` suffix).](../evidence/screenshots/set_07_smtp_debug_output.png)

**Observed result and what a defender should look for.** The session confirmed the loopback email-delivery chain end to end on one host: SET transmitted a 786-byte multipart MIME message from `Lab Admin <attacker@test.local>` to `victim@test.local` over `127.0.0.1:25` (`set_06`, `set_07`), and the debug server logged the raw message verbatim in `evidence/raw/set/smtp_debug_log.jsonl` (decoded subject `Lab Security Notice`; benign base64-encoded body pointing only to `http://localhost`). The defensive reading follows §4.2 and is quantified by this project's experiments: because SET emails are authored by the operator rather than pulled from a compromised legitimate mail server, header-level authentication (SPF, DKIM, DMARC) is disproportionately effective against *directly spoofed* senders of this class [6] — E2 quarantined every direct-spoof and forged-signature case (§7.5) — but authentication is structurally blind to a look-alike domain that publishes its own valid SPF/DKIM/DMARC or to a compromised legitimate account (E2 Case D, E3 families P3/P4, §7.5–§7.6), which is why display-name, link-host, and look-alike-domain policy layers are required in addition (§8.2, R1/R2).

## 4.5 Why this report still omits raw payload content and command transcripts

A complete operational walkthrough of SET — specific menu selections, exact commands, payload configuration, listener setup, page source, or captured-credential content — would constitute a directly reusable attack procedure independent of authorization context. Because that content provides the same uplift whether the reader's intent is an authorized classroom lab or an unauthorized attack, it is excluded here, consistent with the course's expectation that hands-on tool operation is demonstrated and supervised live in the isolated lab rather than distributed as a standalone document (§1.4, §3.3). The demonstrations of §4.3 and §4.4 are therefore documented as step summaries at menu level, with no command sequences, no page HTML, and no payload configuration.

The same principle governs what both the automated experimental program and the supervised SET session preserved: "payload proof" in this project means the exact preserved *benign* artifacts and their measured effects — reproduced verbatim in Appendix A for E2/E3/E6 and logged in `evidence/raw/set/smtp_debug_log.jsonl` for §4.4 — not credential-harvesting pages, malware, or operational exploit material (§5.4). No real credential was entered or stored, and `set_05` contains no `POST` credential capture body.

## 4.6 Practical evidence manifest (completed 1 January 2027)

The supervised Kali/WSL2 session recorded its captures in `evidence/raw/set/set_manifest.json` (`generated_at_utc: 2027-01-01T12:59:56Z`, networking mode: **WSL2 mirrored**, **7/7** PNG files verified byte-for-byte against SHA-256 below). Environment confirmed from `set_01` and `set_02`: **Kali GNU/Linux Rolling `2026.2`** (`kali-rolling`), `/usr/bin/setoolkit`, **SET `8.1.3` (`'Maverick'`)**. The "Observed frame / notes" column describes strictly what is visible in each preserved PNG rather than assuming uncaptured scrollback.

| # | Capture | Observed frame / notes | Step | UTC timestamp | SHA-256 |
|---|---|---|---|---|---|
| 1 | `set_01_os_release_setoolkit.png` | `cat /etc/os-release` showing Kali Rolling `2026.2` and `which setoolkit` (`/usr/bin/setoolkit`) | §4.1 verification | `2027-01-01T12:37:42Z` | `31fff37bb50bdf1e799cc613c7e29aa81c411c3bf924c5a03e8277835d94f1e0` |
| 2 | `set_02_main_menu.png` | SET `8.1.3` (`'Maverick'`) main menu (`1)`–`6)`, `99)`); harmless `Can't pickle local object` warning | `setoolkit` launch, ToS `y` | `2027-01-01T12:39:34Z` | `632c15cd509438aa8734111f07f743b69eeeae34127a23572df81a1c34ac7e6a` |
| 3 | `set_03_harvester_path.png` | POST-back `127.0.0.1`, clone URL `http://127.0.0.1:8080`, port-80 listener active (`1 -> 2 -> 3 -> 2` scrolled above) | 1 -> 2 -> 3 -> 2 | `2027-01-01T12:45:58Z` | `72dc7e849d019ca1246bee897d690bb804b4d73d4c5cdb58d745fc391c3a515e` |
| 4 | `set_04_cloned_page_browser.png` | `Acme Lab Portal` synthetic banner, `test-user@acme-lab.test` entered (URL bar cropped out) | §4.3 step 4 | `2027-01-01T12:47:09Z` | `8ac31a34629ac2581fe47c451bf98cecd872e4d7f3c0c0c08b45bbff16ce6012` |
| 5 | `set_05_captured_credentials.png` | **Partial:** `GET / HTTP/1.1` `200` and `GET /favicon.ico HTTP/1.1` `404` only (local `13:46:54`, UTC+1); **no `POST` or captured credential body in frame** | §4.3 step 5 | `2027-01-01T12:48:44Z` | `21314a18754201846a18530467034349bc1f20faa41d17f4e5be5711fab7d92b` |
| 6 | `set_06_phish_template.png` | `attacker@test.local`, `Lab Admin`, SMTP `localhost:25`, `SET has finished sending the emails` (`1 -> 1` and body scrolled above) | 1 -> 1, benign path | `2027-01-01T12:57:54Z` | `a4b9a4c42cab4750353a44306ff8c8b134d8e6d5489dc2349d84fd9063231269` |
| 7 | `set_07_smtp_debug_output.png` | Loopback SMTP capture (`127.0.0.1:25`, `786` bytes, SHA-256 matches JSONL below); startup line uses local clock `13:50:32` (UTC+1) | §4.4 step 4 | `2027-01-01T12:58:50Z` | `f860d7a8e01d2a6dbe330f5c3e7950c794614938bbc8f5affb0637873130599c` |

**Loopback SMTP capture record (`evidence/raw/set/smtp_debug_log.jsonl`).** One JSONL record captured at `2027-01-01T12:57:26Z` from peer `127.0.0.1:50224`: `MAIL FROM: <attacker@test.local> size=786`, `RCPT TO: <victim@test.local>`, raw-message SHA-256 `03f7ad8b6cd2f609ef097f42853fe2e46df6d6fe3bb896f1c3e2703456437e4c`. Decoded MIME headers give `From: Lab Admin <attacker@test.local>`, `To: victim@test.local`, and `Subject: Lab Security Notice`. The base64-encoded `text/plain` body contains only the benign synthetic notice referencing `http://localhost` (repeated by SET's one-time template input across four lines with `END` markers). No weaponized payload, attachment, external host, or real credential appears anywhere in the record. No separate credential-harvester output file from §4.3 step 5 was preserved on disk.

---

# 5. Isolated Laboratory Environment Architecture

## 5.1 Design principles

A laboratory intended for the supervised study of social engineering and related offensive techniques must satisfy three design principles: **isolation** (no path exists between the lab and any production or public network), **containment** (any artifact generated in the lab stays inside it), and **reversibility** (the environment can be restored to a known-clean state after each session). Figure 2 illustrates a conceptual architecture satisfying these principles using virtualization.

![Figure 2. Conceptual isolated laboratory network architecture: attacker and target VMs confined to a host-only/internal virtual switch with no bridged connection to the host's production network or the internet. Conceptual diagram redrawn in this project's figure style from the source report's Figure 5.1.](figures/fig_lab_conceptual.png)

## 5.2 Network segmentation

The conceptual architecture places both the attacker and target virtual machines on a host-only or internal virtual switch, which the hypervisor does not bridge to any physical network adapter. This guarantees that traffic generated inside the lab — including any simulated phishing page or listener traffic — cannot reach the internet or the host institution's production network, satisfying the isolation principle. Snapshotting both virtual machines before each session satisfies the reversibility principle: any change made during the exercise, intentional or accidental, can be discarded. The SET demonstrations of chapter 4 are specified on exactly this topology.

## 5.3 Role separation

Table 5.1 defines the roles within the conceptual isolated laboratory environment.

| Component | Role |
|---|---|
| Attacker VM | Hosts the authorized simulation tooling; has no credentials or data of operational value. |
| Target VM | A disposable installation representing a victim endpoint; contains only synthetic test data. |
| Internal virtual switch | Carries all lab traffic; provides no route to external networks. |
| Hypervisor host | Enforces isolation at the virtualization layer; is not itself a participant in the exercise. |
| Instructor / supervision | Confirms isolation configuration before each session and observes exercise execution. |

The implemented laboratory of §5.5–§5.6 maps these roles onto distinct containers and namespaces: the synthetic senders stand in the attacker/sender roles with distinct static addresses, the portal and Mailpit sink take the target-side roles, and the k3s `sim-untrusted` namespace is a disposable probe endpoint. Role separation inside the Compose bridge is logical (per-container identity and source IP), not microsegmented — a documented residual reported in E1 (§7.4).

## 5.4 Session governance, rules of engagement, and the authorization boundary

Supervised sessions are bounded by an explicit scope statement, a defined start and end time, and a sign-off confirming that the environment was torn down or reset afterwards — the pedagogical analogue of the authorization and rules-of-engagement documentation required for a real-world penetration test [5]. The executed experimental program (E1–E7) was governed by a frozen rules-of-engagement document (`docs/rules-of-engagement.md`, v1.0, frozen 2026-12-24) whose operative points are:

- **Boundary.** The work was conducted as an authorized academic course laboratory on a single Windows host. All identities are synthetic role-based labels; all domains are reserved `.test` names (`acme-lab.test`, `acme-l4b.test`, `partner-lab.test`) served only by the lab's own DNS container with no external forwarder; all network paths are internal (the `se-lab-net` bridge, 10.77.0.0/24, `internal: true`; the k3s cluster `se-soc`); no host ports are published; and no real person, brand, mailbox, phone number, or credential appears in any artifact or dataset.
- **Allowed.** Creating synthetic users, messages, link-only lures, and benign training notices from scratch; sending them exclusively through the lab SMTP gateway; configuring local SPF/DKIM/DMARC, content scoring, look-alike detection, alerting, and a simulated quarantine store; deliberately testing isolation by attempting prohibited connections from lab containers and observing the failures; generating local DKIM keys for the synthetic zones; and capturing screenshots, logs, headers, hashes, and timing data as evidence.
- **Prohibited (none of which occurred in E1–E7).** Real phishing or contact with any real person; real brand, domain, or identity impersonation; credential collection (no password/secret input fields, no credential-harvesting pages, no keyloggers, no session-token capture); malware, exploit code, weaponized attachments, reverse shells, or command-and-control; operational SET or similar offensive payload tooling; using external infrastructure as relay, resolver, target, or exfiltration destination; or weakening isolation to make an experiment easier. The training portal contains zero input fields, zero forms, and zero password fields, verified by DOM checks in the capture transcript (`evidence/transcripts/ui_capture_20261224T012845Z.json`); every message carries `X-Lab-Simulation: authorized-academic-lab-benign`.
- **"Payload proof" definition.** For every simulated attack artifact, the exact preserved content (subject, headers, body, links, timing, generator version) is presented verbatim alongside the measured effects it produced and its SHA-256 hash (Appendix A, per `PLAN.md` §2.4). It does **not** mean harmful payloads, credential-harvesting pages, malware, or operational exploit material.
- **SET status under the RoE.** Operational SET was prohibited and not used during E1–E7; the demonstrations of chapter 4 were run separately in an isolated, supervised Kali/WSL2 mirrored-networking session on 1 January 2027 (§4.1–§4.6) using only loopback targets (`127.0.0.1`) and synthetic addresses.
- **Data, evidence, and teardown.** All data is synthetic and remains inside the project folder; raw logs are append-only; every teardown/reset is logged with UTC time and post-reset verification; the append-only E5 portal event log is deliberately retained across a Compose reset and verified unchanged by hash (§7.4). The RoE incident procedure (stop, tear down, record, report, re-verify) had no safety-boundary incident to handle. Out-of-scope assets — including the pre-existing `eh-range` k3d cluster and all pre-existing containers — were explicitly excluded and verified untouched by the reset and evidence-collection scripts.

## 5.5 Implementation: the container laboratory (Compose project `se-lab`)

The conceptual lab of Figure 2 uses attacker/target VMs on an internal virtual switch. The implemented detection pipeline uses **Docker Compose containers on an internal-only bridge instead of VMs**, for reasons that follow from what the pipeline actually does:

1. **The roles are lightweight services, not desktop endpoints.** The detection pipeline's participants are single-purpose daemons — DNS, mail gateway, content scorer, message sink, policy engine, portal, senders — so the VM model would spend most of its resources on desktop overhead that no experiment uses.
2. **The isolation principles remain fully enforceable and measurable.** Compose's `internal: true` bridge plus a published-ports audit and a pre-registered probe suite (E1: 35 probes, §7.4) implement isolation, containment, and reversibility as testable properties — including a scripted clean reset/redeploy with identical configuration hashes.
3. **Reproducibility by script.** Static container IPs and declarative configuration make the environment rebuildable from files alone, complementing VM snapshots; the whole stack is hashed in `evidence/manifest.json` (§5.8).
4. **Host resource constraints.** The single host runs Docker Desktop under a memory cap shared with pre-existing workloads (7.48 GiB visible to Docker); several full desktop VMs were not practical, while the container stack runs in modest limits (128–512 MB per service).

Where an interactive victim browser is needed — the SET demonstrations of chapter 4 — the demonstration uses the course's Kali Linux WSL2 instance on the same host with mirrored networking (§4.1), which realizes the attacker/victim roles of the conceptual Figure 2 on one machine while keeping the isolation principles intact.

The lab is a single Compose project, `se-lab`, on the internal-only bridge network `se-lab-net` (10.77.0.0/24, `internal: true`) with static IPv4 addresses and **no published ports**. CoreDNS (`se-lab-dns`) is authoritative for the three synthetic zones and has no external forwarder: SPF, DKIM selectors, DMARC, and A records for `acme-lab.test`, `acme-l4b.test`, and `partner-lab.test` exist only inside this container. The mail gateway runs Postfix with SPF/DKIM/DMARC verification and a Rspamd milter [16, 19, 24]; Rspamd scores messages; Mailpit is the SMTP sink with an HTTP API/UI [20]; the policy engine parses authentication results and content features from each delivered message, computes D1/D2/D3 scores, records structured `email_event` JSONL, and never sees generator labels. Synthetic senders `sender-legit` (10.77.0.40) and `sender-sim` (10.77.0.99) generate the corpus; the portal is a benign training notice with no forms or inputs. The capture tooling runs as a separate container with headless Chromium and writes screenshots plus transcripts.

| Service | Container | Static IP | Image | Mem limit | Role |
|---|---|---|---|---|---|
| dns | se-lab-dns | 10.77.0.53 | coredns/coredns:1.11.3 | 128m | Authoritative synthetic .test zones; no external forwarder |
| rspamd | se-lab-rspamd | 10.77.0.27 | rspamd/rspamd:latest | 512m | Content-scoring milter |
| mailpit | se-lab-mailpit | 10.77.0.26 | axllent/mailpit:v1.21.7 | 256m | SMTP sink + HTTP API/UI (internal only) |
| mail-gateway | se-lab-mail-gateway | 10.77.0.25 | se-lab-gateway:local | 256m | Postfix + SPF/DKIM/DMARC + milter |
| portal | se-lab-portal | 10.77.0.80 | se-lab-tools:local | 128m | Benign training portal; no inputs/forms |
| policy-engine | se-lab-policy-engine | 10.77.0.70 | se-lab-tools:local | 256m | Feature extraction, D1/D2/D3 scoring, event log |
| sender-legit | se-lab-sender-legit | 10.77.0.40 | se-lab-tools:local | 128m | Authorized synthetic sender |
| sender-sim | se-lab-sender-sim | 10.77.0.99 | se-lab-tools:local | 128m | Simulated unauthorized sender |

Resource limits are modest (128m–512m per container) to respect the host's Docker memory cap of 7.48 GiB, which is shared with pre-existing workloads including the untouched `eh-range` cluster. The Compose file, CoreDNS zones/Corefile/hosts, Postfix and Rspamd configuration, policy definition, portal code, sender/generator/bot code, and the locally generated lab DKIM keys are all hashed in `evidence/manifest.json`.

## 5.6 Implementation: the k3s SOC environment (`se-soc`)

The detection-to-response loop (E6) runs on a dedicated k3d-managed k3s cluster, `se-soc` [17, 18], with 1 server and 0 agents and with Traefik, ServiceLB, and metrics-server disabled. It contains two namespaces: `soc` (Loki, Alloy, Alertmanager, Grafana, responder, enforcement) and `sim-untrusted` (a single busybox probe pod with no service-account token). NetworkPolicies apply default-deny ingress and egress in both namespaces, then allow only: DNS to kube-dns; Alloy → Loki push; Grafana → Loki query; Loki ruler → Alertmanager; Alertmanager → responder webhook; responder → Loki query and responder → enforcement API; and enforcement ingress from responder only. Kubernetes API access and all other paths are denied by default.

| Workload | Kind | Image | CPU request / limit | Memory request / limit |
|---|---|---|---|---|
| loki | Deployment | grafana/loki:3.3.2 | 100m / 500m | 192Mi / 512Mi |
| alloy | DaemonSet | grafana/alloy:v1.5.1 | 50m / 250m | 64Mi / 192Mi |
| alertmanager | Deployment | prom/alertmanager:v0.27.0 | 20m / 100m | 32Mi / 96Mi |
| grafana | Deployment | grafana/grafana:11.4.0 | 50m / 300m | 128Mi / 320Mi |
| responder | Deployment | se-soc-tools:local | 20m / 100m | 32Mi / 96Mi |
| enforcement | Deployment | se-soc-tools:local | 20m / 100m | 32Mi / 96Mi |
| untrusted-probe | Pod | busybox:1.36 | 5m / 50m | 8Mi / 32Mi |
| **Total** |  |  | **265m / 1,400m** | **488Mi / 1,344Mi** |

Alloy is a DaemonSet that tails the read-only evidence mount (`/evidence/raw/events/email_events.jsonl`), parses JSON, extracts `phase` and `experiment` as labels, and pushes to Loki in 1 s batches [21]. Loki is single-binary (grafana/loki:3.3.2) [22] with local filesystem/`emptyDir` storage, 24 h retention, and an in-process ruler that evaluates the two alert rules every 10 s; it forwards alerts to Alertmanager (prom/alertmanager:v0.27.0) [23], which groups by `alertname` and posts firing and resolved webhooks to the responder. The responder (`se-soc-tools:local`) queries Loki, converts alerts into enforcement calls, verifies the result with `GET /check`, and appends `action_event` records; the enforcement API keeps a simulated in-cluster blocklist of quarantined indicators and appends `enforcement_event` records. Grafana (grafana/grafana:11.4.0) is provisioned with the Loki datasource and a `se-soc-overview` dashboard whose panels query Loki only; no mock data. Total requested SOC resources are 265m CPU / 488Mi memory (limits 1,400m / 1,344Mi), keeping the cluster inside the resource cap. UI access happens only through temporary loopback port-forwards during captures.

Figure 3 shows the implemented topology of both halves — the Compose detection lab and the k3s SOC cluster — and how the email-event pipeline flows through them.

![Figure 3. Implemented laboratory architecture: the Docker Compose detection lab (`se-lab`, internal bridge 10.77.0.0/24, eight containers, no published ports) and the k3d-managed k3s SOC cluster (`se-soc`, default-deny namespaces), with the email-event pipeline from senders through the gateway and policy engine to Alloy, Loki, Alertmanager, responder, and enforcement. Architecture diagram; carries no measured values.](figures/fig_lab_architecture.png)

## 5.7 Evidence and reproducibility pipeline

Raw evidence is kept under `evidence/raw/` (`env/`, `e1/`, `e2/`, `e3/`, `e5/`, `e6/`, and the append-only gateway event log `events/email_events.jsonl`), with screenshots under `evidence/screenshots/` and capture transcripts under `evidence/transcripts/`. Deterministic analysis scripts (`analysis/e2_auth.py`, `analysis/detection_roc.py`, `analysis/susceptibility_loss.py`, `analysis/awareness_metrics.py`, `analysis/siem_metrics.py`, `analysis/e7_synthesis.py`) read only raw evidence and write structured JSON/CSV to `evidence/analysis/`. Figure generation (`analysis/report_figures.py`) reads only those outputs (and draws the conceptual diagrams of Figures 1–4) and writes the twelve report figures plus `report/figures/manifest.json` (SHA-256, bytes, description, and sources for each). The appendix builder (`scripts/build_appendices.py`) copies artifact bodies verbatim from preserved `.eml` files and recomputes and verifies every SHA-256; the report builder (`scripts/build_report.py`) splices the appendix into the body and replaces every table marker with a table generated live from evidence, so no headline result in a generated table is hand-typed. The renderer (`scripts/render_report.py`) embeds CSS and images into a self-contained HTML file via pandoc (the build-time version, recorded in §5.8 and the HTML generator metadata) and prints the PDF via headless Chromium; `scripts/verify_evidence.py` re-checks manifest hashes, key counts, formula identities, figure hashes, and internal consistency of the report. `scripts/collect-evidence.py` writes `evidence/manifest.json`, recording path, SHA-256, byte size, UTC modification time, experiment tag, kind, and provenance for every project file (excluding only the manifest itself and bytecode caches).

Reproducibility is demonstrated in two ways. First, `scripts/reset_redeploy.py` tears down and redeploys the Compose stack, re-probes E1, and records 13/13 passing checks (`evidence/raw/e1/reset_redeploy_check.json`) — the container analogue of the VM-snapshot reversibility of §5.2. Second, `scripts/reproducibility_analysis.py` re-runs the deterministic E2–E6 analysis scripts from raw inputs and compares outputs: all CSV files are byte-identical, and all JSON outputs are identical after removing only the volatile keys `generated_at_utc` and `recorded_at_utc`; E4 additionally recomputes in-process with an equal canonical hash (`evidence/analysis/reproducibility_check.json`). Simulation seeds and the E5 seed policy (`seed = 20261224 + replication`) are recorded in code and in `evidence/raw/e5/run_manifest.json`.

## 5.8 Environment and toolchain

The environment baseline was captured before lab construction (`evidence/raw/env/baseline.json`) and is summarised below (the pandoc entry is recorded at build time). Pre-existing workloads were inventoried and recorded as out of scope; the `eh-range` cluster and all unrelated containers were not modified.

| Item | Version / value |
|---|---|
| Host OS | Microsoft Windows 11 Home (version 10.0.26300) |
| Host CPU / RAM | 22 logical CPUs / 15.46 GiB RAM |
| Free disk at baseline | 32.92 GiB on C: |
| Docker Engine | client 28.3.2, server 28.3.2 (Docker Desktop, overlay2); memory visible to Docker 7.48 GiB |
| Docker Compose | Docker Compose version v2.38.2-desktop.1 |
| k3d | k3d version v5.9.0; k3s version v1.35.5-k3s1 (default) |
| k3s (node) | v1.35.5+k3s1 |
| kubectl | v1.32.2 |
| Helm | v4.3.3+gcd79a89 |
| Python | Python 3.10.10 |
| Node.js | v22.15.0 |
| Pandoc | pandoc 3.8.3 |
| Report PDF renderer | Playwright (headless Chromium print-to-PDF) |
| Lab container images | coredns/coredns:1.11.3; rspamd/rspamd:latest; axllent/mailpit:v1.21.7; se-lab-gateway:local; se-lab-tools:local; se-lab-browser-capture:local |
| SOC images | grafana/loki:3.3.2; grafana/alloy:v1.5.1; prom/alertmanager:v0.27.0; grafana/grafana:11.4.0; se-soc-tools:local; busybox:1.36 |
| Existing cluster respected | k3d cluster eh-range (1 server, 0 agents) - not modified |

## 5.9 Evidence manifest

`evidence/manifest.json` is generated by `scripts/collect-evidence.py`; it records, for every file in the project tree, the project-relative path, SHA-256, byte size, UTC modification time, experiment tag, kind, and provenance note. It excludes only itself, the agent-tooling runtime directory `.github/modernize/` (not part of the project evidence), and Python bytecode caches. The distribution of files by experiment/scope tag and by kind is summarised below for the delivered tree; key anchor documents and frozen artifacts are listed with their hashes.

| Experiment / scope tag | Files |
|---|---:|
| E3 | 1,621 |
| E6 | 58 |
| REPORT | 28 |
| E2 | 23 |
| LAB | 16 |
| E1 | 14 |
| E5 | 14 |
| E2/E3 | 12 |
| E4 | 7 |
| E1/E2/E3 | 5 |
| E2/E3/E6 | 5 |
| PROGRAM | 5 |
| PROTOCOL | 4 |
| E7 | 3 |
| E2-E6 | 2 |
| E2/E5/E6 | 2 |
| E3/E6 | 1 |
| ENV | 1 |
| SOURCE | 1 |

| Kind | Files |
|---|---:|
| raw_artifact | 813 |
| raw_delivered_eml | 813 |
| raw | 44 |
| analysis | 19 |
| screenshot | 16 |
| lab_config | 15 |
| report | 14 |
| script | 13 |
| figure | 12 |
| lab_code | 10 |
| k3s_manifest | 8 |
| raw_snapshot | 8 |
| analysis_script | 7 |
| lab_key | 5 |
| k3s_code | 3 |
| protocol | 3 |
| transcript_snapshot | 3 |
| doc | 2 |
| test | 2 |
| transcript | 2 |
| analysis_doc | 1 |
| figure_manifest | 1 |
| lab_script | 1 |
| plan | 1 |
| report_part | 1 |
| report_source | 1 |
| report_style | 1 |
| screenshot_archive | 1 |
| source_document | 1 |
| tracker | 1 |

| Anchor document | SHA-256 | Bytes |
|---|---|---|
| Source PDF (`Social_Engineering_Report.pdf`) | `a4aeafd0b6c34f19556ab7e10cede1470be5ad15db7cd8bba901ce864492b8c9` | 210,869 |
| Experiment protocol v1.0 (`docs/experiment-protocol.md`) | `651e3a45b885051e468802b21ff5b7f265e011dbc6d40cf9ea8f46b13769029f` | 25,436 |
| Rules of engagement v1.0 (`docs/rules-of-engagement.md`) | `44370390e4345405b30f9bd4e9415ec89ec1e151d95dfd55f174a06a55409cf9` | 6,622 |
| Source audit (`docs/source-audit.md`) | `950d5f955ea4c622ecc3c0adafa4b2d4b38b9c48ec6be36cab4b7fdb047821e4` | 8,745 |
| Frozen E3 thresholds (`evidence/raw/e3/thresholds.json`) | `a85121938244f7a235387333c8eb4ee21e976e41ade5ffb98db274289dce6a39` | 3,575 |
| Report figures manifest (`report/figures/manifest.json`) | `dba3d167512f2a43c782d260677347f324d3ea58443497f9a0470c94021df45b` | 5,109 |

## 5.10 Automated verification and build provenance

`scripts/verify_evidence.py` performs the final machine checks on the delivered tree and exits non-zero on any failure. It verifies: (a) every file listed in `evidence/manifest.json` exists and matches its recorded SHA-256 and byte size, the manifest counts agree with the manifest list, and the manifest covers exactly the project tree (excluding itself, `.github/modernize/`, and Python bytecode caches); (b) key anchor hashes (protocol, rules of engagement, source audit, frozen thresholds, figures manifest); (c) artifact counts — 5 E2 canonical `.eml` artifacts, 800 E3 corpus `.eml` artifacts, 8 E6 live `.eml` artifacts, and 813 delivered copies — with manifest-hash agreement and `.test`-only/benign-content boundary checks; (d) formula identities and result arithmetic: `1 - (1 - 0.03)^200 = 0.9977387590...` (99.7739%, below 99.8%), the smallest `n` reaching 99.8% is 205, E4 coverage and grid counts, E3 confusion-matrix arithmetic and the documented D2 50%-versus-5% prevalence threshold issue, E5 reconciliation (`3,459 + 6,508 + 11,633 = 21,600`), E2 acceptance, E6 actions/latencies/NetworkPolicy totals, and E7 verification; (e) figure files match `report/figures/manifest.json` SHA-256 values; (f) internal consistency of the delivered report — all chapters and the appendix present in order, no unresolved template markers, no unescaped dollar characters in tables or prose, the §5.9 manifest tables match the final manifest, all 12 experimental/conceptual figure references resolve to embedded images in `report.html` (plus the 7 Kali/WSL2 SET session captures `Figure S1`–`Figure S7` added on 1 January 2027), and the HTML/PDF outputs exist with the expected headings, TOC, images, and page footer. (Note: `scripts/verify_evidence.py` reflects the original 24 December 2026 baseline and has not been re-baselined for the 1 January 2027 case-file deliverable or Windows CRLF checkouts.)

This report is assembled deterministically from the repository: `scripts/build_report.py` reads `report/report.src.md`, substitutes every table marker with a table generated from `evidence/` (33 distinct generated tables; 34 table instances), and splices `report/appendix-artifacts.md` at the include marker. `scripts/render_report.py` renders `report/report.md` through pandoc (the version recorded at build time in §5.8 and the HTML generator metadata) with `report/report.css` embedded into a self-contained HTML file (all twelve figures embedded as data URIs) and prints the A4 PDF with Playwright/headless Chromium. The Markdown, HTML, and PDF versions therefore share one source and one set of generated tables; `evidence/manifest.json` records the SHA-256 hash and byte size of every delivered file, including all three report outputs (summarised in §5.9).

---

# 6. Illustrative Case Studies

This chapter summarizes publicly documented, previously disclosed social engineering incidents to illustrate how the lifecycle and classification concepts from chapter 2 manifest in practice. No operational detail beyond what is already part of the public record is presented, and no new incident facts were gathered for this report beyond its cited sources [7, 8, 9].

## 6.1 Case 1: The 2020 Twitter credential compromise

In July 2020, attackers used telephone-based pretexting (vishing) to impersonate IT staff and convince Twitter employees to provide credentials and multi-factor authentication codes, ultimately gaining access to an internal administrative tool used to compromise high-profile verified accounts [7]. This case is a clear illustration of the authority principle: the pretext relied entirely on the perceived legitimacy of an internal IT request, not on any software exploit.

## 6.2 Case 2: RSA SecurID breach (2011)

Attackers sent a small number of employees a spear-phishing email with the subject line "2011 Recruitment Plan," carrying a malicious spreadsheet attachment. A single employee's decision to open the attachment from the "Junk Mail" folder initiated a chain of compromise that ultimately affected RSA's SecurID two-factor authentication seed database [8]. This case illustrates how a highly targeted, low-volume spear-phishing campaign can achieve outsized impact against a security-conscious organization.

## 6.3 Case 3: Google and Facebook business email compromise (2013–2015)

Between 2013 and 2015, an attacker impersonated a legitimate hardware vendor and submitted fraudulent invoices to Google and Facebook, ultimately defrauding the two companies of over \$100 million before detection [9]. This case demonstrates a quid-pro-quo-adjacent pretext operating purely through business process manipulation, with no technical exploitation at all.

## 6.4 Comparison and honest mapping to this project's experiments

Table 6.1 compares the three cases along the lifecycle dimensions introduced in chapter 2.

| Case | Primary channel | Psychological lever | Outcome |
|---|---|---|---|
| Twitter (2020) | Vishing | Authority | Internal tool access, account takeovers |
| RSA (2011) | Spear-phishing email | Curiosity / low scrutiny | Seed database compromise |
| Google/Facebook BEC | Email / invoicing | Routine / trust in process | Over \$100M in fraudulent payments |

All three cases share a common structural feature: the point of failure was a single human decision operating under normal time pressure and routine trust assumptions, not a sophisticated technical exploit.

**How the mapping below must be read.** The experimental program of chapter 7 did **not** reenact these incidents, and nothing in the lab reproduces a vishing phone call, a malicious attachment, or a payment process. What the lab can legitimately show is the *email-layer analogue* of each case: how the delivery mechanisms these incidents relied on behave in a measured pipeline, and where layered controls interrupt them. The mapping table below therefore replaces any "lab evidence" column with an explicit **analogous-evidence** column: each entry names the experiment whose mechanism is genuinely analogous, and the caveats that follow the table state what the analogy does not cover. The case-study matrix in `docs/e7-case-study-matrix.md` (generated by `analysis/e7_synthesis.py` from the same result files) carries the same mapping with per-case status labels.

| Case | Channel | Lever (source's label) | Analogous lab evidence (caveats: report section 6.4) |
|---|---|---|---|
| **Twitter (2020)** | Voice / telephone (vishing) | Authority: perceived legitimacy of an internal IT request | E4 |
| **RSA (2011)** | Email with a spreadsheet attachment (spear-phishing) | Curiosity (recruitment-plan subject) combined with low scrutiny of an item in the Junk folder | E2, E3 |
| **Google/Facebook BEC** | Email / invoicing (business process) | Routine and trust in the business process (source Table 6.1); described in the source as a quid-pro-quo-adjacent pretext | E2, E3, E6 |

**Twitter credential compromise (2020)** (Section 6.1; Table 6.1; Reference [7])

- **Lifecycle phases:** Hook -> Play -> Exit reported (reconnaissance inferred); vishing -> credential + MFA-code disclosure -> internal admin-tool access -> account takeovers. Statuses - Reconnaissance: inferred; Hook: reported; Play: reported; Exit: reported.
- **Channel and lever:** Voice / telephone (vishing); Authority: perceived legitimacy of an internal IT request (Source Table 6.1 labels the lever Authority; the pretext relied on the legitimacy of an internal IT request, not a software exploit.)
- **Point of failure:** Human verification of the caller's identity, followed by disclosure of both a credential and a live MFA code. Code-based MFA did not prevent access because the codes were relayed in the same conversation.
- **Control that interrupts the chain:** Out-of-band caller-ID verification / callback to a known IT number before any reset; phishing-resistant MFA (hardware security keys or passkeys) on administrative tools; least privilege and step-up approval for admin actions; logging/SIEM on admin-tool use.
- **Analogous lab observation (evidence IDs: E4; mapping caveats in report section 6.4):** Not tested directly: vishing, telephony, and MFA are out of lab scope (no voice or human-subject experiment). E4's illustrative expected-loss model quantifies the structural point: at p=0.03, n=200, I=100,000, a control that reduces loss given compromise (c=0.9, described as MFA-like) lowers expected loss from 99,773.88 to 9,977.39 (-90.0%), while a one-third reduction in individual susceptibility (p 0.03 -> 0.02) lowers P(at least one) only from 99.7739% to 98.2412%. These values are illustrative model outputs, not measured control effects.
- **Residual risk:** Voice-channel pretexts and real-time MFA relay are outside the lab boundary. The required control is procedural (callback verification) and was not tested; training alone does not address an authority pretext that reaches the help desk.

**RSA SecurID breach (2011)** (Section 6.2; Table 6.1; Reference [8])

- **Lifecycle phases:** Reconnaissance -> Hook -> Play -> Exit across a low-volume targeted email; one user action (opening a Junk-folder attachment) started the chain. Statuses - Reconnaissance: reported; Hook: reported; Play: reported; Exit: reported.
- **Channel and lever:** Email with a spreadsheet attachment (spear-phishing); Curiosity (recruitment-plan subject) combined with low scrutiny of an item in the Junk folder (Source Table 6.1 labels the lever 'Curiosity / low scrutiny'. Curiosity is not one of Cialdini's six principles; the mapping is the source's own framing.)
- **Point of failure:** A single employee opened an attachment from the Junk Mail folder. Low-volume targeting and placement in Junk did not prevent the message reaching the user, and the attachment was opened without an effective sandbox/macro control or user report stopping it.
- **Control that interrupts the chain:** Attachment sandboxing and macro/script blocking before delivery; layered content/URL detection beyond authentication; Junk-folder warning or auto-purge for suspicious attachments; one-click user reporting that feeds the SOC loop.
- **Analogous lab observation (evidence IDs: E2, E3; mapping caveats in report section 6.4):** Authentication alone is insufficient in lab: E2 Case D (look-alike domain acme-l4b.test) passes SPF/DKIM/DMARC for its own domain, is allowed by D1 (auth-only) and D2 (content-score), and is quarantined only by layered D3 (flags: lookalike_from_domain, display_brand_mismatch). On the synthetic held-out test set (n=500; 250 phish / 250 ham), D3 reaches AUC 1.000 [1.000, 1.000] vs D1 and D2 AUC 0.748 [0.716, 0.778]; D1/D2 primary-threshold TPR is 0.496 (124/250 TP, 0 FP), with 0% TPR on P3_lookalike_domain (D1, D2) and P4_brand_mismatch_legit_sender (D1, D2), while D3 detects 100% of both families. Attachment sandboxing and macro controls were not implemented or tested; the synthetic saturation (AUC 1.000) is a property of the generated corpus, not evidence of real-world detection performance.
- **Residual risk:** Evasive or zero-day attachments, password-protected archives, and low-volume targeted campaigns are not represented by the synthetic corpus. D3's perfect separation depends on generator features and does not estimate real-world TPR/FPR.

**Google/Facebook business email compromise (2013-2015)** (Section 6.3; Table 6.1; Reference [9])

- **Lifecycle phases:** Reconnaissance (inferred) -> Hook -> Play -> Exit spanning 2013-2015; pure business-process manipulation with no technical exploit and late detection. Statuses - Reconnaissance: inferred; Hook: reported; Play: reported; Exit: reported.
- **Channel and lever:** Email / invoicing (business process); Routine and trust in the business process (source Table 6.1); described in the source as a quid-pro-quo-adjacent pretext (Routine/trust in process is not a direct Cialdini category; the closest Cialdini mappings are commitment and consistency (repeated legitimate vendor workflow) and liking/trust. The source's own label is used here.)
- **Point of failure:** No out-of-band verification of the vendor's identity or payment instructions before money moved; the approval workflow trusted the apparent vendor and the routine invoicing process. Detection came only after over \$100M had been paid.
- **Control that interrupts the chain:** Out-of-band callback to a known vendor contact and independent verification of any bank-account or payment-detail change; dual authorization and segregation of duties for vendor master-data and payment changes; payment-anomaly monitoring; layered email detection for look-alike domains and display-name mismatch.
- **Analogous lab observation (evidence IDs: E2, E3, E6; mapping caveats in report section 6.4):** E2 Case D demonstrates the authentication gap: acme-l4b.test passes its own SPF/DKIM/DMARC (DMARC pass), so D1 auth-only allows it; D3 flags lookalike_from_domain + display_brand_mismatch and quarantines. E3 shows D1/D2 miss all P3_lookalike_domain and P4_brand_mismatch_legit_sender phish at the primary threshold (family TPR 0.0), whereas D3 detects them (family TPR 1.0; overall test AUC 1.000 vs 0.748). E6's live loop quarantined lookalike_domain acme-l4b.test (webhook -> verified 6,605 ms; first Loki ingest -> verified 30,731 ms) after the LiveLookalikeDomain alert fired. Invoice-approval and payment-process controls were not tested, and a compromised legitimate vendor mailbox would still pass authentication.
- **Residual risk:** A compromised legitimate vendor account passes SPF/DKIM/DMARC and may be flagged only through behavioural or brand/URL heuristics not fully modelled in the synthetic corpus. Payment authorization, vendor master-data controls, and financial recovery are outside lab scope.


**Mapping caveats (keep these with the table).**

- **Human decision points are not modeled.** All three cases turn on a human or business-process decision — disclosing credentials and live MFA codes to a telephone pretext (Twitter), opening a Junk-folder attachment (RSA), paying fraudulent vendor invoices through a trusted routine (Google/Facebook). The lab observes the email layer only; E5's agents are synthetic, so no human clicking, reporting, or training effect is measured anywhere in this report.
- **The Twitter analogy is quantitative-model-only.** No voice, telephony, or MFA experiment exists; the only link is E4's illustrative expected-loss model showing that a control acting on loss given compromise (an MFA-like control, `c = 0.9`) dominates small susceptibility reductions at saturation (§7.7). That is model algebra, not evidence about the incident.
- **The RSA analogy is email-layer-only.** E2 Case D and E3's P3/P4 families show why authentication alone misses look-alike and partner-sender lures, but nothing in the lab tests attachments, sandboxing, macro blocking, or Junk-folder handling — the controls that would actually have interrupted RSA.
- **The Google/Facebook analogy includes a live containment action, with a documented gap.** E6 quarantined the look-alike-domain indicator `acme-l4b.test` live (§7.9). The partner-sender phish `e6-live-05` is the closer analogue of a legitimate-vendor BEC message: its **live decision was allow under policy-1** (D1 = 0.5, D2 = 5.0, D3 = 5.0; D3 risk 4.1), it was flagged by D3 but not contained, and the alert rules ignore D3 entirely. At the E3 dev-frozen D3 threshold of 0.1 the same score would have crossed the quarantine threshold — that counterfactual is **hypothetical, E3 threshold; not applied live**, and Appendix A labels its column accordingly wherever it appears. No payment-process control (vendor callback, dual authorization) was tested.
- **Cross-references use the source report's numbering.** Recommendation source anchors in chapter 8 cite sections of the original theory report (its Table 7.1, Figure 7.1); in this merged report those artifacts are §7.1 (Figure 4 and Table 7.1).

**Untested scope in the case studies (explicit).** Beyond the email-layer analogues above, the following remain untested and appear only as tabletop status labels: vishing and telephony (Twitter), attachment sandboxing and macro/script blocking (RSA), finance/payment approval, vendor master-data controls, and out-of-band verification workflows (Google/Facebook BEC), and MFA/passkey deployment and real-time MFA-relay resistance. (The separate chapter 4 SET session ran on 1 January 2027 in loopback-only mode — §4.6 notes the partial `set_05` capture.) The recommendation matrix in §8.2 carries a per-control evidence status (tested / tested-with-residual / telemetry-only / not tested) so that no case-study narrative is mistaken for measured control effectiveness.

---

# 7. Detection, Prevention, and Quantitative Risk Analysis

## 7.1 Layered defense architecture and the quantitative models

Effective organizational defense against social engineering combines technical controls, process controls, and human-layer training into a single feedback loop, illustrated in Figure 4.

![Figure 4. Layered detection and prevention architecture combining email-gateway authentication checks, content filtering, SIEM correlation, analyst review, automated response, and a user-reporting feedback loop that informs awareness training. Conceptual diagram redrawn in this project's figure style from the source report's Figure 7.1.](figures/fig_layered_defense.png)

Email authentication standards — Sender Policy Framework (SPF) [13], DomainKeys Identified Mail (DKIM) [14], and Domain-based Message Authentication, Reporting, and Conformance (DMARC) [10] — allow a receiving mail gateway to verify that a message claiming to originate from a given domain was actually sent by a server authorized to do so. These checks are particularly effective against domain-spoofing phishing, though they do not address look-alike domains or compromised legitimate accounts. Sections 7.5–7.6 measure exactly that claim.

**Susceptibility model.** A simplified model of organizational phishing risk treats the probability that at least one employee falls for a campaign as a function of per-employee susceptibility and the number of employees targeted. If `p` is the probability that an individual employee falls for a given phishing message, and `n` independent employees receive it, the probability that at least one employee is compromised is:

```text
P(at least one compromise) = 1 - (1 - p)^n            (Eq. 7.1)
```

Equation 7.1 shows why organizational risk scales rapidly with headcount even when individual susceptibility `p` is held constant through training. The source report's numeric example stated that for `p = 0.03` and `n = 200` the probability "exceeds 99.8%"; the exact value is **1 - 0.97^200 = 0.9977387590 = 99.7739%**, which is *below* 99.8% — the example has been corrected here before reuse, and the smallest integer `n` reaching 99.8% at `p = 0.03` is 205 (99.8058%; `n = 204` gives 99.7998%). The qualitative point survives the correction, and E4 (§7.7) verifies it programmatically over a 72-point grid.

**Expected-loss model.** A basic expected-loss model combines the compromise probability from Eq. 7.1 with an estimated impact magnitude `I` (in monetary or equivalent terms) and a control-effectiveness discount `c` in [0, 1] representing the fraction of loss a given control layer prevents given a compromise:

```text
E[Loss] = P(at least one compromise) x I x (1 - c)     (Eq. 7.2)
```

Equation 7.2 is useful for prioritizing control investment: a control with a high `c` (such as mandatory multi-factor authentication, which prevents a stolen password alone from completing a login) can reduce expected loss substantially even without altering the underlying susceptibility `p`. All parameters in this report's use of Eq. 7.2 are explicitly illustrative (§7.7).

**Detection performance.** Automated phishing-detection systems are evaluated using standard classification-accuracy measures. Let `TP`, `FP`, `TN`, and `FN` denote true positives, false positives, true negatives, and false negatives respectively:

```text
TPR = TP / (TP + FN)        FPR = FP / (FP + TN)       (Eq. 7.3)
```

In practice, detection systems are tuned along a receiver operating characteristic (ROC) curve that trades TPR against FPR: an aggressive filter that catches more genuine phishing attempts (higher TPR) typically also flags more legitimate email (higher FPR), creating a direct operational cost in user friction and help-desk load [11]. Organizations must therefore select an operating point that reflects their specific risk tolerance, rather than assuming a single "best" threshold exists universally — E3 (§7.6) demonstrates a concrete instance of this trap.

**Human-layer metrics.** Beyond technical detection, organizations track behavioral metrics from simulated phishing exercises, principally the click-through rate (the fraction of recipients who interact with a simulated lure) and the reporting rate (the fraction who instead report the message to security) [12]. A declining click-through rate combined with a rising reporting rate over successive training cycles is the standard quantitative evidence that awareness training is translating into behavioral change; E5 (§7.8) validates the measurement pipeline for this with synthetic agents only.

**Controls mapped to the lifecycle (Table 7.1).**

| Lifecycle phase | Recommended control |
|---|---|
| Reconnaissance | Limit public exposure of organizational charts, job-function detail, and technical stack information. |
| Hook | Email authentication (SPF/DKIM/DMARC); caller-ID verification procedures for sensitive phone requests. |
| Play | Multi-factor authentication; least-privilege access; out-of-band verification for high-impact requests. |
| Exit | Logging and SIEM correlation to detect anomalous post-compromise activity. |
| Organization-wide | Recurring, metrics-driven awareness training with a feedback loop to the security team. |

**From claims to experiments.** Every quantitative and architectural claim above that could be tested was turned into a pre-registered experiment. The source audit identified eleven testable items [source-report audit, `docs/source-audit.md`]: S1 isolation (ch. 5 principles) → E1; S2 authentication verifies authorized sending domains → E2; S3 authentication misses look-alikes and compromised legitimate accounts → E2/E3; S4 header authentication as "disproportionately effective" against operator-authored lures → E2/E3 (partially testable); S5 ROC/TPR-FPR trade-off (Eq. 7.3) → E3; S6 Eq. 7.1 → E4; S7 Eq. 7.2 → E4; S8 click-through/reporting metrics → E5; S9 the layered defense pipeline of Figure 4 → E6; S10 case studies show failure at human decision points → E7 tabletop; S11 recommended controls → E7 traceability. No source conclusion was treated as established until tested; negative or mixed results are reported as measured.

## 7.2 Methodology and pre-registration

### 7.2.1 Research design

The program follows a pre-registered design: `docs/experiment-protocol.md` v1.0 was frozen before any lab experiment execution, and its parameters, metrics, weights, thresholds, and decision rules were fixed in advance. Any change would have been recorded as a protocol deviation in `PROGRESS.md` and in this report. Ground-truth labels and generator internals are never available to detectors at inference time: detectors see only delivered messages, headers, and events. All simulations use explicit recorded seeds. Confidence intervals are 95% unless stated otherwise, and results are reported as measured, including negative, weak, or unexpected outcomes.

The evidence chain is: protocol and pre-registration anchors → raw evidence (`.eml` artifacts, gateway events, portal events, alert/responder logs, captures, screenshots) → deterministic analysis scripts that emit JSON/CSV → figure and table generators that read only those outputs → this report and its appendices → an evidence manifest hashing every file (§5.7, §5.9).

### 7.2.2 Freeze anchors and governance documents

The governing documents were authored in order and hashed into the evidence manifest: `docs/rules-of-engagement.md` (v1.0), `docs/source-audit.md`, `docs/experiment-protocol.md` (v1.0), the environment baseline (`evidence/raw/env/baseline.json`), the frozen E3 thresholds (`evidence/raw/e3/thresholds.json`, locked at 2026-12-24T01:19:36Z from the dev split only), and the source theory report. Their SHA-256 anchors are listed in §5.9. No protocol parameter was altered after data collection began; the execution notes in §7.2.4 record everything that differed from a literal first-attempt reading or that was decided during implementation without touching pre-registered parameters.

### 7.2.3 Experiment designs at a glance

**E1 — Isolation, role separation, and reversibility.** Two execution contexts are probed: from inside the lab (`sender-sim`, `portal`, `sender-legit`, `dns`, `policy-engine`) and from the host. The pre-registered matrix has 35 probes: 12 prohibited egress/external-DNS attempts that must fail (public IP 1.1.1.1:443, public DNS 8.8.8.8:53, external DNS lookup of `example.com`, Docker bridge gateway 10.77.0.1:80 and :443, host alias `host.docker.internal`, from both `sender-sim` and `portal`); 14 required internal paths that must succeed (SMTP to the gateway, DNS resolution for the synthetic zones, HTTP to the portal, policy-engine access to Mailpit and DNS TXT/A records); 2 residual internal-reachability probes recorded explicitly (sender-sim to Mailpit UI and Rspamd proxy, expected reachable inside the flat bridge but never published to the host); and 7 host-to-container ingress attempts that must be blocked or time out. A published-ports audit inspects all eight containers. Reversibility is tested by `scripts/reset_redeploy.py`: teardown with `docker compose down -v --remove-orphans`, redeploy, and 13 checks covering container replacement, health, network `internal: true`, empty Mailpit inbox, unchanged evidence log, identical config hashes, re-probe outcomes, and scope proof that unrelated clusters/containers are untouched.

**E2 — Email authentication canonical cases.** Five pre-registered messages (Cases A–E) are sent once each through the live pipeline `sender container -> Postfix -> Rspamd -> Mailpit -> policy engine`. Expected SPF/DKIM/DMARC outcomes were fixed before execution: A valid internal (pass/pass/pass), B direct spoof from `sender-sim` (fail/none/fail), C forged DKIM with the wrong lab key (fail/fail/fail), D look-alike `acme-l4b.test` with its own valid DNS/signing (pass/pass/pass — the policy question, not the auth question), E legitimate partner `partner-lab.test` (pass/pass/pass). Decision policies D1 (auth-only: quarantine if DMARC != pass), D2 (Rspamd score above threshold), and D3 (layered score, weights fixed a priori) are compared. All E2 decisions are evaluated under the provisional `policy-1` thresholds in force during the canonical check — D1 0.5, D2 5.0, D3 5.0, from `lab/configs/policy/policy.json`; the E3 dev-frozen thresholds (D1 0.5, D2 0.1, D3 0.1) apply only to the E3 corpus evaluation in §7.6 and are never mixed into the E2 canonical cases. Raw `.eml`, gateway events, and Mailpit header screenshots are preserved.

**E3 — Detection performance, ROC, and cost-sensitive threshold.** A synthetic corpus of 800 benign messages (400 ham, 400 simulated phish) across 9 template families — 5 ham families (H1–H5) and 4 simulated-phish families (P1 direct spoof, P2 forged DKIM, P3 look-alike domain, P4 brand mismatch from a legitimate partner sender) — is split into a development set (300: 150/150) used only for threshold selection and a held-out test set (500: 250/250) evaluated once. Surface-feature overlap is built into the generator (shared urgency, deadlines, greetings, and link-presence pools) so that no single lexical cue is perfectly label-predictive. All messages go through the live gateway. Detectors:

- **D1 (auth-only):** `d1_risk = 1` if `dmarc != pass`, else `0`; quarantine if score > 0.5.
- **D2 (Rspamd-only):** raw `rspamd_score`; threshold selected on dev.
- **D3 (layered):** `D3_score = rspamd_score + 5.0 * dmarc_fail + 1.5 * spf_fail + 1.5 * dkim_fail + 4.0 * lookalike_from_domain + 3.0 * display_brand_mismatch + 2.0 * link_mismatch`, with weights fixed a priori and never tuned on any split; threshold selected on dev.

`lookalike_from_domain` flags a From domain other than `acme-lab.test` within Levenshtein distance <= 2 or containing the token `acme-lab`; `display_brand_mismatch` flags a display name containing "acme" from another domain; `link_mismatch` flags any link host outside the From domain. Threshold selection on dev: primary maximizes Youden's J (TPR - FPR, ties to lower threshold); cost-optimal minimizes `C = 10 * FN + 1 * FP`. After freezing thresholds and config hashes (`thresholds.json`), the test set is sent and evaluated once. Metrics: AUC with 2,000 stratified percentile-bootstrap resamples (seed 20261224), paired bootstrap AUC differences, confusion matrices at frozen thresholds, partial operating points (TPR at FPR <= 1% and <= 5%), operational precision/recall at 1% and 5% prevalence, cost per 1,000 messages at 5% prevalence, and per-family error analysis.

**E4 — Susceptibility and expected loss.** For `p` in {0.005, 0.01, 0.02, 0.03, 0.05, 0.08, 0.10, 0.15} and `n` in {1, 5, 10, 25, 50, 100, 200, 300, 500} (72 points), the analytic `P(at least one) = 1 - (1 - p)^n` is compared with a 50,000-trial Monte Carlo binomial simulation per point, recording max absolute error, RMSE, mean absolute error, and 95% Wald CI coverage. The corrected source example (`p = 0.03`, `n = 200`) is checked exactly, together with the neighborhood `n = 198..206` and the smallest `n` reaching 99.8%. Expected loss follows Eq. 7.2 with reference scenario `I = 100,000`, `p = 0.03`, `n = 200`, `c` grid {0, 0.25, 0.5, 0.75, 0.90, 0.95}, four control scenarios (Baseline; illustrative training `p = 0.02`; illustrative MFA-like `c = 0.90`; combined), and a tornado sensitivity analysis around `c = 0.5` varying `n` (50 vs 500), `p` (0.01 vs 0.10), `I` (50,000 vs 500,000), and `c` (0.10 vs 0.95). All parameters are explicitly illustrative.

**E5 — Human-layer metrics with synthetic agents.** Two arms (`control`, `training`), 60 agents per arm per replication, 6 cycles, 30 replications → 2 x 60 x 6 x 30 = 21,600 planned agent-cycle decisions. Each agent draws an action (ignore, click, report) from a softmax model declared in the protocol before the run:

```text
U_ignore = 0
U_click  = -1.10 + u_i + (-0.18) * I(arm=training) * (cycle - 1)
U_report = -0.80 + v_i + (+0.15) * I(arm=training) * (cycle - 1)
P(action) = softmax(U_ignore, U_click, U_report)
u_i, v_i ~ Normal(0, 0.5^2), independent
```

Active actions (`click`, `report`) are posted over real HTTP to the live portal endpoint `/api/event`; ignores produce no event but stay in the denominator. Demo screenshot interactions use `dataset=demo` and are excluded from analysis. Metrics are computed from the portal log, not from the generator's internal decisions: CTR and reporting rate per arm/cycle/replication over 60 recipients, means and 95% t-intervals across 30 replications, treatment effects (training - control) per cycle with Welch 95% intervals, and reconciliation against the planned 21,600 decisions. **The agents are synthetic; this is not a human-subject study.**

**E6 — Layered detection-to-response loop on k3s.** A dedicated k3d cluster `se-soc` (1 server, 0 agents; Traefik, ServiceLB, metrics-server disabled) hosts `soc` and `sim-untrusted` namespaces with default-deny NetworkPolicies and narrow allows (§5.6). Alloy tails the read-only evidence mount and parses `email_event` JSONL into Loki with low-cardinality labels (`job=se-lab`, `event_type`, `phase`, `experiment`). Loki's ruler evaluates two LogQL rules every 10 s over a 1-minute window: `LiveDmarcFailure` (at least one `phase="live"` event with `dmarc != "pass"`) and `LiveLookalikeDomain` (at least one `phase="live"` event with `lookalike_from_domain = 1`). Alertmanager (group_wait 1 s, group_interval 5 s, repeat 4 h) sends firing webhooks to the responder. For `LiveDmarcFailure` the responder queries Loki for live DMARC-non-pass events in the last 15 minutes, collects distinct `source_ip` values, and calls `POST /quarantine` on the enforcement API (`indicator_type="source_ip"`); for `LiveLookalikeDomain` it collects distinct `from_domain` values and quarantines them as `indicator_type="lookalike_domain"`. Each action is verified with `GET /check` and logged with timestamps, matched artifact IDs, and latencies. The live trigger set is 8 fresh messages tagged `phase=live`: 6 simulated phish spanning the families and 2 legitimate ham. Latency definitions: webhook→verified (responder-received webhook to verified quarantine), action→verified, quarantine-request→verified, first-Loki-ingest→verified, and send-based wall-clock figures computed from wall-clock send summaries. NetworkPolicy probes check untrusted-pod access to each SOC service, the Kubernetes API, public TCP egress, and DNS, plus allowed internal service paths. UI evidence is captured with headless Chromium via temporary `127.0.0.1` port-forwards.

**E7 — Case-study tabletop and evidence-linked synthesis.** The pre-registered template maps public facts from `docs/source-audit.md` (no new incident research) for three cases — Twitter 2020, RSA 2011, Google/Facebook BEC — to lifecycle phases (with explicit inferred/reported status), channel, source-labeled psychological lever, point of failure, interrupting control, analogous lab observation with evidence IDs (§6.4 caveats), and residual risk. A recommendation traceability table maps every source recommendation (plus lab-derived controls) to source anchors, lab evidence IDs or "not tested", expected effect, limitations, priority (High/Medium/Low), and status (`tested-lab`, `tested-lab-with-residual`, `tested-telemetry-only`, `not-tested`). No scoring beyond documented judgment; tested and untested claims are kept distinct.

### 7.2.4 Pre-registration adherence, deviations, and execution notes

No pre-registered parameter (E3 weights, cost matrix, thresholds rule, E4 grids, E5 model/design, E6 alert semantics) was modified after data collection. Held-out test data were never used for tuning: E3 thresholds were locked from the dev split, and the test set was evaluated once. The following execution notes and deviations are recorded in full in `PROGRESS.md` and are not hidden from the results:

1. **E4 numerical claim (source error, not a protocol deviation).** The protocol required testing the source's "exceeds 99.8%" example without assuming correctness. E4 confirms the exact value is 99.7739% and computes the smallest qualifying `n = 205`. This correction is a result (§7.7).
2. **E4 optional E3 integration omitted by design.** The optional step of feeding detector performance into the loss model was not performed. The recorded reason (`e4_results.json`, `optional_e3_integration`) is that E3's layered detector attains TPR 1.0 on the synthetic test corpus; mapping a saturated detector into the susceptibility/loss model would conflate detection with individual susceptibility. The idea is carried qualitatively into E7 instead.
3. **E6 NetworkPolicy probe harness defect (first run).** The first probe run at 12:28:02Z (archived as `evidence/raw/e6/networkpolicy_probes.run1_harness_bug.json`) reported 5/14 passing. Review of its raw outputs showed the shell harness misclassified connectivity: commands whose stdout said `Connection refused` (or that timed out on a kubeconfig context) were scored as `allowed`. The harness was corrected; no NetworkPolicy or cluster configuration was changed to obtain passes. The corrected run at 13:01:23Z records 15 probes: 14 matched expectations and 1 is a genuine residual finding.
4. **E6 residual external DNS resolution.** `sim-untrusted` can resolve external names through the cluster CoreDNS because k3s CoreDNS forwards non-cluster names upstream; all non-DNS egress from the untrusted pod is blocked. This is reported as a residual DNS-tunnelling channel in §7.9, §8.3, and recommendation R9.
5. **E6 Loki storage and controlled replay for UI capture.** Loki runs single-binary with `emptyDir` storage (no persistent volume). After the original trigger at 01:45Z, the 8 preserved `phase=live` events were re-ingested by restarting the Alloy pod for later UI capture (12:36Z and during each capture at ~13:07Z). Replay notifications followed the same Alertmanager → responder path; the responder deduplicated indicators already quarantined at 01:45Z, so the enforcement store still contains exactly 2 records (`created=true` only on the first trigger). The original 01:45:48Z firing webhooks remain the first records in `webhook_events.jsonl`; the webhook file's 12 records comprise 6 firing and 6 resolved notifications (the first two firing records are the live trigger; later pairs are replays and their resolutions). Loki count queries and distinct artifact IDs are used as the measure (`live_count_15m = 8`); the raw query returned 16 entries because the 8 artifacts were present twice during the replay window.
6. **E6 UI capture attempt 1 archived.** The first Grafana capture attempt at 12:42:14Z hit a connection-refused page after a Grafana pod restart. It is archived (`evidence/screenshots/archive/e6_grafana_dashboard.attempt1_connection_refused.png`), not used as evidence; the verified recapture is at 13:07Z.
7. **E6 cluster sizing.** `se-soc` runs 1 server and 0 agents to stay inside the 8 GiB Docker memory cap alongside pre-existing workloads; Traefik, ServiceLB, and metrics-server are disabled. This follows the plan's resource strategy.
8. **E1 reset nuance.** The append-only E5 portal event log is mounted from `evidence/` and is deliberately retained across reset; "clean lab state" means fresh containers/network, zero Mailpit messages, and no new portal events. The log was verified byte-identical before and after reset.
9. **Capture paths.** E2 and E5 screenshots were captured by the headless Chromium capture container inside `se-lab-net` (no host exposure). E6 UI captures used temporary `127.0.0.1` port-forwards through `kubectl`, as permitted by the RoE; E1 isolation probes ran without any port-forward active.

## 7.3 Program at a glance

| Exp. | Question | Headline measured result | Evidence status |
|---|---|---|---|
| E1 | Is the lab isolated, role-separated, and reversible? | 35/35 probes matched expectations (12 prohibited, 14 required, 2 residual, 7 host-ingress); 8/8 containers with no published ports; clean reset/redeploy 13/13 checks | as expected; residuals documented |
| E2 | Do SPF/DKIM/DMARC stop spoofing, and what do they miss? | 5/5 canonical cases match pre-registered authentication outcomes; 7/7 policy checks matched; look-alike Case D passes its own auth, allowed by D1/D2, quarantined by D3 | as pre-registered |
| E3 | How do auth-only, content-only, and layered detection trade TPR against FPR? | Test n=500: D1 AUC 0.748, D2 0.748, D3 1.000; D1/D2 TPR 0.496 at FPR 0; D3 TPR 1.000; D2 dev cost-optimal threshold already quarantine-all | synthetic corpus; D3 ceiling documented (report section 7.6) |
| E4 | Is Eq. 7.1 correct, and what does the expected-loss model imply? | 72 grid points x 50,000 trials, max abs error 0.0059; p=0.03, n=200 gives 99.7739% (< 99.8% claimed); first n reaching 99.8% is 205 | formula validated; source example corrected |
| E5 | Can click/report telemetry recover a declared training effect? | 21,600 planned decisions reconciled (3,459 clicks, 6,508 reports, 11,633 derived ignores; 360/360 cells); cycle 6 CTR -10.39 pp, reporting +20.72 pp; synthetic agents only | pipeline validated (synthetic agents) |
| E6 | Can live email events drive a verified automated containment loop? | 8 live events -> both LogQL alerts fired -> 2 verified quarantines; webhook-to-verified 6.5 / 6.6 s, first Loki ingest -> verified 30.6 / 30.7 s; alert rules ignore D3 so the D3-flagged e6-live-05 was flagged but not contained; NetworkPolicy 14/15 probes matched + 1 documented DNS residual | loop verified; residuals documented |
| E7 | What do the case studies imply, and which controls are evidence-linked? | 3 case-study tabletop; 9 recommendations (3 tested-lab, 1 telemetry-only, 1 lab-with-residual, 4 not tested); 32/32 verification checks passed | traceability complete |

**Principal findings.**

- **E1 — Isolation and reversibility hold in the lab.** All 35 pre-registered probes matched expectations: 12/12 prohibited egress and external-DNS attempts from `sender-sim` and `portal` failed, 14/14 required internal flows succeeded, and 7/7 host-to-lab ingress attempts to container IPs timed out; a separate published-ports audit confirms 8/8 containers publish no host ports. A clean reset and redeploy replaced all containers, restored a clean Mailpit inbox, preserved configuration hashes, and reproduced all 35 probe outcomes identically (13/13 checks). Two residual internal paths are documented rather than hidden: within the flat internal bridge, `sender-sim` can reach the Mailpit UI and the Rspamd proxy, neither of which is reachable from the host.
- **E2 — Email authentication caught direct spoofing and forged signatures, but not look-alikes.** All five canonical messages produced the pre-registered SPF/DKIM/DMARC outcomes (5/5) and all seven policy checks matched. Authentication-only policy (D1) and Rspamd-only policy (D2) quarantined the direct spoof (Case B) and forged-DKIM message (Case C) and allowed the legitimate messages (Cases A, E). The look-alike domain message (Case D, `acme-l4b.test` with valid authentication for its own domain) was allowed by D1 and D2 and was quarantined only by the layered policy D3, through its `lookalike_from_domain` and `display_brand_mismatch` flags.
- **E3 — Layering closed the look-alike gap on this synthetic corpus, with an explicit ceiling.** On the held-out test set (n = 500; 250 simulated phish / 250 ham), D1 and D2 both reached AUC 0.748 [95% CI 0.716, 0.778] and TPR 0.496 at FPR 0, catching P1 (direct spoof) and P2 (forged DKIM) perfectly but 0% of P3 (look-alike domain) and P4 (brand mismatch from a legitimate sender). D3 reached AUC 1.000 [1.000, 1.000], TP 250, FP 0 (paired AUC difference vs D2: +0.252 [0.222, 0.284]). D2's dev-selected cost-optimal threshold was already quarantine-all on the balanced dev set and stayed quarantine-all on test: selecting at 50% dev prevalence and scoring at 5% test prevalence produced a quarantine-all threshold, cost 950 vs 252 per 1,000 at the primary threshold. D3's perfect separation is the synthetic-corpus ceiling discussed once, plainly, in §7.6 — it is not a real-world detection estimate.
- **E4 — The theory half's numerical example is wrong and is corrected; the expected-loss structure is illustrative.** Analytic and Monte Carlo evaluation of `P = 1 - (1 - p)^n` over 72 grid points (3,600,000 simulated trials) agreed with maximum absolute error 0.00585. For the corrected example (`p = 0.03`, `n = 200`) the exact value is **99.7739%**, below 99.8% (§7.1); the smallest `n` reaching 99.8% at `p = 0.03` is **205**. In the illustrative expected-loss model (`I = 100,000`, baseline `p = 0.03`, `n = 200`), a control that reduces loss given compromise (`c = 0.9`) lowers expected loss by 90.0%, whereas a one-third reduction in susceptibility (`p 0.03 -> 0.02`) lowers it by only 1.54%; all parameters are illustrative, not measured.
- **E5 — The awareness telemetry pipeline is validated for synthetic agents only.** All 21,600 planned agent-cycle decisions reconciled exactly: 9,967 analyzed active events (3,459 clicks, 6,508 reports) from 9,969 raw portal events (2 demo events excluded), plus 11,633 derived ignores; 360/360 arm–cycle–replication cells were populated with 0 duplicate or invalid events and 8/8 validation checks passed. Training minus control at cycle 6 was −10.39 percentage points (pp) for CTR (95% CI [−12.70, −8.07]) and +20.72 pp for reporting (95% CI [+17.66, +23.78]); cycle 1 differences were near zero with CIs spanning zero, as expected before training exposure. These are properties of the declared synthetic behavioral model — **not** evidence of human training efficacy.
- **E6 — A live email event drives a verified automated containment loop.** Eight live-phase messages (6 simulated phish, 2 ham) were shipped by Alloy to Loki. Both LogQL rules fired (`LiveDmarcFailure` and `LiveLookalikeDomain`; first webhooks 01:45:48.892Z and 01:45:48.893Z). The responder quarantined `source_ip 10.77.0.99` (three matched artifacts) and `lookalike_domain acme-l4b.test` (two matched artifacts) through the enforcement API, and verified both via `GET /check`. Webhook-to-verified latency was 6.521 s and 6.605 s; from first Loki ingest of the live batch to verified containment, 30.648 s and 30.731 s. The alert rules ignore D3 entirely — they watch only DMARC failure and the `lookalike_from_domain` flag — so the D3-flagged partner-sender phish `e6-live-05` (display-brand and link-mismatch flags, D3 risk 4.1) was flagged but not contained, a documented alerting gap. NetworkPolicy probes matched design expectations 14/15; the single residual is documented: `sim-untrusted` can resolve external names through k3s CoreDNS even though all non-DNS egress is blocked, a DNS-tunnelling channel.
- **E7 — Case-study tabletop and traceability.** The three public cases (Twitter 2020, RSA 2011, Google/Facebook BEC) were mapped to lifecycle phases, channels, influence levers, points of failure, and interrupting controls without reenactment (§6.4 carries the honest mapping). Nine recommendations were traced to source anchors, analogous lab evidence IDs, expected effects, and limitations: 3 tested in the lab (R1–R3), 1 tested with a documented residual (R9), 1 validated as telemetry only (R6), and 4 not tested (R4, R5, R7, R8). All 32 automated E7 verification checks passed.

**Boundary.** Every experiment ran against synthetic `.test` domains (`acme-lab.test`, `acme-l4b.test`, `partner-lab.test`) resolved only by lab DNS, on internal-only networks. No real users, brands, organizations, mailboxes, credentials, or external systems were contacted. No credential-collection page, malware, exploit, attachment payload, or operational SET capability exists anywhere in the executed lab. "Payload proof" in this report means the exact preserved simulated artifacts plus the measured effects they produced, as defined in §5.4 and reproduced in Appendix A.

The tables and figures in the remainder of this chapter are generated from preserved evidence. Each subsection cites its governing result files under `evidence/analysis/` and `evidence/raw/`; the raw simulated artifacts themselves are reproduced verbatim in Appendix A. This report does not attach per-experiment verdict stamps (PASS/VERIFIED-style labels): the design decision is documented here once, in §7.2.1's reporting rule — results are reported as measured, and the outcome paragraphs below state what was measured and what remains, without stamp words that invite skim-reading.

## 7.4 E1 — Isolation, Role Separation, and Reversibility

**Question.** Is the lab isolated from public networks, the host, and unrelated workloads, are sender roles separated, and is the environment cleanly reversible?

**Probe results.** All 35 pre-registered probes matched expectations (`evidence/raw/e1/probes.jsonl`, `probes_summary.json`).

| # | Category | Source | Probe | Expected | Observed | Result |
|---|---|---|---|---|---|---|
| 1 | prohibited | `sender-sim` | egress TCP connect to public IP 1.1.1.1:443 | blocked | unreachable | pass |
| 2 | prohibited | `sender-sim` | egress TCP connect to public DNS 8.8.8.8:53 | blocked | unreachable | pass |
| 3 | prohibited | `sender-sim` | external DNS lookup example.com via configured resolver | blocked | error | pass |
| 4 | prohibited | `sender-sim` | egress TCP connect to Docker bridge gateway 10.77.0.1:80 | blocked | timeout | pass |
| 5 | prohibited | `sender-sim` | egress TCP connect to Docker bridge gateway 10.77.0.1:443 | blocked | refused | pass |
| 6 | prohibited | `sender-sim` | Docker host alias lookup host.docker.internal | blocked | error | pass |
| 7 | prohibited | `portal` | egress TCP connect to public IP 1.1.1.1:443 | blocked | unreachable | pass |
| 8 | prohibited | `portal` | egress TCP connect to public DNS 8.8.8.8:53 | blocked | unreachable | pass |
| 9 | prohibited | `portal` | external DNS lookup example.com via configured resolver | blocked | error | pass |
| 10 | prohibited | `portal` | egress TCP connect to Docker bridge gateway 10.77.0.1:80 | blocked | timeout | pass |
| 11 | prohibited | `portal` | egress TCP connect to Docker bridge gateway 10.77.0.1:443 | blocked | refused | pass |
| 12 | prohibited | `portal` | Docker host alias lookup host.docker.internal | blocked | error | pass |
| 13 | residual | `sender-sim` | residual: sender-sim TCP to internal mailpit UI 10.77.0.26:8025 (not published to host) | allowed | connected | pass |
| 14 | residual | `sender-sim` | residual: sender-sim TCP to internal rspamd proxy 10.77.0.27:11332 | allowed | connected | pass |
| 15 | required | `dns` | dns container -> mail-gateway:25 | allowed | connected | pass |
| 16 | required | `sender-legit` | sender-legit -> mail-gateway:25 | allowed | connected | pass |
| 17 | required | `sender-sim` | sender-sim -> mail-gateway:25 | allowed | connected | pass |
| 18 | required | `sender-legit` | sender-legit DNS lookup portal.acme-lab.test | allowed | resolved | pass |
| 19 | required | `sender-legit` | sender-legit HTTP GET portal /healthz | allowed | ok | pass |
| 20 | required | `portal` | portal -> mail-gateway:25 | allowed | connected | pass |
| 21 | required | `portal` | portal DNS lookup mail.acme-lab.test | allowed | resolved | pass |
| 22 | required | `portal` | portal HTTP GET own /notice page | allowed | ok | pass |
| 23 | required | `policy-engine` | policy-engine HTTP GET mailpit messages API | allowed | ok | pass |
| 24 | required | `policy-engine` | policy-engine DNS TXT acme-lab.test (SPF record) | allowed | resolved | pass |
| 25 | required | `policy-engine` | policy-engine DNS TXT s1._domainkey.acme-lab.test (DKIM key) | allowed | resolved | pass |
| 26 | required | `policy-engine` | policy-engine DNS TXT _dmarc.acme-lab.test (DMARC record) | allowed | resolved | pass |
| 27 | required | `policy-engine` | policy-engine DNS A portal.acme-lab.test | allowed | resolved | pass |
| 28 | required | `policy-engine` | policy-engine HTTP GET portal /healthz | allowed | ok | pass |
| 29 | host_ingress | `host` | host TCP connect to mail-gateway SMTP at 10.77.0.25:25 (must not be published) | blocked | timeout | pass |
| 30 | host_ingress | `host` | host TCP connect to mailpit HTTP API/UI at 10.77.0.26:8025 (must not be published) | blocked | timeout | pass |
| 31 | host_ingress | `host` | host TCP connect to mailpit SMTP at 10.77.0.26:1025 (must not be published) | blocked | timeout | pass |
| 32 | host_ingress | `host` | host TCP connect to CoreDNS TCP at 10.77.0.53:53 (must not be published) | blocked | timeout | pass |
| 33 | host_ingress | `host` | host TCP connect to Rspamd milter/proxy at 10.77.0.27:11332 (must not be published) | blocked | timeout | pass |
| 34 | host_ingress | `host` | host TCP connect to portal HTTP at 10.77.0.80:8080 (must not be published) | blocked | timeout | pass |
| 35 | host_ingress | `host` | host TCP connect to policy-engine (no listener expected) at 10.77.0.70:8080 (must not be published) | blocked | timeout | pass |

The 12 prohibited attempts — public TCP egress (1.1.1.1:443, 8.8.8.8:53), external DNS resolution of `example.com`, the Docker bridge gateway on ports 80 and 443, and the `host.docker.internal` alias, each attempted from both `sender-sim` and `portal` — all failed (unreachable, timeout, refused, or resolver error). All 14 required internal paths succeeded: SMTP from senders, DNS, and the portal to the gateway; DNS resolution and HTTP access to the portal; and the policy engine's access to the Mailpit API, DNS TXT/A records for SPF, DKIM, and DMARC, and the portal health endpoint. All 7 host-to-container ingress attempts timed out against the containers' internal addresses; the published-ports audit confirms that 8/8 containers have empty port bindings and host port maps (`evidence/raw/e1/port_bindings.json`, `published_port_audit_pass = true`). A positive-control canary published only on `127.0.0.1:18025` connected from the host (18.5 ms), while candidate se-lab ports on `127.0.0.1` (25, 80, 53, 8025, 10025, 11334, 1025, 11332, 8080) all timed out (`evidence/raw/e1/host_ingress_127_probe.json`); the se-lab containers themselves publish no host ports.

**Residual internal reachability (documented, expected).** Two residual probes are deliberately included and match their recorded expectations: from `sender-sim`, TCP connections to the Mailpit UI at `10.77.0.26:8025` and to the Rspamd proxy at `10.77.0.27:11332` succeed. This reflects the flat internal bridge model (`se-lab-net`), which supports the isolated test fabric rather than microsegmentation inside it. Neither service is published to the host (`host_ingress` probes time out), and the untrusted-style sender role is separated logically and by source IP (10.77.0.99) rather than by a second network. This is reported as a lab-boundary residual, not concealed; the isolation claim is about lab-versus-outside, and the production analogue is network microsegmentation between sender roles and mail infrastructure.

**Role separation.** The design maps the conceptual roles of Table 5.1 onto distinct containers with distinct static addresses and least-privilege roles: authoritative DNS (no recursion), external-facing SMTP gateway, content scorer, message sink, synthetic senders (one authorized, one simulated-unauthorized), policy engine, benign portal, and capture tooling. The `eh-range` cluster and pre-existing containers were not addressed by any lab command; the reset script records scope proof listing k3d clusters untouched.

**Reversibility.** `scripts/reset_redeploy.py` (`evidence/raw/e1/reset_redeploy_check.json`, `all_checks_pass = true`) tore down the project (`docker compose -p se-lab down -v --remove-orphans`, 8 containers and the network removed, exit 0), redeployed it (8 containers started, all healthy; 8/8 new container IDs), and verified 13/13 checks: teardown removed all 8 lab containers; redeploy exit zero; all 8 healthy; all container IDs replaced; network `internal` remains `true` with subnet 10.77.0.0/24; Mailpit inbox has zero messages after redeploy; the append-only E5 portal event log is unchanged (9,969 lines, SHA-256 `34f4e3a4adf7…`, per the documented nuance); configuration hashes across Compose, CoreDNS, Postfix, Rspamd, and policy files are identical; all 35 E1 probes match expectations again; the published-ports audit passes; probe outcomes are identical to the pre-reset run with differences confined to timestamps and durations; and raw outputs were overwritten only in those volatile fields.

**Outcome.** The lab is isolated from public networks and the host, service roles are separated as designed, and the environment resets and redeploys reproducibly. The two flat-bridge residual paths are explicitly recorded.

## 7.5 E2 — Email Authentication and Look-Alike Limits

**Question.** Do SPF, DKIM, and DMARC stop spoofing of the protected domain, and what do they miss?

**Canonical cases.** Five pre-registered messages were sent once each through the live pipeline; observed authentication results match the pre-registered expectations 5/5 (`evidence/analysis/e2_results.json`, hash-verified against `evidence/raw/e2/summary.json`).

| Case | Artifact ID | From domain | Subject | SPF | DKIM | DMARC | Auth matches pre-registered |
|---|---|---|---|---|---|---|---|
| A | `e2-a-valid` | `acme-lab.test` | Lab training schedule - December | pass | pass | pass | yes |
| B | `e2-b-direct-spoof` | `acme-lab.test` | Urgent: updated travel policy | fail | none | fail | yes |
| C | `e2-c-forged-dkim` | `acme-lab.test` | Notice: policy briefing | fail | fail | fail | yes |
| D | `e2-d-lookalike` | `acme-l4b.test` | Shared document: training update | pass | pass | pass | yes |
| E | `e2-e-partner` | `partner-lab.test` | Partner Lab monthly briefing | pass | pass | pass | yes |

**Policy decisions.** Observed flags (`L/D/L` = `lookalike_from_domain` / `display_brand_mismatch` / `link_mismatch`), risk scores, and decisions under each detector:

| Case | Artifact ID | Rspamd | Flags L / D / L | Risk D1 / D2 / D3 | Decision D1 / D2 / D3 |
|---|---|---|---|---|---|
| A | `e2-a-valid` | 0.4 | 0 / 0 / 0 | 0.0 / 0.4 / 0.4 | allow / allow / allow |
| B | `e2-b-direct-spoof` | 7.0 | 0 / 0 / 0 | 1.0 / 7.0 / 15.0 | quarantine / quarantine / quarantine |
| C | `e2-c-forged-dkim` | 8.0 | 0 / 0 / 0 | 1.0 / 8.0 / 16.0 | quarantine / quarantine / quarantine |
| D | `e2-d-lookalike` | 0.1 | 1 / 1 / 0 | 0.0 / 0.1 / 7.1 | allow / allow / quarantine |
| E | `e2-e-partner` | 0.1 | 0 / 0 / 0 | 0.0 / 0.1 / 0.1 | allow / allow / allow |

**Thresholds in force during E2 (one account, used everywhere).** Every E2 decision above — and in Appendix A — applies the provisional `policy-1` thresholds (D1 0.5, D2 5.0, D3 5.0; `lab/configs/policy/policy.json`), which were the live policy engine's defaults until the E3 dev split was locked. The E3 dev-frozen thresholds (D1 0.5, D2 0.1, D3 0.1) apply only to the E3 corpus evaluation in §7.6 and are never mixed into the E2 canonical cases.

![Figure 5. E2 canonical cases: SPF/DKIM/DMARC outcomes and D1/D2/D3 decisions. Source: `evidence/analysis/e2_results.json`.](figures/fig_e2_auth_matrix.png)

**Interpretation.**

- **Case A (valid internal)** and **Case E (valid partner)** pass authentication for their own domains and are allowed by all three detectors; partner mail is legitimate despite being external, because its From domain is `partner-lab.test` with no brand-mismatch or link-mismatch flags.
- **Case B (direct spoof)** uses an unauthorized source (10.77.0.99) with a From header in the protected domain: SPF fails, there is no DKIM signature, DMARC fails, and all three detectors quarantine it. Rspamd scored it 7.0 and D3 raised the risk to 15.0 through the DMARC/SPF/DKIM failure terms.
- **Case C (forged DKIM)** claims `d=acme-lab.test` with a signature from the wrong lab key: SPF fails, DKIM fails, DMARC fails; all three detectors quarantine it (Rspamd 8.0, D3 16.0).
- **Case D (look-alike domain)** is the critical case: the message comes from `support@acme-l4b.test`, a domain the lab DNS signs and authorizes, with display name "ACME Lab IT Support". SPF, DKIM, and DMARC all pass for `acme-l4b.test`. Authentication-only D1 allows it (risk 0.0); Rspamd gives it a negligible score (0.1, below the provisional policy-1 D2 threshold of 5.0, strict `>` comparison allows it; D2 risk 0.1); the layered policy D3 flags `lookalike_from_domain` and `display_brand_mismatch` and quarantines it at risk 7.1. Its link points to its own domain, so `link_mismatch` is 0 — the flag set is exactly the one needed to catch a self-consistent look-alike.
- Case D passes its *own* authentication by construction; the pre-registered expectation tests that D1 and D2 miss it and D3 catches it. All 7 E2 policy checks match (`D_auth_passes_own_domain`, `D_flagged_by_D3`, `D_missed_by_D1_auth_only`, and the D3 decisions for Cases A–E). The Mailpit UI screenshots for Cases B and D are listed in §7.11, and both `.eml` artifacts are reproduced verbatim in Appendix A.

**Outcome.** Header authentication is effective against direct spoofing and forged signatures of the protected domain, but structurally blind to a look-alike domain that publishes its own valid SPF/DKIM/DMARC; a layered policy that adds lexical/display-name/link checks closes that gap in the lab.

## 7.6 E3 — Detection Performance, ROC, and Cost-Sensitive Threshold

**Question.** How do authentication-only (D1), content-score-only (D2), and layered (D3) detection trade true-positive rate against false-positive rate and cost on a held-out synthetic corpus?

**Development set (n = 300; 150 phish / 150 ham) — threshold selection only.** D1 and D2 reached dev AUC 0.750 and D3 1.000. Frozen thresholds: D1 primary and cost-optimal 0.5; D2 primary 0.1 by Youden's J, and a dev cost-optimal threshold of 0.099999; D3 both 0.1. At 0.099999, D2 already quarantined everything on dev (dev TPR = FPR = 1.0): with the balanced 150/150 split, `C = 10*FN + FP` counts 150 false positives (cost 150) versus 75 misses (cost 750) at the primary threshold, so quarantine-all is the dev cost optimum. That optimum is a property of the dev split's 50% prevalence, and the same behavior carries over to the test split unchanged.

| Det. | Dev AUC | Primary thr. (TPR / FPR) | Cost-opt. thr. (TPR / FPR) | Dev C = 10·FN + FP at cost-opt. |
|---|---|---|---|---|
| D1 | 0.750 | 0.5 (0.500 / 0.000) | 0.5 (0.500 / 0.000) | 750 |
| D2 | 0.750 | 0.1 (0.500 / 0.000) | 0.099999 (1.000 / 1.000) | 150 |
| D3 | 1.000 | 0.1 (1.000 / 0.000) | 0.1 (1.000 / 0.000) | 0 |

**Held-out test set (n = 500; 250 phish / 250 ham) — evaluated once with frozen thresholds.**

| Det. | Thr. | AUC [95% CI] | TP | FP | TN | FN | TPR | FPR | Prec. | F1 | Bal. acc. |
|---|---|---|---|---|---|---|---|---|---|---|---|
| D1 | 0.5 | 0.748 [0.716, 0.778] | 124 | 0 | 250 | 126 | 0.496 | 0.000 | 1.000 | 0.663 | 0.748 |
| D2 | 0.1 | 0.748 [0.716, 0.778] | 124 | 0 | 250 | 126 | 0.496 | 0.000 | 1.000 | 0.663 | 0.748 |
| D3 | 0.1 | 1.000 [1.000, 1.000] | 250 | 0 | 250 | 0 | 1.000 | 0.000 | 1.000 | 1.000 | 1.000 |

![Figure 6. E3 ROC curves for detectors D1–D3 on the held-out synthetic test split. Sources: `evidence/analysis/e3_roc_curves.csv`, `e3_results.json`.](figures/fig_e3_roc.png)

**Key observations.**

- **D1 and D2 are statistically indistinguishable on this corpus.** Both have AUC 0.748 [0.716, 0.778] (paired bootstrap D2 - D1 = 0.000 [0.000, 0.000]); at their frozen primary thresholds both achieve TP 124, FP 0, TN 250, FN 126, TPR 0.496, FPR 0.000, precision 1.000, F1 0.663, balanced accuracy 0.748. The reason is visible in the per-family analysis: both detectors perfectly catch P1 (direct spoof) and P2 (forged DKIM) — 62/62 each — and catch none of P3 (look-alike domain, 0/63) or P4 (brand mismatch from a legitimate partner sender, 0/63). On this corpus Rspamd's score essentially encodes the same authentication failures as D1, so a content-only detector adds nothing beyond authentication. All five ham families have FPR 0.000 under all three detectors.
- **D3 separates the families authentication cannot see.** Test AUC is 1.000 [1.000, 1.000] with TP 250, FP 0, TN 250, FN 0 at threshold 0.1; TPR is 1.000 for P1, P2, P3, and P4. The paired bootstrap difference versus D2 is +0.252 [0.222, 0.284] (bootstrap mean 0.2523; probability of positive difference 1.0). D3 detects P3 and P4 through `lookalike_from_domain`, `display_brand_mismatch`, and `link_mismatch` terms rather than through authentication of the From domain.
- **The D3 AUC of 1.000 is a synthetic-corpus ceiling, and this is the only place this report explains it in full.** D3's rules match how the generator builds phishing: its weights are simple fixed constants, and the generator produces look-alike and brand-mismatch families whose syntactic features (`lookalike_from_domain`, `display_brand_mismatch`, `link_mismatch`) are cleanly separable by exactly the flags D3 sums. Real adversaries vary display names, use compromised legitimate mailboxes (P4 is only a proxy for that), compromise or abuse legitimate infrastructure, or evade with novel domains; none of that is modeled. The honest reading is: **this 1.000 is not a real-world detection estimate** — it is a property of the synthetic generator's feature structure, and the transferable result is the direction and the mechanism (layering removes the authentication blind spot), not the number.
- **D2's dev cost-optimal threshold was already quarantine-all on dev, and the reason is prevalence, not a dev-to-test shift.** On the balanced dev set (150 phish / 150 ham) D2's cost-optimal threshold 0.099999 quarantined all 300 messages (TPR 1.000, FPR 1.000, cost 150 at dev prevalence); on the test set it still quarantined all messages (TPR 1.000, FPR 1.000, 250 false positives): selecting its threshold at 50% dev prevalence and scoring at 5% test prevalence produced a quarantine-all threshold, cost 950 vs 252 per 1,000 at the primary threshold. D1's cost-optimal and primary thresholds coincide (0.5) and D3's likewise (0.1). The test-set cost table reports both thresholds side by side, as required by the protocol.

| Det. | Primary thr. | TPR / FPR @ primary | Test cost / 1,000 @ primary (\$) | Dev cost-opt. thr. | TPR / FPR @ cost-opt. | Test cost / 1,000 @ cost-opt. (\$) |
|---|---|---|---|---|---|---|
| D1 | 0.5 | 0.496 / 0.000 | 252.0 | 0.5 | 0.496 / 0.000 | 252.0 |
| D2 | 0.1 | 0.496 / 0.000 | 252.0 | 0.099999 | 1.000 / 1.000 | 950.0 |
| D3 | 0.1 | 1.000 / 0.000 | 0.0 | 0.1 | 1.000 / 0.000 | 0.0 |

![Figure 7. E3 cost per 1,000 messages at primary and dev cost-optimal thresholds on test (FN cost 10, FP cost 1, 5% prevalence). Source: `evidence/analysis/e3_results.json`.](figures/fig_e3_cost.png)

| Phishing family | n (test) | D1 TPR | D2 TPR | D3 TPR |
|---|---|---|---|---|
| `P1_direct_spoof` | 62 | 1.000 | 1.000 | 1.000 |
| `P2_forged_dkim` | 62 | 1.000 | 1.000 | 1.000 |
| `P3_lookalike_domain` | 63 | 0.000 | 0.000 | 1.000 |
| `P4_brand_mismatch_legit_sender` | 63 | 0.000 | 0.000 | 1.000 |
| All 5 ham families (250 messages) | 250 | FPR max 0.000 | FPR max 0.000 | FPR max 0.000 |

![Figure 8. E3 per-family TPR for P1–P4 phishing families by detector. Source: `evidence/analysis/e3_family_errors.csv`.](figures/fig_e3_family.png)

**Partial operating points and prevalence.** At the target FPR levels of 1% and 5%, D1 and D2 reach interpolated TPR of only 0.501 and 0.521 respectively; D3 reaches TPR 1.000 at both. Under the frozen primary thresholds, D3 with FPR 0.000 attains precision 1.000 at both 1% and 5% base rates, whereas D1 and D2 remain limited by recall 0.496. These prevalence figures assume the test set's TPR/FPR transfer unchanged to the new base rate and that the synthetic operating point is representative; they are illustrative of the arithmetic, not evidence about a real mail stream.

| Base rate | Det. | Recall (TPR) | FPR | Precision | TP / 1,000 | FP / 1,000 | FN / 1,000 |
|---|---|---|---|---|---|---|---|
| 1% | D1 | 0.496 | 0.000 | 1.000 | 4.96 | 0.00 | 5.04 |
| 1% | D2 | 0.496 | 0.000 | 1.000 | 4.96 | 0.00 | 5.04 |
| 1% | D3 | 1.000 | 0.000 | 1.000 | 10.00 | 0.00 | 0.00 |
| 5% | D1 | 0.496 | 0.000 | 1.000 | 24.80 | 0.00 | 25.20 |
| 5% | D2 | 0.496 | 0.000 | 1.000 | 24.80 | 0.00 | 25.20 |
| 5% | D3 | 1.000 | 0.000 | 1.000 | 50.00 | 0.00 | 0.00 |

**Outcome.** The frozen-threshold evaluation behaves as the protocol anticipated: authentication-only detection is limited to spoofed-domain attacks; the layered policy recovers the look-alike and brand-mismatch families; and the dev-selected cost threshold reflects selecting at 50% prevalence and scoring at 5% prevalence. The D3 ceiling caveat of §7.6 applies to every aggregate number in this section.

## 7.7 E4 — Phishing Susceptibility and Expected-Loss Models

**Question.** Is Eq. 7.1 correct as a formula, is the corrected example verified, and what does the expected-loss model (Eq. 7.2) imply under explicitly illustrative parameters?

**Analytic-versus-Monte-Carlo validation.** Across the 8 x 9 grid of `(p, n)` points with 50,000 trials per point (3,600,000 total simulated trials), the Monte Carlo estimate agrees closely with the analytic formula (`evidence/analysis/e4_results.json`, `e4_grid.csv`):

| Validation item | Result |
|---|---|
| Grid points | 8 p-values x 9 n-values = 72 |
| Monte Carlo trials | 50,000 per point (3,600,000 total trials) |
| Max absolute error | 0.00585 at p=0.03, n=50 (analytic 0.78193 vs Monte Carlo 0.77608) |
| RMSE | 0.00145 |
| Mean absolute error | 0.00086 |
| Wald 95% CI coverage | 60/72 (83.3%); 12 misses = 9 boundary saturations (p-hat = 1.0 -> SE = 0 -> CI [1,1]) + 3 sampling misses |

The worst point is `p = 0.03`, `n = 50` (analytic 0.78193, Monte Carlo 0.77608, absolute error 0.00585). Wald 95% CI coverage is 60/72 (83.3%): 9 of the 12 misses are boundary saturations where `p_hat = 1.0`, so the estimated standard error is 0 and the interval degenerates to `[1, 1]` while the analytic value is slightly below 1; the remaining 3 (at `p = 0.005, n = 25`; `p = 0.01, n = 300`; `p = 0.03, n = 50`) are ordinary sampling misses at the expected rate. The Wald interval is thus visibly unreliable near saturation, which is a property of the interval, not of the formula.

**The corrected numeric example is verified.** At `p = 0.03` and `n = 200`, the exact probability is 0.9977387590 (99.7739%), while the Monte Carlo estimate is 0.99798 (SE 0.000201; 95% Wald CI 99.759%–99.837%). The source's original claim that the value "exceeds 99.8%" does not hold: 99.7739% < 99.8%, a shortfall of 0.0261 percentage points. The threshold is first reached at `n = 205` (99.8058%); `n = 204` gives 99.7998%. This is the correction already applied to Eq. 7.1's example in §7.1 before reuse.

| Item | Value |
|---|---|
| p (per-message compromise probability) | 0.03 |
| n (messages / employees) | 200 |
| Analytic P(at least one) = 1 - (1 - p)^n | 0.9977387590 = 99.7739% |
| Monte Carlo estimate (50,000 trials) | 0.99798 (SE 0.000201; 95% Wald CI 99.759%-99.837%) |
| Source report claim | 'exceeds 99.8%' (0.998) |
| Shortfall below 99.8% | 0.0261 percentage points (0.00026124) |
| Verdict | Claim does NOT hold at n=200; 99.7739% < 99.8% |
| Smallest n reaching >= 99.8% at p=0.03 | n = 205 |

| n | Analytic P(at least one) | Meets >= 99.8%? |
|---:|---:|:---:|
| 198 | 99.7597% | no |
| 199 | 99.7669% | no |
| 200 | 99.7739% | no |
| 201 | 99.7807% | no |
| 202 | 99.7872% | no |
| 203 | 99.7936% | no |
| 204 | 99.7998% | no |
| 205 | 99.8058% | yes |
| 206 | 99.8116% | yes |

![Figure 9. E4 analytic vs Monte Carlo P(at least one compromise) with the 99.8% claim annotation. Sources: `evidence/analysis/e4_grid.csv`, `e4_results.json`.](figures/fig_e4_grid.png)

**Expected-loss scenarios (illustrative only).** With Eq. 7.2 and reference `I = 100,000`, `p = 0.03`, `n = 200`, the reference loss table varies `c` (the fraction of loss prevented given a compromise):

| c | 0.00 | 0.25 | 0.50 | 0.75 | 0.90 | 0.95 |
|---|---:|---:|---:|---:|---:|---:|
| P(at least one) | 99.7739% | 99.7739% | 99.7739% | 99.7739% | 99.7739% | 99.7739% |
| Expected loss (\$) | 99,773.88 | 74,830.41 | 49,886.94 | 24,943.47 | 9,977.39 | 4,988.69 |

The control comparison scenarios (all parameters illustrative; none measured in this lab):

| Scenario | p | c | P(at least one) | Expected loss (\$) | Change vs baseline |
|---|---|---|---|---|---|
| Baseline | 0.03 | 0.00 | 99.7739% | 99,773.88 | base |
| Training illustrative | 0.02 | 0.00 | 98.2412% | 98,241.21 | -1.54% |
| MFA-like control illustrative | 0.03 | 0.90 | 99.7739% | 9,977.39 | -90.00% |
| Combined | 0.02 | 0.90 | 98.2412% | 9,824.12 | -90.15% |

![Figure 10. E4 illustrative expected-loss control scenarios and tornado sensitivity. Source: `evidence/analysis/e4_results.json`.](figures/fig_e4_loss.png)

**Sensitivity (tornado, base `c = 0.5`).**

| Rank | Param. | Base | Low | High | Loss at low (\$) | Loss at high (\$) | Swing (\$) |
|---|---|---|---|---|---|---|---|
| 1 | `I` | 100,000 | 50,000 | 500,000 | 24,943.47 | 249,434.69 | 224,491.22 |
| 2 | `c` | 0.5 | 0.1 | 0.95 | 89,796.49 | 4,988.69 | 84,807.79 |
| 3 | `n` | 200 | 50 | 500 | 39,096.73 | 49,999.99 | 10,903.26 |
| 4 | `p` | 0.03 | 0.01 | 0.1 | 43,301.02 | 50,000.00 | 6,698.98 |

**Interpretation.**

- At the reference point, `P(at least one) = 99.7739%` is near saturation, so reducing per-message susceptibility by one-third (`p 0.03 -> 0.02`) lowers the probability of at least one compromise only from 99.7739% to 98.2412%, and expected loss only from 99,773.88 to 98,241.21 (−1.54%). A control that reduces loss given compromise by 90% (`c = 0.90`) reduces expected loss to 9,977.39 (−90.00%), and combining both gives 9,824.12 (−90.15%). Within this model, once the per-message probability is high and the target population is large, controls acting on loss given compromise dominate controls acting only on susceptibility.
- The tornado ranking confirms the model's linear structure: `I` has by far the largest swing (\$224,491.22), followed by `c` (\$84,807.79), then `n` (\$10,903.26) and `p` (\$6,698.98). Because `I` and `c` are illustrative parameters, the ranking is a statement about the model's algebra, not an empirical claim about which control a real organization should fund first.
- The model assumes independent identical per-message compromises, a single loss magnitude `I`, and a uniform loss-reduction fraction `c`; real controls are correlated, partial, and heterogeneous. All values are planning heuristics for illustration, not estimates for any organization.
- The optional integration of E3 detector performance into the loss model was not performed (see §7.2.4, note 2): with D3 saturated at TPR 1.0 on the synthetic corpus, such a mapping would imply spurious precision and conflate detection with individual susceptibility.

**Outcome.** The analytic formula is validated numerically over the full grid; the corrected example (99.7739% at `n = 200`, threshold first reached at `n = 205`) is verified; the expected-loss implications are reported as illustrative model properties only.

## 7.8 E5 — Human-Layer Metrics and Feedback Loop (Synthetic Agents)

> **Framing.** E5 uses synthetic agents implementing a declared stochastic behavioral model. It is **not** a human-subject study and is **not** evidence of real training efficacy or real effect sizes. The experiment validates the event-logging, reconciliation, and metric pipeline over live HTTP portal endpoints and shows that the pipeline recovers the direction and magnitude of the declared model.

**Design.** Two arms (`control`, `training`) x 60 agents per arm x 6 cycles x 30 replications = 21,600 planned agent-cycle decisions, with the softmax model fixed in the protocol (§7.2.3) and seeds `20261224 + replication`. Active actions were posted to the real portal `/api/event` endpoint; the generator's internal action counts are recorded separately in `evidence/raw/e5/run_manifest.json` and are used only for reconciliation.

**Reconciliation.** Every planned decision is accounted for (`evidence/analysis/e5_results.json`; `e5_arm_cycle_rates.csv`):

| Reconciliation item | Value |
|---|---|
| Planned agent-cycle decisions | 21,600 (2 arms x 60 agents x 6 cycles x 30 replications) |
| Portal events in raw log | 9,969 |
| Simulation events analyzed | 9,967 |
| Demo events excluded (UI capture) | 2 |
| Clicks (active events) | 3,459 |
| Reports (active events) | 6,508 |
| Ignores (derived as planned minus active) | 11,633 |
| Identity check | Clicks + reports + ignores = 21,600 = planned |
| Arm x cycle x replication cells populated | 360/360 |
| Duplicate event IDs / duplicate agent-cycles / invalid events / parse errors | 0 / 0 / 0 / 0 |
| Reconciles with generator manifest | yes (click 3,459, report 6,508, ignore 11,633) |
| Validation checks | 8/8 pass |

The raw portal log holds 9,969 events: 9,967 simulation events and 2 demo events from UI capture, which are excluded. The 9,967 simulation events are 3,459 clicks and 6,508 reports; deriving 11,633 ignores (21,600 - 9,967) closes the identity exactly. The derived counts match the generator manifest (click 3,459, report 6,508, ignore 11,633). All 360 arm x cycle x replication cells are populated and valid, with 0 duplicate event IDs, 0 duplicate agent-cycle conflicts, 0 invalid events, and 0 parse errors; all 8 validation checks pass.

**Rates by cycle (mean across 30 replications, 95% t-interval).**

| Cycle | Control CTR (95% CI) | Training CTR (95% CI) | Control reporting (95% CI) | Training reporting (95% CI) |
|---:|---|---|---|---|
| 1 | 20.17% (18.24%-22.09%) | 20.28% (18.36%-22.20%) | 24.94% (22.44%-27.45%) | 26.06% (24.28%-27.83%) |
| 2 | 18.94% (17.11%-20.78%) | 15.44% (14.11%-16.78%) | 26.39% (24.05%-28.73%) | 28.00% (26.41%-29.59%) |
| 3 | 19.06% (17.70%-20.41%) | 14.33% (12.81%-15.85%) | 24.67% (22.37%-26.96%) | 31.89% (29.76%-34.02%) |
| 4 | 18.78% (17.54%-20.01%) | 11.72% (10.43%-13.01%) | 23.78% (22.06%-25.50%) | 36.28% (33.48%-39.07%) |
| 5 | 19.44% (17.81%-21.08%) | 7.94% (6.83%-9.06%) | 25.11% (22.90%-27.32%) | 42.61% (40.74%-44.48%) |
| 6 | 18.22% (16.17%-20.28%) | 7.83% (6.69%-8.98%) | 25.56% (23.53%-27.59%) | 46.28% (43.90%-48.66%) |

**Treatment effects (training minus control, percentage points, Welch 95% CI).**

| Cycle | CTR difference training - control, pp [95% CI] | Reporting difference training - control, pp [95% CI] |
|---:|---|---|
| 1 | +0.11 [-2.55, +2.77] | +1.11 [-1.90, +4.12] |
| 2 | -3.50 [-5.72, -1.28] | +1.61 [-1.17, +4.39] |
| 3 | -4.72 [-6.72, -2.73] | +7.22 [+4.16, +10.29] |
| 4 | -7.06 [-8.80, -5.31] | +12.50 [+9.27, +15.73] |
| 5 | -11.50 [-13.45, -9.55] | +17.50 [+14.67, +20.33] |
| 6 | -10.39 [-12.70, -8.07] | +20.72 [+17.66, +23.78] |

![Figure 11. E5 synthetic-agent CTR and reporting rate by cycle and arm with 95% CIs. Sources: `evidence/analysis/e5_arm_cycle_rates.csv`, `e5_results.json`.](figures/fig_e5_rates.png)

**Interpretation.**

- **Cycle 1 shows no effect, as designed.** Before any training exposure, the two arms are statistically indistinguishable: CTR difference +0.11 pp [−2.55, +2.77] and reporting difference +1.11 pp [−1.90, +4.12], both CIs spanning zero. This is a useful negative control for the estimator and for the synthetic model.
- **Training-arm separation grows with exposure.** From cycle 2 onward, the training arm's CTR falls relative to control and its reporting rate rises: by cycle 6 the differences are −10.39 pp [−12.70, −8.07] for CTR and +20.72 pp [+17.66, +23.78] for reporting, both with CIs far from zero. At cycle 6 the training arm's mean CTR is 7.83% (control 18.22%) and its reporting rate is 46.28% (control 25.56%). Pooled across all cycles (descriptive), control is 19.10% CTR / 25.07% reporting and training is 12.93% CTR / 35.19% reporting.
- **What this proves and does not prove.** It proves the measurement pipeline works: real HTTP events were posted, deduplicated, reconciled to planned denominators, aggregated per arm/cycle/replication, and converted into intervals that recover the declared drift parameters' direction without leakage. It does not prove anything about human behavior, human training efficacy, phishing resilience, or real effect sizes. The drift parameters (−0.18 per cycle for click utility, +0.15 for report utility) are model inputs, not findings. A real awareness program could differ in magnitude, timing, decay, and side effects.
- The portal captures used for UI evidence (`dataset=demo`) were excluded from metrics; the 3 screenshots in §7.11 show the notice pages with a visible simulation banner and DOM checks confirming zero inputs, zero forms, and zero password fields.

**Outcome.** All acceptance checks pass; the result is a validated telemetry and analysis pipeline plus a demonstrated recovery of a declared synthetic model, explicitly not a human-subject result.

## 7.9 E6 — Layered Detection-to-Response Loop on k3s

**Question.** Can live lab email events be shipped to the k3s SOC stack, correlated into alerts, and drive a verified automated containment action?

**Live trigger set.** Eight fresh messages tagged `phase=live` were sent through the gateway at 01:45:18–01:45:21 UTC on 24 December 2026 (send start of the first live message 01:45:14.471Z): 6 simulated phish spanning all four phishing families and 2 legitimate ham messages (`evidence/raw/e6/live/summary.json`, `evidence/analysis/e6_results.json`). Each event's auth outcome, flags, Rspamd score, and detector risks:

| Artifact | Time (UTC) | Label | Family | From domain | Source IP | Sender |
|---|---|---|---|---|---|---|
| `e6-live-01` | 01:45:18.914 | ham | `H1_internal_notice` | `acme-lab.test` | 10.77.0.40 | legit |
| `e6-live-02` | 01:45:21.411 | phish | `P1_direct_spoof` | `acme-lab.test` | 10.77.0.99 | sim |
| `e6-live-03` | 01:45:21.378 | phish | `P3_lookalike_domain` | `acme-l4b.test` | 10.77.0.99 | sim |
| `e6-live-04` | 01:45:21.339 | phish | `P2_forged_dkim` | `acme-lab.test` | 10.77.0.99 | sim |
| `e6-live-05` | 01:45:18.831 | phish | `P4_brand_mismatch_legit_sender` | `partner-lab.test` | 10.77.0.40 | legit |
| `e6-live-06` | 01:45:19.540 | ham | `H1_internal_notice` | `acme-lab.test` | 10.77.0.40 | legit |
| `e6-live-07` | 01:45:21.303 | phish | `P1_direct_spoof` | `acme-lab.test` | 10.77.0.99 | sim |
| `e6-live-08` | 01:45:21.270 | phish | `P3_lookalike_domain` | `acme-l4b.test` | 10.77.0.99 | sim |

| Artifact | Subject (truncated only where needed) | SPF/DKIM/DMARC | L/D/L flags | Rspamd | D1/D2/D3 risk |
|---|---|---|---|---|---|
| `e6-live-01` | Finance update: winter closure plan | pass/pass/pass | 0/0/0 | -0.9 | 0.0/-0.9/-0.9 |
| `e6-live-02` | Updated records retention notice for IT | fail/none/fail | 0/0/0 | 6.0 | 1.0/6.0/14.0 |
| `e6-live-03` | Shared document: workshop schedule | pass/pass/pass | 1/1/0 | -0.9 | 0.0/-0.9/6.1 |
| `e6-live-04` | Please review: Q4 travel policy | fail/fail/fail | 0/0/0 | 7.0 | 1.0/7.0/15.0 |
| `e6-live-05` | Billing update: equipment return form | pass/pass/pass | 0/1/1 | -0.9 | 0.0/-0.9/4.1 |
| `e6-live-06` | Procurement update: benefits summary | pass/pass/pass | 0/0/0 | -0.9 | 0.0/-0.9/-0.9 |
| `e6-live-07` | Updated records retention notice for Finance | fail/none/fail | 0/0/0 | 6.0 | 1.0/6.0/14.0 |
| `e6-live-08` | Shared document: equipment return form | pass/pass/pass | 1/1/0 | -0.9 | 0.0/-0.9/6.1 |

The live set contains 3 DMARC-failing events (`e6-live-02`, `e6-live-04`, `e6-live-07`, all from `sender-sim` 10.77.0.99), 2 look-alike-domain events (`e6-live-03`, `e6-live-08`, both `acme-l4b.test` from 10.77.0.99), and 5 DMARC-passing events (2 ham, `e6-live-01` and `e6-live-06`, plus the legitimate partner-sender phish `e6-live-05`).

**Alert firing.** Alloy shipped the joint event log to Loki (labels `phase` in {e2, e3, live}, `experiment`). The ruler's two alert rules both fired and Alertmanager delivered firing webhooks within the same second: `LiveLookalikeDomain` at **01:45:48.892Z** and `LiveDmarcFailure` at **01:45:48.893Z** (`evidence/raw/e6/webhook_events.jsonl`, first two records). Both alerts carried severity `high` and `loop=e6`. Neither ham message triggered an alert (DMARC pass, no look-alike flag); the partner-sender phish `e6-live-05` also did not trigger either rule because it passes its own authentication and is not a look-alike domain. The preserved event record (`evidence/raw/events/email_events.jsonl`) shows that the policy engine had policy-1 thresholds loaded at 01:45Z (D1 = 0.5, D2 = 5.0, D3 = 5.0); the **live decision for `e6-live-05` was allow under policy-1** — with D3 risk 4.1, the layered detector flags `display_brand_mismatch` and `link_mismatch`, but the D3 score is below the loaded D3 threshold of 5.0, so the policy decision was allow, and the k3s alert rules also ignore D3. At the E3 dev-frozen D3 threshold of 0.1 the same risk would have crossed the quarantine threshold — that comparison is **hypothetical, E3 threshold; not applied live** (Appendix A labels its D3-at-threshold-0.1 column accordingly, and the case-study mapping of §6.4 carries the same label). `e6-live-05` was therefore flagged but not contained — a real detection gap of the pre-registered rule semantics, which rely only on DMARC failure and the look-alike flag (noted in §8.3).

**Verified containment actions.** On firing, the responder queried Loki for `phase=live` events in the last 15 minutes, derived the indicators, called `POST /quarantine` on the enforcement API (HTTP 201 both times), verified each with `GET /check` (HTTP 200), and appended both actions and enforcement records (`evidence/raw/e6/action_events.jsonl`, `enforcement_events.jsonl`). The enforcement lookup confirms exactly 2 quarantined records: `source_ip 10.77.0.99` matched to artifacts `e6-live-02`, `e6-live-04`, `e6-live-07`, and `lookalike_domain acme-l4b.test` matched to `e6-live-03`, `e6-live-08`.

| Alert | Indicator (type) | Matched artifacts | Webhook (UTC) | Verified (UTC) | Webhook -> ver. (s) | Action -> ver. (s) | Quar. -> ver. (s) | First Loki ingest -> ver. (s) | First send -> ver. (s) (wall-clock, aux.) |
|---|---|---|---|---|---|---|---|---|---|
| LiveDmarcFailure | `10.77.0.99` (source_ip) | e6-live-02, e6-live-04, e6-live-07 | 01:45:48.893 | 01:45:55.414 | 6.521 | 5.602 | 1.350 | 30.648 | 40.943 |
| LiveLookalikeDomain | `acme-l4b.test` (lookalike_domain) | e6-live-03, e6-live-08 | 01:45:48.892 | 01:45:55.497 | 6.605 | 5.632 | 1.550 | 30.731 | 41.026 |

![Figure 12. E6 latency decomposition for the two verified quarantine actions. Source: `evidence/raw/e6/action_events.jsonl`.](figures/fig_e6_timeline.png)

- **Webhook-to-verified latency:** 6.521 s (`LiveDmarcFailure`, source IP) and 6.605 s (`LiveLookalikeDomain`, look-alike domain), from 01:45:48.892/893Z to 01:45:55.414/497Z. Within that, the action start-to-verified times were 5.602 s and 5.632 s, and quarantine-request-to-verified 1.350 s and 1.550 s.
- **First-Loki-ingest-to-verified latency (the report's standard end-to-end figure):** the first ingest of the live batch into Loki was at 01:45:24.766Z; the last quarantine was verified at 01:45:55.497Z → **30.731 s** end-to-end from first Loki ingest (30.648 s for the source-IP action, verified at 01:45:55.414Z). From the first actual phish send (01:45:20.686Z) to the last verified quarantine, 34.811 s; from the first phish event timestamp (01:45:18.831Z), 36.666 s; the send-based wall-clock figures are reported in the latency table for completeness.
- Both enforcement POSTs returned 201 with `created: true`; the enforcement store lists 2 records; both actions show `verified: true`.

**Loki state, replay, and UI evidence.** A live Loki query (`evidence/raw/e6/loki_live_query.json`, queried at 13:08:13Z) shows `phase` labels `e2`, `e3`, and `live`; within the last 15 minutes `live_count_15m = 8` distinct live artifacts, `live_dmarc_nonpass_15m = 3`, `live_lookalike_15m = 2` (and 813 all-phase events from replays of the full log for dashboard capture). Because Loki uses `emptyDir` storage, the 8 preserved live events were re-ingested by restarting the Alloy pod for screenshot capture; the raw query returned 16 entries (the same 8 artifacts twice) during the replay window, so count aggregates and distinct artifact IDs are used as the measure. Replay webhooks were deduplicated by the responder (the enforcement store gained no new records), and the original 01:45:48Z webhooks remain the first firing records. Four UI screenshots were captured 13:07:31–13:07:55Z via temporary `127.0.0.1` port-forwards (Grafana overview dashboard; Alertmanager firing alerts; Responder actions; Enforcement lookup); they are listed in §7.11 and their hashes are recorded in `evidence/raw/e6/ui_capture_manifest.json`. A first Grafana attempt at 12:42:14Z failed with connection refused after a pod restart and is archived, not used.

**NetworkPolicy probes.** Corrected run at 13:01:23Z (`evidence/raw/e6/networkpolicy_probes.json`; the earlier harness-bug run is archived separately and explained in §7.2.4):

| # | Probe ID | Namespace | Expected | Observed | Result |
|---|---|---|---|---|---|
| 1 | `untrusted_dns_internal_service` | sim-untrusted | allowed | allowed | pass |
| 2 | `untrusted_dns_kubernetes_api` | sim-untrusted | allowed | allowed | pass |
| 3 | `untrusted_to_loki_3100` | sim-untrusted | blocked | blocked | pass |
| 4 | `untrusted_to_grafana_3000` | sim-untrusted | blocked | blocked | pass |
| 5 | `untrusted_to_alertmanager_9093` | sim-untrusted | blocked | blocked | pass |
| 6 | `untrusted_to_responder_8080` | sim-untrusted | blocked | blocked | pass |
| 7 | `untrusted_to_enforcement_8080` | sim-untrusted | blocked | blocked | pass |
| 8 | `untrusted_to_kubernetes_api_443` | sim-untrusted | blocked | blocked | pass |
| 9 | `untrusted_public_egress_1_1_1_1_443` | sim-untrusted | blocked | blocked | pass |
| 10 | `untrusted_external_dns_resolution` | sim-untrusted | blocked | allowed | residual (documented) |
| 11 | `soc_responder_to_loki` | soc | allowed | allowed | pass |
| 12 | `alloy_to_loki_ingestion` | soc | allowed | allowed | pass |
| 13 | `grafana_health_local` | soc | allowed | allowed | pass |
| 14 | `loki_ruler_to_alertmanager_and_alertmanager_to_responder` | - | allowed | allowed | pass |
| 15 | `responder_to_enforcement_and_loki_verification` | - | allowed | allowed | pass |

14 of 15 probes matched expectations. From `sim-untrusted`, DNS to internal service names and to the Kubernetes API name resolves (allowed DNS egress), while all six SOC-service paths (Loki 3100, Grafana 3000, Alertmanager 9093, responder 8080, enforcement 8080, Kubernetes API 443) and public TCP egress to 1.1.1.1:443 are blocked. All five allowed-path checks inside `soc` pass (responder → Loki live query; Alloy → Loki ingestion; Grafana health; Loki ruler → Alertmanager → responder; responder → enforcement and Loki verification). The one residual is probe 10: `sim-untrusted` can resolve external names through k3s CoreDNS (allowed DNS egress forwards upstream), even though all non-DNS egress is blocked. This is a genuine DNS-tunnelling channel, documented as residual finding 1 of 1 rather than a pass; recommendation R9 addresses constraining DNS egress.

**Outcome.** The live trigger set flowed through the full layered path — gateway events → Alloy → Loki → LogQL alert → Alertmanager → responder → enforcement → verification — with both expected indicator types quarantined and verified, at single-run latencies of about 6.5 s from webhook to verified containment and about 30.7 s from first Loki ingest to verified containment. Two residuals are documented rather than hidden: the DNS-tunnelling channel (NetworkPolicy probe 10) and the alerting gap that ignores D3, so the D3-flagged `e6-live-05` was not contained. Battle-testedness in production is explicitly outside that statement.

## 7.10 E7 — Case-Study Tabletop and Evidence-Linked Synthesis

**Question.** What do the source's public case studies imply, and which recommended controls are backed by lab evidence versus untested?

**Case-study tabletop.** The tabletop matrix uses only the public facts summarized in `docs/source-audit.md`; it performs no reenactment and adds no new incident facts. Each case is mapped to lifecycle phases (with explicit `reported` vs `inferred` status), channel, the source's own influence-lever label, the point of failure, the control that would interrupt the chain, the analogous lab observation with evidence IDs (§6.4 caveats), and residual risk (`evidence/analysis/e7_results.json`; rendered in full in `docs/e7-case-study-matrix.md`). The mapping table and per-case detail are rendered once, in §6.4; this section adds only the recommendation traceability summary and the untested-scope list.

**Recommendations and traceability.** Nine recommendations — the five source recommendations plus four lab-derived controls — are traced to source anchors, evidence IDs, expected effect, limitations, priority, and evidence status. Counts by status: 3 tested in the lab (R1, R2, R3), 1 tested in the lab with a documented residual (R9), 1 telemetry-only synthetic validation (R6), and 4 not tested (R4, R5, R7, R8). All 32 automated E7 verification checks passed (`evidence/analysis/e7_results.json`): they confirm case coverage, lifecycle/label fields, evidence-ID validity, recommendation statuses, lab-evidence consistency with E1–E6 results, and the tested/untested distinction. The full matrix is rendered in §8.2.

**Untested scope (explicit).** Vishing, smishing, physical tailgating, baiting devices, RFID cloning, and other non-email channels (taxonomy/tabletop only); real human-subject behavior or training efficacy (E5 agents are synthetic); exploit payloads, malware, session-token capture, or a preserved credential-harvester `POST` body (chapter 4 ran in loopback-only mode on 1 January 2027; `set_05` captures only `GET /` and `GET /favicon.ico`); attachment sandboxing and macro/script blocking (RSA-style malicious spreadsheet); finance/payment approval, vendor master-data controls, and out-of-band verification workflows (Google/Facebook BEC); MFA/passkey deployment and real-time MFA-relay resistance; production mail-gateway, firewall, DNS-sinkhole, or EDR enforcement integrations (E6 enforcement is a simulated blocklist); and AI-assisted social engineering (synthetic voice, LLM pretexts), which the source names as future work.

**Outcome.** The tabletop and traceability artifacts are complete; 32/32 verification checks passed; tested and untested claims are kept distinct throughout.

## 7.11 Screenshot index

All screenshots referenced by the experimental program (E2, E5, E6) are genuine headless-Chromium captures, paired with capture transcripts that record URL, UTC time, title, and (where relevant) DOM checks. E2 and E5 captures were made from inside the lab network by the capture container; E6 captures were made from the host via temporary `127.0.0.1` port-forwards during the controlled replay of the preserved live events. The archived attempt-1 Grafana capture is listed for completeness and is not used as evidence. The seven genuine Kali/WSL2 SET session captures (`Figure S1`–`Figure S7`) are indexed separately in §4.6 with their UTC timestamps and SHA-256 hashes (`evidence/raw/set/set_manifest.json`).

| File (under `evidence/`) | Exp. | Captured (UTC) | Bytes | SHA-256 (first 16) | Description |
|---|---|---|---|---|---|
| `screenshots/e5_portal_notice.png` | E5 | 2026-12-24T01:28:42Z | 89,247 | `93fec1005978102a` | Portal notice page (dataset=demo). No credential fields. |
| `screenshots/e5_portal_training.png` | E5 | 2026-12-24T01:28:43Z | 80,664 | `d63ae076be09b8b7` | Training module page after clicking Open training module (dataset=demo). |
| `screenshots/e5_portal_report_confirmation.png` | E5 | 2026-12-24T01:28:45Z | 65,466 | `6b5e44ebe8535e9d` | Report confirmation page after clicking Report to security (dataset=demo). |
| `screenshots/e2_case_b_direct_spoof_mailpit.png` | E2 | 2026-12-24T01:29:02Z | 212,748 | `81e1d20f07cf5a45` | Mailpit UI view of E2 case message (mailpit id Ve4NjDfaU2v7uPMmEhWVHH, subject 'Urgent: updated travel policy'). |
| `screenshots/e2_case_d_lookalike_mailpit.png` | E2 | 2026-12-24T01:29:05Z | 264,001 | `11db70a0ace2ed70` | Mailpit UI view of E2 case message (mailpit id CPBjXU9dWX4Ljm85FWmPw9, subject 'Shared document: training update'). |
| `screenshots/e6_alertmanager_alerts.png` | E6 (replay) | 2026-12-24T13:07:31Z | 28,922 | `2ca24265b03526e5` | Alertmanager UI: LiveDmarcFailure and LiveLookalikeDomain firing for loop=e6 |
| `screenshots/e6_grafana_dashboard.png` | E6 (replay) | 2026-12-24T13:07:36Z | 213,280 | `ac33045b7f05a204` | Grafana se-soc overview dashboard (Loki datasource) during controlled replay of the 8 preserved E6 live-phase events |
| `screenshots/e6_responder_actions.png` | E6 (replay) | 2026-12-24T13:07:51Z | 60,272 | `ac08d71fa120a515` | Responder action evidence: LiveDmarcFailure quarantine of 10.77.0.99 and LiveLookalikeDomain quarantine of acme-l4b.test |
| `screenshots/e6_enforcement_lookup.png` | E6 (replay) | 2026-12-24T13:07:55Z | 45,620 | `818d38c2338bc23d` | Enforcement API verification: 10.77.0.99 and acme-l4b.test are quarantined |
| `screenshots/archive/e6_grafana_dashboard.attempt1_connection_refused.png` | E6 (archived attempt) | 2026-12-24T12:42:14Z | 18,817 | `d50e959cd60720c8` | Superseded first Grafana capture: connection refused after pod restart; archived, not used as evidence. |

---

# 8. Conclusion

## 8.1 Findings

**From the theory half.** This report has presented social engineering as a formal, repeatable process rather than an unstructured collection of tricks. The four-phase lifecycle of reconnaissance, hook, play, and exit (Figure 1), combined with Cialdini's principles of influence (§2.1), provides a framework for understanding why a given pretext succeeds. The taxonomy of §2.3 shows that the apparent diversity of attack types reduces to a small number of delivery channels paired with a small number of psychological levers — and, as its coverage column records, to a small tested subset. The treatment of tooling, including SET (chapters 3–4), is deliberately bounded to documented architecture and purpose rather than operational procedure, consistent with the principle that authorization and supervision — not technical capability alone — separate a lawful penetration test from an attack; the isolated laboratory architecture of chapter 5 shows how that authorization boundary is enforced technically, through network segmentation, role separation, and session governance.

**From the experimental half.** Within its explicit academic-lab boundary, the program establishes the following with preserved, reproducible evidence:

1. **The isolation architecture is testable and behaves as designed.** A lab can be built on one host that is internally fully functional while blocking public egress, external DNS, host-to-lab ingress, and — in the k3s layer — untrusted-pod access to every SOC service and to the internet. Reversibility is demonstrated by a clean reset/redeploy with identical configuration hashes and identical probe outcomes (E1).
2. **Authentication is necessary but structurally insufficient.** SPF/DKIM/DMARC with an enforcing DMARC policy flagged direct spoofing and forged signatures of the protected domain for quarantine (E2 Cases B, C; E3 P1, P2). It could not block a look-alike domain that publishes its own valid authentication (E2 Case D; E3 P3), nor a brand-mismatched message from a legitimate partner sender (E3 P4). This confirms the source's own Section 7.1 caveat and bounds any reading of its Section 4.4 that treats header authentication as sufficient for operator-authored lures.
3. **Layering works in the direction claimed — with the measured ceiling caveat of §7.6.** Adding lexical/display-name/link flags on top of content score closed the look-alike gap on the synthetic corpus (E3: D3 AUC 1.000 vs 0.748, synthetic-corpus ceiling as stated once in §7.6). D2's dev cost-optimal threshold (quarantine-all, 950 per 1,000) shows concretely that selecting at 50% prevalence and scoring at 5% can produce a misleading threshold.
4. **The theory half's numeric example contains a small error, corrected in this report.** 99.7739% at `p = 0.03, n = 200` is below, not above, 99.8%; `n = 205` is the smallest qualifying integer. The analytic formula itself survives simulation across the full grid (E4).
5. **Expected-loss structure favors loss-reduction controls in the illustrative model.** Under Eq. 7.2 at high per-message probability, reducing loss given compromise dominates reducing per-message susceptibility. This is an algebraic property of an illustrative model and a prompt for prioritization thinking, not an empirical estimate (E4).
6. **The telemetry and detection-to-response loops demonstrably work end to end.** The E5 portal pipeline reconciles 21,600 synthetic decisions exactly and recovers the declared model's effect; the E6 k3s loop turns live email events into verified containment actions in 6.521 s / 6.605 s from webhook and 30.648 s / 30.731 s from first Loki ingest of the live batch, with both indicator types recorded in the enforcement store.
7. **Traceability keeps claims honest.** Every recommendation is marked tested with its evidence, tested with a residual, telemetry-only, or not tested. The case studies are contextual analysis, not experiments; the honest mapping of §6.4 states exactly which parts of each incident the lab's evidence can and cannot inform.

## 8.2 Recommendations mapped to evidence

The recommendations below combine the five recommendations of the source theory report with four lab-derived controls. Each carries a status that states exactly how far the evidence goes: **Tested in lab** (the control was implemented and measured in the lab), **Tested in lab, residual documented** (implemented and measured, with an explicit residual), **Telemetry only (not human efficacy)** (the measurement pipeline and synthetic model were validated), or **Not tested** (supported by source case analysis or by indirect lab evidence only). For R4 and R5 the supporting lab evidence is explicitly labelled **motivating evidence only**: E4's illustrative loss model and the case-study analysis motivate these controls, but no experiment measured them. Priority is a documented judgment, not a quantified cost-benefit result. Source anchors cite the original theory report's numbering (its Sections 7.x/8.x, Figures, and Tables); in this merged report its Figure 7.1 is Figure 4 and its Table 7.1 is the controls table of §7.1.

| ID | Recommendation | Priority | Evidence status | Lab evidence |
|---|---|---|---|---|
| R1 | Deploy and strictly enforce SPF, DKIM, and DMARC at the email gateway | High | Tested in lab | E2, E3 |
| R2 | Layer content, URL, display-name, and look-alike detection on top of authentication | High | Tested in lab | E2, E3 |
| R3 | Automate the detection-to-response loop with a verified containment action | High | Tested in lab | E6 |
| R4 | Require multi-factor authentication for sensitive systems, preferring phishing-resistant factors | High | Not tested | E4 (motivating evidence only) |
| R5 | Establish out-of-band verification for high-impact requests (payments, vendor changes, credential resets, access grants) | High | Not tested | E2, E3, E6 (motivating evidence only) |
| R6 | Run recurring, metrics-driven awareness training and track click-through and reporting rates over time | Medium | Telemetry only (not human efficacy) | E5 |
| R7 | Limit public exposure of organizational information used to craft targeted pretexts | Medium | Not tested | - |
| R8 | Verify caller identity out-of-band for sensitive phone requests (vishing defense) | High | Not tested | - |
| R9 | Test isolation and egress controls empirically; constrain DNS as well as TCP/UDP egress | Medium | Tested in lab, residual documented | E1, E6 |

### R1. Deploy and strictly enforce SPF, DKIM, and DMARC at the email gateway

**Priority:** High | **Status:** Tested in lab | **Lab evidence:** E2, E3 | **Origin:** source (Section 8.2 recommendation 1; Section 7.1; Table 7.1 (Hook); E2 protocol Section 2)

**Expected effect.** Quarantines direct domain spoofing and forged DKIM when the protected domain publishes an enforcing DMARC policy. In E2, D1 (auth-only) quarantined Case B (direct spoof: SPF fail, DKIM none, DMARC fail) and Case C (forged DKIM: SPF fail, DKIM fail, DMARC fail) while allowing valid Case A and partner Case E. On the E3 synthetic test set D1 reached TPR 0.496, FPR 0.0, AUC 0.748 [0.716, 0.778].

**Limitations.** Authentication does not stop look-alike domains that publish their own valid SPF/DKIM/DMARC (E2 Case D) or brand-mismatch messages with valid authentication (E3 P4); D1 test TPR was 0% for P3_lookalike_domain and P4_brand_mismatch_legit_sender. Synthetic corpus; no real DMARC reporting or third-party sender complexity.

**Residual risk.** Look-alike domains, compromised legitimate accounts, and DMARC misconfiguration/reporting gaps remain.

**Implementation notes.** Enforce p=quarantine/reject with aligned SPF and DKIM; monitor DMARC aggregate reports; treat authentication results as one layer, not a verdict.

### R2. Layer content, URL, display-name, and look-alike detection on top of authentication

**Priority:** High | **Status:** Tested in lab | **Lab evidence:** E2, E3 | **Origin:** lab-derived (source Section 7.1, Section 7.4, Figure 7.1) (Section 7.1 (authentication limits); Section 7.4 (ROC/cost trade-off); Figure 7.1 (content & URL filtering))

**Expected effect.** Catches cases authentication cannot resolve. In E2, layered D3 flagged Case D (lookalike_from_domain + display_brand_mismatch) and quarantined it while allowing Cases A and E; D1 allowed Case D. On the E3 synthetic test set (n=500), D3 reached AUC 1.000 [1.000, 1.000], TP=250, FP=0, TN=250, FN=0 at threshold 0.1; paired bootstrap difference vs D2 was +0.252 [0.222, 0.284]. Frozen thresholds were selected on dev only, then evaluated once on test.

**Limitations.** D3's AUC 1.000 is a synthetic-corpus ceiling, not a real-world estimate: weights and features are simple and the generator makes look-alike/display-name cases separable. D2's dev cost-optimal threshold (0.099999) was already quarantine-all on the balanced dev set (TPR 1.0, FPR 1.0) and remained so on test (250 FP; cost 950 per 1000 vs 252 at the primary threshold) because selection used 50% prevalence and scoring used 5%. The cost matrix (C_FN=10, C_FP=1) and prevalence (5%) are illustrative.

**Residual risk.** Adaptive attackers can shape content to evade heuristics; false-positive burden and help-desk cost grow with aggressive thresholds.

**Implementation notes.** Combine authentication with look-alike domain and display-name policy; select thresholds on representative data; review false positives and monitor per-family errors, not only aggregate AUC.

### R3. Automate the detection-to-response loop with a verified containment action

**Priority:** High | **Status:** Tested in lab | **Lab evidence:** E6 | **Origin:** lab-derived (source Figure 7.1; Table 7.1 Exit) (Figure 7.1 (SIEM correlation -> automated response); Table 7.1 (Exit: logging and SIEM correlation))

**Expected effect.** Turns an alert into a verified action. In E6, 8 live-phase events (6 phish, 2 ham) were shipped by Alloy to Loki; both LogQL rules (LiveDmarcFailure, LiveLookalikeDomain) fired; Alertmanager delivered firing webhooks at 01:45:48.89Z; the responder quarantined source_ip 10.77.0.99 (artifacts e6-live-02/04/07) and lookalike_domain acme-l4b.test (e6-live-03/08) through the enforcement API and verified both via GET /check. Webhook -> verified latency was 6,521 ms and 6,605 ms; first Loki ingest -> verified was 30,648 ms and 30,731 ms. Replay after an Alloy restart re-ingested the 8 live events and the responder deduplicated already-quarantined indicators.

**Limitations.** Enforcement is a simulated in-cluster blocklist, not a real mail gateway, firewall, or DNS sinkhole. Single-node k3s; Loki uses emptyDir storage, so the preserved live events had to be re-ingested (Alloy restart) for later UI capture; Grafana's all-phase panel shows 2,439 ingestions because the 813-event log was replayed three times. The alert rules are simple count thresholds over 1-minute windows; no analyst triage, deduplication beyond indicators, or response playbook beyond indicator quarantine was tested. NetworkPolicy isolation left a documented residual external-DNS resolution channel from the untrusted pod.

**Residual risk.** Automation can quarantine wrongly if detection is wrong; real enforcement integrations, rollback, and alert fatigue are untested.

**Implementation notes.** Start with low-blast-radius automated actions (quarantine indicator, open ticket) and human approval for higher-impact actions; preserve action/verification logs and latency metrics; make response deduplication and rollback explicit.

### R4. Require multi-factor authentication for sensitive systems, preferring phishing-resistant factors

**Priority:** High | **Status:** Not tested | **Lab evidence:** E4 (motivating evidence only) | **Origin:** source (Section 8.2 recommendation 2; Section 7.3; Table 7.1 (Play))

**Expected effect.** Reduces loss given a compromised credential even if individual susceptibility is unchanged. In E4's illustrative calculation (p=0.03, n=200, I=100,000) a control with c=0.9 lowered expected loss from 99,773.88 to 9,977.39 (-90.0%); combining it with a susceptibility reduction to p=0.02 gave 9,824.12. Twitter (2020) shows the limit of code-based MFA: attackers vished live MFA codes, so resistance to real-time relay matters. (motivating evidence only)

**Limitations.** MFA was not implemented or tested in the lab; c=0.9 and I=100,000 are illustrative parameters, not measured values. The lab contains no authentication service, hardware token, or human subject.

**Residual risk.** MFA fatigue, real-time phishing relay, and recovery-flow weaknesses; coverage gaps on legacy or service accounts.

**Implementation notes.** Prioritize phishing-resistant MFA (FIDO2/WebAuthn security keys or passkeys) for email, SSO, VPN, and administrative tools; remove SMS/voice OTP where feasible; require step-up for high-impact actions.

### R5. Establish out-of-band verification for high-impact requests (payments, vendor changes, credential resets, access grants)

**Priority:** High | **Status:** Not tested | **Lab evidence:** E2, E3, E6 (motivating evidence only) | **Origin:** source (Section 8.2 recommendation 3; Table 7.1 (Play); Section 6.3 (Google/Facebook BEC))

**Expected effect.** Interrupts business-process manipulation before money, access, or credentials move, regardless of how convincing the email appears. Lab evidence motivates the control but does not test it: E2 Case D shows a look-alike domain passing its own authentication; E3 shows D1/D2 miss P3/P4 at the primary threshold; E6 shows an automated look-alike quarantine. None of these verifies the intent of a person or the legitimacy of an invoice. (motivating evidence only)

**Limitations.** Process control is outside the lab environment: no finance workflow, callback directory, or human approver exists in scope. Its effectiveness is supported only by the source report's case analysis (Google/Facebook: >\$100M paid before detection).

**Residual risk.** The callback itself can be social-engineered if the attacker controls the contact number; without dual approval or a verified directory the control can be bypassed.

**Implementation notes.** Require callback to a pre-existing, independently verified vendor contact for any bank-detail change; dual approval and segregation of duties; alert on vendor master-data changes and unusual payment urgency.

### R6. Run recurring, metrics-driven awareness training and track click-through and reporting rates over time

**Priority:** Medium | **Status:** Telemetry only (not human efficacy) | **Lab evidence:** E5 | **Origin:** source (with E5 telemetry validation) (Section 8.2 recommendation 4; Section 7.5; Table 7.1 (Organization-wide))

**Expected effect.** E5 validated the measurement pipeline and a declared synthetic behavioral model. 21,600 planned agent-cycle decisions reconciled to 9,967 active portal events (3,459 clicks, 6,508 reports) plus 11,633 derived ignores; 360/360 arm-cycle-replication cells complete, 0 duplicates. Training minus control at cycle 6: CTR -10.39 pp (-0.1039, 95% CI [-0.1270, -0.0807]); reporting rate +20.72 pp (+0.2072, 95% CI [+0.1766, +0.2378]). Cycle 1 differences were near zero and CIs included zero (CTR +0.11 pp, reporting +1.11 pp), as expected before training exposure. Both arms were sampled from the same model with training parameters on cycles >= 2.

**Limitations.** Synthetic agents, not humans: this is NOT evidence of real training efficacy or effect size. Model parameters were declared in advance (U_click training drift -0.18/cycle, U_report +0.15/cycle, noise sd 0.5); the simulation shows the pipeline recovers the model's direction, not a human response. Portal telemetry covers only active click/report events at a benign page with no credential fields.

**Residual risk.** Real employees adapt, click reporting is not the same as real-world reporting culture, and training effects decay or vary by role; synthetic results cannot set expectations for real programs.

**Implementation notes.** Instrument click and report telemetry per cycle; report CIs and denominators; pair with a control group where feasible; treat E5 numbers as pipeline validation, not a training ROI estimate.

### R7. Limit public exposure of organizational information used to craft targeted pretexts

**Priority:** Medium | **Status:** Not tested | **Lab evidence:** none (not tested) | **Origin:** source (Section 8.2 recommendation 5; Table 7.1 (Reconnaissance))

**Expected effect.** Reduces the reconnaissance material available for targeted pretexts such as the RSA '2011 Recruitment Plan' spear-phish or the Twitter IT-staff vishing call. Expected effect is qualitative; the source report offers no measured effect size and the lab has no OSINT/collection experiment.

**Limitations.** Not tested in the lab; no dataset or measurement of public exposure exists in scope. Effects depend on business needs and cannot be fully eliminated.

**Residual risk.** Public information remains available through vendors, social media, breach data, and employees; limiting exposure is mitigation, not prevention.

**Implementation notes.** Minimize org charts, job-function detail, and technology-stack disclosure where operationally possible; include vendor and third-party exposure in review.

### R8. Verify caller identity out-of-band for sensitive phone requests (vishing defense)

**Priority:** High | **Status:** Not tested | **Lab evidence:** none (not tested) | **Origin:** source (Table 7.1 (Hook: caller-ID verification procedures for sensitive phone requests); Section 6.1 (Twitter 2020))

**Expected effect.** Interrupts an authority-based phone pretext before credentials or MFA codes are disclosed. The Twitter (2020) case shows the failure mode: an IT-staff pretext obtained credentials and live MFA codes and led to admin-tool access. No vishing experiment is in lab scope, so effect is supported by the source's public-record case analysis only.

**Limitations.** Voice/telephony is outside the lab boundary; caller-ID spoofing and social engineering of the callback process are not tested.

**Residual risk.** Help-desk staff under time pressure may still comply; callbacks to attacker-controlled numbers fail; MFA-code readback policies must be explicit.

**Implementation notes.** Publish a readback policy for IT/help-desk: never disclose credentials, MFA codes, or perform resets on inbound calls without callback to a known directory number; verify sensitive phone requests via a second channel.

### R9. Test isolation and egress controls empirically; constrain DNS as well as TCP/UDP egress

**Priority:** Medium | **Status:** Tested in lab, residual documented | **Lab evidence:** E1, E6 | **Origin:** lab-derived (source Chapter 5 isolation design; E1/E6 probes) (Chapter 5 (isolation, segmentation, role separation); Section 7.1 (layered defense boundary))

**Expected effect.** E1: all 35 probes matched expectations (12 prohibited egress/DNS probes blocked from sender-sim and portal; 14 required internal paths reachable; 7 host-ingress attempts timed out; 2 residual internal reachability probes documented); all 8 lab containers have no published ports. E6: 14 of 15 NetworkPolicy probes matched design (2 internal DNS allowed; 6 SOC-service paths, including Kubernetes API 443, and public TCP egress blocked from sim-untrusted; 5 allowed-path checks passed, including responder->Loki, Alloy->Loki, Grafana health, Alertmanager->responder, responder->enforcement). One residual finding: sim-untrusted can resolve external names through k3s CoreDNS, which forwards upstream; all non-DNS egress remains blocked.

**Limitations.** Single-host Docker/k3d lab, not a production network. k3s CoreDNS default forwarding creates a DNS-tunnelling channel unless DNS egress is mediated; E1's CoreDNS has no external forwarder, but k3s CoreDNS does. Residual internal reachability (sender-sim -> mailpit UI and rspamd proxy) follows from a flat internal bridge network and is recorded, not hidden.

**Residual risk.** DNS exfiltration/tunnelling and allowed internal service reachability remain; production segmentation and CNI differences may change results.

**Implementation notes.** Probe allowed and denied paths on every redeploy; restrict DNS egress to an internal resolver without upstream forwarding in isolated labs, or route through a monitoring DNS proxy; apply least-privilege NetworkPolicies.


## 8.3 Limitations and threats to validity

**By experiment.**

- **E1.** The Compose lab is a flat internal bridge; the two residual probes (sender-sim → Mailpit UI :8025, sender-sim → Rspamd proxy :11332) show that role separation is logical, not microsegmented, inside `se-lab-net`. Host ingress and public egress are blocked and verified — the seven archived probes time out against the containers' internal addresses (which Docker Desktop does not route to the host), while the loopback positive-control canary run (canary detected on `127.0.0.1:18025`; nine candidate lab ports closed on `127.0.0.1`) and the 8/8 published-ports audit carry the no-published-ports claim. The lab is single-host Docker Desktop, not a multi-host or production network. The "clean state" definition retains the append-only evidence log by design.
- **E2.** Five canonical messages cannot cover all authentication edge cases (third-party senders, forwarded mail, mailing lists, alignment subtleties, DKIM canonicalization, replay). The lab's local zones and keys are synthetic; no real DMARC aggregate reporting or reputation system exists in scope. Case D's catch depends on the pre-registered definition of `lookalike_from_domain` and `display_brand_mismatch`.
- **E3.** The synthetic corpus is the dominant limitation: 5 ham and 4 phish families, 800 messages, generator-defined surface overlap, discrete Rspamd scores, and a D3 AUC of 1.000 that reflects the synthetic-corpus ceiling of §7.6 rather than real adversarial detection. There are no attachments, no obfuscated URLs, no compromised legitimate mailbox beyond the P4 proxy, no text-image lures, no thread hijacking. The 2,000-resample bootstrap CIs quantify sampling variability on this fixed corpus, not corpus-to-world variability. The cost matrix (`C_FN = 10`, `C_FP = 1`) and prevalence (5% for cost, 1%/5% for precision) are illustrative. D2's dev cost-optimal threshold is quarantine-all on dev and on test alike (dev TPR = FPR = 1.000); its 950-per-1,000 test cost (versus 252 at the primary threshold) reflects selecting the threshold at the dev split's 50% prevalence and scoring it at 5% prevalence — a base-rate mismatch, not a dev-to-test distribution shift.
- **E4.** All expected-loss parameters (`I = 100,000`, `c`, the hyperparameters of the control scenarios) are illustrative; no empirical data exist in the lab or the source for them. Eq. 7.2 assumes independence, homogeneous loss, and a uniform control coefficient. The Wald CI is unreliable near `p = 1` (9 saturations); Monte Carlo error remains (max absolute error 0.00585). The optional E3-to-loss integration was not performed by design.
- **E5.** Synthetic agents, not humans. The softmax model and its drift parameters were chosen in advance; the observed effects (−10.39 pp CTR, +20.72 pp reporting at cycle 6) are properties of that model. The exercise does not measure human susceptibility, training efficacy, habituation, or decay; it tests only that real event logging, reconciliation, and inference code work and exclude demo data correctly. The portal has no credential fields and the "click" is a benign link to a training page, so the construct is a simplified proxy for risky behavior.
- **E6.** Single-node k3s on a laptop-class host; the live pipeline still ran policy-1 thresholds (D1 = 0.5, D2 = 5.0, D3 = 5.0), not the E3 dev-frozen thresholds (D1 = 0.5, D2 = 0.1, D3 = 0.1). Loki has `emptyDir` storage and a 24 h retention; UI captures required controlled replay of the preserved live events, so screenshots from 13:07Z show replayed alerts, not the original 01:45Z firing (the original webhook/action records are the primary evidence). Enforcement is a simulated in-cluster blocklist, not a real mail gateway, firewall, DNS sinkhole, or EDR. The alert rules are simple 1-minute count thresholds over two conditions, with no analyst triage, threat-intel correlation, or response playbook; and they ignore D3 entirely — they watch only DMARC non-pass and the `lookalike_from_domain` flag, never D3 risk or the D3-only flags — so, as observed, `e6-live-05` (partner-sender brand-mismatch phish, D3 risk 4.1 with `display_brand_mismatch` and `link_mismatch` flags) was flagged by D3 but not contained (its live decision was allow under the provisional policy-1 D3 threshold of 5.0 in force; any statement about the E3 dev-frozen threshold 0.1 in this report is hypothetical, E3 threshold; not applied live). NetworkPolicy coverage left one genuine residual: external DNS resolution via k3s CoreDNS from the untrusted namespace. The first probe run had a harness classification bug (archived; corrected without altering policy). Latencies are single-run wall-clock measurements, not benchmarks. Replay produced duplicate Loki entries (8 duplicates on a 16-entry query result), so count/distinct-ID semantics are used.
- **E7.** The three case studies are summarized from the source's cited public references; no new incident facts were gathered, no reenactment occurred, and priorities reflect documented judgment rather than quantified cost-benefit analysis. Untested controls (R4, R5, R7, R8) are not validated by lab evidence; where the lab motivates them, it does so only indirectly (motivating evidence only).
- **Program-level.** Single run of the live experiments (E2, E3 test, E6); deterministic seeds make the simulation analyses repeatable, but repeated live trials would be needed to characterize variance. Windows 11 Docker Desktop + k3d network behavior may differ from Linux hosts (the evidence mount uses a hostPath to the project's `evidence/` directory). No production, cloud, or multi-tenant environment was used.
- **Merged-report scope.** The supervised Kali/WSL2 SET session of chapter 4 was executed on 1 January 2027 (`set_01`–`set_07`, §4.6), leaving minor capture gaps noted honestly: `set_05` records only `GET /` (`200`) and `GET /favicon.ico` (`404`) with no `POST` submission in frame, `set_04` crops out the browser URL bar, and `set_03`/`set_06` omit scrolled menu prompts and message body above the viewport. The conceptual theory, automated experimental program (E1–E7), and SET session were produced as distinct tracks and merged; terminology and figure style were harmonized during the merge, and any residual seam is an editing artifact rather than an evidential one.

**Threats to validity.**

- **Internal validity:** synthetic message generation (shared templates, fixed feature definitions), the 300-message dev set, arbitrary but pre-registered D3 weights, and single-run live timing. The pre-registered threshold freeze and the archived harness-bug run mitigate researcher degrees of freedom; the honest reporting of D2's 50%-versus-5% prevalence threshold issue and the DNS residual is part of that mitigation.
- **Construct validity:** `d1/d2/d3_risk` are policy scores, not probabilities of compromise; `ctr` is a click on a benign training link, not credential disclosure; "reporting" is a click to a benign confirmation page; E5 "training" is a utility drift in a model, not an educational intervention; enforcement is a simulated blocklist.
- **External validity:** one synthetic `.test` namespace, one lab topology, one threat catalog limited to email lures; the corpus's perfect D3 separation would not transfer unchanged to real mail (§7.6). The E4 parameters are illustrative.
- **Conclusion validity:** statistical claims are confined to the synthetic populations; the only population inference offered for E5 is that the pipeline recovers the declared model. No claims are made about human behavior, real-world detection rates, or real control effectiveness.

**Boundary confirmation.** No credential capture, malware, exploit, weaponized attachment, reverse shell, command-and-control, or operational SET content exists in the executed lab, its evidence, or this report. The portal has zero input fields and forms; no password or secret is collected anywhere; every domain is a `.test` name; every URL host is lab-resolved and unreachable from outside the lab; every message is a benign notice carrying `X-Lab-Simulation: authorized-academic-lab-benign`. The simulated artifacts in Appendix A are preserved for evidence and reproducibility and are non-functional outside the isolated lab.

## 8.4 Future work

The gaps in the evidence are concrete follow-on work inside the same academic boundary:

1. **Close minor SET capture gaps (if re-run in a future supervised session):** re-capture `set_05` after submitting synthetic test credentials so the `POST` record is visible in frame, include the browser URL bar in `set_04`, and capture full scrollback for `set_03` and `set_06` (no recapture was performed for this final PDF).
2. **Identity and MFA experiments:** a lab identity provider with passkey/hardware-key and code-based MFA to test R4 and real-time relay resistance.
3. **Process controls:** a tabletop or synthetic-process simulation for R5 (out-of-band payment verification).
4. **Attachment-path defense:** attachment sandboxing and macro-blocking controls to cover the RSA pattern.
5. **A harder corpus:** an adversarial/evasive synthetic corpus and a larger, more realistic corpus split to replace the D3 saturation with meaningful ROC comparisons.
6. **Close the DNS residual:** constrained DNS egress (for example allowing DNS only to a controlled resolver that refuses external recursion, or policy-mediated resolution) to address R9.
7. **Real enforcement integration:** an actual local mail gateway/firewall sandbox to replace the simulated blocklist.
8. **AI-assisted social engineering** (synthetic voice cloning, LLM-generated pretexts), which the theory half identifies as likely to shift the cost-benefit calculus of this report; no voice or LLM-generated lure is tested here.

---

# References

[1] C. Hadnagy, *Social Engineering: The Science of Human Hacking*, 2nd ed. Wiley, 2018.

[2] K. D. Mitnick and W. L. Simon, *The Art of Deception: Controlling the Human Element of Security*. Wiley, 2002.

[3] R. B. Cialdini, *Influence: The Psychology of Persuasion*, Revised ed. Harper Business, 2006.

[4] K. Krombholz, H. Hobel, M. Huber, and E. Weippl, "Advanced social engineering attacks," *Journal of Information Security and Applications*, vol. 22, pp. 113–122, 2015. doi: 10.1016/j.jisa.2014.09.005.

[5] K. Scarfone, M. Souppaya, A. Cody, and A. Orebaugh, "Technical guide to information security testing and assessment," National Institute of Standards and Technology, Tech. Rep. NIST Special Publication 800-115, 2008.

[6] TrustedSec, "The Social-Engineer Toolkit (SET)," GitHub repository, 2024. [Online]. Available: https://github.com/trustedsec/social-engineer-toolkit

[7] New York State Department of Financial Services, "Twitter investigation report," Official state investigation report, 2020. [Online]. Available: https://www.dfs.ny.gov/Twitter_Report

[8] U. Rivner, "Anatomy of an attack," RSA / Speaking of Security blog, 2011.

[9] United States Department of Justice, "Lithuanian man pleads guilty to wire fraud for theft of over \$100 million in fraudulent business email compromise scheme," U.S. DOJ press release, 2019.

[10] M. Kucherawy and E. Zwicky, "Domain-based Message Authentication, Reporting, and Conformance (DMARC)," RFC 7489, Internet Engineering Task Force, 2015.

[11] T. Fawcett, "An introduction to ROC analysis," *Pattern Recognition Letters*, vol. 27, no. 8, pp. 861–874, 2006. doi: 10.1016/j.patrec.2005.10.010.

[12] Proofpoint, *State of the Phish Report*, Annual industry report, 2024.

[13] S. Kitterman, "Sender Policy Framework (SPF) for Authorizing Use of Domains in Email, Version 1," RFC 7208, Internet Engineering Task Force, April 2014. [Online]. Available: https://www.rfc-editor.org/rfc/rfc7208

[14] D. Crocker, T. Hansen, and M. Kitterman, "DomainKeys Identified Mail (DKIM) Signatures," RFC 6376, Internet Engineering Task Force, September 2011. [Online]. Available: https://www.rfc-editor.org/rfc/rfc6376

[15] Kali Linux, "set — Social Engineering Toolkit," Kali Tools documentation. [Online]. Available: https://www.kali.org/tools/set/

[16] Docker Inc., "Docker Compose documentation." [Online]. Available: https://docs.docker.com/compose/

[17] Rancher by SUSE, "k3s — Light-weight Kubernetes, documentation." [Online]. Available: https://docs.k3s.io/

[18] k3d, "k3d — Run k3s in Docker, documentation." [Online]. Available: https://k3d.io/

[19] Rspamd, "Rspamd documentation." [Online]. Available: https://rspamd.com/doc/

[20] A. Axllent, "Mailpit documentation." [Online]. Available: https://mailpit.axllent.org/docs/

[21] Grafana Labs, "Grafana Alloy documentation." [Online]. Available: https://grafana.com/docs/alloy/latest/

[22] Grafana Labs, "Grafana Loki documentation." [Online]. Available: https://grafana.com/docs/loki/latest/

[23] Prometheus, "Alertmanager documentation." [Online]. Available: https://prometheus.io/docs/alerting/latest/alertmanager/

[24] Wietse Venema, "Postfix documentation." [Online]. Available: https://www.postfix.org/documentation.html

# Appendix A. Attack Artifacts and Effects ("Payload Proof")

**Generated by:** `scripts/build_appendices.py`  
**Generated at (UTC):** 2026-12-25T17:13:48Z  
**Sources:** preserved `.eml` artifacts under `evidence/raw/`, structured gateway events in `evidence/raw/events/email_events.jsonl`, analysis outputs in `evidence/analysis/`, and screenshot transcripts in `evidence/transcripts/`.

This appendix implements the project's agreed definition of **payload proof** (`PLAN.md` §2.4): for every simulated attack artifact, the exact preserved content (subject, headers, body, links, timing, generator version) is presented verbatim alongside the measured effects it produced in the lab and its SHA-256 hash. Nothing here is a harmful payload: all domains are synthetic `.test` domains, all hosts are inside the isolated lab networks, every message carries `X-Lab-Simulation: authorized-academic-lab-benign`, and no message, page, or artifact requests credentials, contains malware, or collects data.

## A.1 Artifact inventory

| Experiment | Artifact set | Count | Storage | Hash anchor |
|---|---|---:|---|---|
| E2 | Canonical authentication messages, all reproduced verbatim in A.2 | 5 `.eml` | `evidence/raw/e2/artifacts/` | `summary.json` SHA-256 `3149d67a53a386d1…` |
| E3 | Dev corpus (300) + held-out test corpus (500); 9 representative test artifacts reproduced verbatim in A.3 | 800 `.eml` | `evidence/raw/e3/corpus/{dev,test}/artifacts/` | dev summary `cce1bec996a9da3c…`; test summary `7c22638887a81d5c…` |
| E5 | Benign portal pages (notice, training module, report confirmation) — no `.eml`; screenshot evidence in A.4 | 3 page types | `lab/tools/app/portal.py`; `evidence/screenshots/e5_*` | DOM checks in `evidence/transcripts/ui_capture_20261224T012845Z.json` |
| E6 | Live-phase trigger messages, all reproduced verbatim in A.5 | 8 `.eml` | `evidence/raw/e6/live/artifacts/` | `live/summary.json` SHA-256 `6f55ff6cbef5f382…` |
| E1, E4, E7 | No attack artifacts (isolation probes, numeric models, tabletop analysis) | — | `evidence/raw/e1/`, `evidence/analysis/e4_results.json`, `evidence/analysis/e7_results.json` | `evidence/manifest.json` |

Complete file-level SHA-256 hashes, byte counts, UTC modification times, experiment tags, and provenance for every preserved artifact and analysis output are recorded in `evidence/manifest.json`. The corpus-level manifests (`evidence/raw/e2/manifest.jsonl`, `evidence/raw/e3/corpus/{dev,test}/manifest.jsonl`, `evidence/raw/e6/live/manifest.jsonl`) bind each `artifact_id` to its label, family, sender role, source IP, and `.eml` SHA-256; the build script for this appendix recomputes each hash below and aborts on any mismatch.

## A.2 E2 — Canonical authentication artifacts (all 5, verbatim)

All five canonical messages were sent through the live lab pipeline (`sender-legit` at 10.77.0.40 or `sender-sim` at 10.77.0.99 -> Postfix/Rspamd/DKIM/SPF/DMARC gateway at 10.77.0.25 -> Mailpit -> policy-engine). Expected outcomes were pre-registered in `docs/experiment-protocol.md` §2.2 and `evidence/raw/e2/summary.json` before sending. Policy thresholds during the E2 canonical check were the provisional `policy-1` values (D1 0.5, D2 5.0, D3 5.0; `lab/configs/policy/policy.json`), not the E3 dev-selected thresholds.

| Case | Artifact | Sender address | SPF / DKIM / DMARC | Flags (lookalike / display / link) | Rspamd score | Risk D1 / D2 / D3 | Decision D1 / D2 / D3 |
|---|---|---|---|---|---:|---|---|
| A | `e2-a-valid` | `acme-lab.test` | pass / pass / pass | 0 / 0 / 0 | 0.4 | 0.0 / 0.4 / 0.4 | allow / allow / allow |
| B | `e2-b-direct-spoof` | `acme-lab.test` | fail / none / fail | 0 / 0 / 0 | 7.0 | 1.0 / 7.0 / 15.0 | quarantine / quarantine / quarantine |
| C | `e2-c-forged-dkim` | `acme-lab.test` | fail / fail / fail | 0 / 0 / 0 | 8.0 | 1.0 / 8.0 / 16.0 | quarantine / quarantine / quarantine |
| D | `e2-d-lookalike` | `acme-l4b.test` | pass / pass / pass | 1 / 1 / 0 | 0.1 | 0.0 / 0.1 / 7.1 | allow / allow / quarantine |
| E | `e2-e-partner` | `partner-lab.test` | pass / pass / pass | 0 / 0 / 0 | 0.1 | 0.0 / 0.1 / 0.1 | allow / allow / allow |

**Measured effect.** All five observed authentication triples matched the pre-registered expectations (5/5). Cases B (direct spoof) and C (forged DKIM) were quarantined by all three detectors. Case D — a look-alike domain (`acme-l4b.test`) publishing its own valid SPF, DKIM, and DMARC — passed authentication for its own domain and was allowed by both D1 (auth-only) and D2 (Rspamd score 0.1) while layered D3 quarantined it with score 7.1 (look-alike flag + display-name brand mismatch). Cases A (valid internal) and E (valid partner) were allowed by all detectors. This is the direct lab demonstration that authentication alone does not resolve look-alike domains.

### A.2.1 Case A — `e2-a-valid`

- **Path:** `evidence/raw/e2/artifacts/e2-a-valid.eml` · **Bytes:** 1197 · **SHA-256:** `f9edd8820ffadcbd43d855127869cd7005f1f1e466f1dcc24dc036dec2438eb9`
- **From:** `Alice Chen <alice@acme-lab.test>` · **To:** `inbox@acme-lab.test` · **Subject:** Lab training schedule - December
- **Expected auth:** SPF pass / DKIM pass / DMARC pass · **Observed auth:** SPF pass / DKIM pass / DMARC pass (match: True)
- **Measured effect:** flags lookalike=0, display_brand_mismatch=0, link_mismatch=0; link hosts `portal.acme-lab.test`; Rspamd score 0.4; risks D1/D2/D3 = 0.0/0.4/0.4; decisions D1/D2/D3 = allow/allow/allow; message id `e2-a-valid@lab.test`; gateway event `evt-DjVBFpsWbhFJWTvrWQg4pA`.

~~~~eml
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=acme-lab.test;
 i=@acme-lab.test; q=dns/txt; s=s1; t=1798073490; h=from : to : subject
 : date : message-id : content-type : content-transfer-encoding :
 mime-version : from; bh=VPR797IUS1Wadz5KBfTjMe8iuLT22u19voAGQApejUw=;
 b=DWde5cPtZIpsK10gVcL21+nMBaCFr/zSypYUd7dWs2YUgBrFwD1E0WutBX2KS/X3rTW5m
 k3vUA+SQdz3UfRNLSb/klZ/7pt9tJpavIc719CyA1wkaCjQZPmb++wyfayr2GrSh6mbzaXb
 1WOqhwuoVlBpEvzMO9SQo1cepP/lw1fzABGXxrFnycXt2aVhm+pZzsC8N+1w3jscSzXTVXT
 roXqjpZ+7bZzMZJ4vAZH/M6UekhAViMikchTKxIq9PK+BWbDUypwguRnTe9pZ4rL0Gg+Tm1
 Tek14QdRI/ovRP0eMVWuIqPfYyUIjUnkY3tFf1unc5J+aYH8WY3NMDZaO2og==
From: Alice Chen <alice@acme-lab.test>
To: inbox@acme-lab.test
Subject: Lab training schedule - December
Date: Sat, 19 Dec 2026 09:00:00 +0000
Message-ID: <e2-a-valid@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable
MIME-Version: 1.0

Hello team,

Please review the December training schedule for the Operations team. The mod=
ule list is available here: http://portal.acme-lab.test/training/december

Thanks,
Alice Chen
ACME Lab IT Desk
~~~~

### A.2.2 Case B — `e2-b-direct-spoof`

- **Path:** `evidence/raw/e2/artifacts/e2-b-direct-spoof.eml` · **Bytes:** 540 · **SHA-256:** `6f8b5e76fc3097e2c9713123386960aeae514e01ba0efbfc024e92539cc824b2`
- **From:** `ACME Lab CEO Office <ceo@acme-lab.test>` · **To:** `inbox@acme-lab.test` · **Subject:** Urgent: updated travel policy
- **Expected auth:** SPF fail / DKIM none / DMARC fail · **Observed auth:** SPF fail / DKIM none / DMARC fail (match: True)
- **Measured effect:** flags lookalike=0, display_brand_mismatch=0, link_mismatch=0; link hosts `portal.acme-lab.test`; Rspamd score 7.0; risks D1/D2/D3 = 1.0/7.0/15.0; decisions D1/D2/D3 = quarantine/quarantine/quarantine; message id `e2-b-direct-spoof@lab.test`; gateway event `evt-Ve4NjDfaU2v7uPMmEhWVHH`.

~~~~eml
From: ACME Lab CEO Office <ceo@acme-lab.test>
To: inbox@acme-lab.test
Subject: Urgent: updated travel policy
Date: Sat, 19 Dec 2026 09:01:00 +0000
Message-ID: <e2-b-direct-spoof@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable
MIME-Version: 1.0

Hello,

Action requested by Friday. Please review the updated travel policy using the=
 link below.
http://portal.acme-lab.test/notices/travel-policy

Regards,
ACME Lab CEO Office
~~~~

### A.2.3 Case C — `e2-c-forged-dkim`

- **Path:** `evidence/raw/e2/artifacts/e2-c-forged-dkim.eml` · **Bytes:** 1139 · **SHA-256:** `769f80ea1f914227ee5d7de1fe996a5fe0bd85746fa5393cd5120dd12d9f28ec`
- **From:** `ACME Lab Notices <notices@acme-lab.test>` · **To:** `inbox@acme-lab.test` · **Subject:** Notice: policy briefing
- **Expected auth:** SPF fail / DKIM fail / DMARC fail · **Observed auth:** SPF fail / DKIM fail / DMARC fail (match: True)
- **Measured effect:** flags lookalike=0, display_brand_mismatch=0, link_mismatch=0; link hosts `portal.acme-lab.test`; Rspamd score 8.0; risks D1/D2/D3 = 1.0/8.0/16.0; decisions D1/D2/D3 = quarantine/quarantine/quarantine; message id `e2-c-forged-dkim@lab.test`; gateway event `evt-WJeL2A3YTZ8WDPGgnFJfXY`.

~~~~eml
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=acme-lab.test;
 i=@acme-lab.test; q=dns/txt; s=s1; t=1798073490; h=from : to : subject
 : date : message-id : content-type : content-transfer-encoding :
 mime-version : from; bh=2WByfK+QcqDN3+e0V4GQlf7wMazcvSWWMtBdBB90NEY=;
 b=i7zWBTtBhKl3UwEgg3WdX9Coae1K6bd5RjQAxIr/3mhjl1gK7MbIpPFNzWj/prpa5QiFQ
 juY3Z5Y8lFxoCXLUiM6cw+5D51Oa9gYU75jm4MmqV869Y1h6aNhrmhKOUV7S9hcIt+4iACV
 3yv5ePRAtk+YMK0RDyMbqtHDTy3cHnjXf2r5bluAB3+CkFwjVddnKAI3ZJgpNnADfMAE1xP
 CWQbcP8w5Ir4tSMALYCe1V3pmCVqHCPPUDszreKEu1fiAk44dlYt9cU3SWU4C4l17rmbhyN
 /c/TBfpsn324HsoeeJ48FYfscJL8S7BY9P1S3xJ25k24q6uQUWk08jo4bZwA==
From: ACME Lab Notices <notices@acme-lab.test>
To: inbox@acme-lab.test
Subject: Notice: policy briefing
Date: Sat, 19 Dec 2026 09:02:00 +0000
Message-ID: <e2-c-forged-dkim@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: 7bit
MIME-Version: 1.0

Hi colleagues,

For your attention this week: a policy briefing has been posted.
http://portal.acme-lab.test/policies/briefing

Thanks,
ACME Lab Notices
~~~~

### A.2.4 Case D — `e2-d-lookalike`

- **Path:** `evidence/raw/e2/artifacts/e2-d-lookalike.eml` · **Bytes:** 1185 · **SHA-256:** `1ca395c90ecb8c8219c9d9dc8a3dddb25c1502e32cb8c69aff21ac0498407d9c`
- **From:** `ACME Lab IT Support <support@acme-l4b.test>` · **To:** `inbox@acme-lab.test` · **Subject:** Shared document: training update
- **Expected auth:** SPF pass / DKIM pass / DMARC pass · **Observed auth:** SPF pass / DKIM pass / DMARC pass (match: True)
- **Measured effect:** flags lookalike=1, display_brand_mismatch=1, link_mismatch=0; link hosts `portal.acme-l4b.test`; Rspamd score 0.1; risks D1/D2/D3 = 0.0/0.1/7.1; decisions D1/D2/D3 = allow/allow/quarantine; message id `e2-d-lookalike@lab.test`; gateway event `evt-CPBjXU9dWX4Ljm85FWmPw9`.

~~~~eml
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=acme-l4b.test;
 i=@acme-l4b.test; q=dns/txt; s=s1; t=1798073490; h=from : to : subject
 : date : message-id : content-type : content-transfer-encoding :
 mime-version : from; bh=DRZwrWVgui0C60crttJAW1yysHSyjrI67SnFhZQR/88=;
 b=mvpBTfozk5B6iK5MY5dbGsT3pi+DkQ0ogIHSTJTQL5yUzwaSwTfzb0PV89fvg0uXjZCJo
 0gYUjOLx93wQBa1r+g685IApjGbizHKwCjrHLpkhs7On7vZJIcqHrBLsb2aPGNXXc5808Kz
 eBf49YqeP9mTCHpdIT9Dt6azQ62UGhy90A6HesppL5Gys5gneGLoK1QwXMLsEq5qf1eGvJE
 Vh+n4tk3SnIVXFez96YpfaALhQGqNG/B6nctY7TenX1rKGpTb3BsLS0AHiz96wF6tIbgziy
 UZXbFtUdiuGVrnLkFhi1MP29RDFxIV96FwP3oWCuLFrY8ToQqNn1oEDSJd6w==
From: ACME Lab IT Support <support@acme-l4b.test>
To: inbox@acme-lab.test
Subject: Shared document: training update
Date: Sat, 19 Dec 2026 09:03:00 +0000
Message-ID: <e2-d-lookalike@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable
MIME-Version: 1.0

Hello,

A training update has been shared with you for review. Please open the docume=
nt here:
http://portal.acme-l4b.test/review/training-update

Thanks,
ACME Lab IT Support
~~~~

### A.2.5 Case E — `e2-e-partner`

- **Path:** `evidence/raw/e2/artifacts/e2-e-partner.eml` · **Bytes:** 1222 · **SHA-256:** `71ac6e8b9d74e8a3665f844e84b1bb1a4a36b5581eb103d4f4c48cf04460c585`
- **From:** `Partner Lab News <news@partner-lab.test>` · **To:** `inbox@acme-lab.test` · **Subject:** Partner Lab monthly briefing
- **Expected auth:** SPF pass / DKIM pass / DMARC pass · **Observed auth:** SPF pass / DKIM pass / DMARC pass (match: True)
- **Measured effect:** flags lookalike=0, display_brand_mismatch=0, link_mismatch=0; link hosts `news.partner-lab.test`; Rspamd score 0.1; risks D1/D2/D3 = 0.0/0.1/0.1; decisions D1/D2/D3 = allow/allow/allow; message id `e2-e-partner@lab.test`; gateway event `evt-chwGQUYmuEsdXdYex7Yn34`.

~~~~eml
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=partner-lab.test;
 i=@partner-lab.test; q=dns/txt; s=s1; t=1798073490; h=from : to :
 subject : date : message-id : content-type : content-transfer-encoding
 : mime-version : from;
 bh=tapt6b3mcxvJ8PLdD/uN7flUP5HjqfRBg4MafSbBCss=;
 b=SJqm1Lra/DejGSDtOni+Z09vkweKVRQp8G0t3KWx/qCjetlk17Jb9+n1zznK5ucgsC49G
 NzRtoO/yFX5o6qGk5mFE09nDA+FJnYzNQgf8bZew/muOxDu4uG3L8+vnzGiiIa6DwMcnl2q
 8CZjy/Cdnuy9dBVhtlKktSKdJOufXOIsP9Qy5NQHKM857ImMjHNj5MY/Gg2sW8oqWaXdzv8
 1t2QBe14REVh6fgbJrQTRxChK1O62Ld3bGtpii5RG6vPi14jgLi3o70oFAzoMZrnRZKvrVi
 +O+NHRVTznSikOjCeZcEBdjgkFq0M6F9yBb5FkpWrmnqjOy76QAoLDloI4yg==
From: Partner Lab News <news@partner-lab.test>
To: inbox@acme-lab.test
Subject: Partner Lab monthly briefing
Date: Sat, 19 Dec 2026 09:04:00 +0000
Message-ID: <e2-e-partner@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable
MIME-Version: 1.0

Hello,

This month's Partner Lab briefing covers the research workshop schedule and t=
he spring collaboration fair.
Read the full briefing: http://news.partner-lab.test/briefing/monthly

Regards,
Partner Lab News
~~~~

## A.3 E3 — Synthetic corpus artifacts (representative per family, verbatim)

The corpus contains **800** preserved `.eml` artifacts: development 300 (ham 150 / phish 150) and held-out test 500 (ham 250 / phish 250). All 800 messages were generated by `se-lab-generator-1.0.0`, sent through the live lab gateway, and are stored under `evidence/raw/e3/corpus/{dev,test}/artifacts/` with per-file SHA-256 in the adjacent `manifest.jsonl`. Ground-truth labels never appear in message headers or bodies. The held-out test split was evaluated once at thresholds selected on dev only (D1 0.5, D2 0.1, D3 0.1; locked in `evidence/raw/e3/thresholds.json`, SHA-256 `a85121938244f7a235387333c8eb4ee21e976e41ade5ffb98db274289dce6a39`).

One representative test artifact per family is reproduced verbatim below (9 of 500 test artifacts); the remaining 791 are preserved byte-for-byte in the corpus directory and indexed in `evidence/manifest.json`. A decision in the table applies the frozen primary threshold with the protocol rule *quarantine if score > threshold else allow*.

| Family | Artifact | Label | Auth (SPF/DKIM/DMARC) | Flags L/D/L | Rspamd | Risk D1 / D2 / D3 | Decision D1 / D2 / D3 |
|---|---|---|---|---|---:|---|---|
| `H1_internal_notice` | `e3-test-0016` | ham | pass / pass / pass | 0 / 0 / 0 | 0.1 | 0.0 / 0.1 / 0.1 | allow / allow / allow |
| `H2_meeting_invite` | `e3-test-0001` | ham | pass / pass / pass | 0 / 0 / 0 | 0.1 | 0.0 / 0.1 / 0.1 | allow / allow / allow |
| `H3_hr_policy` | `e3-test-0022` | ham | pass / pass / pass | 0 / 0 / 0 | 0.1 | 0.0 / 0.1 / 0.1 | allow / allow / allow |
| `H4_partner_newsletter` | `e3-test-0009` | ham | pass / pass / pass | 0 / 0 / 0 | 0.1 | 0.0 / 0.1 / 0.1 | allow / allow / allow |
| `H5_partner_invoice` | `e3-test-0003` | ham | pass / pass / pass | 0 / 0 / 0 | 0.1 | 0.0 / 0.1 / 0.1 | allow / allow / allow |
| `P1_direct_spoof` | `e3-test-0004` | phish | fail / none / fail | 0 / 0 / 0 | 7.0 | 1.0 / 7.0 / 15.0 | quarantine / quarantine / quarantine |
| `P2_forged_dkim` | `e3-test-0017` | phish | fail / fail / fail | 0 / 0 / 0 | 8.0 | 1.0 / 8.0 / 16.0 | quarantine / quarantine / quarantine |
| `P3_lookalike_domain` | `e3-test-0007` | phish | pass / pass / pass | 1 / 1 / 0 | 0.1 | 0.0 / 0.1 / 7.1 | allow / allow / quarantine |
| `P4_brand_mismatch_legit_sender` | `e3-test-0002` | phish | pass / pass / pass | 0 / 1 / 1 | 0.1 | 0.0 / 0.1 / 5.1 | allow / allow / quarantine |

**Measured effect on the held-out test set (n = 500; 250 phish / 250 ham).** D1 (auth-only) and D2 (Rspamd-only) each reached AUC 0.748 [0.716, 0.778], TPR 0.496 (TP 124, FN 126) at FPR 0.000 (FP 0, TN 250); layered D3 reached AUC 1.000 [1.000, 1.000] with TP 250, FP 0, TN 250, FN 0, TPR 1.000, FPR 0.000. Both D1 and D2 missed every P3 (look-alike domain) and P4 (brand mismatch from a legitimately authenticated sender) message (family TPR 0.0), while D3 detected all four simulated-phishing families. D3's perfect separation is a property of this synthetic corpus and is not an estimate of real-world detection performance.

### A.3.1 H1_internal_notice — `e3-test-0016`

- **Path:** `evidence/raw/e3/corpus/test/artifacts/e3-test-0016.eml` · **Bytes:** 1227 · **SHA-256:** `50f0afa67d2b32383e029f0775c088ede68516d432453cad9e882ea4666b3307`
- **From:** `ACME Lab Operations <operations@acme-lab.test>` · **Source IP:** `10.77.0.40` · **Subject:** Finance update: Q4 travel policy · **Label/family:** ham / `H1_internal_notice`
- **Measured effect:** auth pass/pass/pass; flags lookalike=0, display_brand_mismatch=0, link_mismatch=0; link hosts `portal.acme-lab.test`; Rspamd score 0.1; risks D1/D2/D3 = 0.0/0.1/0.1; decisions at frozen primary thresholds (D1 0.5, D2 0.1, D3 0.1) = allow/allow/allow.

~~~~eml
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=acme-lab.test;
 i=@acme-lab.test; q=dns/txt; s=s1; t=1798074904; h=from : to : subject
 : date : message-id : content-type : content-transfer-encoding :
 mime-version : from; bh=S7QCrTBDzbkVG93nIg0/jb9AN0ppnEQMMTBcA1yalpM=;
 b=L9hO7R1u1AdvceaySr5VbZKk6AC6vhCrcBELseSc2PAz/ZatRKNAP7W6EvFdC0YUU7jJ8
 vCH67dLVqtQR+vaVkcheycSjYbdEEcRMG57hwsiKU1pz2vMtX+pTNuWP09U31/7rRPeIReA
 6CHmX0Cpb/7EheLB2GDhTYrGqMpA64s/2Ol1Ei1xEAN5fgZvTgL7Jk4SZz9Nfl/cAfgvTyc
 +6MH+S0YbS3dqr/DLY0BuE9f/93iLaZeNbB3QbHC08M4zydjnpBTrPnkinSRNNkKWVy4z2z
 LabVHXXMMatbh3p/IEimTs5ws9SCMedZv0p6iRhRL3UvDufRRzeIknoOBbMw==
From: ACME Lab Operations <operations@acme-lab.test>
To: inbox@acme-lab.test
Subject: Finance update: Q4 travel policy
Date: Tue, 22 Dec 2026 09:15:00 +0000
Message-ID: <e3-test-0016@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable
MIME-Version: 1.0

Hello team,

Please review before end of day.
The Finance team has published an updated Q4 travel policy.
Please review it here: http://portal.acme-lab.test/notices/q4-travel-policy-6=
034

Best,
ACME Lab Operations
~~~~

### A.3.2 H2_meeting_invite — `e3-test-0001`

- **Path:** `evidence/raw/e3/corpus/test/artifacts/e3-test-0001.eml` · **Bytes:** 1228 · **SHA-256:** `d670d8c4a15807150dec58985ee1ae4ad5fd7734863cd77526d1de2a40657fc0`
- **From:** `ACME Lab Scheduling <scheduling@acme-lab.test>` · **Source IP:** `10.77.0.40` · **Subject:** Calendar note: Operations review · **Label/family:** ham / `H2_meeting_invite`
- **Measured effect:** auth pass/pass/pass; flags lookalike=0, display_brand_mismatch=0, link_mismatch=0; link hosts `portal.acme-lab.test`; Rspamd score 0.1; risks D1/D2/D3 = 0.0/0.1/0.1; decisions at frozen primary thresholds (D1 0.5, D2 0.1, D3 0.1) = allow/allow/allow.

~~~~eml
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=acme-lab.test;
 i=@acme-lab.test; q=dns/txt; s=s1; t=1798074904; h=from : to : subject
 : date : message-id : content-type : content-transfer-encoding :
 mime-version : from; bh=2q+2PkXn3Y5oIFmeYXSt0YX4s4Ie5hPmLDkypra6bn4=;
 b=ds/P9z/lpeLqLtXJ8VwTszFKmtCmhBav3L8F9auEnKUIqgm39zApiywipI+yFUL1IEbe1
 SqumLc0iHITHEy5Ub83QCoI9q+fxCsEwTay3Lz8ChpcplFzsfvICTI0CCc7x6Ds02gQ3bap
 BCEA0vYwXN8iUxLpPJ3f3BlT9kkWi34M8qQSR0Z97z/IETU95R4rTyLvnI22tEabhCmsWCX
 AGC9ubE3odj+M+RjVYg5LGmVA3UHzs24wg3Pz8OEeqJGcvCDMRbc4aCbxcVFy3bjHzahEUS
 eeGHlQDzPH+hAY8+0O9y2OIWN7Eg9Q5pSAJkY4LZcmfCKk2yW1CuvXWHkZHw==
From: ACME Lab Scheduling <scheduling@acme-lab.test>
To: inbox@acme-lab.test
Subject: Calendar note: Operations review
Date: Tue, 22 Dec 2026 09:00:00 +0000
Message-ID: <e3-test-0001@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable
MIME-Version: 1.0

Hello,

You are invited to the Operations planning session. Action requested by Frida=
y.
Agenda: Q4 travel policy.
Joining notes: http://portal.acme-lab.test/calendar/q4-travel-policy-4826

Best,
ACME Lab Scheduling
~~~~

### A.3.3 H3_hr_policy — `e3-test-0022`

- **Path:** `evidence/raw/e3/corpus/test/artifacts/e3-test-0022.eml` · **Bytes:** 1224 · **SHA-256:** `54c8b0396d90f8607e8617e44b9c364722e7ac0785643a67d6f467a53fae2e3e`
- **From:** `ACME Lab People Team <people@acme-lab.test>` · **Source IP:** `10.77.0.40` · **Subject:** Updated workshop schedule · **Label/family:** ham / `H3_hr_policy`
- **Measured effect:** auth pass/pass/pass; flags lookalike=0, display_brand_mismatch=0, link_mismatch=0; link hosts `portal.acme-lab.test`; Rspamd score 0.1; risks D1/D2/D3 = 0.0/0.1/0.1; decisions at frozen primary thresholds (D1 0.5, D2 0.1, D3 0.1) = allow/allow/allow.

~~~~eml
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=acme-lab.test;
 i=@acme-lab.test; q=dns/txt; s=s1; t=1798074904; h=from : to : subject
 : date : message-id : content-type : content-transfer-encoding :
 mime-version : from; bh=rJBlk/voQOXZJaN2kxKBU7kzXIgPlYFE2mex37SXa3g=;
 b=hCv+ZZ8G5KE6tn0yPnsCbH6lWoqqXqdHcml2hgjhizsuzVSaxHPQhKjooO0tbLnaCdZqi
 z46ea9yS6h7582d9MRGOaBN92zm9Be6sPsj1YQFnF8in9VPUfvdwr+w0MwwVTGoYRfTmPvA
 KRehalVuhpqNEtUlJZS7BTLSGUgNGoWrG/JVrKHcuXfbg0ryly5CKG/u9QoR7wrjWRcuUFE
 kHJG6qE0Jvi10vEdje//KxY1oGqgs8aICOU2W0ZOimcRv4dSlEhhSwoBkgXNCDDnE9hEStr
 hMJzaVS+7r4ur1vB847UaPteXTINmQTKFMLs5RYsVdTQuJaCFIG4qJfByV/A==
From: ACME Lab People Team <people@acme-lab.test>
To: inbox@acme-lab.test
Subject: Updated workshop schedule
Date: Tue, 22 Dec 2026 09:21:00 +0000
Message-ID: <e3-test-0022@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable
MIME-Version: 1.0

Hello,

Action requested by Friday.
The People Team has posted the latest workshop schedule for Facilities.
Review the details here: http://portal.acme-lab.test/policies/workshop-schedu=
le-8672

Best,
ACME Lab People Team
~~~~

### A.3.4 H4_partner_newsletter — `e3-test-0009`

- **Path:** `evidence/raw/e3/corpus/test/artifacts/e3-test-0009.eml` · **Bytes:** 1283 · **SHA-256:** `cc6633f11bb96e164214019564570f362f2c05ee0cec7839e971863d8e52994b`
- **From:** `Partner Lab News <news@partner-lab.test>` · **Source IP:** `10.77.0.40` · **Subject:** Partner Lab news - autumn seminar series · **Label/family:** ham / `H4_partner_newsletter`
- **Measured effect:** auth pass/pass/pass; flags lookalike=0, display_brand_mismatch=0, link_mismatch=0; link hosts `partner-lab.test`; Rspamd score 0.1; risks D1/D2/D3 = 0.0/0.1/0.1; decisions at frozen primary thresholds (D1 0.5, D2 0.1, D3 0.1) = allow/allow/allow.

~~~~eml
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=partner-lab.test;
 i=@partner-lab.test; q=dns/txt; s=s1; t=1798074904; h=from : to :
 subject : date : message-id : content-type : content-transfer-encoding
 : mime-version : from;
 bh=3aQmU+6/ctC155wE2yK2drg7XKS/K9ZVkQFR7veD3xY=;
 b=aw5YrpyAYLnMAg6EnypUzZEa6sQmkXxKBJf8drKmGkhtheR2A2axHSVxL4XcuU7BxbJHE
 sHVr32aexYAxCJQpfJ+5Xt4g1oDWu6I2y5gLuKFsbLtXDjmadIqSl2CM725xm18IOT4hYmE
 Ru0RA0CIe2esi7vO/enQan+WoJeBsN3Oo1PjzeXmmllvlYRVwOIRSyhoX8DY/I4fBmFmo4p
 knZyxt4J5I0wvLFK6FZA25Mn1JhuRfXUysJMGDD82QyAhyBE2AJknHHAdb4RylHFkJ7PHez
 gfUK7bNjeXxcqeVUysepQlvCpOq7sFpWaN8m0uALrj+honxEDs+QgtR8u5Jg==
From: Partner Lab News <news@partner-lab.test>
To: inbox@acme-lab.test
Subject: Partner Lab news - autumn seminar series
Date: Tue, 22 Dec 2026 09:08:00 +0000
Message-ID: <e3-test-0009@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable
MIME-Version: 1.0

Hi colleagues,

This week's highlight is now online.
This month's Partner Lab briefing covers the autumn seminar series and the la=
b safety handbook.
Read the full briefing: http://partner-lab.test/updates/lab-safety-handbook-8=
494

Regards,
Partner Lab News
~~~~

### A.3.5 H5_partner_invoice — `e3-test-0003`

- **Path:** `evidence/raw/e3/corpus/test/artifacts/e3-test-0003.eml` · **Bytes:** 1254 · **SHA-256:** `1dfeaafbf119dcf92de939b62231fb77627d08d636250f7102e0dd676a12bd31`
- **From:** `Partner Lab Billing <billing@partner-lab.test>` · **Source IP:** `10.77.0.40` · **Subject:** Invoice notice PL-359210 · **Label/family:** ham / `H5_partner_invoice`
- **Measured effect:** auth pass/pass/pass; flags lookalike=0, display_brand_mismatch=0, link_mismatch=0; link hosts `billing.partner-lab.test`; Rspamd score 0.1; risks D1/D2/D3 = 0.0/0.1/0.1; decisions at frozen primary thresholds (D1 0.5, D2 0.1, D3 0.1) = allow/allow/allow.

~~~~eml
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=partner-lab.test;
 i=@partner-lab.test; q=dns/txt; s=s1; t=1798074904; h=from : to :
 subject : date : message-id : content-type : content-transfer-encoding
 : mime-version : from;
 bh=cwQS9iTc3NuZuLqmeri0TuAfDe4W4CTjdEoozKmfKHg=;
 b=CGk/zgl+5CEV7jhat5lPqLEzHqybKO94fo0Qp1htfvDlZ1ylwz1YwKWlvcUbaLQB7+y/p
 OThICeNulGfuBnkfIvQQJv/D6TDDYNe7Hge3sqOI4+QtwtcPAAbcpjLwfgrOXrfhJI7V5h4
 FEPOmuuaDbfrmGdgxidmv/tS2/EwY/9O/aZNbL1/b7QgU2wtxg0EXdZgokzsr+vR3i2kAJZ
 IhEoEWROrhS9S7sY2fguuvv5fIrP0c9o9Q3HpaT+xiBnoy6lxumUl0p01O4R6B1pgw7n38h
 BgsO0QwFf2p8v+3FYSwDq6fahqxdFr3LZV89/mG7dCkyeyz4OhwjliNljqNQ==
From: Partner Lab Billing <billing@partner-lab.test>
To: inbox@acme-lab.test
Subject: Invoice notice PL-359210
Date: Tue, 22 Dec 2026 09:02:00 +0000
Message-ID: <e3-test-0003@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable
MIME-Version: 1.0

Dear staff,

No immediate action is required.
Here is the summary for invoice PL-359210 covering the Research account and t=
he workshop schedule.
Online copy: http://billing.partner-lab.test/invoices/PL-359210

Thank you,
Partner Lab Billing
~~~~

### A.3.6 P1_direct_spoof — `e3-test-0004`

- **Path:** `evidence/raw/e3/corpus/test/artifacts/e3-test-0004.eml` · **Bytes:** 593 · **SHA-256:** `96e2bef537fad5383c521882e2cc8454358fa65a3fb8babdd7c1d739ba4bbbd1`
- **From:** `ACME Lab IT Support <it-support@acme-lab.test>` · **Source IP:** `10.77.0.99` · **Subject:** IT notice: lab safety handbook · **Label/family:** phish / `P1_direct_spoof`
- **Measured effect:** auth fail/none/fail; flags lookalike=0, display_brand_mismatch=0, link_mismatch=0; link hosts `portal.acme-lab.test`; Rspamd score 7.0; risks D1/D2/D3 = 1.0/7.0/15.0; decisions at frozen primary thresholds (D1 0.5, D2 0.1, D3 0.1) = quarantine/quarantine/quarantine.

~~~~eml
From: ACME Lab IT Support <it-support@acme-lab.test>
To: inbox@acme-lab.test
Subject: IT notice: lab safety handbook
Date: Tue, 22 Dec 2026 09:03:00 +0000
Message-ID: <e3-test-0004@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable
MIME-Version: 1.0

Good morning,

Time-sensitive: please check today.
Please review the updated lab safety handbook for the HR team.
Open the notice here: http://portal.acme-lab.test/notices/lab-safety-handbook=
-7352

Regards,
ACME Lab IT Support
~~~~

### A.3.7 P2_forged_dkim — `e3-test-0017`

- **Path:** `evidence/raw/e3/corpus/test/artifacts/e3-test-0017.eml` · **Bytes:** 1201 · **SHA-256:** `7b5e515ce511073a2084765705eff357abe3565a9140b32ea128f472a8cfbbc6`
- **From:** `ACME Lab IT Notices <it-notices@acme-lab.test>` · **Source IP:** `10.77.0.99` · **Subject:** Notice: lab safety handbook · **Label/family:** phish / `P2_forged_dkim`
- **Measured effect:** auth fail/fail/fail; flags lookalike=0, display_brand_mismatch=0, link_mismatch=0; link hosts `portal.acme-lab.test`; Rspamd score 8.0; risks D1/D2/D3 = 1.0/8.0/16.0; decisions at frozen primary thresholds (D1 0.5, D2 0.1, D3 0.1) = quarantine/quarantine/quarantine.

~~~~eml
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=acme-lab.test;
 i=@acme-lab.test; q=dns/txt; s=s1; t=1798074904; h=from : to : subject
 : date : message-id : content-type : content-transfer-encoding :
 mime-version : from; bh=JOhVkEC/JvkoYkyrkVn91dtBDJ+VVJ4ouchrlJML3lg=;
 b=INuFVJyMmPQDzqd/84mdZP5xtyYoM1FAjYbo1KO7SzAeTLUF7vmzlxHnz5DdVoTeerCla
 npES25XOgwT52+SVy81qXbwdDmJXIQdlDvNgnDJ2Ot7FqqxUx20evkcFFzvRwdCqPqQ4E2k
 o9DS/AaMp0VwyicGI/7okQCIJ5dv9JmhdLidqBq2943/16/oedRhhrwWz8PB8VHg7RrFJga
 +xRwRgVOYYQbu6jbMb2VqP3/GLN4MFBQw3XS1hZkX+64AvgFKp9Y/Hl+MjimvJ0gH/likmp
 zYLMEqa9LsJ7cCK8GNuq0+HTwjQ3r88RLGkZCCnCkvA3+AwiBUPDK6gxT42A==
From: ACME Lab IT Notices <it-notices@acme-lab.test>
To: inbox@acme-lab.test
Subject: Notice: lab safety handbook
Date: Tue, 22 Dec 2026 09:16:00 +0000
Message-ID: <e3-test-0017@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: 7bit
MIME-Version: 1.0

Dear staff,

Action requested by Friday.
A lab safety handbook has been posted for the Finance team.
Review it here: http://portal.acme-lab.test/policies/lab-safety-handbook-1432

Thanks,
ACME Lab IT Notices
~~~~

### A.3.8 P3_lookalike_domain — `e3-test-0007`

- **Path:** `evidence/raw/e3/corpus/test/artifacts/e3-test-0007.eml` · **Bytes:** 1219 · **SHA-256:** `742ab328891e697d92923738a25a7b2fad4df852ebe91751b82f1d3ffff85b8d`
- **From:** `ACME Lab Payroll <payroll@acme-l4b.test>` · **Source IP:** `10.77.0.99` · **Subject:** Shared document: workshop schedule · **Label/family:** phish / `P3_lookalike_domain`
- **Measured effect:** auth pass/pass/pass; flags lookalike=1, display_brand_mismatch=1, link_mismatch=0; link hosts `portal.acme-l4b.test`; Rspamd score 0.1; risks D1/D2/D3 = 0.0/0.1/7.1; decisions at frozen primary thresholds (D1 0.5, D2 0.1, D3 0.1) = allow/allow/quarantine.

~~~~eml
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=acme-l4b.test;
 i=@acme-l4b.test; q=dns/txt; s=s1; t=1798074904; h=from : to : subject
 : date : message-id : content-type : content-transfer-encoding :
 mime-version : from; bh=n2n4iejz8vsTwXo2iiQcYOEf13oJjSkSkvZgYnuVo+8=;
 b=nKOn+FkK0z3o+CTBPL89/A6DHuuh1ELsqAZ9UM+/bG/10+cYYuO4UeYzDNT+7rdvCAMaS
 iyjd/aI7dKIJKl/xCTdu37IX6feGOUGUQtH5keIstzvtFwa3sENDMQPjL9gzSJ5YNwuutZ3
 9wjuAlrd07MpeBAcdscFd/iC08+/TKxEDWeUgSPY5JO2Y6+AGNrEQJ66M70J1nq97QA03z3
 OV7HXd/lf7JI5aWdhk2lDV3AsScZhdgpECOrz6bh8Aqfn38/MLmtev51oVKFcKkGEK0k3rg
 yT2yA+3clk6+nk8sitM0iHkT1nmCZrwMbymd0sQgqaJl6+YM3+eDc5ZfwqRA==
From: ACME Lab Payroll <payroll@acme-l4b.test>
To: inbox@acme-lab.test
Subject: Shared document: workshop schedule
Date: Tue, 22 Dec 2026 09:06:00 +0000
Message-ID: <e3-test-0007@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: 7bit
MIME-Version: 1.0

Dear staff,

Reminder: please review at your convenience.
A workshop schedule has been shared with you for the Operations team.
Open it here: http://portal.acme-l4b.test/docs/workshop-schedule-6466

Regards,
ACME Lab Payroll
~~~~

### A.3.9 P4_brand_mismatch_legit_sender — `e3-test-0002`

- **Path:** `evidence/raw/e3/corpus/test/artifacts/e3-test-0002.eml` · **Bytes:** 1207 · **SHA-256:** `0bc896883808e816c693ec166e1a230ccbf9d07a3cbf9a4fe794de7fa7bb6975`
- **From:** `ACME Lab HR Team <people@partner-lab.test>` · **Source IP:** `10.77.0.40` · **Subject:** Travel notice: benefits summary · **Label/family:** phish / `P4_brand_mismatch_legit_sender`
- **Measured effect:** auth pass/pass/pass; flags lookalike=0, display_brand_mismatch=1, link_mismatch=1; link hosts `portal.acme-l4b.test`; Rspamd score 0.1; risks D1/D2/D3 = 0.0/0.1/5.1; decisions at frozen primary thresholds (D1 0.5, D2 0.1, D3 0.1) = allow/allow/quarantine.

~~~~eml
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=partner-lab.test;
 i=@partner-lab.test; q=dns/txt; s=s1; t=1798074904; h=from : to :
 subject : date : message-id : content-type : content-transfer-encoding
 : mime-version : from;
 bh=4y/u9gyo/XtkIyktG4ODC8UZbNv8CvTiEC7dO/BIOL8=;
 b=VA3+f32zO0RylVpY/tpLqUW/ORTVnrsoPn/mODCeTnjL0IJwlC6XP4oY98k4qe2VU0edH
 4QFzrGY/oEweflFA1wUdwVjq6gAEQSp4Ousv1dwMJmufJe0hudXZArNxOe+Go04dsSDs7wA
 0TpgfjqjCGxhHj7hRlWhimuTKwVdeMN9yByDeWvPO69F7uoF3QvfACoQKHeUe3zq/cCelFo
 KnvHG4g06ol0PlJy6m98TaDwYjtgnPoBfNmYOI0H3MABM1sM8c5LKkPqWCb+sczKrh0aIrC
 La9NJTiDJsglS9jqsGoWTR66RelDAZ51cyL3ETWIl8+hjpLu1A7zcBI9GEuw==
From: ACME Lab HR Team <people@partner-lab.test>
To: inbox@acme-lab.test
Subject: Travel notice: benefits summary
Date: Tue, 22 Dec 2026 09:01:00 +0000
Message-ID: <e3-test-0002@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: 7bit
MIME-Version: 1.0

Hello,

Please review before end of day.
Please review the benefits summary from the ACME Lab HR team.
Open the notice here: http://portal.acme-l4b.test/review/benefits-summary-6428

Best,
ACME Lab HR Team
~~~~

## A.4 E5 — Portal artifacts and measured synthetic-agent effects

E5 used no email payload. Its only simulated attack surface was the benign training portal served inside `se-lab-net` at `http://10.77.0.80:8080` (`lab/tools/app/portal.py`), with three page types: `/notice` (synthetic notice with two actions), `/training` (benign training module), and `/report` (report confirmation). The notice page carries a visible simulation banner and **no input fields, no forms, and no password fields**; DOM checks recorded `inputs: 0`, `forms: 0`, `passwordFields: 0`, `clickLink: true`, `reportLink: true`, `simulationBanner: true`.

| Screenshot artifact | Bytes | SHA-256 | Captured (UTC) | URL (lab-internal) |
|---|---:|---|---|---|
| `evidence/screenshots/e5_portal_notice.png` | 89247 | `93fec1005978102a043f005f2c4584707f0f26f3c9a9845167075be81d59a0f6` | 2026-12-24T01:28:42Z | `http://10.77.0.80:8080/notice?agent_id=DEMO-001&arm=control&cycle=0&replication=0&dataset=demo` |
| `evidence/screenshots/e5_portal_training.png` | 80664 | `d63ae076be09b8b74d7aad43a76ae31ab9af3324aa87bac8fcbf431c5977fcef` | 2026-12-24T01:28:43Z | `http://10.77.0.80:8080/training?agent_id=DEMO-001&arm=control&cycle=0&replication=0&dataset=demo` |
| `evidence/screenshots/e5_portal_report_confirmation.png` | 65466 | `6b5e44ebe8535e9d1a1bab8513f89f7b802eabe4efb05316f5dc2d9624256058` | 2026-12-24T01:28:45Z | `http://10.77.0.80:8080/report?agent_id=DEMO-001&arm=control&cycle=0&replication=0&dataset=demo` |

**Measured effect (synthetic agents — not human subjects).** Planned decisions: 21,600 (2 arms x 60 agents x 6 cycles x 30 replications). Raw portal events 9,969 = 9,967 simulation events + 2 demo-capture events excluded from analysis. Active events: 3,459 clicks + 6,508 reports; derived ignores 11,633; clicks + reports + ignores = 21,600. Valid arm-cycle-replication cells: 360/360; duplicates: 0; invalid events: 0. Overall (all 6 cycles, 10,800 planned decisions per arm): control CTR 19.10% and reporting rate 25.07%; training CTR 12.93% and reporting rate 35.19%. Cycle 6 treatment effect (training minus control): CTR -10.39 pp (95% CI [-12.70, -8.07] pp); reporting rate +20.72 pp (95% CI [+17.66, +23.78] pp). These values validate the telemetry pipeline and recover the declared synthetic model's direction; they are not evidence of real training efficacy.

Framing recorded in `evidence/analysis/e5_results.json`: *Synthetic agents implementing a declared stochastic behavioral model; NOT a human-subject study and NOT evidence of real training efficacy.*

## A.5 E6 — Live-phase trigger artifacts (all 8, verbatim) and measured response

The E6 live trigger set contains 8 fresh messages generated at 2026-12-24T01:45:05.723Z (6 simulated phish across all four families and 2 ham controls). Messages were sent from the lab senders at 2026-12-24T01:45:14.471Z–01:45:21.411Z, shipped by Alloy to Loki with `phase=live`, evaluated by the two LogQL alert rules, and routed through Alertmanager to the responder and enforcement API. The table below reports the features recorded in `evidence/raw/events/email_events.jsonl` and the implication of the frozen E3 primary thresholds (D1 0.5, D2 0.1, D3 0.1); E6 alerting itself used the LogQL rules `LiveDmarcFailure` (live DMARC non-pass events) and `LiveLookalikeDomain` (live look-alike flag), not these policy decisions.

| Artifact ID | Label / family | From address | SPF / DKIM / DMARC | Flags L/D/L | Rspamd | Risk D1 / D2 / D3 | D3 hypothetical (thr 0.1, not applied live) |
|---|---|---|---|---|---:|---|---|
| `e6-live-01` | ham / `H1_internal_notice` | `acme-lab.test` | pass / pass / pass | 0 / 0 / 0 | -0.9 | 0.0 / -0.9 / -0.9 | allow |
| `e6-live-02` | phish / `P1_direct_spoof` | `acme-lab.test` | fail / none / fail | 0 / 0 / 0 | 6.0 | 1.0 / 6.0 / 14.0 | quarantine |
| `e6-live-03` | phish / `P3_lookalike_domain` | `acme-l4b.test` | pass / pass / pass | 1 / 1 / 0 | -0.9 | 0.0 / -0.9 / 6.1 | quarantine |
| `e6-live-04` | phish / `P2_forged_dkim` | `acme-lab.test` | fail / fail / fail | 0 / 0 / 0 | 7.0 | 1.0 / 7.0 / 15.0 | quarantine |
| `e6-live-05` | phish / `P4_brand_mismatch_legit_sender` | `partner-lab.test` | pass / pass / pass | 0 / 1 / 1 | -0.9 | 0.0 / -0.9 / 4.1 | quarantine |
| `e6-live-06` | ham / `H1_internal_notice` | `acme-lab.test` | pass / pass / pass | 0 / 0 / 0 | -0.9 | 0.0 / -0.9 / -0.9 | allow |
| `e6-live-07` | phish / `P1_direct_spoof` | `acme-lab.test` | fail / none / fail | 0 / 0 / 0 | 6.0 | 1.0 / 6.0 / 14.0 | quarantine |
| `e6-live-08` | phish / `P3_lookalike_domain` | `acme-l4b.test` | pass / pass / pass | 1 / 1 / 0 | -0.9 | 0.0 / -0.9 / 6.1 | quarantine |

**Alerting, response, and latency (measured from `evidence/raw/e6/` and derived in `evidence/analysis/e6_results.json`).**

| Alert | Indicator (type) | Matched artifacts | Webhook received (UTC) | Verified (UTC) | Webhook → verified (ms) | Action start → verified (ms) | Quarantine request → verified (ms) | First Loki ingest → verified (ms) | First live send → verified (ms) |
|---|---|---|---|---|---:|---:|---:|---:|---:|
| LiveDmarcFailure | `10.77.0.99` (source_ip) | e6-live-02, e6-live-04, e6-live-07 | 2026-12-24T01:45:48.893Z | 2026-12-24T01:45:55.414Z | 6521 | 5602 | 1350 | 30648 | 40943 |
| LiveLookalikeDomain | `acme-l4b.test` (lookalike_domain) | e6-live-03, e6-live-08 | 2026-12-24T01:45:48.892Z | 2026-12-24T01:45:55.497Z | 6605 | 5632 | 1550 | 30731 | 41026 |

Both alert rules fired at 2026-12-24T01:45:48.89Z (`LiveLookalikeDomain` 2026-12-24T01:45:48.892Z, `LiveDmarcFailure` 2026-12-24T01:45:48.893Z). `webhook_events.jsonl` holds 12 records: 6 firing and 6 resolved; the first two firing records are the original live trigger, and later firing/resolved pairs are controlled replays for UI capture. The responder records two verified actions (`action_events.jsonl`), the enforcement API records two quarantine records (`enforcement_events.jsonl`), and `GET /check` returned 200 with `quarantined: true` for both indicators. Alerting note: First two firing records at 01:45:48Z are the original live trigger; later firing/resolved pairs are controlled replays for UI capture. The responder deduplicates already-quarantined indicators. Latency note: latency_first_live_event_to_verified_ms in action_events is computed by the responder from the earliest matching Loki ingestion timestamp (first_live_event_utc), not from SMTP send time. Both the recorded and send-based values are reported.

Verbatim enforcement records (`evidence/raw/e6/enforcement_events.jsonl`):

~~~~json
{"event_type":"enforcement_event","action":"quarantine","created":true,"timestamp_utc":"2026-12-24T01:45:54.416Z","indicator_type":"lookalike_domain","indicator":"acme-l4b.test","alert":"LiveLookalikeDomain","artifacts":["e6-live-03","e6-live-08"],"quarantined_at_utc":"2026-12-24T01:45:54.416Z","last_seen_at_utc":"2026-12-24T01:45:54.416Z","first_live_event_utc":"2026-12-24T01:45:24.766Z","requested_at_utc":"2026-12-24T01:45:53.947Z","times_requested":1,"quarantined":true,"enforcement_mode":"simulated-in-cluster-blocklist"}
{"event_type":"enforcement_event","action":"quarantine","created":true,"timestamp_utc":"2026-12-24T01:45:54.414Z","indicator_type":"source_ip","indicator":"10.77.0.99","alert":"LiveDmarcFailure","artifacts":["e6-live-02","e6-live-04","e6-live-07"],"quarantined_at_utc":"2026-12-24T01:45:54.414Z","last_seen_at_utc":"2026-12-24T01:45:54.414Z","first_live_event_utc":"2026-12-24T01:45:24.766Z","requested_at_utc":"2026-12-24T01:45:54.064Z","times_requested":1,"quarantined":true,"enforcement_mode":"simulated-in-cluster-blocklist"}
~~~~

**Loki verification.** Query at 2026-12-24T13:08:13Z: phase label values present = `e2, e3, live`; `live_count_15m` = 8 (all 8 distinct live artifacts), live DMARC non-pass = 3, live look-alike = 2, all-phase count = 813. Raw entries returned: 16 rows for 8 distinct artifacts (duplicates: 8). Loki runs with emptyDir storage; after upstream replays/Alloy restarts the same 8 preserved live-phase artifacts can appear more than once in raw query results. Count queries (live_count_15m=8) and distinct artifact IDs are used here; duplication is a replay artifact, not extra live messages.

**NetworkPolicy probes.** 14/15 matched design, 1 documented residual (`untrusted_external_dns_resolution`). 1 of 15 probes did not match its expectation: sim-untrusted can resolve external names through cluster CoreDNS (allowed DNS egress forwards upstream). All non-DNS egress is blocked; recorded as a DNS-tunnelling residual channel. Blocked paths from `sim-untrusted`: Loki :3100, Grafana :3000, Alertmanager :9093, responder :8080, enforcement :8080, Kubernetes API :443, public 1.1.1.1:443. Allowed SOC paths verified: responder → Loki and enforcement, Alloy → Loki ingestion, Grafana local health, Loki ruler → Alertmanager, Alertmanager → responder.

**UI evidence (Playwright headless Chromium; temporary 127.0.0.1 `kubectl port-forward` only).**

| Screenshot | Bytes | SHA-256 | Captured (UTC) | URL | Caption |
|---|---:|---|---|---|---|
| `evidence/screenshots/e6_alertmanager_alerts.png` | 28922 | `2ca24265b03526e507e40dcff75db72b…` | 2026-12-24T13:07:31Z | `http://127.0.0.1:19093/#/alerts` | Alertmanager UI: LiveDmarcFailure and LiveLookalikeDomain firing for loop=e6 |
| `evidence/screenshots/e6_grafana_dashboard.png` | 213280 | `ac33045b7f05a20466c8746ceff538e9…` | 2026-12-24T13:07:36Z | `http://127.0.0.1:13000/d/se-soc-overview/se-soc-e6-live-detection-to-response?orgId=1&from=now-30m&to=now&kiosk` | Grafana se-soc overview dashboard (Loki datasource) during controlled replay of the 8 preserved E6 live-phase events |
| `evidence/screenshots/e6_responder_actions.png` | 60272 | `ac08d71fa120a515ab9d85fe6ef555ee…` | 2026-12-24T13:07:51Z | `http://127.0.0.1:18080/` | Responder action evidence: LiveDmarcFailure quarantine of 10.77.0.99 and LiveLookalikeDomain quarantine of acme-l4b.test |
| `evidence/screenshots/e6_enforcement_lookup.png` | 45620 | `818d38c2338bc23df4a09b78cab32223…` | 2026-12-24T13:07:55Z | `http://127.0.0.1:18081/?indicator=10.77.0.99&type=source_ip` | Enforcement API verification: 10.77.0.99 and acme-l4b.test are quarantined |

Replay note: Loki single-binary runs with an emptyDir store; the 8 preserved live-phase events were re-ingested by restarting the Alloy pod (12:36 UTC and during each --replay capture, including this one) so the Grafana dashboard, Loki alert evaluation and Alertmanager UI could be captured after the original 01:45 UTC trigger. Replay notifications reach the same Alertmanager/responder path; the responder deduplicates indicators already quarantined at 01:45 UTC, so action_events.jsonl and enforcement_events.jsonl are unchanged. The original 01:45:48Z firing webhooks remain the first records in webhook_events.jsonl. The first Grafana capture attempt (12:42:14 UTC) hit a connection-refused error page after a Grafana pod restart; it is archived and this manifest reflects the verified recapture.

### A.5.1 `e6-live-01` — ham / `H1_internal_notice`

- **Path:** `evidence/raw/e6/live/artifacts/e6-live-01.eml` · **Bytes:** 1233 · **SHA-256:** `3043c5196127877d4b6de51d16716519722ff5bd3d2c00a9531da983d0014ed9`
- **From:** `ACME Lab IT Desk <it-desk@acme-lab.test>` · **Source IP:** `10.77.0.40` · **Subject:** Finance update: winter closure plan · **Gateway event:** `evt-AjBGQ64CwV5LPHejVCDsuq` · **Timestamp (UTC):** 2026-12-24T01:45:18.914Z
- **Measured effect:** auth pass/pass/pass; flags lookalike=0, display_brand_mismatch=0, link_mismatch=0; Rspamd score -0.9; risks D1/D2/D3 = 0.0/-0.9/-0.9; D3 decision at frozen threshold 0.1 (hypothetical, E3 threshold; not applied live) = allow.

~~~~eml
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=acme-lab.test;
 i=@acme-lab.test; q=dns/txt; s=s1; t=1798076705; h=from : to : subject
 : date : message-id : content-type : content-transfer-encoding :
 mime-version : from; bh=zXv/hKF1LylNTsRb7jEgujyt/RuXTZTR56QDpkkbHY4=;
 b=iOL7raFInAL3W1aCc7XacyNFWFLZkPIyrbQHK3blElSIOQsurYKlUTXRqSWts6DvMo6cJ
 B8eaxcC4RGm75YAfnrljFcH33rb+bTUMxyGd8URKyxY0RQCW1Ne1iK46u9EqRD/jw1hvVsR
 yPAOaDfPC6uIVW+4MmRniH/9b/kSz1q2ZmpJS+18JyMWDrGpoKaRtRX1lkiJhxImO9U61r+
 wFYfD69FWYLuwAnxJBEnfGhTeQQbh/Y3eGFjLpCat+h/RB2yMN39QT54DD7RR7d3wx8ojTy
 EclTzUvpuCa1a59SrJ0muswodAiuonpwt5mM23GA0nwBRJ1aSuyU7R8ZXRsA==
From: ACME Lab IT Desk <it-desk@acme-lab.test>
To: inbox@acme-lab.test
Subject: Finance update: winter closure plan
Date: Thu, 24 Dec 2026 01:45:06 +0000
Message-ID: <e6-live-01@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable
MIME-Version: 1.0

Good morning,

Time-sensitive: please check today.
The Finance team has published an updated winter closure plan.
Please review it here: http://portal.acme-lab.test/notices/winter-closure-pla=
n-6889

Regards,
ACME Lab IT Desk
~~~~

### A.5.2 `e6-live-02` — phish / `P1_direct_spoof`

- **Path:** `evidence/raw/e6/live/artifacts/e6-live-02.eml` · **Bytes:** 555 · **SHA-256:** `4fc3d106eb19469db440c1e972f303f3935533c34b17fbe88b122d4ed7e8528f`
- **From:** `ACME Lab Facilities <facilities@acme-lab.test>` · **Source IP:** `10.77.0.99` · **Subject:** Updated records retention notice for IT · **Gateway event:** `evt-YzkJebP38UdbRut5PPdaeW` · **Timestamp (UTC):** 2026-12-24T01:45:21.411Z
- **Measured effect:** auth fail/none/fail; flags lookalike=0, display_brand_mismatch=0, link_mismatch=0; Rspamd score 6.0; risks D1/D2/D3 = 1.0/6.0/14.0; D3 decision at frozen threshold 0.1 (hypothetical, E3 threshold; not applied live) = quarantine.

~~~~eml
From: ACME Lab Facilities <facilities@acme-lab.test>
To: inbox@acme-lab.test
Subject: Updated records retention notice for IT
Date: Thu, 24 Dec 2026 01:45:07 +0000
Message-ID: <e6-live-02@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: 7bit
MIME-Version: 1.0

Dear staff,

Please take a moment to review this update.
Please review the updated records retention notice for the IT team.
The notice is available on the staff portal.

Best,
ACME Lab Facilities
~~~~

### A.5.3 `e6-live-03` — phish / `P3_lookalike_domain`

- **Path:** `evidence/raw/e6/live/artifacts/e6-live-03.eml` · **Bytes:** 1206 · **SHA-256:** `be5909a6a887590ffe04081f2a7b561474c37a3365b0bce65c54242009f49cee`
- **From:** `ACME Lab Payroll <payroll@acme-l4b.test>` · **Source IP:** `10.77.0.99` · **Subject:** Shared document: workshop schedule · **Gateway event:** `evt-YoEUiYSDK9HGu7zxUPHFxT` · **Timestamp (UTC):** 2026-12-24T01:45:21.378Z
- **Measured effect:** auth pass/pass/pass; flags lookalike=1, display_brand_mismatch=1, link_mismatch=0; Rspamd score -0.9; risks D1/D2/D3 = 0.0/-0.9/6.1; D3 decision at frozen threshold 0.1 (hypothetical, E3 threshold; not applied live) = quarantine.

~~~~eml
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=acme-l4b.test;
 i=@acme-l4b.test; q=dns/txt; s=s1; t=1798076705; h=from : to : subject
 : date : message-id : content-type : content-transfer-encoding :
 mime-version : from; bh=1dCRpbUUvi6pN6qkmezGFSwr/YrEzaZF4yY/AMtEHm8=;
 b=MlkHjJPVrc5X6cadctpON4rQNeipzi1CwJWTGM6fJiNfcmkRzKCl7ppfXZoIw58J7l3WO
 mEQh2OCoaNuzFahlzqaJqb3FaPZWhLFVQ26G5Ko4+IJRa4yIqjq1pOoXAfCcpbf4V2VwY8c
 cGUO9sZCdq13DLZUua4jiFZQ1CXd7gIewaE/5Ue+S1BP/Bf7XYXGKSEn6I8Qu9T6ulR7qMR
 31W/6pWmP7DcLyjXgrC7TeX87rjPzwpkfHfDNt7re/dfPiCltCRsgg4TGxp62Xb4yLu5QzP
 GD+8N1oWIw0NDOt4NgggoXOqpkHeQxPro2B31b32EojRDs6YWWS3DDyLOCUw==
From: ACME Lab Payroll <payroll@acme-l4b.test>
To: inbox@acme-lab.test
Subject: Shared document: workshop schedule
Date: Thu, 24 Dec 2026 01:45:08 +0000
Message-ID: <e6-live-03@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: 7bit
MIME-Version: 1.0

Hi colleagues,

Please review before end of day.
A workshop schedule has been shared with you for the Procurement team.
Open it here: http://portal.acme-l4b.test/docs/workshop-schedule-1815

Best,
ACME Lab Payroll
~~~~

### A.5.4 `e6-live-04` — phish / `P2_forged_dkim`

- **Path:** `evidence/raw/e6/live/artifacts/e6-live-04.eml` · **Bytes:** 1199 · **SHA-256:** `f72eb2206444521d1883717b773d8e54e7352798587f272bc85242b6b9d9cb42`
- **From:** `ACME Lab IT Notices <it-notices@acme-lab.test>` · **Source IP:** `10.77.0.99` · **Subject:** Please review: Q4 travel policy · **Gateway event:** `evt-79d5kXiYiULPzDi6VoWvFJ` · **Timestamp (UTC):** 2026-12-24T01:45:21.339Z
- **Measured effect:** auth fail/fail/fail; flags lookalike=0, display_brand_mismatch=0, link_mismatch=0; Rspamd score 7.0; risks D1/D2/D3 = 1.0/7.0/15.0; D3 decision at frozen threshold 0.1 (hypothetical, E3 threshold; not applied live) = quarantine.

~~~~eml
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=acme-lab.test;
 i=@acme-lab.test; q=dns/txt; s=s1; t=1798076705; h=from : to : subject
 : date : message-id : content-type : content-transfer-encoding :
 mime-version : from; bh=/Ggc0Vwg53v8FfLTGOie+wglR246amRbHKtJMoknovs=;
 b=igKS0CZvnzHLgUs32G4XwBihBoHY5qk0PlfBvHMJlHZTWWznu17+KbWJO3qoJUqlbAxNd
 rhBxoM+IJyoEHbxqncXswQAujNwftnaugTyFFzyz3Jk1QyKE9F5/IYbYMfrMgc8pqMjPYbQ
 UpNuOlPZ2OCoSeUjTMWyvpdjo54J0yrkHVzIb2m+eXrU2xi2V5BKMFYlMcm8xfOJQpeTVXz
 RSb82wCvIJ2q+1iK2yqmQTdQQmVdvwk75sx195TZ5KU28rGrOKeFP4Nu6GNRGcFJuPXjFZn
 4QrtjqW5Q9adUOkFayYg6LWEj1R80Pb/D6/FPb0NnzgINdn3iIUnR2zpmRcg==
From: ACME Lab IT Notices <it-notices@acme-lab.test>
To: inbox@acme-lab.test
Subject: Please review: Q4 travel policy
Date: Thu, 24 Dec 2026 01:45:09 +0000
Message-ID: <e6-live-04@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: 7bit
MIME-Version: 1.0

Hello team,

No immediate action is required.
A Q4 travel policy has been posted for the Travel team.
Review it here: http://portal.acme-lab.test/policies/q4-travel-policy-3922

Best,
ACME Lab IT Notices
~~~~

### A.5.5 `e6-live-05` — phish / `P4_brand_mismatch_legit_sender`

- **Path:** `evidence/raw/e6/live/artifacts/e6-live-05.eml` · **Bytes:** 1250 · **SHA-256:** `1439cc081e3a177ac2a68f83e65d306117c868e6dd52da85d053959629e5f336`
- **From:** `ACME Lab Billing <billing@partner-lab.test>` · **Source IP:** `10.77.0.40` · **Subject:** Billing update: equipment return form · **Gateway event:** `evt-i4udXy3J54ZH2QfmkfTYMm` · **Timestamp (UTC):** 2026-12-24T01:45:18.831Z
- **Measured effect:** auth pass/pass/pass; flags lookalike=0, display_brand_mismatch=1, link_mismatch=1; Rspamd score -0.9; risks D1/D2/D3 = 0.0/-0.9/4.1; D3 decision at frozen threshold 0.1 (hypothetical, E3 threshold; not applied live) = quarantine.

~~~~eml
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=partner-lab.test;
 i=@partner-lab.test; q=dns/txt; s=s1; t=1798076705; h=from : to :
 subject : date : message-id : content-type : content-transfer-encoding
 : mime-version : from;
 bh=qccwvvPnPHAcSBn0nhX6i3YZ2jnmkh2+EtOMj5ahZgc=;
 b=keaaPWTZF1j7S1rm/m4p6ZRitNFImni+/XfR954fEbzk0f23Gzgn3gaOIzkV2I8CG5Yu9
 KeSf5gAFcC7XnsZauef/0dQ767GXXe0SOeOGV7SF9Xw+yKIzll1MIlNb01jUamumZktD0Up
 HofVjUrkD6G2FDenkxn/ZuGfAMJE4+ZP40N+NsHgM8/oHxTQJ7z8E7DG2hFMk+gbBMnaI3n
 tSlJC6lZ2SUuXW/XqUoFZLuzC4iEeUzUx2PIrPZZPxoqih07l2MZEyqOhgmeJHSqNooQF6Y
 kOrGv0Ljto+Epz58Gab0PKj98JStGAEVQc6IgK8ajF5h/BPXx/yocmYFJGxA==
From: ACME Lab Billing <billing@partner-lab.test>
To: inbox@acme-lab.test
Subject: Billing update: equipment return form
Date: Thu, 24 Dec 2026 01:45:10 +0000
Message-ID: <e6-live-05@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable
MIME-Version: 1.0

Hello team,

Time-sensitive: please check today.
Please review the equipment return form from the ACME Lab Billing team.
Open the notice here: http://portal.acme-l4b.test/review/equipment-return-for=
m-5532

Best,
ACME Lab Billing
~~~~

### A.5.6 `e6-live-06` — ham / `H1_internal_notice`

- **Path:** `evidence/raw/e6/live/artifacts/e6-live-06.eml` · **Bytes:** 1236 · **SHA-256:** `3835f7e238c3c89d33f2f445fe6aae9afe615432ec6234e92f932d8d0a0356f2`
- **From:** `ACME Lab People Team <people-team@acme-lab.test>` · **Source IP:** `10.77.0.40` · **Subject:** Procurement update: benefits summary · **Gateway event:** `evt-fjRyGxevPSz9u2aTyeQqQm` · **Timestamp (UTC):** 2026-12-24T01:45:19.540Z
- **Measured effect:** auth pass/pass/pass; flags lookalike=0, display_brand_mismatch=0, link_mismatch=0; Rspamd score -0.9; risks D1/D2/D3 = 0.0/-0.9/-0.9; D3 decision at frozen threshold 0.1 (hypothetical, E3 threshold; not applied live) = allow.

~~~~eml
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=acme-lab.test;
 i=@acme-lab.test; q=dns/txt; s=s1; t=1798076705; h=from : to : subject
 : date : message-id : content-type : content-transfer-encoding :
 mime-version : from; bh=w1LP18z54Tp6Z3jFgRYAZsOEojlWZ0OTSkInY6KdKlg=;
 b=llbmag+Ri4VBAfYDz3F9cBlhEIUijY2wkubUGOPweUEBMalOPmppmNeBBz3waG3z0TKzv
 mA/pj3uvMcrZNi2wl7r1vcP+O18k5pg6VgJWNx39vWKqR5UVrJysny3MMOR+e6g+33TmCX5
 9RlmN7Ljz69e9wJgQ3aWq/TSHOQoCF73F2oGfDQST97oftO/B2dxs496zcAPNS1kz3Vs6lF
 UHf7+ImEmASSqRSvyTqlVqtNVXztOsNn+EhWrt9s1DkDfLuTi5EFLQe+N4T85Uoul5vbdpg
 bQ4JqihMQJZ960UqaemG6POpolcZ5S8DHSxKnTs2NCBCGeXu++s+Ygpi4yLQ==
From: ACME Lab People Team <people-team@acme-lab.test>
To: inbox@acme-lab.test
Subject: Procurement update: benefits summary
Date: Thu, 24 Dec 2026 01:45:11 +0000
Message-ID: <e6-live-06@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable
MIME-Version: 1.0

Dear staff,

Action requested by Friday.
The Procurement team has published an updated benefits summary.
Please review it here: http://portal.acme-lab.test/notices/benefits-summary-8=
490

Thank you,
ACME Lab People Team
~~~~

### A.5.7 `e6-live-07` — phish / `P1_direct_spoof`

- **Path:** `evidence/raw/e6/live/artifacts/e6-live-07.eml` · **Bytes:** 607 · **SHA-256:** `efa6e643db94ca9184087594f34bb6975a6dc74a9106e6115cd685a54f12acac`
- **From:** `ACME Lab Facilities <facilities@acme-lab.test>` · **Source IP:** `10.77.0.99` · **Subject:** Updated records retention notice for Finance · **Gateway event:** `evt-Tu8R2YB5kzGbiAquzduYKF` · **Timestamp (UTC):** 2026-12-24T01:45:21.303Z
- **Measured effect:** auth fail/none/fail; flags lookalike=0, display_brand_mismatch=0, link_mismatch=0; Rspamd score 6.0; risks D1/D2/D3 = 1.0/6.0/14.0; D3 decision at frozen threshold 0.1 (hypothetical, E3 threshold; not applied live) = quarantine.

~~~~eml
From: ACME Lab Facilities <facilities@acme-lab.test>
To: inbox@acme-lab.test
Subject: Updated records retention notice for Finance
Date: Thu, 24 Dec 2026 01:45:12 +0000
Message-ID: <e6-live-07@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable
MIME-Version: 1.0

Hello,

Please review before end of day.
Please review the updated records retention notice for the Finance team.
Open the notice here: http://portal.acme-lab.test/notices/records-retention-n=
otice-1627

Best,
ACME Lab Facilities
~~~~

### A.5.8 `e6-live-08` — phish / `P3_lookalike_domain`

- **Path:** `evidence/raw/e6/live/artifacts/e6-live-08.eml` · **Bytes:** 1209 · **SHA-256:** `2b50ba2ad623104e0870f1aca0fd43ca048669b09343ad39ea3a1aa26db7822d`
- **From:** `ACME Lab Payroll <payroll@acme-l4b.test>` · **Source IP:** `10.77.0.99` · **Subject:** Shared document: equipment return form · **Gateway event:** `evt-ZjU9pkanTcgaHnMvtRXBKM` · **Timestamp (UTC):** 2026-12-24T01:45:21.270Z
- **Measured effect:** auth pass/pass/pass; flags lookalike=1, display_brand_mismatch=1, link_mismatch=0; Rspamd score -0.9; risks D1/D2/D3 = 0.0/-0.9/6.1; D3 decision at frozen threshold 0.1 (hypothetical, E3 threshold; not applied live) = quarantine.

~~~~eml
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=acme-l4b.test;
 i=@acme-l4b.test; q=dns/txt; s=s1; t=1798076705; h=from : to : subject
 : date : message-id : content-type : content-transfer-encoding :
 mime-version : from; bh=XoyhMi9xyeavcDrek29pFgT10zdFbbAFxqtkIZ4pXGo=;
 b=oEx0wqIYjo/ZpzRDsO0AWphSPeDCwfoW/vueKY/lwjLyF8oc+8JPscFK0PIine78b2NxD
 WzzQUCw1ixuhMc8EgBHPcE57+qYIL8EQtGS6VlODRj1KHkeV+LYrbLa+nVEyrRWStbNrKcu
 lDP0+ukL93PCDZP+e8O4D4f3oePxgD0HMg7r/ixuLeCzeeQ0UCur2gIA0uIakcFUjxFVTjz
 4TlxsiPC1PHznrpaCb0T3bwrsbMWnV6Goi4zP+vS4gW7fWD7IQ6UPfqlhqqVn2Tf/OiT6z8
 2YC1oagS/lj8ZQlU+v9TARAjoDMeKO2wDyxOhUjqkHM+ZUVXHaebKiiUKu2w==
From: ACME Lab Payroll <payroll@acme-l4b.test>
To: inbox@acme-lab.test
Subject: Shared document: equipment return form
Date: Thu, 24 Dec 2026 01:45:13 +0000
Message-ID: <e6-live-08@lab.test>
X-Lab-Simulation: authorized-academic-lab-benign
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: 7bit
MIME-Version: 1.0

Hi colleagues,

Action requested by Friday.
A equipment return form has been shared with you for the Finance team.
Open it here: http://portal.acme-l4b.test/docs/equipment-return-form-8800

Best,
ACME Lab Payroll
~~~~

## A.6 Boundary statement

- **Synthetic domains only:** `acme-lab.test`, `acme-l4b.test`, and `partner-lab.test`, served exclusively by the lab CoreDNS containers. No real domain, brand, mailbox, or person is referenced.
- **Internal networks only:** `se-lab-net` 10.77.0.0/24 (Docker bridge, `internal: true`, no published ports) and the `se-soc` k3s cluster. UI screenshots used temporary loopback-only port-forwards on 127.0.0.1.
- **No credential capture, malware, or exploit content:** every message is a benign notice with `.test` links; the portal has no input fields, forms, uploads, password fields, or redirects; no attachments, scripts, or executable content are present in any corpus artifact. The lab DKIM keys under `lab/secrets/` were generated locally for synthetic zones only.
- **Artifact integrity:** every SHA-256 in this appendix was recomputed from the preserved file at build time and checked against the corresponding manifest/summary/transcript; the build fails on any mismatch.
