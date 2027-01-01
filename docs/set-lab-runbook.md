# Kali / WSL2 SET Lab Runbook (Chapter 4)

This runbook supports the supervised Kali Linux Social-Engineer Toolkit (SET) session specified in `report/report.src.md` (§4.1–§4.6). It uses `scripts/set_lab_kit.py` and `scripts/set_lab_assets/dummy_login.html` so that every demonstration stays strictly on `127.0.0.1` with synthetic `.test` / `.local` identities.

## Safety Boundary

- Bind all local servers exclusively to `127.0.0.1` (loopback only).
- Never clone real websites, brands, or external domains; clone only `http://127.0.0.1:8080`.
- Never send email to real addresses or external SMTP relays; deliver only to the local loopback debug SMTP server using synthetic addresses (`attacker@test.local` -> `victim@test.local`).
- Never enter real passwords into the cloned form; use a throwaway synthetic pair created for the session.

## 1. Preflight Check (Kali / WSL2 or Host)

```bash
python3 scripts/set_lab_kit.py preflight
```

Verify on Kali:
- `cat /etc/os-release` confirms Kali Linux.
- `which setoolkit` confirms SET is installed (if absent: `sudo apt update && sudo apt install set -y`).
- Port `80` is free (`ss -antpl | grep ":80"` returns nothing; stop Apache if running).
- Capture screenshot 1: `evidence/screenshots/set_01_os_release_setoolkit.png`.

## 2. Launch SET Main Menu (§4.2)

```bash
sudo setoolkit
```

Accept the terms of service (`y`) and capture screenshot 2:
- `evidence/screenshots/set_02_main_menu.png`

## 3. Demonstration 1: Website Cloning (§4.3)

In a second terminal inside Kali (or host under WSL2 mirrored networking), start the synthetic dummy login target on `127.0.0.1:8080`:

```bash
python3 scripts/set_lab_kit.py serve-dummy --port 8080
```

In `setoolkit`:
1. Select `1` (Social-Engineering Attacks) -> `2` (Website Attack Vectors) -> `3` (Credential Harvester Attack Method) -> `2` (Site Cloner).
2. Enter POST-back IP `127.0.0.1` and clone URL `http://127.0.0.1:8080`.
3. Capture screenshot 3: `evidence/screenshots/set_03_harvester_path.png`.
4. Open `http://localhost` in the Windows browser, inspect the cloned page, and capture screenshot 4: `evidence/screenshots/set_04_cloned_page_browser.png`.
5. Submit a synthetic test pair (e.g. `test-user@acme-lab.test` / `LabDemoOnly-001`), then capture the SET terminal output as screenshot 5: `evidence/screenshots/set_05_captured_credentials.png`.
6. Stop the SET harvester listener and `serve-dummy`.

## 4. Demonstration 2: Phishing Email Simulation (§4.4)

Start the loopback-only debug SMTP server (use `sudo` for port 25, or `--port 1025` if testing non-privileged):

```bash
sudo python3 scripts/set_lab_kit.py smtp-debug --port 25
```

In `setoolkit`:
1. Select `1` (Social-Engineering Attacks) -> `1` (Spear-Phishing Attack Vectors) and choose a benign, payload-free / plain one-time-use template path.
2. Use synthetic sender `attacker@test.local`, synthetic target `victim@test.local`, and `localhost` as the SMTP server.
3. Capture screenshot 6: `evidence/screenshots/set_06_phish_template.png`.
4. Capture the debug SMTP terminal output as screenshot 7: `evidence/screenshots/set_07_smtp_debug_output.png`.
5. Stop `smtp-debug` and exit `setoolkit`. Captured SMTP records are saved to `evidence/raw/set/smtp_debug_log.jsonl`.

## 5. Manifest, Report Update, and Verification

Once all 7 PNGs are saved in `evidence/screenshots/`:

```bash
python3 scripts/set_lab_kit.py manifest
python3 scripts/set_lab_kit.py update-report
python3 scripts/build_report.py
python3 scripts/render_report.py
python3 scripts/collect-evidence.py
python3 scripts/verify_evidence.py
```
