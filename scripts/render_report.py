#!/usr/bin/env python3
"""Render report/report.html and report/report.pdf from report/report.md.

Pipeline
--------
1. Pandoc (the build-time version) converts ``report/report.md`` to an HTML5
   fragment with ``--embed-resources`` so every figure is embedded as a
   ``data:image/png`` data URI (no external image references remain).
2. The fragment is wrapped in a standalone HTML5 document that embeds
   ``report/report.css`` in a ``<style>`` block and adds:
     - a case-file cover page in the "Social Engineering Research File"
       template style (kraft paper, meta fields, stamp, collage plate),
     - a dark full-bleed table-of-contents sheet (sections h1, subsections h2),
     - the report body inside ``<main class="content">`` on cream pages.
3. Playwright headless Chromium loads ``report/report.html`` and prints the
   A4 PDF (print CSS lives in ``report.css``; page footer carries the short
   title and "Page X of Y").

The script is deterministic in its inputs: the same report.md, report.css,
and pandoc version produce the same HTML; Chromium PDF metadata timestamps
vary by run.

Usage: python scripts/render_report.py
"""
from __future__ import annotations

import hashlib
import html
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
REPORT = ROOT / "report"
MD = REPORT / "report.md"
CSS = REPORT / "report.css"
HTML = REPORT / "report.html"
PDF = REPORT / "report.pdf"

PANDOC_MIN = (3, 8, 3)
DOC_TITLE = "Social Engineering: Foundations, Tooling, and an Experimental Detection Laboratory"

COVER = """\
<header class="cover">
  <p class="cover-kicker">Merged Course Report &middot; Theory + Experimental Detection Laboratory &middot; Synthetic Environment Only</p>
  <div class="cover-hero">
    <div class="cover-hero-main">
      <div class="stamp">Synthetic Only &mdash; Authorized Academic Lab</div>
      <h1 class="cover-title">Social Engineering: Foundations, Tooling, and an Experimental Detection Laboratory</h1>
      <p class="cover-lede">A merged submission combining the conceptual/theory component (psychology, lifecycle, taxonomy, tooling, SET, and case studies) with a pre-registered experimental detection laboratory (E1&ndash;E7) that tests the theory&rsquo;s testable claims &mdash; executed and evidenced end to end in an isolated, synthetic-only laboratory.</p>
    </div>
    <div class="cover-plate" aria-hidden="true">
      <svg viewBox="0 0 340 320" xmlns="http://www.w3.org/2000/svg">
        <polygon points="24,52 120,30 236,40 318,78 330,168 306,262 208,300 84,286 18,208 10,120"
                 fill="#f1eee7" transform="rotate(-2 170 165)"/>
        <polygon points="46,84 138,58 244,72 300,120 296,214 224,272 108,262 44,196 40,128"
                 fill="#8a6bb9" transform="rotate(1.5 170 165)"/>
        <polygon points="66,120 150,96 240,116 268,170 240,240 140,252 74,196"
                 fill="#141318"/>
        <g transform="rotate(-7 168 196)">
          <rect x="108" y="152" width="124" height="88" fill="#e8dcc4" stroke="#141318" stroke-width="2"/>
          <path d="M 108 152 L 170 196 L 232 152" fill="none" stroke="#141318" stroke-width="2"/>
          <line x1="122" y1="212" x2="196" y2="212" stroke="#a98c66" stroke-width="2.5"/>
          <line x1="122" y1="222" x2="182" y2="222" stroke="#a98c66" stroke-width="2.5"/>
          <rect x="206" y="160" width="16" height="12" fill="#8a6bb9" stroke="#141318" stroke-width="1.4"/>
        </g>
        <g transform="rotate(6 232 108)">
          <line x1="228" y1="34" x2="236" y2="66" stroke="#141318" stroke-width="5" stroke-linecap="round"/>
          <line x1="240" y1="30" x2="246" y2="64" stroke="#141318" stroke-width="4" stroke-linecap="round"/>
          <circle cx="237" cy="76" r="7" fill="none" stroke="#141318" stroke-width="6"/>
          <path d="M 237 84 L 237 150 Q 236 196 196 200 Q 164 202 154 176" fill="none" stroke="#141318" stroke-width="9" stroke-linecap="round"/>
          <path d="M 154 176 L 148 158" fill="none" stroke="#141318" stroke-width="7" stroke-linecap="round"/>
        </g>
        <circle cx="290" cy="132" r="13" fill="#f1eee7" stroke="#141318" stroke-width="1.6"/>
        <circle cx="86" cy="242" r="13" fill="#f1eee7" stroke="#141318" stroke-width="1.6"/>
      </svg>
    </div>
  </div>
  <dl class="cover-meta">
    <div><dt>Case ref</dt><dd>SEL-2026 &middot; E1&ndash;E7 + SET</dd></div>
    <div><dt>Date</dt><dd>1 January 2027 (E1&ndash;E7 frozen 24 December 2026)</dd></div>
    <div><dt>Team</dt><dd>Medjitna Belkacem; Yakoubi Ahmed Mounssif; Harnane Sami Youcef; Cherfaoui Abderahim; Reffas Chouaib; Bekkas Yahia Abdeldjalil</dd></div>
    <div><dt>Program</dt><dd>Protocol v1.0 frozen before E1&ndash;E7 execution; merged with Kali/WSL2 SET session (1 January 2027, ch. 4)</dd></div>
    <div><dt>Environment</dt><dd>Docker Compose lab <code>se-lab</code> + k3d cluster <code>se-soc</code> + Kali WSL2 mirrored (<code>setoolkit</code> 8.1.3)</dd></div>
    <div><dt>Scope</dt><dd>Synthetic <code>.test</code> domains and loopback only; no real users, brands, or credentials; no malware</dd></div>
    <div><dt>Evidence</dt><dd><code>evidence/manifest.json</code> &amp; <code>evidence/raw/set/set_manifest.json</code></dd></div>
  </dl>
  <ul class="cover-tags">
    <li data-n="E1">Isolation</li>
    <li data-n="E2">Authentication</li>
    <li data-n="E3">Detection</li>
    <li data-n="E4">Loss model</li>
    <li data-n="E5">Telemetry</li>
    <li data-n="E6">Response</li>
    <li data-n="E7">Cases</li>
    <li data-n="SET">Tooling</li>
  </ul>
</header>"""

FOOTER_TEMPLATE = """\
<div style="width:100%;font-size:7pt;color:#6f6250;font-family:'Nimbus Sans','Liberation Sans',Arial,sans-serif;padding:0;margin:0;border-top:0.5pt solid #c9b896;">
  <div style="width:100%;display:flex;justify-content:space-between;padding-top:2.2mm;">
    <span style="text-transform:uppercase;">Social Engineering: Foundations, Tooling, and an Experimental Detection Laboratory</span>
    <span>Page <span class="pageNumber"></span> of <span class="totalPages"></span></span>
  </div>
</div>"""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def pandoc_version() -> str:
    exe = shutil.which("pandoc")
    if not exe:
        raise SystemExit("pandoc not found on PATH")
    res = subprocess.run([exe, "--version"], capture_output=True, text=True, encoding="utf-8", check=True)
    return res.stdout.splitlines()[0].strip()


PANDOC_VERSION = pandoc_version()


def pandoc_fragment() -> str:
    exe = shutil.which("pandoc")
    if not exe:
        raise SystemExit("pandoc not found on PATH")
    cmd = [
        exe,
        str(MD),
        # tex_math_dollars disabled: the report contains no $..$ math (formulas live
        # in code spans), and this reader version can pair even escaped \$ across
        # pipe-table cells into a math span. With the extension off, every dollar
        # sign (escaped or not) renders literally.
        "--from=markdown-tex_math_dollars",
        "--to=html5",
        "--embed-resources",
        f"--resource-path={REPORT}",
    ]
    res = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8")
    if res.returncode != 0:
        raise SystemExit(f"pandoc failed ({res.returncode}): {res.stderr.strip()}")
    if res.stderr.strip():
        print("pandoc warnings:\n" + res.stderr.strip())
    return res.stdout


def strip_tags(fragment: str) -> str:
    text = re.sub(r"<[^>]+>", "", fragment)
    return html.unescape(text).strip()


def build_toc(fragment: str) -> tuple[str, int, int]:
    """Build a clean two-level TOC (h1 sections, h2 subsections) from pandoc heading ids."""
    heads = re.findall(r'<h([12]) id="([^"]+)">(.*?)</h\1>', fragment, flags=re.S)
    items: list[tuple[int, str, str]] = [(int(level), hid, strip_tags(text)) for level, hid, text in heads]
    h1 = sum(1 for lv, _, _ in items if lv == 1)
    h2 = sum(1 for lv, _, _ in items if lv == 2)
    out: list[str] = ['<nav class="toc" aria-label="Table of contents">', '  <div class="toc-heading">Contents</div>', "  <ul>"]
    i = 0
    while i < len(items):
        level, hid, text = items[i]
        if level != 1:
            i += 1
            continue
        # collect following h2 entries that belong to this h1
        subs: list[tuple[str, str]] = []
        j = i + 1
        while j < len(items) and items[j][0] == 2:
            subs.append((items[j][1], items[j][2]))
            j += 1
        label = html.escape(text)
        if subs:
            out.append(f'    <li><a href="#{hid}">{label}</a>')
            out.append("      <ul>")
            for shid, stext in subs:
                out.append(f'        <li><a href="#{shid}">{html.escape(stext)}</a></li>')
            out.append("      </ul>")
            out.append("    </li>")
        else:
            out.append(f'    <li><a href="#{hid}">{label}</a></li>')
        i = j
    out.append("  </ul>")
    out.append("</nav>")
    return "\n".join(out), h1, h2


def build_html() -> tuple[str, dict[str, Any]]:
    body = pandoc_fragment()
    toc, n_h1, n_h2 = build_toc(body)
    css = CSS.read_text(encoding="utf-8").strip()
    embedded_imgs = re.findall(r'src="data:image/png;base64,', body)
    external_imgs = re.findall(r'<img[^>]+src="(?!data:)', body)
    if external_imgs:
        raise SystemExit(f"unembedded image references remain: {external_imgs}")
    doc = "\n".join([
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{html.escape(DOC_TITLE)}</title>",
        '<meta name="description" content="Final report of the pre-registered Social Engineering Laboratory experimental program (E1-E7): synthetic-only academic laboratory.">',
        f'<meta name="generator" content="{PANDOC_VERSION} + scripts/render_report.py">',
        "<style>",
        css,
        "</style>",
        "</head>",
        "<body>",
        COVER,
        '<section class="toc-sheet">',
        toc,
        "</section>",
        '<main class="content">',
        body.rstrip(),
        "</main>",
        "</body>",
        "</html>",
        "",
    ])
    info = {"h1": n_h1, "h2": n_h2, "embedded_images": len(embedded_imgs), "toc_entries": n_h1 + n_h2}
    return doc, info


def find_chromium() -> str | None:
    """Locate the Playwright-bundled Chromium executable (or an installed Chrome/Edge)."""
    try:
        import playwright.sync_api  # noqa: F401
    except Exception as exc:  # pragma: no cover
        raise SystemExit(f"playwright is required to render the PDF: {exc}") from exc
    base = Path(os.environ.get("LOCALAPPDATA", "")) / "ms-playwright"
    for pattern in ("chromium-*/chrome-win64/chrome.exe", "chromium-*/chrome-win/chrome.exe"):
        hits = sorted(base.glob(pattern))
        if hits:
            return str(hits[-1])
    # Let Playwright resolve its own browser bundle if found in a non-default location.
    for pattern in ("chromium-*/chrome-linux/chrome", "chromium-*/chrome-mac/Chromium.app/Contents/MacOS/Chromium"):
        hits = sorted(base.glob(pattern))
        if hits:
            return str(hits[-1])
    for cand in (
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    ):
        if Path(cand).exists():
            return cand
    return None


def render_pdf() -> dict[str, Any]:
    from playwright.sync_api import sync_playwright

    exe = find_chromium()
    t0 = time.time()
    with sync_playwright() as p:
        launch_kwargs: dict[str, Any] = {"headless": True}
        if exe:
            launch_kwargs["executable_path"] = exe
        browser = p.chromium.launch(**launch_kwargs)
        try:
            ctx = browser.new_context(viewport={"width": 1180, "height": 900}, device_scale_factor=1)
            page = ctx.new_page()
            page.goto(HTML.resolve().as_uri(), wait_until="load")
            page.emulate_media(media="print")
            page.evaluate("() => document.fonts.ready.then(() => true)")
            page.wait_for_timeout(400)
            pdf_bytes = page.pdf(
                path=str(PDF),
                format="A4",
                print_background=True,
                display_header_footer=True,
                header_template="<div></div>",
                footer_template=FOOTER_TEMPLATE,
                margin={"top": "15mm", "bottom": "17mm", "left": "15mm", "right": "15mm"},
                outline=True,
                tagged=True,
            )
        finally:
            browser.close()
    return {"chromium": exe or "playwright-bundled", "pdf_bytes": len(pdf_bytes), "seconds": round(time.time() - t0, 2)}


def main() -> int:
    for path in (MD, CSS):
        if not path.exists():
            raise SystemExit(f"missing input: {path}")
    print(f"pandoc: {pandoc_version()}")
    md_sha = sha256_file(MD)
    doc, info = build_html()
    HTML.write_text(doc, encoding="utf-8", newline="\n")
    print(f"wrote {HTML.relative_to(ROOT)} ({len(doc.encode('utf-8')):,} bytes; sha256 {sha256_file(HTML)})")
    print(
        f"  section headings: {info['h1']} h1 + {info['h2']} h2 = {info['toc_entries']} TOC entries; "
        f"embedded figures: {info['embedded_images']}"
    )
    if info["h1"] != 10:
        raise SystemExit(f"expected 10 top-level headings (8 chapters + References + Appendix A) in the report, found {info['h1']}")
    if info["embedded_images"] < 12:
        raise SystemExit(f"expected at least 12 embedded figures, found {info['embedded_images']}")
    if "--html-only" in sys.argv[1:]:
        print("skipping report/report.pdf (--html-only); final deliverable is report/casefile.pdf")
        return 0
    pinfo = render_pdf()
    print(
        f"wrote {PDF.relative_to(ROOT)} ({PDF.stat().st_size:,} bytes; sha256 {sha256_file(PDF)}; "
        f"{pinfo['seconds']}s via {pinfo['chromium']})"
    )
    print(f"inputs: report.md sha256 {md_sha}; report.css sha256 {sha256_file(CSS)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
