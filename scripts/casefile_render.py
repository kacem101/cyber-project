#!/usr/bin/env python3
"""casefile_render.py — rebuild the SEL report in the 'Social Engineering Research File'
case-file design (square edges, exact template tokens) using Playwright Chromium.

Design tokens:
  Sand #E0CBB0 (page ground) | Tan #D3C0A6 (panels, header accents) | Night #141416 (dark pages, key blocks)
  Paper #F2EFEA (plates, text on dark) | Ink #0F0F10 (headlines/body accents) | Violet #8A6AB8 (accent, sparing)
  Contrast-checked Violet shades: #523C8B on light pages, #B9A1E2 on dark pages.
Type: Playfair Display Bold/Black (display/heading), Source Sans 3 (body), bold caps field names.
Input:  report/report.html  (pandoc DOM; header = cover metadata, 10 top-level h1 sections)
Output: report/casefile.html + report/casefile.pdf
"""
from __future__ import annotations

import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any

from bs4 import BeautifulSoup
from pypdf import PdfReader

ROOT = Path(__file__).resolve().parent.parent
REPORT = ROOT / 'report'
SRC = REPORT / 'report.html'
OUT_HTML = REPORT / 'casefile.html'
OUT_PDF = REPORT / 'casefile.pdf'

INK, NIGHT, SAND, TAN, PAPER, VIOLET = '#0F0F10', '#141416', '#E0CBB0', '#D3C0A6', '#F2EFEA', '#8A6AB8'
VIOLET_INK, VIOLET_BRIGHT = '#523C8B', '#B9A1E2'

TEAM_MEMBERS = [
    'Medjitna Belkacem',
    'Yakoubi Ahmed Mounssif',
    'Harnane Sami Youcef',
    'Cherfaoui Abderahim',
    'Reffas Chouaib',
    'Bekkas Yahia Abdeldjalil',
]

# ---------------------------------------------------------------- load source DOM
soup = BeautifulSoup(SRC.read_text(encoding='utf-8'), 'html.parser')
body = soup.body
header = body.find('header')

# cover lede: verbatim from the source cover hero paragraph
lede_el = next(p for p in header.find_all('p') if 'pre-registered' in p.get_text())
lede = lede_el.get_text(' ', strip=True)

# cover meta values: verbatim from the source cover dl
meta: dict[str, str] = {}
dl = header.find('dl')
for dt in dl.find_all('dt'):
    dd = dt.find_next_sibling('dd')
    meta[dt.get_text(' ', strip=True).lower()] = dd.get_text(' ', strip=True)
assert {'case ref', 'date', 'scope'} <= set(meta), f'cover meta incomplete: {sorted(meta.keys())}'

team_html = '<br/>'.join(TEAM_MEMBERS)
COVER_FIELDS = [
    ('Case ref', meta['case ref'], False),
    ('Team', team_html, True),
    ('Target organisation', 'Synthetic se-lab tenant &mdash; internal-only .test domains &amp; loopback', False),
    ('Date', meta['date'], False),
    ('Scope', meta['scope'], False),
]
COVER_KICKER = 'Human factor research file'
COVER_TITLE = 'Social Engineering Research File'
COVER_TAGS = ['Pretext', 'Channel', 'Payload', 'Outcome']

# end-page quote: verbatim sentences from §8.1 (asserted against the document)
QUOTE = 'Authorization and supervision — not technical capability alone — separate a lawful penetration test from an attack.'
QUOTE_SUB = ('Every recommendation is marked tested with its evidence, tested with a residual, '
             'telemetry-only, or not tested.')
alltext = re.sub(r'\s+', ' ', body.get_text(' '))
assert QUOTE[0].lower() + QUOTE[1:].rstrip('.') in alltext, 'end quote missing from conclusion (§8.1)'
assert QUOTE_SUB in alltext, 'end sub-line missing from conclusion (§8.1)'

# ---------------------------------------------------------------- split into 10 sections
h1s = [h for h in body.find_all('h1') if not h.find_parent('header')]
assert len(h1s) == 10, f'expected 10 top-level sections (ch. 1-8 + References + Appendix A), got {len(h1s)}'

sections: list[dict[str, Any]] = []
for h1 in h1s:
    parent = h1.parent
    kids = list(parent.children)
    idx = kids.index(h1)
    items = []
    for k in kids[idx + 1:]:
        if k.name == 'h1':
            break
        if k.name or (isinstance(k, str) and k.strip()):
            items.append(k)
    sections.append({'h1': h1, 'items': items})


def h1_title(h1: Any) -> str:
    return re.sub(r'\s+', ' ', h1.get_text(' ', strip=True))


# ---------------------------------------------------------------- element transform
def figtagify(html_str: str) -> str:
    return re.sub(r'^(Figure\s+S?\d+\.)\s*', r'<span class="figtag">\1</span> ', html_str)


def transform(el: Any, dark: bool = False) -> str:
    """Return HTML string for a content element in case-file component style."""
    n = el.name
    if n in ('p', 'h2', 'h3', 'h4', 'h5', 'h6', 'ul', 'ol', 'hr', 'pre'):
        return str(el)
    if n == 'table':
        tb = el.find('tbody')
        rows = len(tb.find_all('tr')) if tb else 0
        tan = dark or rows > 8
        cls = 'tbl tbl-b' if tan else 'tbl tbl-a'
        # Smart column proportions for the §4.6 SET manifest table (and similar '#' tables)
        ths = [th.get_text(' ', strip=True).upper() for th in el.find_all('th')]
        if ths == ['#', 'CAPTURE', 'OBSERVED FRAME / NOTES', 'STEP', 'UTC TIMESTAMP', 'SHA-256']:
            for old_cg in el.find_all('colgroup'):
                old_cg.decompose()
            cg = BeautifulSoup(
                '<colgroup><col style="width:4%"/><col style="width:21%"/><col style="width:29%"/>'
                '<col style="width:10%"/><col style="width:14%"/><col style="width:22%"/></colgroup>',
                'html.parser',
            ).colgroup
            el.insert(0, cg)
        elif len(ths) >= 2 and ths[0] == '#':
            for old_cg in el.find_all('colgroup'):
                old_cg.decompose()
            w_first = 4
            rest = (100 - w_first) / (len(ths) - 1)
            cols = f'<col style="width:{w_first}%"/>' + ''.join(f'<col style="width:{rest:.2f}%"/>' for _ in ths[1:])
            el.insert(0, BeautifulSoup(f'<colgroup>{cols}</colgroup>', 'html.parser').colgroup)
        verdict_re = re.compile(
            r'^(PASS|FAIL|COMPLETE|VERIFIED WITH CORRECTION|POSSIBLE FALSE UNSAFE \([^)]+\)|PASS \([^)]+\))$'
        )
        for td in el.find_all('td'):
            txt = td.get_text(' ', strip=True)
            if verdict_re.match(txt):
                td.clear()
                td.append(BeautifulSoup(f'<span class="vf">{txt}</span>', 'html.parser').span)
        for tr in el.find_all('tr'):
            tds = tr.find_all(['th', 'td'])
            for idx, cell in enumerate(tds):
                if cell.name == 'th' and cell.get_text(' ', strip=True).upper() == 'VERDICT':
                    for row in el.find_all('tr'):
                        rcells = row.find_all('td')
                        if idx < len(rcells):
                            vcell = rcells[idx]
                            if not vcell.find('span', class_='vf'):
                                txt = vcell.get_text(' ', strip=True)
                                vcell.clear()
                                vcell.append(BeautifulSoup(f'<span class="vf">{txt}</span>', 'html.parser').span)
                    break
        return f'<div class="{cls}">{str(el)}</div>'
    if n == 'figure':
        img = el.find('img')
        fc = el.find('figcaption')
        cap = figtagify(fc.decode_contents()) if fc else ''
        return f'<figure class="plate">{str(img) if img else ""}<figcaption>{cap}</figcaption></figure>'
    if n == 'blockquote':
        el['class'] = 'keycard'
        return str(el)
    return str(el)


# ---------------------------------------------------------------- build HTML helper
SEC_TOPLINE = [
    'SECTION 01 · INTRODUCTION',
    'SECTION 02 · FUNDAMENTALS',
    'SECTION 03 · TOOLING OVERVIEW',
    'SECTION 04 · SET DEMONSTRATIONS',
    'SECTION 05 · LAB ARCHITECTURE',
    'SECTION 06 · CASE STUDIES',
    'SECTION 07 · DETECTION AND EXPERIMENTS',
    'SECTION 08 · CONCLUSION',
    'REFERENCES',
    'APPENDIX A · ATTACK ARTIFACTS',
]
TOC_CODES = ['01', '02', '03', '04', '05', '06', '07', '08', 'REF', 'A']
assert len(SEC_TOPLINE) == len(TOC_CODES) == 10


def page_css(name: str, topline: str, dark: bool) -> str:
    mut = 'rgba(242,239,234,.85)' if dark else 'rgba(0,0,0,.85)'
    bg = NIGHT if dark else SAND
    return f'''
@page {name} {{
  size: A4;
  margin: 17mm 15mm 21mm 15mm;
  background: {bg};
  @top-left {{
    content: "{topline}";
    font-family: 'Source Sans 3', sans-serif;
    font-weight: 700;
    font-size: 8px;
    letter-spacing: 1.8px;
    text-transform: uppercase;
    color: {mut};
    vertical-align: bottom;
    padding-bottom: 4mm;
  }}
  @bottom-left {{
    content: "Social Engineering Research File";
    font-family: 'Source Sans 3', sans-serif;
    font-size: 8px;
    letter-spacing: 1px;
    color: {mut};
    vertical-align: top;
    padding-top: 4mm;
  }}
  @bottom-right {{
    content: "Page " counter(page);
    font-family: 'Source Sans 3', sans-serif;
    font-size: 8px;
    color: {mut};
    vertical-align: top;
    padding-top: 4mm;
  }}
}}'''


def build_css() -> str:
    pages = [
        page_css('toc', 'CONTENTS', True),
        page_css('end-of-file-pg', 'END OF FILE', True),
        page_css('sec-p9', SEC_TOPLINE[9], True),
    ]
    pages += [page_css(f'sec-p{i}', SEC_TOPLINE[i], False) for i in range(9)]
    return f'''
@font-face {{ font-family:'Playfair Display'; src:url('fonts/PlayfairDisplay-Bold.ttf'); font-weight:700; }}
@font-face {{ font-family:'Playfair Display'; src:url('fonts/PlayfairDisplay-Black.ttf'); font-weight:900; }}
@font-face {{ font-family:'Source Sans 3'; src:url('fonts/SourceSans3-Regular.ttf'); font-weight:400; }}
@font-face {{ font-family:'Source Sans 3'; src:url('fonts/SourceSans3-Italic.ttf'); font-weight:400; font-style:italic; }}
@font-face {{ font-family:'Source Sans 3'; src:url('fonts/SourceSans3-Semibold.ttf'); font-weight:600; }}
@font-face {{ font-family:'Source Sans 3'; src:url('fonts/SourceSans3-Bold.ttf'); font-weight:700; }}
@font-face {{ font-family:'Source Sans 3'; src:url('fonts/SourceSans3-BoldItalic.ttf'); font-weight:700; font-style:italic; }}

@page {{ size: A4; margin: 17mm 15mm 21mm 15mm; background: {SAND}; }}
@page cover {{
  size: A4;
  margin: 0;
  background: {SAND};
  @top-left {{ content: none; }}
  @bottom-left {{ content: none; }}
  @bottom-right {{ content: none; }}
}}
{chr(10).join(pages)}
.cover {{ page: cover; }}
.toc {{ page: toc; }}
.end {{ page: end-of-file-pg; }}
{chr(10).join(f'.sec-p{i} {{ page: sec-p{i}; }}' for i in range(10))}

* {{ border-radius: 0 !important; box-shadow: none !important; }}

html, body {{ margin: 0; padding: 0; background: transparent; }}
html {{ font-family: 'Source Sans 3', sans-serif; font-size: 11pt; line-height: 1.52; color: #000; font-variant-ligatures: none; }}
p {{ margin: 0 0 7px; orphans: 2; widows: 2; text-align: left; }}
strong {{ font-weight: 700; color: {VIOLET_INK}; }}
.dark strong {{ color: {VIOLET_BRIGHT}; }}
.dark figure.plate strong {{ color: {VIOLET_INK}; }}
span.vf {{ font-weight: 700; letter-spacing: .5px; color: {VIOLET_INK}; }}
.dark span.vf {{ color: {VIOLET_BRIGHT}; }}
a {{ color: inherit; text-decoration: none; }}
code {{ font-family: 'DejaVu Sans Mono', 'Consolas', monospace; font-size: 8.6px; background: rgba(15,15,16,.14); padding: 0 3px; word-break: break-word; }}
.dark code {{ background: rgba(242,239,234,.14); color: {PAPER}; }}

/* ---- cover (template page 1 anatomy, square) ---- */
.cover {{ width: 100%; height: 297mm; position: relative; background: {SAND};
          padding: 13mm 15mm; box-sizing: border-box; overflow: hidden; }}
.ckicker {{ font-size: 8.5px; font-weight: 700; letter-spacing: 3px; text-transform: uppercase;
           color: #000; padding-bottom: 6px; border-bottom: .6pt solid rgba(15,15,16,.5); }}
.cfields {{ width: 78mm; margin-top: 6mm; }}
.cfield {{ margin-bottom: 3.8mm; }}
.clabel {{ font-size: 7.5px; font-weight: 700; letter-spacing: 2px; text-transform: uppercase;
          color: rgba(0,0,0,.95); margin-bottom: 1.5px; }}
.cval {{ font-size: 9.4px; line-height: 1.38; color: #000; padding-bottom: 3.5px;
        border-bottom: .6pt solid rgba(15,15,16,.5); }}
.cval-team {{ font-size: 9px; line-height: 1.42; font-weight: 600; }}
.stamp {{ position: absolute; top: 150mm; left: 15mm; background: {INK}; color: {PAPER};
          font-size: 8.5px; font-weight: 700; letter-spacing: 2.2px; text-transform: uppercase;
          padding: 6px 12px; transform: rotate(-4deg); }}
.collage {{ position: absolute; top: 28mm; right: 14mm; width: 86mm; }}
.ctitle {{ position: absolute; top: 192mm; left: 15mm; right: 15mm; font-family: 'Playfair Display', serif;
          font-weight: 700; font-size: 44px; line-height: 1.04; color: #000; margin: 0; }}
.clede {{ position: absolute; top: 238mm; left: 15mm; width: 170mm; font-size: 10.6px;
         line-height: 1.48; color: rgba(0,0,0,.96); margin: 0; }}
.ctags {{ position: absolute; bottom: 10mm; left: 15mm; right: 15mm; display: flex;
         border-top: .6pt solid rgba(15,15,16,.5); padding-top: 5px; }}
.ctag {{ flex: 1; font-size: 7.5px; font-weight: 700; letter-spacing: 2.2px;
        text-transform: uppercase; color: #000; }}

/* ---- night pages ---- */
.dark {{ color: {PAPER}; }}
.toc, .end {{ break-before: page; }}
.toc .toch, .end .eq {{ font-family: 'Playfair Display', serif; font-weight: 700; color: {PAPER}; }}
.toch {{ font-size: 30px; line-height: 1.1; margin: 4mm 0 3mm; }}
.toclede {{ font-size: 11px; color: rgba(242,239,234,.96); width: 150mm; margin-bottom: 10mm; }}
.tocrow {{ display: flex; align-items: baseline; padding: 8px 0 7px;
          border-bottom: .5pt solid rgba(242,239,234,.3); }}
.tocnum {{ width: 16mm; font-size: 9.5px; font-weight: 700; letter-spacing: 1.5px; color: {TAN}; }}
.toctitle {{ flex: 1; font-size: 13px; color: {PAPER}; }}
a.tocpg {{ width: 14mm; text-align: right; font-size: 9.5px; color: rgba(242,239,234,.92); font-variant-numeric: tabular-nums; }}

/* ---- end sheet ---- */
.shield {{ display: block; width: 58mm; margin: 18mm auto 16mm; }}
.eq {{ font-size: 22px; line-height: 1.28; text-align: center; margin: 0 auto 6mm;
      width: 158mm; font-weight: 700; }}
.esub {{ text-align: center; width: 142mm; margin: 0 auto; font-size: 10.5px;
        color: rgba(242,239,234,.96); }}
.efields {{ display: flex; margin-top: 20mm; align-items: flex-start; }}
.efield {{ flex: 1; margin-right: 10mm; }}
.efield-wide {{ flex: 1.6; }}
.efield:last-child {{ margin-right: 0; }}
.elabel {{ font-size: 7.5px; font-weight: 700; letter-spacing: 2px; text-transform: uppercase;
          color: {TAN}; margin-bottom: 3px; }}
.eval {{ font-size: 9.5px; line-height: 1.42; color: {PAPER}; padding-bottom: 5px;
        border-bottom: .5pt solid rgba(242,239,234,.3); }}

/* ---- body sections ---- */
.sec {{ break-before: page; }}
.sh {{ font-family: 'Playfair Display', serif; font-weight: 700; font-size: 29px; line-height: 1.1;
      color: #000; margin: 1mm 0 7mm; padding-top: 3.5mm;
      border-top: .8pt solid rgba(15,15,16,.5); }}
.dark .sh {{ color: {PAPER}; border-top-color: rgba(242,239,234,.4); }}
h2 {{ font-family: 'Playfair Display', serif; font-weight: 700; font-size: 20px; line-height: 1.2;
     color: #000; margin: 8mm 0 4mm; break-after: avoid; }}
.dark h2 {{ color: {PAPER}; }}
h3 {{ font-family: 'Source Sans 3', sans-serif; font-weight: 700; font-size: 11px; letter-spacing: 1.6px;
     text-transform: uppercase; color: #000; margin: 6mm 0 2.5mm; break-after: avoid; }}
.dark h3 {{ color: {PAPER}; }}
h4, h5, h6 {{ font-weight: 700; font-size: 10.5pt; margin: 4mm 0 2mm; break-after: avoid; }}

/* tables — TBL-A black header (findings), TBL-B night header with tan edge (long records) */
.tbl {{ margin: 3mm 0 5mm; }}
.tbl table {{ width: 100%; border-collapse: collapse; table-layout: fixed; }}
.tbl caption {{ caption-side: bottom; text-align: left; font-size: 9px;
               color: rgba(0,0,0,.92); padding-top: 4px; }}
.tbl th {{ background: {INK}; color: {PAPER}; font-size: 8.5px; font-weight: 700;
          letter-spacing: 1.1px; text-transform: uppercase; text-align: left;
          padding: 5px 6px; word-wrap: break-word; overflow-wrap: anywhere; }}
.tbl-b th {{ background: {NIGHT}; color: {PAPER}; border-bottom: 1.5pt solid {TAN}; }}
.dark .tbl-b th {{ background: #1E1D23; }}
.tbl td {{ font-size: 9.2px; line-height: 1.42; padding: 4.5px 6px; vertical-align: top;
          border-bottom: .5pt solid rgba(15,15,16,.5); word-wrap: break-word; overflow-wrap: anywhere; }}
.dark .tbl table {{ color: {PAPER}; }}
.dark .tbl td {{ color: {PAPER}; border-bottom-color: rgba(242,239,234,.34); }}
.dark .tbl caption {{ color: rgba(242,239,234,.92); }}
.tbl tr {{ break-inside: avoid; }}

/* figures — paper plate card */
figure.plate {{ background: {PAPER}; border: .5pt solid rgba(15,15,16,.25);
               padding: 7px 9px 6px; margin: 4mm 0 5mm; break-inside: avoid; }}
figure.plate img {{ max-width: 100%; max-height: 108mm; display: block; margin: 0 auto; }}
figure.plate figcaption {{ font-size: 9px; line-height: 1.45; color: rgba(0,0,0,.92);
              border-top: .5pt solid rgba(15,15,16,.3); margin-top: 6px; padding-top: 4px; }}
.figtag {{ font-weight: 700; letter-spacing: 1px; text-transform: uppercase; color: {VIOLET_INK}; }}
.dark figure.plate {{ border-color: rgba(242,239,234,.38); }}
.dark figure.plate figcaption {{ color: rgba(242,239,234,.92); border-top-color: rgba(242,239,234,.34); }}

/* keycard (blockquote) — night block with violet edge */
blockquote.keycard {{ background: {NIGHT}; color: {PAPER}; border-left: 4px solid {VIOLET};
              padding: 9px 12px; margin: 4mm 0 5mm; font-size: 10px; }}
blockquote.keycard p {{ margin: 0 0 5px; }}
.dark blockquote.keycard {{ background: #1E1D23; }}

/* code cards */
pre {{ background: #1B1A20; color: {PAPER}; padding: 8px 10px; margin: 3mm 0 5mm;
      font-family: 'DejaVu Sans Mono', 'Consolas', monospace; font-size: 8.2px; line-height: 1.46;
      white-space: pre-wrap; word-wrap: break-word; overflow-wrap: anywhere; }}
.dark pre {{ background: #1E1D23; }}
pre code {{ background: none; color: inherit; padding: 0; font-size: inherit; }}

ul, ol {{ margin: 2mm 0 3mm; padding-left: 5mm; }}
li {{ margin-bottom: 2px; }}
ul li::marker, ol li::marker {{ color: {VIOLET_INK}; font-weight: 700; }}
.dark ul li::marker, .dark ol li::marker {{ color: {VIOLET_BRIGHT}; }}
hr {{ border: none; border-top: .6pt solid rgba(15,15,16,.4); margin: 5mm 0; }}
'''


def build_document(toc_pages: list[str] | None = None) -> str:
    out = BeautifulSoup('<!DOCTYPE html><html lang="en"><head></head><body></body></html>', 'html.parser')

    # ---- cover
    fields_html = ''.join(
        f'<div class="cfield"><div class="clabel">{k}</div>'
        f'<div class="cval{" cval-team" if is_team else ""}">{v}</div></div>'
        for k, v, is_team in COVER_FIELDS
    )
    cover = out.new_tag('section', **{'class': 'cover'})
    cover.append(BeautifulSoup(f'''
<div class="ckicker">{COVER_KICKER}</div>
<div class="cfields">{fields_html}</div>
<div class="stamp">Synthetic only &mdash; Authorized academic lab</div>
<img class="collage" src="design/collage.png" alt="Case-file cover collage: mask, envelope and fish-hook"/>
<h1 class="ctitle">{COVER_TITLE}</h1>
<p class="clede">{lede}</p>
<div class="ctags">{''.join(f'<div class="ctag">{t}</div>' for t in COVER_TAGS)}</div>
''', 'html.parser'))
    out.body.append(cover)

    # ---- contents (night page)
    toc = out.new_tag('section', **{'class': 'toc dark', 'id': 'contents'})
    rows = []
    for i, s in enumerate(sections):
        t = h1_title(s['h1'])
        short = re.sub(r'^\d+\.\s*', '', t)
        sid = s['h1'].get('id') or f'sec-{i + 1}'
        pg = toc_pages[i] if toc_pages is not None else '00'
        rows.append(
            f'<div class="tocrow"><span class="tocnum">{TOC_CODES[i]}</span>'
            f'<a class="toctitle" href="#{sid}">{short}</a>'
            f'<a class="tocpg" href="#{sid}">{pg}</a></div>'
        )
    toc.append(BeautifulSoup(
        '<h1 class="toch">What is in this file?</h1>'
        '<p class="toclede">Ten sections and an end sheet, numbered once and never changed. '
        'Findings point back to the evidence that proves them.</p>'
        f'<div class="toclist">{"".join(rows)}</div>',
        'html.parser',
    ))
    out.body.append(toc)

    # ---- body sections
    for i, s in enumerate(sections):
        dark = (i == 9)  # Appendix A on Night page
        h1 = s['h1']
        title = re.sub(r'^\d+\.\s*', '', h1_title(h1))
        sec_id = h1.get('id') or f'sec-{i + 1}'
        cls = f'sec dark sec-p{i}' if dark else f'sec sec-p{i}'
        sec = out.new_tag('section', **{'class': cls, 'id': sec_id})
        sec.append(BeautifulSoup(f'<h1 class="sh">{title}</h1>', 'html.parser').h1)
        for el in s['items']:
            sec.append(BeautifulSoup(transform(el, dark=dark), 'html.parser'))
        out.body.append(sec)

    # ---- end sheet (night page)
    end = out.new_tag('section', **{'class': 'end dark', 'id': 'end-of-file'})
    end.append(BeautifulSoup(f'''
<img class="shield" src="design/shield.png" alt="Closing plate: shield and lock"/>
<h1 class="eq">{QUOTE}</h1>
<p class="esub">{QUOTE_SUB}</p>
<div class="efields">
  <div class="efield efield-wide"><div class="elabel">Prepared by</div><div class="eval">{team_html}</div></div>
  <div class="efield"><div class="elabel">Case ref</div><div class="eval">{meta['case ref']}</div></div>
  <div class="efield"><div class="elabel">Closed on</div><div class="eval">1 January 2027</div></div>
</div>
''', 'html.parser'))
    out.body.append(end)

    out.head.append(BeautifulSoup(
        '<title>Social Engineering Research File — SEL-2026 · E1–E7 + SET</title>'
        '<meta charset="utf-8"/>'
        f'<meta name="author" content="{", ".join(TEAM_MEMBERS)}"/>'
        f'<style>{build_css()}</style>',
        'html.parser',
    ))
    return str(out)


def find_chromium() -> str | None:
    base = Path(os.environ.get('LOCALAPPDATA', '')) / 'ms-playwright'
    for pattern in ('chromium-*/chrome-win64/chrome.exe', 'chromium-*/chrome-win/chrome.exe'):
        hits = sorted(base.glob(pattern))
        if hits:
            return str(hits[-1])
    for cand in (
        r'C:\Program Files\Google\Chrome\Application\chrome.exe',
        r'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',
    ):
        if Path(cand).exists():
            return cand
    return None


def print_pdf_with_chromium(html_path: Path, pdf_path: Path) -> tuple[str, float]:
    from playwright.sync_api import sync_playwright

    exe = find_chromium()
    t0 = time.time()
    with sync_playwright() as p:
        launch_kwargs: dict[str, Any] = {'headless': True}
        if exe:
            launch_kwargs['executable_path'] = exe
        browser = p.chromium.launch(**launch_kwargs)
        try:
            ctx = browser.new_context(viewport={'width': 1180, 'height': 900}, device_scale_factor=1)
            page = ctx.new_page()
            page.goto(html_path.resolve().as_uri(), wait_until='load')
            page.emulate_media(media='print')
            page.evaluate('() => document.fonts.ready.then(() => true)')
            page.wait_for_timeout(400)
            page.pdf(
                path=str(pdf_path),
                prefer_css_page_size=True,
                print_background=True,
                display_header_footer=False,
                outline=True,
                tagged=True,
            )
        finally:
            browser.close()
    return (exe or 'playwright-bundled'), round(time.time() - t0, 2)


def norm_ws(text: str) -> str:
    return re.sub(r'\s+', ' ', text).strip()


def resolve_toc_pages(pdf_path: Path) -> list[str]:
    reader = PdfReader(str(pdf_path))
    texts = [norm_ws(pg.extract_text() or '') for pg in reader.pages]
    found: list[int] = []
    start_idx = 2  # skip page 1 cover and page 2 contents
    for i, s in enumerate(sections):
        topline = SEC_TOPLINE[i]
        title = re.sub(r'^\d+\.\s*', '', h1_title(s['h1']))
        # Match topline margin box (exact) first, else section heading text.
        hit = None
        for idx in range(start_idx, len(texts)):
            t = texts[idx]
            if topline in t or topline.replace(' · ', ' ') in t:
                hit = idx
                break
        if hit is None:
            key = norm_ws(title)[:36]
            for idx in range(start_idx, len(texts)):
                if key.lower() in texts[idx].lower():
                    hit = idx
                    break
        if hit is None:
            raise RuntimeError(f'could not resolve PDF page for section {i + 1}: {title!r} / {topline!r}')
        found.append(hit + 1)  # 1-indexed page number
        start_idx = hit + 1
    return [str(n) for n in found]


def main() -> int:
    # Pass 1: placeholder TOC page numbers
    pass1_html = build_document(toc_pages=None)
    OUT_HTML.write_text(pass1_html, encoding='utf-8', newline='\n')
    with tempfile.TemporaryDirectory() as td:
        tmp_pdf = Path(td) / 'pass1.pdf'
        exe, s1 = print_pdf_with_chromium(OUT_HTML, tmp_pdf)
        toc_pages = resolve_toc_pages(tmp_pdf)
    print(f'Pass 1 ({s1}s via {exe}) resolved TOC pages:', dict(zip(TOC_CODES, toc_pages)))

    # Pass 2: final HTML + final PDF with exact resolved page numbers
    final_html = build_document(toc_pages=toc_pages)
    OUT_HTML.write_text(final_html, encoding='utf-8', newline='\n')
    exe2, s2 = print_pdf_with_chromium(OUT_HTML, OUT_PDF)
    # Sanity verify pagination did not drift between pass 1 and pass 2
    toc_pages_verify = resolve_toc_pages(OUT_PDF)
    if toc_pages_verify != toc_pages:
        raise RuntimeError(f'TOC pagination drifted between passes: {toc_pages} vs {toc_pages_verify}')
    total = len(PdfReader(str(OUT_PDF)).pages)
    print(f'HTML written: {OUT_HTML} ({len(final_html.encode("utf-8")):,} bytes)')
    print(f'PDF written:  {OUT_PDF} ({OUT_PDF.stat().st_size:,} bytes; {total} pages; {s2}s via {exe2})')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
