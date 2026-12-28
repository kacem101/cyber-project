#!/usr/bin/env python3
"""casefile_render.py — rebuild the SEL report in the 'Social Engineering Research File'
case-file design (uploaded Canva template), with ALL edges square (user: 'remove round edges').

Design tokens sampled from the template's own design-system pages (7-10 of the uploaded PDF):
  Sand #E0CBB0 (page ground) | Tan #D3C0A6 (panels, header rows) | Night #141416 (dark pages, key blocks)
  Paper #F2EFEA (light pages, text on dark) | Ink #0F0F10 (headlines and body) | Violet #8A6AB8 (accent, sparing)
Type: Playfair Display Bold (display/heading), Source Sans Pro (body), bold caps field names.
Input:  report/report.html  (pandoc DOM; header = old cover, main = 11 numbered sections)
Output: report/casefile.html + report/casefile.pdf
"""
import re
from bs4 import BeautifulSoup

REPORT = '/home/z/my-project/v3/cyber-project/report'
SRC = f'{REPORT}/report.html'
OUT_HTML = f'{REPORT}/casefile.html'
OUT_PDF = f'{REPORT}/casefile.pdf'

INK, NIGHT, SAND, TAN, PAPER, VIOLET = '#0F0F10', '#141416', '#E0CBB0', '#D3C0A6', '#F2EFEA', '#8A6AB8'
# contrast-checked violet shades (WCAG): template violet #8A6AB8 is only 2.76:1 on Sand,
# so emphasized text uses #523C8B (5.61:1 on Sand/Paper) and #B9A1E2 (8.11:1 on Night).
VIOLET_INK, VIOLET_BRIGHT = '#523C8B', '#B9A1E2'

# ---------------------------------------------------------------- load
soup = BeautifulSoup(open(SRC, encoding='utf-8').read(), 'html.parser')
body = soup.body
header = body.find('header')

# cover lede: verbatim from the old cover hero paragraph
lede_el = next(p for p in header.find_all('p') if 'pre-registered' in p.get_text())
lede = lede_el.get_text(' ', strip=True)

# cover meta values: verbatim from the old cover dl
meta = {}
dl = header.find('dl')
for dt in dl.find_all('dt'):
    dd = dt.find_next_sibling('dd')
    meta[dt.get_text(' ', strip=True).lower()] = dd.get_text(' ', strip=True)
assert {'case ref', 'date opened', 'scope'} <= set(meta), f'cover meta incomplete: {meta.keys()}'

COVER_FIELDS = [
    ('Case ref', meta['case ref']),
    ('Researcher', 'Automated SE-Lab evidence pipeline'),
    ('Target organisation', 'Synthetic se-lab tenant — internal-only .test domains'),
    ('Date opened', meta['date opened']),
    ('Scope', meta['scope']),
]
COVER_KICKER = 'Human factor research file'
COVER_TITLE = 'Social Engineering Research File'
COVER_TAGS = ['Pretext', 'Channel', 'Payload', 'Outcome']

# end-page quote: verbatim sentences from §10 (asserted against the document)
QUOTE = 'Layered defense is not a slogan but a measurable necessity.'
QUOTE_SUB = ('The evidence pack, the manifest, the clean reset, and the deterministic re-run '
             'exist so that every claim in this report can be checked, and every limit can be seen.')
alltext = re.sub(r'\s+', ' ', body.get_text(' '))
assert 'not a slogan but a measurable necessity' in alltext, 'end quote missing from conclusion'
assert QUOTE_SUB.split('exist so that')[0] in alltext, 'end sub-line missing from conclusion'

# ---------------------------------------------------------------- split into sections
h1s = [h for h in body.find_all('h1') if not h.find_parent('header')]
assert len(h1s) == 11, f'expected 11 numbered sections, got {len(h1s)}'

sections = []  # {'h1': el, 'items': [els]}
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

def h1_title(h1):
    return re.sub(r'\s+', ' ', h1.get_text(' ', strip=True))

# ---------------------------------------------------------------- element transform
def figtagify(html_str):
    return re.sub(r'^(Figure\s+\d+\.)\s*', r'<span class="figtag">\1</span> ', html_str)

def transform(el, dark=False):
    """Return HTML string for a content element in case-file component style."""
    n = el.name
    if n == 'p':
        return str(el)
    if n in ('h2', 'h3', 'h4', 'h5', 'h6', 'ul', 'ol', 'hr'):
        return str(el)
    if n == 'table':
        tb = el.find('tbody')
        rows = len(tb.find_all('tr')) if tb else 0
        tan = dark or rows > 8
        cls = 'tbl tbl-b' if tan else 'tbl tbl-a'
        # verdict-only cells (findings) get the violet emphasis
        verdict_re = re.compile(
            r'^(PASS|FAIL|COMPLETE|VERIFIED WITH CORRECTION|POSSIBLE FALSE UNSAFE \([^)]+\)|PASS \([^)]+\))$')
        for td in el.find_all('td'):
            txt = td.get_text(' ', strip=True)
            if verdict_re.match(txt):
                td.clear()
                td.append(BeautifulSoup(f'<span class="vf">{txt}</span>', 'html.parser').span)
        # a dedicated VERDICT column is emphasized cell by cell, whatever its wording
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
    if n == 'pre':
        return str(el)
    return str(el)

# ---------------------------------------------------------------- build output DOM
out = BeautifulSoup('<html><head></head><body></body></html>', 'html.parser')

# ---- cover (template page 1 anatomy)
fields_html = ''.join(
    f'<div class="cfield"><div class="clabel">{k}</div><div class="cval">{v}</div></div>'
    for k, v in COVER_FIELDS)
cover = out.new_tag('section', **{'class': 'cover'})
cover.append(BeautifulSoup(f'''
<div class="ckicker">{COVER_KICKER}</div>
<div class="cfields">{fields_html}</div>
<div class="stamp">Synthetic only — Authorized academic lab</div>
<img class="collage" src="design/collage.png" alt="Case-file cover collage: mask, envelope and fish-hook"/>
<h1 class="ctitle">{COVER_TITLE}</h1>
<p class="clede">{lede}</p>
<div class="ctags">{''.join(f'<div class="ctag">{t}</div>' for t in COVER_TAGS)}</div>
''', 'html.parser'))
out.body.append(cover)

# ---- contents (night page, template dark-page anatomy)
toc = out.new_tag('section', **{'class': 'toc dark', 'id': 'contents'})
rows = []
for i, s in enumerate(sections):
    t = h1_title(s['h1'])
    short = re.sub(r'^\d+\.\s*', '', t)
    sid = s['h1'].get('id') or f'sec-{i+1}'
    rows.append(f'<div class="tocrow"><span class="tocnum">{i+1:02d}</span>'
                f'<a class="toctitle" href="#{sid}">{short}</a>'
                f'<a class="tocpg" href="#{sid}"></a></div>')
toc.append(BeautifulSoup(
    '<h1 class="toch">What is in this file?</h1>'
    '<p class="toclede">Eleven sections and an end sheet, numbered once and never changed. '
    'Findings point back to the evidence that proves them.</p>'
    f'<div class="toclist">{"".join(rows)}</div>', 'html.parser'))
out.body.append(toc)

# ---- body sections
sec_topline = [
    'SECTION 01 · EXECUTIVE SUMMARY',
    'SECTION 02 · SOURCE AUDIT AND SCOPE',
    'SECTION 03 · RULES OF ENGAGEMENT',
    'SECTION 04 · METHODOLOGY',
    'SECTION 05 · ARCHITECTURE',
    'SECTION 06 · RESULTS',
    'SECTION 07 · ATTACK ARTIFACTS',
    'SECTION 08 · DISCUSSION AND LIMITS',
    'SECTION 09 · RECOMMENDATIONS',
    'SECTION 10 · CONCLUSION',
    'SECTION 11 · REPRODUCTION AND EVIDENCE',
]
assert len(sec_topline) == 11
for i, s in enumerate(sections):
    dark = (i == 10)  # §11 Reproduction, Environment, and Evidence Manifest → night page
    h1 = s['h1']
    title = re.sub(r'^\d+\.\s*', '', h1_title(h1))
    sec_id = h1.get('id') or f'sec-{i+1}'
    cls = 'sec dark sec-p%d' % i if dark else 'sec sec-p%d' % i
    sec = out.new_tag('section', **{'class': cls, 'id': sec_id})
    sec.append(BeautifulSoup(f'<h1 class="sh">{title}</h1>', 'html.parser').h1)
    for el in s['items']:
        sec.append(BeautifulSoup(transform(el, dark=dark), 'html.parser'))
    out.body.append(sec)

# ---- end sheet (night page, template page 11 anatomy)
end = out.new_tag('section', **{'class': 'end dark', 'id': 'end-of-file'})
end.append(BeautifulSoup(f'''
<img class="shield" src="design/shield.png" alt="Closing plate: shield and lock"/>
<h1 class="eq">{QUOTE}</h1>
<p class="esub">{QUOTE_SUB}</p>
<div class="efields">
  <div class="efield"><div class="elabel">Prepared by</div><div class="eval">Automated SE-Lab evidence pipeline</div></div>
  <div class="efield"><div class="elabel">Case ref</div><div class="eval">{meta['case ref']}</div></div>
  <div class="efield"><div class="elabel">Closed on</div><div class="eval">25 December 2026</div></div>
</div>
''', 'html.parser'))
out.body.append(end)

# ---------------------------------------------------------------- CSS
def page_css(name, topline, dark):
    mut = 'rgba(242,239,234,.85)' if dark else 'rgba(0,0,0,.85)'
    bg = NIGHT if dark else SAND
    return f'''
@page {name} {{ background: {bg};
  @top-left {{ content: "{topline}"; font-family: 'Source Sans 3'; font-weight: 700;
              font-size: 8px; letter-spacing: 1.8px; text-transform: uppercase; color: {mut}; }}
  @bottom-left {{ content: "Social Engineering Research File"; font-family: 'Source Sans 3';
              font-size: 8px; letter-spacing: 1px; color: {mut}; }}
  @bottom-right {{ content: "Page " counter(page); font-family: 'Source Sans 3';
              font-size: 8px; color: {mut}; }} }}'''

pages = [page_css('toc', 'CONTENTS', True),
         page_css('end-of-file-pg', 'END OF FILE', True),
         page_css('sec-p10', sec_topline[10], True)]
pages += [page_css(f'sec-p{i}', sec_topline[i], False) for i in range(10)]

CSS = f'''
@font-face {{ font-family:'Playfair Display'; src:url('fonts/PlayfairDisplay-Bold.ttf'); font-weight:700; }}
@font-face {{ font-family:'Playfair Display'; src:url('fonts/PlayfairDisplay-Black.ttf'); font-weight:900; }}
@font-face {{ font-family:'Source Sans 3'; src:url('fonts/SourceSans3-Regular.ttf'); font-weight:400; }}
@font-face {{ font-family:'Source Sans 3'; src:url('fonts/SourceSans3-Italic.ttf'); font-weight:400; font-style:italic; }}
@font-face {{ font-family:'Source Sans 3'; src:url('fonts/SourceSans3-Semibold.ttf'); font-weight:600; }}
@font-face {{ font-family:'Source Sans 3'; src:url('fonts/SourceSans3-Bold.ttf'); font-weight:700; }}
@font-face {{ font-family:'Source Sans 3'; src:url('fonts/SourceSans3-BoldItalic.ttf'); font-weight:700; font-style:italic; }}

@page {{ size: A4; margin: 17mm 15mm 21mm 15mm; }}
@page :first {{ margin: 0; @top-left {{ content: none }} @bottom-left {{ content: none }} @bottom-right {{ content: none }} }}
{chr(10).join(pages)}
.toc {{ page: toc; }}
.end {{ page: end-of-file-pg; }}
{chr(10).join(f'.sec-p{i} {{ page: sec-p{i}; }}' for i in range(11))}

* {{ border-radius: 0 !important; box-shadow: none !important; }}

html {{ font-family: 'Source Sans 3', sans-serif; font-size: 11pt; line-height: 1.52; color: #000; }}
p {{ margin: 0 0 7px; orphans: 2; widows: 2; text-align: left; }}
strong {{ font-weight: 700; color: {VIOLET_INK}; }}
.dark strong {{ color: {VIOLET_BRIGHT}; }}
.dark figure.plate strong {{ color: {VIOLET_INK}; }}
span.vf {{ font-weight: 700; letter-spacing: .5px; color: {VIOLET_INK}; }}
.dark span.vf {{ color: {VIOLET_BRIGHT}; }}
a {{ color: inherit; text-decoration: none; }}
code {{ font-family: 'DejaVu Sans Mono', monospace; font-size: 8.8px; background: rgba(15,15,16,.16); padding: 0 3px; }}

/* ---- cover (template page 1 anatomy, square) ---- */
.cover {{ width: 210mm; height: 297mm; position: relative; background: {SAND};
          padding: 13mm 15mm; box-sizing: border-box; }}
.ckicker {{ font-size: 8.5px; font-weight: 700; letter-spacing: 3px; text-transform: uppercase;
           color: #000; padding-bottom: 6px; border-bottom: .6pt solid rgba(15,15,16,.5); }}
.cfields {{ width: 62mm; margin-top: 7mm; }}
.cfield {{ margin-bottom: 5mm; }}
.clabel {{ font-size: 7.5px; font-weight: 700; letter-spacing: 2px; text-transform: uppercase;
          color: rgba(0,0,0,.95); margin-bottom: 2px; }}
.cval {{ font-size: 10px; line-height: 1.4; color: #000; padding-bottom: 4px;
        border-bottom: .6pt solid rgba(15,15,16,.5); }}
.stamp {{ position: absolute; top: 118mm; left: 15mm; background: {INK}; color: {PAPER};
          font-size: 9px; font-weight: 700; letter-spacing: 2.4px; text-transform: uppercase;
          padding: 6px 13px; transform: rotate(-4deg); }}
.collage {{ position: absolute; top: 28mm; right: 14mm; width: 86mm; }}
.ctitle {{ position: absolute; top: 194mm; left: 15mm; right: 15mm; font-family: 'Playfair Display';
          font-weight: 700; font-size: 45px; line-height: 1.04; color: #000; margin: 0; }}
.clede {{ position: absolute; top: 241mm; left: 15mm; width: 160mm; font-size: 11px;
         line-height: 1.5; color: rgba(0,0,0,.96); margin: 0; }}
.ctags {{ position: absolute; bottom: 10mm; left: 15mm; right: 15mm; display: flex;
         border-top: .6pt solid rgba(15,15,16,.5); padding-top: 5px; }}
.ctag {{ flex: 1; font-size: 7.5px; font-weight: 700; letter-spacing: 2.2px;
        text-transform: uppercase; color: #000; }}

/* ---- night pages ---- */
.dark {{ color: {PAPER}; }}
.toc, .end {{ break-before: page; }}
.toc .toch, .end .eq {{ font-family: 'Playfair Display'; font-weight: 700; color: {PAPER}; }}
.toch {{ font-size: 30px; line-height: 1.1; margin: 4mm 0 3mm; }}
.toclede {{ font-size: 11px; color: rgba(242,239,234,.96); width: 150mm; margin-bottom: 10mm; }}
.tocrow {{ display: flex; align-items: baseline; padding: 8px 0 7px;
          border-bottom: .5pt solid rgba(242,239,234,.3); }}
.tocnum {{ width: 16mm; font-size: 9.5px; font-weight: 700; letter-spacing: 1.5px; color: {TAN}; }}
.toctitle {{ flex: 1; font-size: 13px; color: {PAPER}; }}
a.tocpg {{ width: 14mm; text-align: right; font-size: 9.5px; color: rgba(242,239,234,.92); }}
a.tocpg::after {{ content: target-counter(attr(href), page); }}

/* ---- end sheet ---- */
.shield {{ display: block; width: 58mm; margin: 26mm auto 22mm; }}
.eq {{ font-size: 25px; line-height: 1.25; text-align: center; margin: 0 auto 6mm;
      width: 155mm; font-weight: 700; }}
.esub {{ text-align: center; width: 138mm; margin: 0 auto; font-size: 10.5px;
        color: rgba(242,239,234,.96); }}
.efields {{ display: flex; margin-top: 26mm; }}
.efield {{ flex: 1; margin-right: 10mm; }}
.efield:last-child {{ margin-right: 0; }}
.elabel {{ font-size: 7.5px; font-weight: 700; letter-spacing: 2px; text-transform: uppercase;
          color: {TAN}; margin-bottom: 3px; }}
.eval {{ font-size: 10px; color: {PAPER}; padding-bottom: 5px;
        border-bottom: .5pt solid rgba(242,239,234,.3); }}

/* ---- body sections ---- */
.sec {{ break-before: page; }}
.sh {{ font-family: 'Playfair Display'; font-weight: 700; font-size: 29px; line-height: 1.1;
      color: #000; margin: 1mm 0 7mm; padding-top: 3.5mm;
      border-top: .8pt solid rgba(15,15,16,.5); }}
.dark .sh {{ color: {PAPER}; border-top-color: rgba(242,239,234,.4); }}
h2 {{ font-family: 'Playfair Display'; font-weight: 700; font-size: 20px; line-height: 1.2;
     color: #000; margin: 8mm 0 4mm; break-after: avoid; }}
.dark h2 {{ color: {PAPER}; }}
h3 {{ font-family: 'Source Sans 3'; font-weight: 700; font-size: 11px; letter-spacing: 1.6px;
     text-transform: uppercase; color: #000; margin: 6mm 0 2.5mm; break-after: avoid; }}
.dark h3 {{ color: {PAPER}; }}
h4, h5, h6 {{ font-weight: 700; font-size: 10.5pt; margin: 4mm 0 2mm; break-after: avoid; }}

/* tables — TBL-A dark header (findings), TBL-B black header with tan edge (long records) */
.tbl {{ margin: 3mm 0 5mm; }}
.tbl table {{ width: 100%; border-collapse: collapse; table-layout: fixed; }}
.tbl caption {{ caption-side: bottom; text-align: left; font-size: 9px;
               color: rgba(0,0,0,.92); padding-top: 4px; }}
.tbl th {{ background: {INK}; color: {PAPER}; font-size: 8.5px; font-weight: 700;
          letter-spacing: 1.2px; text-transform: uppercase; text-align: left;
          padding: 5px 7px; }}
.tbl-b th {{ background: {NIGHT}; color: {PAPER}; border-bottom: 1.5pt solid {TAN}; }}
.dark .tbl-b th {{ background: #1E1D23; }}
.tbl td {{ font-size: 9.5px; line-height: 1.45; padding: 4.5px 7px; vertical-align: top;
          border-bottom: .5pt solid rgba(15,15,16,.5); word-wrap: break-word; }}
.dark .tbl td {{ border-bottom-color: rgba(242,239,234,.34); }}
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
      font-family: 'DejaVu Sans Mono', monospace; font-size: 8.5px; line-height: 1.5;
      white-space: pre-wrap; word-wrap: break-word; }}
.dark pre {{ background: #1E1D23; }}
pre code {{ background: none; color: inherit; padding: 0; font-size: inherit; }}

ul, ol {{ margin: 2mm 0 3mm; padding-left: 5mm; }}
li {{ margin-bottom: 2px; }}
ul li::marker, ol li::marker {{ color: {VIOLET_INK}; font-weight: 700; }}
.dark ul li::marker, .dark ol li::marker {{ color: {VIOLET_BRIGHT}; }}
hr {{ border: none; border-top: .6pt solid rgba(15,15,16,.4); margin: 5mm 0; }}
'''

out.head.append(BeautifulSoup(
    '<title>Social Engineering Research File — SEL-2026 · E1–E7</title>'
    '<meta charset="utf-8"/><meta name="author" content="Social Engineering Laboratory"/>'
    f'<style>{CSS}</style>', 'html.parser'))

html = str(out)
open(OUT_HTML, 'w', encoding='utf-8').write(html)
print('HTML written:', OUT_HTML, len(html), 'bytes')

from weasyprint import HTML
HTML(OUT_HTML, base_url=REPORT + '/').write_pdf(OUT_PDF)
print('PDF written:', OUT_PDF)
