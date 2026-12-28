import hashlib
import tempfile
import unittest
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import verify_evidence as ve


class TestVerifyEvidence(unittest.TestCase):
    def make_dir(self):
        return Path(tempfile.mkdtemp())

    def test_html_external_script(self):
        html = '<script src="https://example.com/x.js"></script>'
        self.assertTrue(ve.html_external_resources(html))

    def test_html_external_css(self):
        html = '<link rel="stylesheet" href="https://example.com/x.css">'
        self.assertTrue(ve.html_external_resources(html))

    def test_html_external_css_url(self):
        html = '<style>body{background:url(https://example.com/bg.png)}</style>'
        self.assertTrue(ve.html_external_resources(html))

    def test_html_embedded_local(self):
        html = '<img src="data:image/png;base64,AAAA"><link rel="stylesheet" href="style.css">'
        self.assertFalse(ve.html_external_resources(html))

    def test_pdf_all_a4(self):
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfgen import canvas
        d = self.make_dir()
        pdf = d / "a4.pdf"
        c = canvas.Canvas(str(pdf), pagesize=A4)
        c.drawString(100, 100, "x")
        c.showPage()
        c.save()
        ok, bad = ve.pdf_all_a4(pdf)
        self.assertTrue(ok)
        self.assertEqual(bad, [])

    def test_pdf_non_a4_after_first(self):
        from reportlab.lib.pagesizes import A4, letter
        from reportlab.pdfgen import canvas
        d = self.make_dir()
        pdf = d / "mixed.pdf"
        c = canvas.Canvas(str(pdf), pagesize=A4)
        c.showPage()
        c.setPageSize(letter)
        c.showPage()
        c.save()
        ok, bad = ve.pdf_all_a4(pdf)
        self.assertFalse(ok)
        self.assertTrue(any("page 2" in x for x in bad))

    def test_pdf_missing_section(self):
        text = "1. Introduction\n2. Social Engineering Fundamentals"
        missing = ve.pdf_missing_sections(text)
        self.assertIn("3. Social Engineering Tooling: A Conceptual Overview", missing)

    def test_pdf_all_sections(self):
        text = "\n".join(ve.PDF_EXPECTED_SECTIONS)
        self.assertEqual(ve.pdf_missing_sections(text), [])


if __name__ == "__main__":
    unittest.main()
