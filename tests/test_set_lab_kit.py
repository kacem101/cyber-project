import http.server
import json
import smtplib
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import set_lab_kit as slk


class TestSetLabKit(unittest.TestCase):
    def test_ensure_loopback_rejects_external(self):
        self.assertEqual(slk.ensure_loopback("127.0.0.1"), "127.0.0.1")
        with self.assertRaises(ValueError):
            slk.ensure_loopback("0.0.0.0")
        with self.assertRaises(ValueError):
            slk.ensure_loopback("192.168.1.10")

    def test_dummy_html_has_no_external_urls(self):
        html = slk.DUMMY_HTML_PATH.read_text(encoding="utf-8")
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)
        self.assertIn("username", html)
        self.assertIn("password", html)

    def test_dummy_http_server_loopback(self):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), slk.DummyLabHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/") as resp:
                self.assertEqual(resp.status, 200)
                body = resp.read().decode("utf-8")
                self.assertIn("Acme Lab Portal", body)

            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/login",
                data=b"username=test&password=demo",
                method="POST",
            )
            with urllib.request.urlopen(req) as resp:
                self.assertEqual(resp.status, 200)
                self.assertIn("Synthetic Lab Form Received", resp.read().decode("utf-8"))
        finally:
            server.shutdown()
            server.server_close()

    def test_debug_smtp_server_records_message(self):
        tmp_dir = Path(tempfile.mkdtemp())
        log_path = tmp_dir / "smtp_debug_log.jsonl"
        server = slk.DebugSMTPServer(("127.0.0.1", 0), log_path)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with smtplib.SMTP("127.0.0.1", port, timeout=5) as client:
                client.sendmail(
                    "attacker@test.local",
                    ["victim@test.local"],
                    "Subject: Lab Test\r\n\r\nSynthetic body.",
                )
        finally:
            server.shutdown()
            server.server_close()

        lines = log_path.read_text(encoding="utf-8").strip().splitlines()
        self.assertEqual(len(lines), 1)
        rec = json.loads(lines[0])
        self.assertIn("attacker@test.local", rec["mail_from"])
        self.assertIn("victim@test.local", rec["rcpt_to"][0])
        self.assertIn("Synthetic body.", rec["raw_message"])
        self.assertEqual(len(rec["sha256"]), 64)

    def test_manifest_handles_mixed_present_and_pending(self):
        tmp_dir = Path(tempfile.mkdtemp())
        sample_png = tmp_dir / "set_01_os_release_setoolkit.png"
        sample_png.write_bytes(b"\x89PNG\r\n\x1a\nfake")
        rows = slk.build_set_manifest(tmp_dir)
        self.assertEqual(len(rows), 7)
        self.assertEqual(rows[0]["status"], "captured")
        self.assertEqual(len(rows[0]["sha256"]), 64)
        self.assertEqual(rows[1]["status"], "pending capture")
        table = slk.render_manifest_table(rows)
        self.assertIn(rows[0]["sha256"], table)
        self.assertIn("pending capture", table)

    def test_preflight_collects_fields(self):
        info = slk.collect_preflight()
        self.assertTrue(info["dummy_html_exists"])
        self.assertIn("python_version", info)
        self.assertIn("loopback_ports_in_use", info)


if __name__ == "__main__":
    unittest.main()
