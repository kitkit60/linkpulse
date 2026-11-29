"""Adversarial tests for linkpulse: SSRF, scheme and redirect revalidation."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import linkpulse as lp


class FakeHeaders(dict):
    pass


class FakeResponse:
    def __init__(self, status=200, body="", headers=None, url="https://example.com"):
        self.status, self.body, self.headers, self.url = status, body, FakeHeaders(headers or {}), url

    def getcode(self):
        return self.status

    def info(self):
        return self.headers

    def read(self, size=-1):
        return self.body.encode() if isinstance(self.body, str) else self.body

    def geturl(self):
        return self.url

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FakeOpener:
    def __init__(self, mapping):
        self.mapping, self.calls = mapping, []

    def open(self, request, timeout=None):
        self.calls.append(request.full_url)
        value = self.mapping.get(request.full_url)
        if value is None:
            return FakeResponse(404, "absent", url=request.full_url)
        return value


class EgressTests(unittest.TestCase):
    def test_private_and_special_addresses_are_blocked(self):
        client = lp.HttpClient(delay=0, jitter=0)
        for url in ("http://127.0.0.1:8080/admin", "http://10.0.0.1/",
                    "http://169.254.169.254/latest/meta-data/",
                    "http://[::1]/", "http://192.168.1.1/"):
            with self.subTest(url=url):
                result = client.fetch(url)
                self.assertEqual(result.error, "BLOCKED_TARGET")
                self.assertEqual(result.status, None)

    def test_non_http_schemes_are_blocked(self):
        client = lp.HttpClient(delay=0, jitter=0)
        for url in ("ftp://example.com/x", "javascript:alert(1)",
                    "data:text/html,hi", "gopher://127.0.0.1/"):
            self.assertEqual(client.fetch(url).error, "BLOCKED_TARGET")

    def test_redirect_to_private_address_is_revalidated(self):
        opener = FakeOpener({
            "https://example.com/a": FakeResponse(
                302, headers={"Location": "http://127.0.0.1/admin"},
                url="https://example.com/a"),
        })
        client = lp.HttpClient(delay=0, jitter=0, opener=opener, validate_target=True)
        result = client.fetch("https://example.com/a")
        self.assertEqual(result.error, "BLOCKED_TARGET")
        self.assertEqual(len(result.hops), 1)
        self.assertEqual(result.final_url, "http://127.0.0.1/admin")
        self.assertEqual(len(opener.calls), 1)  # never fetched the private target
        finding = lp.classify(lp.Link("https://example.com/a", "a.md", 1), result,
                              lp.DEFAULT_SOFT_PHRASES, lp.DEFAULT_AFFILIATE_KEYS, "now")
        self.assertEqual(finding["classification"], "BLOCKED_UNVERIFIED")
        self.assertEqual(finding["severity"], "warning")

    def test_meta_refresh_to_file_scheme_is_blocked(self):
        opener = FakeOpener({
            "https://example.com/a": FakeResponse(
                200, '<meta http-equiv="refresh" content="0; url=file:///etc/passwd">',
                url="https://example.com/a"),
        })
        client = lp.HttpClient(delay=0, jitter=0, opener=opener, validate_target=True)
        result = client.fetch("https://example.com/a")
        self.assertEqual(result.error, "BLOCKED_TARGET")
        self.assertEqual(len(opener.calls), 1)

    def test_file_access_is_scoped_to_scan_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.html").write_text("<p>ok</p>", encoding="utf-8")
            client = lp.HttpClient(allow_file=True, file_root=root)
            self.assertEqual(client.fetch((root / "a.html").resolve().as_uri()).status, 200)
            self.assertEqual(client.fetch(Path("/etc/passwd").resolve().as_uri()).error,
                             "BLOCKED_TARGET")
            remote = lp.HttpClient(allow_file=False)
            self.assertEqual(remote.fetch((root / "a.html").resolve().as_uri()).error,
                             "BLOCKED_TARGET")

    def test_malformed_urls_do_not_crash(self):
        client = lp.HttpClient(delay=0, jitter=0)
        for url in ("http://[bad", "https://exa mple.com", "http://", "https://\ud800/"):
            result = client.fetch(url)
            self.assertEqual(result.error, "BLOCKED_TARGET")


class CliHardeningTests(unittest.TestCase):
    def test_invalid_cli_numbers_are_runtime_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.md").write_text("[x](https://example.com)\n", encoding="utf-8")
            for args in (["--timeout", "0"], ["--timeout", "nan"],
                         ["--delay", "-1"], ["--jitter", "-0.1"],
                         ["--workers", "0"], ["--max-retries", "-1"]):
                r = subprocess.run([sys.executable, str(Path(lp.__file__).resolve()),
                                    "scan", str(root), *args], capture_output=True,
                                   text=True, timeout=30, check=False)
                with self.subTest(args=args):
                    self.assertEqual(r.returncode, 2, r.stderr)
                    self.assertNotIn("Traceback", r.stderr)

    def test_local_scan_still_works_and_reports_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "good.html").write_text("<h1>ok</h1>", encoding="utf-8")
            (root / "post.md").write_text("[good](good.html)\n", encoding="utf-8")
            run = subprocess.run([sys.executable, str(Path(lp.__file__).resolve()),
                                  "scan", str(root), "--format", "json", "--delay", "0",
                                  "--jitter", "0"], capture_output=True, text=True, timeout=30)
            self.assertEqual(run.returncode, 0, run.stderr)
            payload = json.loads(run.stdout)
            self.assertEqual(payload["findings"][0]["classification"], "OK")


if __name__ == "__main__":
    unittest.main()
