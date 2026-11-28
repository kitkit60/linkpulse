"""Tests for linkpulse: mocked HTTP, redirect evidence, false-positive policy."""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError

import linkpulse as lp


class FakeHeaders(dict):
    pass


class FakeResponse:
    def __init__(self, status=200, body="", headers=None, url="https://example.com"):
        self.status = status
        self.body = body.encode("utf-8") if isinstance(body, str) else body
        self.headers = FakeHeaders(headers or {})
        self.url = url

    def getcode(self):
        return self.status

    def info(self):
        return self.headers

    def read(self, size=-1):
        return self.body if size < 0 else self.body[:size]

    def geturl(self):
        return self.url

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FakeOpener:
    def __init__(self, mapping):
        self.mapping = mapping
        self.calls = []

    def open(self, req, timeout=None):
        url = req.full_url
        self.calls.append(url)
        value = self.mapping.get(url)
        if isinstance(value, Exception):
            raise value
        if callable(value):
            value = value(url)
        if value is None:
            return FakeResponse(404, "Not Found", url=url)
        return value


def client_for(mapping, **kwargs):
    opener = FakeOpener(mapping)
    options = {"delay": 0, "jitter": 0, "backoff": 0, "max_retries": 2}
    options.update(kwargs)
    return lp.HttpClient(opener=opener, **options), opener


def finding_for(url, result, phrases=None, keys=None):
    return lp.classify(lp.Link(url, "posts/a.md", 12), result,
                       phrases if phrases is not None else lp.DEFAULT_SOFT_PHRASES,
                       keys if keys is not None else lp.DEFAULT_AFFILIATE_KEYS,
                       "2026-01-01T00:00:00+00:00")


class FetchTests(unittest.TestCase):
    def test_http_redirect_chain_records_every_hop_and_stripped_tag(self):
        mapping = {
            "https://blog.test/out": FakeResponse(
                302, headers={"Location": "https://shop.test/item?tag=abc123&via=news"},
                url="https://blog.test/out"),
            "https://shop.test/item?tag=abc123&via=news": FakeResponse(
                301, headers={"Location": "https://final.test/item"}, url="https://shop.test/item"),
            "https://final.test/item": FakeResponse(200, "<h1>Product</h1>", url="https://final.test/item"),
        }
        client, _ = client_for(mapping)
        result = client.fetch("https://blog.test/out")
        self.assertEqual(result.status, 200)
        self.assertEqual(len(result.hops), 2)
        self.assertEqual(result.hops[0]["kind"] if isinstance(result.hops[0], dict) else result.hops[0].kind,
                         "http_redirect")
        finding = finding_for("https://blog.test/out", result)
        self.assertEqual(finding["stripped_params"], ["tag", "via"])
        self.assertIn("AFFILIATE_TAG_STRIPPED", finding["warnings"])
        self.assertIn("REDIRECTED_CROSS_DOMAIN", finding["warnings"])
        self.assertEqual(len(finding["redirect_chain"]), 2)

    def test_meta_refresh_is_recorded_as_hop(self):
        mapping = {
            "https://blog.test/p": FakeResponse(
                200, '<meta http-equiv="refresh" content="0; url=/next">', url="https://blog.test/p"),
            "https://blog.test/next": FakeResponse(200, "ok", url="https://blog.test/next"),
        }
        client, _ = client_for(mapping)
        result = client.fetch("https://blog.test/p")
        self.assertEqual(len(result.hops), 1)
        self.assertEqual(result.hops[0].kind, "meta_refresh")
        self.assertEqual(result.final_url, "https://blog.test/next")

    def test_affiliate_tag_preserved_produces_no_warning(self):
        mapping = {
            "https://blog.test/out?tag=abc": FakeResponse(
                302, headers={"Location": "https://blog.test/final?tag=abc"}, url="https://blog.test/out"),
            "https://blog.test/final?tag=abc": FakeResponse(200, "ok", url="https://blog.test/final"),
        }
        client, _ = client_for(mapping)
        result = client.fetch("https://blog.test/out?tag=abc")
        finding = finding_for("https://blog.test/out?tag=abc", result)
        self.assertEqual(finding["stripped_params"], [])
        self.assertEqual(finding["warnings"], [])
        self.assertEqual(finding["severity"], "ok")

    def test_429_backs_off_then_succeeds(self):
        mapping = {
            "https://shop.test/item": lambda url: (
                HTTPError(url, 429, "Too Many Requests", {}, None))
        }
        opener = FakeOpener(mapping)
        first_error = HTTPError("https://shop.test/item", 429, "Too Many Requests", {}, None)
        retry_error = HTTPError("https://shop.test/item", 429, "Too Many Requests", {}, None)
        responses = [first_error, FakeResponse(200, "ok", url="https://shop.test/item")]
        opener.open = lambda req, timeout=None: _raise_or_return(opener, req, responses)
        client = lp.HttpClient(opener=opener, delay=0, jitter=0, backoff=0.5, max_retries=3)
        try:
            with patch.object(lp.time, "sleep") as sleep:
                result = client.fetch("https://shop.test/item")
            self.assertEqual(result.status, 200)
            self.assertEqual(sleep.call_count, 1)
            self.assertGreaterEqual(sleep.call_args[0][0], 0.5)
        finally:
            first_error.close()
            retry_error.close()

    def test_per_domain_pacing_applies_between_hits(self):
        mapping = {u: FakeResponse(200, "ok", url=u) for u in
                   ("https://a.test/1", "https://a.test/2")}
        client, _ = client_for(mapping, delay=0.5, jitter=0)
        with patch.object(lp.time, "sleep") as sleep:
            client.fetch("https://a.test/1")
            client.fetch("https://a.test/2")
        self.assertTrue(any(call[0][0] > 0 for call in sleep.call_args_list))

    def test_redirect_loop_is_bounded(self):
        mapping = {"https://a.test/loop": FakeResponse(
            302, headers={"Location": "/loop"}, url="https://a.test/loop")}
        client, _ = client_for(mapping, max_hops=3)
        result = client.fetch("https://a.test/loop")
        self.assertEqual(result.error, "TOO_MANY_REDIRECTS")
        self.assertLessEqual(len(result.hops), 4)


def _raise_or_return(opener, req, responses):
    opener.calls.append(req.full_url)
    value = responses.pop(0)
    if isinstance(value, Exception):
        raise value
    return value


class ClassificationTests(unittest.TestCase):
    def test_403_429_503_are_unverified_not_dead(self):
        for code in (403, 429, 503):
            result = lp.FetchResult("https://x.test/a", "https://x.test/a", code, "",
                                    error="BOT_BLOCKED_UNVERIFIED")
            finding = finding_for("https://x.test/a", result)
            self.assertEqual(finding["classification"], "BOT_BLOCKED_UNVERIFIED")
            self.assertEqual(finding["severity"], "warning")
            self.assertIn("browser", finding["fix"].lower())

    def test_404_is_dead_link(self):
        result = lp.FetchResult("https://x.test/a", "https://x.test/a", 404, "")
        finding = finding_for("https://x.test/a", result)
        self.assertEqual(finding["classification"], "DEAD_LINK")
        self.assertEqual(finding["severity"], "error")

    def test_soft_200_out_of_stock_is_detected(self):
        result = lp.FetchResult("https://shop.test/i", "https://shop.test/i", 200,
                                "<html><h1>Widget</h1><p>Currently unavailable</p></html>")
        finding = finding_for("https://shop.test/i", result)
        self.assertEqual(finding["classification"], "SOFT_FAILURE")
        self.assertIn("currently unavailable", finding["soft_phrases"])
        self.assertIn("200", finding["reason"])

    def test_script_text_does_not_trigger_soft_failure(self):
        result = lp.FetchResult("https://x.test/a", "https://x.test/a", 200,
                                "<script>var x='sold out';</script><p>Available</p>")
        finding = finding_for("https://x.test/a", result)
        self.assertEqual(finding["classification"], "OK")

    def test_custom_soft_phrase(self):
        result = lp.FetchResult("https://x.test/a", "https://x.test/a", 200,
                                "<p>Discontinued permanently</p>")
        finding = finding_for("https://x.test/a", result, phrases=["discontinued permanently"])
        self.assertEqual(finding["classification"], "SOFT_FAILURE")

    def test_server_error_is_separate(self):
        result = lp.FetchResult("https://x.test/a", "https://x.test/a", 500, "")
        finding = finding_for("https://x.test/a", result)
        self.assertEqual(finding["classification"], "SERVER_ERROR")

    def test_connection_error_is_dead_link_with_reason(self):
        result = lp.FetchResult("https://x.test/a", "https://x.test/a", None, "",
                                error="CONNECTION_ERROR: NameResolutionError")
        finding = finding_for("https://x.test/a", result)
        self.assertEqual(finding["classification"], "DEAD_LINK")
        self.assertIn("NameResolutionError", finding["reason"])

    def test_every_finding_has_file_line_reason_and_fix(self):
        result = lp.FetchResult("https://x.test/a", "https://x.test/a", 404, "")
        finding = finding_for("https://x.test/a", result)
        self.assertEqual(finding["sources"][0]["file"], "posts/a.md")
        self.assertEqual(finding["sources"][0]["line"], 12)
        self.assertTrue(finding["reason"])
        self.assertTrue(finding["fix"])


class ExtractionTests(unittest.TestCase):
    def test_markdown_links_with_line_numbers(self):
        text = "# Post\n\n[one](https://a.test/1) and <https://b.test/2>\n![img](https://i.test/x.png)\n"
        links = lp.markdown_links(text, "https://blog.test/post", "post.md")
        self.assertEqual([link.url for link in links],
                         ["https://a.test/1", "https://b.test/2"])
        self.assertEqual([link.line for link in links], [3, 3])

    def test_html_links_and_relative_resolution(self):
        links = lp.html_links('<p><a href="/p/1">one</a></p>\n<a href="https://x.test/2">two</a>',
                              "https://blog.test/base", "page.html")
        self.assertEqual(links[0].url, "https://blog.test/p/1")
        self.assertEqual(links[1].url, "https://x.test/2")
        self.assertEqual(links[0].line, 1)

    def test_sitemap_loc_extraction(self):
        xml = ('<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
               '<url><loc>https://site.test/a</loc></url><url><loc>https://site.test/b</loc></url></urlset>')
        links = lp.xml_links(xml, "https://site.test/sitemap.xml", "sitemap.xml")
        self.assertEqual([link.url for link in links],
                         ["https://site.test/a", "https://site.test/b"])

    def test_rss_feed_content_links_and_post_title(self):
        xml = ('<rss><channel><item><title>Post One</title><link>https://blog.test/p1</link>'
               '<description><![CDATA[<a href="https://shop.test/item">deal</a>]]></description>'
               '</item></channel></rss>')
        links = lp.xml_links(xml, "https://blog.test/feed", "feed.xml")
        self.assertEqual(len(links), 2)
        self.assertEqual(links[0].url, "https://blog.test/p1")
        self.assertEqual(links[0].post, "Post One")
        self.assertEqual(links[1].url, "https://shop.test/item")
        self.assertEqual(links[1].post, "Post One")

    def test_doctype_xml_is_rejected(self):
        with self.assertRaises(lp.LinkpulseError) as ctx:
            lp.xml_links('<!DOCTYPE rss [<!ENTITY x SYSTEM "file:///etc/passwd">]><rss/>',
                         "https://x.test/feed", "feed.xml")
        self.assertIn("DOCTYPE", str(ctx.exception))

    def test_malformed_xml_is_runtime_error(self):
        with self.assertRaises(lp.LinkpulseError):
            lp.xml_links("<rss><unclosed>", "https://x.test/feed", "feed.xml")

    def test_file_scheme_link_from_local_post(self):
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "page.html"
            page.write_text("<p>Hello</p>", encoding="utf-8")
            result = lp.HttpClient(delay=0, jitter=0).fetch(page.resolve().as_uri())
            self.assertEqual(result.status, 200)
            self.assertIn("Hello", result.text)


class ScanAndCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.posts = Path(self.tmp.name) / "posts"
        self.posts.mkdir()
        (self.posts / "ok.html").write_text("<h1>All good</h1>", encoding="utf-8")
        (self.posts / "soft.html").write_text("<h1>Widget</h1><p>Sold out</p>", encoding="utf-8")

    def args(self, target, fmt="json", extra=None):
        argv = ["scan", target, "--format", fmt, "--delay", "0", "--jitter", "0"]
        if extra:
            argv += extra
        return argv

    def test_scan_ok_post_exits_zero(self):
        (self.posts / "post.md").write_text("[good](ok.html)\n", encoding="utf-8")
        out = io.StringIO()
        with redirect_stdout(out):
            code = lp.main(self.args(str(self.posts)))
        self.assertEqual(code, 0, out.getvalue())
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["findings"][0]["classification"], "OK")
        self.assertIn("post.md", payload["findings"][0]["sources"][0]["file"])

    def test_scan_soft_failure_exits_one_with_source_line(self):
        (self.posts / "post.md").write_text("\n[deal](soft.html)\n", encoding="utf-8")
        out = io.StringIO()
        with redirect_stdout(out):
            code = lp.main(self.args(str(self.posts)))
        self.assertEqual(code, 1, out.getvalue())
        payload = json.loads(out.getvalue())
        finding = payload["findings"][0]
        self.assertEqual(finding["classification"], "SOFT_FAILURE")
        self.assertEqual(finding["sources"][0]["line"], 2)

    def test_scan_missing_target_exits_two(self):
        err = io.StringIO()
        with redirect_stderr(err):
            code = lp.main(self.args(str(Path(self.tmp.name) / "nope")))
        self.assertEqual(code, 2)
        self.assertIn("error:", err.getvalue())

    def test_markdown_and_table_formats(self):
        (self.posts / "post.md").write_text("[good](ok.html)\n", encoding="utf-8")
        for fmt, expected in (("markdown", "| Status | Source |"), ("table", "STATUS")):
            out = io.StringIO()
            with redirect_stdout(out):
                code = lp.main(self.args(str(self.posts), fmt))
            self.assertEqual(code, 0, out.getvalue())
            self.assertIn(expected, out.getvalue())

    def test_fail_on_warnings_flag(self):
        finding = {"url": "https://x.test/a", "sources": [{"file": "a.md", "line": 1, "post": None}],
                   "classification": "BOT_BLOCKED_UNVERIFIED", "warnings": [], "severity": "warning",
                   "http_status": 403, "reason": "blocked", "fix": "verify", "final_url": "https://x.test/a",
                   "redirect_chain": [], "stripped_params": [], "soft_phrases": [], "elapsed_ms": 0,
                   "checked_at": "now", "sources_list": None}
        with patch.object(lp, "collect_links", return_value=[lp.Link("https://x.test/a", "a.md", 1)]), \
             patch.object(lp, "HttpClient") as mock_client, \
             patch.object(lp, "classify", return_value=finding):
            mock_client.return_value.fetch.return_value = lp.FetchResult(
                "https://x.test/a", "https://x.test/a", 403, "")
            out = io.StringIO()
            with redirect_stdout(out):
                plain = lp.main(self.args("https://x.test/a", extra=[]))
            with redirect_stdout(out):
                strict = lp.main(self.args("https://x.test/a", extra=["--fail-on-warnings"]))
        self.assertEqual(plain, 0)
        self.assertEqual(strict, 1)


class SubprocessTests(unittest.TestCase):
    def test_real_cli_exit_codes_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            posts = Path(tmp) / "posts"
            posts.mkdir()
            (posts / "good.html").write_text("<h1>ok</h1>", encoding="utf-8")
            (posts / "post.md").write_text("[good](good.html)\n", encoding="utf-8")
            script = str(Path(lp.__file__).resolve())
            cmd = [sys.executable, script, "scan", str(posts), "--format", "json",
                   "--delay", "0", "--jitter", "0"]
            run = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            self.assertEqual(run.returncode, 0, run.stderr)
            self.assertEqual(json.loads(run.stdout)["exit_code"], 0)
            (posts / "post.md").write_text("[dead](missing.html)\n", encoding="utf-8")
            run = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            self.assertEqual(run.returncode, 1, run.stderr)
            self.assertEqual(json.loads(run.stdout)["findings"][0]["classification"], "DEAD_LINK")
            run = subprocess.run([sys.executable, script, "scan", str(posts / "absent"),
                                  "--format", "json"], capture_output=True, text=True, timeout=60)
            self.assertEqual(run.returncode, 2)
            run = subprocess.run([sys.executable, script, "--version"],
                                 capture_output=True, text=True, timeout=60)
            self.assertIn("0.1.0", run.stdout)


if __name__ == "__main__":
    unittest.main()
