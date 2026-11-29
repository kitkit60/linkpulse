#!/usr/bin/env python3
"""linkpulse - find dead links, soft 200-OK failures and redirect hijacks.

Stdlib only. Bot blocks (403/429/503) are reported as BOT_BLOCKED_UNVERIFIED,
never as dead links. Exit: 0 clean, 1 broken links found, 2 runtime error.
"""

from __future__ import annotations

import argparse
import html
import ipaddress
import json
import math
import random
import re
import socket
import sys
import threading
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qsl, urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener, url2pathname

__version__ = "0.1.1"

EXIT_OK = 0
EXIT_BROKEN = 1
EXIT_ERROR = 2

MAX_BYTES = 2 * 1024 * 1024
DEFAULT_SOFT_PHRASES = (
    "currently unavailable",
    "out of stock",
    "sold out",
    "currently out of stock",
    "this item is no longer available",
    "no longer available",
    "product not found",
    "404 not found",
    "page not found",
    "we could not find that page",
    "we couldn't find that page",
)
DEFAULT_AFFILIATE_KEYS = ("tag", "ref", "via")
BLOCKED_STATUSES = {403, 429, 503}

BROWSER_HEADERS = {
    "User-Agent": ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
                   "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Cache-Control": "no-cache",
}

MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]*\]\((<?[^)\s]+>?)(?:\s+\"[^\"]*\")?\)")
MD_AUTOLINK_RE = re.compile(r"<(https?://[^>\s]+)>")


class LinkpulseError(Exception):
    """Runtime error that must map to exit code 2."""


@dataclass
class Link:
    url: str
    source: str
    line: Optional[int] = None
    post: Optional[str] = None


@dataclass
class Hop:
    from_url: str
    to_url: str
    status: Optional[int]
    kind: str
    params_removed: List[str] = field(default_factory=list)
    params_added: List[str] = field(default_factory=list)


@dataclass
class FetchResult:
    initial_url: str
    final_url: str
    status: Optional[int]
    text: str
    hops: List[Hop] = field(default_factory=list)
    error: Optional[str] = None
    elapsed_ms: int = 0


# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _FileResponse:
    def __init__(self, url: str, body: bytes):
        self._url, self._body = url, body

    def getcode(self) -> int:
        return 200

    def info(self):
        return {}

    def read(self, size=-1) -> bytes:
        return self._body if size < 0 else self._body[:size]

    def geturl(self) -> str:
        return self._url

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def _host(url: str) -> str:
    return (urlsplit(url).hostname or "").lower()


def _params(url: str) -> Set[str]:
    return {key for key, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True)}


def _forbidden_address(url: str) -> Optional[str]:
    """Return a reason when a URL targets a non-public address or scheme.

    Called for every hop so redirect destinations are revalidated. DNS names
    are resolved before the request; a changing answer between check and
    connect (DNS rebinding) remains a residual risk for any urllib-based tool.
    """
    try:
        parts = urlsplit(url)
    except ValueError:
        return "INVALID_URL"
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return "UNSUPPORTED_SCHEME"
    host = parts.hostname
    if not host:
        return "MISSING_HOST"
    port = parts.port or (443 if scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, ValueError):
        return "NAME_RESOLUTION_ERROR"
    addresses = []
    for info in infos:
        try:
            address = ipaddress.ip_address(info[4][0])
        except (ValueError, IndexError):
            continue
        if (address.is_private or address.is_loopback or address.is_link_local
                or address.is_multicast or address.is_reserved or address.is_unspecified):
            return "BLOCKED_PRIVATE_ADDRESS"
        addresses.append(address)
    if not addresses:
        return "NAME_RESOLUTION_ERROR"
    return None


def meta_refresh_url(text: str) -> Optional[str]:
    for match in re.finditer(r"<meta\b[^>]*>", text, re.I):
        tag = match.group(0)
        if not re.search(r"http-equiv\s*=\s*[\"']?refresh", tag, re.I):
            continue
        content = re.search(r"content\s*=\s*[\"']([^\"']+)[\"']", tag, re.I)
        if content:
            found = re.search(r"url\s*=\s*([^;\s\"']+)", content.group(1), re.I)
            if found:
                return html.unescape(found.group(1))
    return None


class _TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: List[str] = []
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag.lower() in ("script", "style", "noscript"):
            self.skip += 1

    def handle_endtag(self, tag):
        if tag.lower() in ("script", "style", "noscript") and self.skip:
            self.skip -= 1

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data)


def visible_text(document: str) -> str:
    extractor = _TextExtractor()
    try:
        extractor.feed(document)
    except Exception:
        return re.sub(r"<[^>]+>", " ", document)
    return " ".join(extractor.parts)


def soft_phrases(document: str, phrases: Sequence[str]) -> List[str]:
    text = visible_text(document).lower()
    return [phrase for phrase in phrases if phrase.lower() in text]


class HttpClient:
    """Bounded, browser-like HTTP client with per-domain pacing and hop evidence."""

    def __init__(self, timeout: float = 10.0, delay: float = 0.3,
                 jitter: float = 0.2, max_hops: int = 8, max_retries: int = 3,
                 backoff: float = 0.5, opener=None, affiliate_keys: Sequence[str] = DEFAULT_AFFILIATE_KEYS,
                 allow_file: bool = True, file_root: Optional[Path] = None,
                 validate_target: Optional[bool] = None):
        self.timeout = timeout
        self.delay = delay
        self.jitter = jitter
        self.max_hops = max_hops
        self.max_retries = max_retries
        self.backoff = backoff
        self.opener = opener if opener is not None else build_opener(_NoRedirect)
        self.affiliate_keys = set(affiliate_keys)
        self.allow_file = allow_file
        self.file_root = file_root
        self.validate_target = (opener is None) if validate_target is None else validate_target
        self._last: Dict[str, float] = {}
        self._lock = threading.Lock()

    def _pace(self, url: str) -> None:
        domain = urlsplit(url).netloc
        with self._lock:
            last = self._last.get(domain)
            wait = 0.0
            if last is not None:
                wait = self.delay + random.uniform(0, self.jitter) - (time.monotonic() - last)
            now = time.monotonic()
            self._last[domain] = now
        if wait > 0:
            time.sleep(wait)
            with self._lock:
                self._last[domain] = time.monotonic()

    def _request(self, url: str) -> Tuple[Optional[int], dict, str, Optional[str]]:
        if url.startswith("file://"):
            path = Path(url2pathname(urlsplit(url).path)).resolve()
            if not self.allow_file or (self.file_root is not None and
                                       not path.is_relative_to(self.file_root)):
                return None, {}, "", "BLOCKED_TARGET"
            try:
                body = path.read_bytes()[:MAX_BYTES]
            except OSError as exc:
                return None, {}, "", "CONNECTION_ERROR: %s" % (exc.strerror or "unreadable file")
            return 200, {}, body.decode("utf-8", "replace"), None

        blocked = _forbidden_address(url) if self.validate_target else None
        if blocked:
            return None, {}, "", "BLOCKED_TARGET"
        self._pace(url)
        request = Request(url, headers=dict(BROWSER_HEADERS))
        for attempt in range(self.max_retries + 1):
            try:
                with self.opener.open(request, timeout=self.timeout) as response:
                    status = getattr(response, "status", None) or response.getcode()
                    headers = response.info()
                    body = response.read(MAX_BYTES + 1)
                    if len(body) > MAX_BYTES:
                        body = body[:MAX_BYTES]
                    if isinstance(body, bytes):
                        body = body.decode("utf-8", "replace")
                    return int(status), headers, body, None
            except HTTPError as exc:
                if exc.code == 429 and attempt < self.max_retries:
                    time.sleep(self.backoff * (2 ** attempt) + random.uniform(0, self.jitter))
                    continue
                if exc.code in BLOCKED_STATUSES:
                    return exc.code, {}, "", "BOT_BLOCKED_UNVERIFIED"
                try:
                    body = exc.read(MAX_BYTES)
                    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else ""
                except Exception:
                    text = ""
                return exc.code, {}, text, None
            except (URLError, OSError, ValueError) as exc:
                reason = getattr(exc, "reason", exc)
                return None, {}, "", "CONNECTION_ERROR: %s" % type(reason).__name__
        return 429, {}, "", "BOT_BLOCKED_UNVERIFIED"

    def fetch(self, url: str) -> FetchResult:
        started = time.monotonic()
        current = url
        hops: List[Hop] = []
        seen: Set[str] = {url}
        status: Optional[int] = None
        text = ""
        error: Optional[str] = None

        for _ in range(self.max_hops + 1):
            status, headers, text, error = self._request(current)
            if error:
                break
            location = None
            kind = "http_redirect"
            if status in (301, 302, 303, 307, 308):
                getter = getattr(headers, "get", None)
                location = getter("Location") if getter else None
            if not location and status in (200, 203):
                refresh = meta_refresh_url(text)
                if refresh:
                    location = refresh
                    kind = "meta_refresh"
            if not location:
                break
            target = urljoin(current, location)
            if current.startswith(("http://", "https://")) and target.startswith("file://"):
                error = "BLOCKED_TARGET"
                break
            before, after = _params(current) & self.affiliate_keys, _params(target) & self.affiliate_keys
            hops.append(Hop(current, target, status, kind,
                            sorted(before - after), sorted(after - before)))
            if target in seen:
                error = "TOO_MANY_REDIRECTS"
                break
            seen.add(target)
            current = target
        else:
            error = "TOO_MANY_REDIRECTS"

        return FetchResult(url, current, status, text, hops, error,
                           int((time.monotonic() - started) * 1000))


# --------------------------------------------------------------------------
# Input discovery
# --------------------------------------------------------------------------


def _absolutize(raw: str, base: str) -> Optional[str]:
    raw = raw.strip().strip('"').strip("'")
    if not raw or raw.startswith(("#", "mailto:", "javascript:", "tel:", "data:")):
        return None
    return urljoin(base, raw)


class _AnchorExtractor(HTMLParser):
    def __init__(self, base: str, source: str):
        super().__init__(convert_charrefs=True)
        self.base, self.source = base, source
        self.links: List[Link] = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "a":
            return
        attributes = dict(attrs)
        href = attributes.get("href")
        if not href:
            return
        url = _absolutize(href, self.base)
        if url:
            self.links.append(Link(url, self.source, self.getpos()[0]))


def html_links(document: str, base: str, source: str) -> List[Link]:
    parser = _AnchorExtractor(base, source)
    try:
        parser.feed(document)
    except Exception as exc:
        raise LinkpulseError("malformed HTML in %s: %s" % (source, type(exc).__name__))
    return parser.links


def markdown_links(document: str, base: str, source: str) -> List[Link]:
    links: List[Link] = []
    for number, line in enumerate(document.splitlines(), 1):
        for match in MD_LINK_RE.finditer(line):
            url = _absolutize(match.group(1).strip("<>"), base)
            if url:
                links.append(Link(url, source, number))
        for match in MD_AUTOLINK_RE.finditer(line):
            url = _absolutize(match.group(1), base)
            if url:
                links.append(Link(url, source, number))
    return links


def _local_tag(element) -> str:
    return element.tag.split("}")[-1].lower() if isinstance(element.tag, str) else ""


def xml_links(document: str, base: str, source: str) -> List[Link]:
    if len(document) > MAX_BYTES:
        raise LinkpulseError("XML input exceeds %d bytes: %s" % (MAX_BYTES, source))
    if re.search(r"<!DOCTYPE", document, re.I):
        raise LinkpulseError("DOCTYPE declarations are not allowed in %s" % source)
    try:
        root = ET.fromstring(document)
    except ET.ParseError as exc:
        raise LinkpulseError("malformed XML in %s: %s" % (source, exc))
    kind = _local_tag(root)
    links: List[Link] = []

    def add(text: Optional[str], post: Optional[str] = None) -> None:
        if text:
            url = _absolutize(text, base)
            if url:
                links.append(Link(url, source, None, post))

    if kind in ("urlset", "sitemapindex"):
        for loc in root.iter():
            if _local_tag(loc) in ("loc", "url"):
                if _local_tag(loc) == "loc":
                    add((loc.text or "").strip())
        return links

    if kind in ("rss", "feed", "rdf"):
        for item_name in ("item", "entry"):
            for item in root.iter():
                if _local_tag(item) != item_name:
                    continue
                title = ""
                for child in item:
                    if _local_tag(child) == "title":
                        title = (child.text or "").strip()
                        break
                post = title or None
                for child in item:
                    tag = _local_tag(child)
                    if tag == "link":
                        href = child.attrib.get("href")
                        add(href or (child.text or "").strip(), post)
                    elif tag in ("description", "encoded", "content", "summary"):
                        for link in html_links(child.text or "", base, source):
                            link.post = post
                            links.append(link)
        return links

    for element in root.iter():
        if _local_tag(element) == "loc":
            add((element.text or "").strip())
    return links


def collect_links(target: str, client: HttpClient) -> List[Link]:
    found: List[Link] = []
    path = Path(target)
    if path.exists():
        files = sorted(path.rglob("*")) if path.is_dir() else [path]
        files = [item for item in files if item.is_file() and
                 item.suffix.lower() in (".md", ".markdown", ".html", ".htm", ".xml")]
        if not files:
            raise LinkpulseError("no .md/.html/.xml files found in %s" % target)
        root = path if path.is_dir() else path.parent
        for item in files:
            try:
                document = item.read_text(encoding="utf-8", errors="replace")[:MAX_BYTES]
            except OSError as exc:
                raise LinkpulseError("cannot read %s: %s" % (item, exc.strerror or "error"))
            try:
                relative = str(item.relative_to(root))
            except ValueError:
                relative = str(item)
            base = item.resolve().as_uri()
            if item.suffix.lower() == ".xml":
                found.extend(xml_links(document, base, relative))
            elif item.suffix.lower() in (".html", ".htm"):
                found.extend(html_links(document, base, relative))
            else:
                found.extend(markdown_links(document, base, relative))
        return found

    if target.startswith(("http://", "https://")):
        result = client.fetch(target)
        if result.error:
            raise LinkpulseError("cannot load %s: %s" % (target, result.error))
        document = result.text
        if document.lstrip().startswith("<") and re.search(r"<(rss|feed|urlset|sitemapindex)\b", document, re.I):
            found.extend(xml_links(document, result.final_url, target))
        else:
            found.extend(html_links(document, result.final_url, target))
        return found

    raise LinkpulseError("target not found and not an http(s) URL: %s" % target)


# --------------------------------------------------------------------------
# Classification and reporting
# --------------------------------------------------------------------------


def classify(link: Link, result: FetchResult, phrases: Sequence[str],
             affiliate_keys: Sequence[str], checked_at: str) -> dict:
    warnings: List[str] = []
    keys = set(affiliate_keys)
    stripped: List[str] = []
    if result.hops:
        # A tag may be introduced by the first redirect rather than present in
        # the original link; track affiliate keys anywhere in the chain.
        seen_keys = _params(link.url) & keys
        for hop in result.hops:
            seen_keys |= _params(hop.from_url) & keys
            seen_keys |= _params(hop.to_url) & keys
        stripped = sorted(seen_keys - (_params(result.final_url) & keys))
        if stripped:
            warnings.append("AFFILIATE_TAG_STRIPPED")
        if _host(link.url) and _host(result.final_url) and _host(link.url) != _host(result.final_url):
            warnings.append("REDIRECTED_CROSS_DOMAIN")

    matched: List[str] = []
    classification = "OK"
    severity = "ok"
    reason = "Link responded HTTP %s" % result.status
    fix = "No action needed."

    if result.error == "BLOCKED_TARGET":
        classification, severity = "BLOCKED_UNVERIFIED", "warning"
        reason = "target is a private/non-HTTP address or file outside the scanned tree"
        fix = "Not scanned: only public HTTP(S) destinations are checked. Verify manually if intended."

    elif result.error == "BOT_BLOCKED_UNVERIFIED" or result.status in BLOCKED_STATUSES:
        classification, severity = "BOT_BLOCKED_UNVERIFIED", "warning"
        reason = "HTTP %s from anti-bot/WAF; link status cannot be verified automatically" % result.status
        fix = "Open the link in a real browser to verify. Not counted as a dead link."
    elif result.error == "TOO_MANY_REDIRECTS":
        classification, severity = "DEAD_LINK", "error"
        reason = "Redirect loop exceeded %d hops" % len(result.hops)
        fix = "Replace with the final destination URL; remove the redirect loop."
    elif result.error and result.error.startswith("CONNECTION_ERROR"):
        classification, severity = "DEAD_LINK", "error"
        reason = result.error
        fix = "Check the hostname/DNS or replace the link with a working URL."
    elif result.status in (404, 410):
        classification, severity = "DEAD_LINK", "error"
        reason = "Target returned HTTP %s" % result.status
        fix = "Update or remove the link; the destination no longer exists."
    elif result.status in (500, 502, 504):
        classification, severity = "SERVER_ERROR", "error"
        reason = "Target returned HTTP %s" % result.status
        fix = "Retest later; if persistent, replace or remove the link."
    elif result.status and result.status >= 400:
        classification, severity = "DEAD_LINK", "error"
        reason = "Target returned HTTP %s" % result.status
        fix = "Update or remove the link."
    elif result.status == 200:
        matched = soft_phrases(result.text, phrases)
        if matched:
            classification, severity = "SOFT_FAILURE", "error"
            reason = "HTTP 200 but page text says: %s" % ", ".join(matched)
            fix = "Product/page is unavailable despite HTTP 200. Replace with a live URL or remove the link."

    if warnings and severity == "ok":
        severity = "warning"
    return {
        "url": link.url,
        "sources": [{"file": link.source, "line": link.line, "post": link.post}],
        "classification": classification,
        "warnings": warnings,
        "severity": severity,
        "http_status": result.status,
        "reason": reason,
        "fix": fix,
        "final_url": result.final_url,
        "redirect_chain": [
            {"from": hop.from_url, "to": hop.to_url, "status": hop.status,
             "kind": hop.kind, "params_removed": hop.params_removed,
             "params_added": hop.params_added}
            for hop in result.hops
        ],
        "stripped_params": stripped,
        "soft_phrases": matched,
        "elapsed_ms": result.elapsed_ms,
        "checked_at": checked_at,
    }


def _source_label(finding: dict) -> str:
    source = finding["sources"][0]
    label = source.get("file") or "unknown"
    if source.get("line"):
        label += ":%s" % source["line"]
    if source.get("post"):
        label += " (%s)" % source["post"]
    return label


def _shorten(text: str, width: int) -> str:
    return text if len(text) <= width else text[:width - 1] + "…"


def render(findings: List[dict], fmt: str, target: str, exit_code: int) -> str:
    counts: Dict[str, int] = {}
    for finding in findings:
        counts[finding["classification"]] = counts.get(finding["classification"], 0) + 1
    summary = {
        "tool": "linkpulse",
        "version": __version__,
        "target": target,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "counts": counts,
        "exit_code": exit_code,
        "findings": findings,
    }
    if fmt == "json":
        return json.dumps(summary, indent=2, sort_keys=True)

    lines = ["linkpulse: %d link(s) checked — %s" % (
        len(findings), ", ".join("%s=%d" % item for item in sorted(counts.items())) or "no findings")]
    if fmt == "markdown":
        lines += ["", "| Status | Source | Link | Reason | Fix |",
                  "|---|---|---|---|---|"]
        for finding in findings:
            cells = [finding["classification"], _source_label(finding), finding["url"],
                     finding["reason"], finding["fix"]]
            lines.append("| " + " | ".join(
                cell.replace("|", "\\|").replace("\n", " ") for cell in cells) + " |")
    else:
        header = ["STATUS", "SOURCE", "LINK", "REASON", "FIX"]
        rows = [[finding["classification"], _source_label(finding), finding["url"],
                 finding["reason"], finding["fix"]] for finding in findings]
        widths = [max([len(header[index])] + [len(row[index]) for row in rows])
                  for index in range(len(header))]
        widths[2] = min(widths[2], 120)
        lines.append("  ".join(name.ljust(width) for name, width in zip(header, widths)))
        lines.append("  ".join("-" * width for width in widths))
        for row in rows:
            lines.append("  ".join(_shorten(cell, width).ljust(width)
                                   for cell, width in zip(row, widths)))
    lines.append("")
    lines.append("Exit code %d — %s" % (exit_code, "broken links found" if exit_code == 1 else "clean"))
    return "\n".join(lines)


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def run_scan(args: argparse.Namespace) -> int:
    phrases = list(DEFAULT_SOFT_PHRASES) if not args.no_default_soft_phrases else []
    phrases += args.soft_phrase
    keys = list(DEFAULT_AFFILIATE_KEYS) + list(args.affiliate_param)
    client = HttpClient(timeout=args.timeout, delay=args.delay, jitter=args.jitter,
                        max_retries=args.max_retries, affiliate_keys=keys)
    local_target = Path(args.target)
    if local_target.exists():
        client.allow_file = True
        client.file_root = (local_target.resolve() if local_target.is_dir()
                            else local_target.resolve().parent)
    else:
        client.allow_file = False
        client.file_root = None
    links = collect_links(args.target, client)
    unique: Dict[str, List[Link]] = {}
    for link in links:
        unique.setdefault(link.url, []).append(link)

    results: Dict[str, FetchResult] = {}
    if unique:
        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
            futures = {pool.submit(client.fetch, url): url for url in unique}
            for future in as_completed(futures):
                url = futures[future]
                try:
                    results[url] = future.result()
                except Exception as exc:
                    results[url] = FetchResult(url, url, None, "", [],
                                               "CONNECTION_ERROR: %s" % type(exc).__name__)

    checked_at = datetime.now(timezone.utc).isoformat()
    findings: List[dict] = []
    for url in sorted(unique):
        primary = unique[url][0]
        finding = classify(primary, results[url], phrases, keys, checked_at)
        finding["sources"] = [
            {"file": item.source, "line": item.line, "post": item.post}
            for item in unique[url]
        ]
        findings.append(finding)

    broken = any(item["severity"] == "error" for item in findings)
    warned = any(item["severity"] == "warning" for item in findings)
    exit_code = EXIT_BROKEN if broken or (warned and args.fail_on_warnings) else EXIT_OK
    print(render(findings, args.format, args.target, exit_code))
    return exit_code


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="linkpulse",
        description="Catch dead links, soft 200-OK failures and silent redirect hijacks.")
    parser.add_argument("--version", action="version", version="linkpulse " + __version__)
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="scan a folder, file, sitemap URL or RSS/Atom feed")
    scan.add_argument("target", help="./posts, post.md, sitemap.xml or feed URL")
    scan.add_argument("--format", choices=("table", "json", "markdown"), default="table")
    scan.add_argument("--soft-phrase", action="append", default=[], metavar="PHRASE",
                      help="extra soft-failure phrase (repeatable)")
    scan.add_argument("--no-default-soft-phrases", action="store_true")
    scan.add_argument("--affiliate-param", action="append", default=[], metavar="KEY")
    scan.add_argument("--timeout", type=float, default=10.0)
    scan.add_argument("--delay", type=float, default=0.3, help="minimum seconds between hits per domain")
    scan.add_argument("--jitter", type=float, default=0.2)
    scan.add_argument("--workers", type=int, default=8)
    scan.add_argument("--max-retries", type=int, default=3, help="retries on HTTP 429")
    scan.add_argument("--fail-on-warnings", action="store_true",
                      help="also exit 1 for bot blocks and redirect warnings")
    scan.set_defaults(func=run_scan)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if hasattr(args, "timeout") and (not math.isfinite(args.timeout) or args.timeout <= 0):
            raise LinkpulseError("--timeout must be a finite positive number")
        for name in ("delay", "jitter"):
            value = getattr(args, name, None)
            if value is not None and (not math.isfinite(value) or value < 0):
                raise LinkpulseError("--%s must be finite and non-negative" % name)
        if getattr(args, "workers", 1) < 1:
            raise LinkpulseError("--workers must be at least 1")
        if getattr(args, "max_retries", 0) < 0:
            raise LinkpulseError("--max-retries must be non-negative")
        return int(args.func(args))
    except LinkpulseError as exc:
        print("linkpulse: error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("linkpulse: error: interrupted", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
