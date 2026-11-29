# linkpulse — Engineering Audit

Baseline commit `9e36b8c0bb829de039e6bbec4a3a4d79d962ab13`; audit 2026-11-29.

## Feature inventory

| Capability | Implementation | Verification | Classification |
|---|---|---|---|
| Link extraction (Markdown, HTML, RSS/Atom, sitemap) | `markdown_links`, `html_links`, `xml_links` | unit tests + fixtures | IMPLEMENTED_AND_VERIFIED |
| Redirect chains, loops, meta refresh, hop evidence | `HttpClient.fetch`, `Hop` | unit tests | IMPLEMENTED_AND_VERIFIED |
| Soft 200 detection, phrase filtering | `soft_phrases`, `classify` | unit tests + offline demo fixture | IMPLEMENTED_AND_VERIFIED |
| Bot-block classification (never dead) | `classify` | unit test for 403/429/503 | IMPLEMENTED_AND_VERIFIED |
| Affiliate/query preservation across hops | `classify` | unit tests | IMPLEMENTED_AND_VERIFIED |
| Pacing, retries, bounded concurrency | `HttpClient._pace`, `run_scan` | unit tests | IMPLEMENTED_AND_VERIFIED |
| Duplicate URL consolidation | `run_scan` | unit tests | IMPLEMENTED_AND_VERIFIED |
| Egress restrictions and redirect revalidation | `_forbidden_address`, `HttpClient._request`, `fetch` | 8 adversarial tests + fresh-install loopback probe | IMPLEMENTED_AND_VERIFIED (added) |
| CLI exit codes, formats | `render`, `main` | CLI tests | IMPLEMENTED_AND_VERIFIED |

## Confirmed defects and repairs

1. **LP-1 (critical, security):** no SSRF protection. Any discovered URL (or redirect) could target loopback, RFC1918, link-local (`169.254.169.254`), IPv6 loopback or non-HTTP schemes. Fixed with `_forbidden_address()` applied at the start of every hop: scheme allowlist (`http`/`https`), DNS resolution, rejection of private/loopback/link-local/multicast/reserved/unspecified addresses, and rejection of malformed URLs. CLI sets `allow_file=False` for remote targets. Regression: `test_private_and_special_addresses_are_blocked`, `test_non_http_schemes_are_blocked`, `test_malformed_urls_do_not_crash`.
2. **LP-2 (critical, security):** a remote page could redirect/meta-refresh to `file:///etc/passwd` and the client would read it. Fixed by rejecting `http(s) → file:` transitions in `fetch()` and scoping `file://` reads to the scanned local root in CLI mode. Regression: `test_meta_refresh_to_file_scheme_is_blocked`, `test_file_access_is_scoped_to_scan_root`.
3. **LP-3 (medium):** redirect destinations were not revalidated against the egress policy. Every hop now calls the same validation; regression asserts the private target was never fetched (`len(opener.calls) == 1`).
4. **LP-4 (low):** `--timeout`, `--delay`, `--jitter`, `--workers` and `--max-retries` accepted invalid values (negative pacing could defeat rate limits). Now validated with exit 2. Regression: `test_invalid_cli_numbers_are_runtime_errors`.
5. **LP-5 (low):** unconfigured CI had no lint, build/install or dependency audit, and no least-privilege declaration. Added `ci.yml` with a 3.9-3.13 matrix and `permissions: contents: read`.

## Limitations

DNS rebinding remains a residual risk: the address is checked before the request, but urllib re-resolves when connecting. A determined attacker who controls DNS could alternate between public and private answers. Full mitigation requires address-pinned connections, which would replace the stdlib opener. `file://` links are supported only when scanning a local tree. Bot-blocked pages are never called dead; connection errors are currently reported as `DEAD_LINK` (DNS/timeout can be transient — retest before acting on them).
