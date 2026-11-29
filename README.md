# linkpulse

Catch broken affiliate links, soft 200-OK out-of-stock pages, and silent redirect hijacks across blogs & newsletters.

Your newsletter links can be "working" at the HTTP level and still send readers to a sold-out product, a stripped affiliate tag, or a different storefront. linkpulse checks the links in your Markdown posts, HTML pages, sitemap or RSS feed and tells you the file, the line, the exact failure reason, and what to fix.

It does not cry wolf: sites that block bots (`403`, `429`, `503`) are reported as `BOT_BLOCKED_UNVERIFIED`, never as dead links.

## What it detects

| Classification | Meaning | Fails CI |
|---|---|---|
| `DEAD_LINK` | Connection/DNS failure, `404`, `410`, redirect loop | Yes |
| `SOFT_FAILURE` | HTTP 200 but page text says "Currently unavailable", "Sold out", "404 Not Found"… | Yes |
| `SERVER_ERROR` | `500`, `502`, `504` | Yes |
| `BOT_BLOCKED_UNVERIFIED` | `403`, `429`, `503` — anti-bot/WAF, verify manually | No |
| `AFFILIATE_TAG_STRIPPED` | `tag`, `ref` or `via` lost during a redirect hop | No |
| `REDIRECTED_CROSS_DOMAIN` | Final host differs from the linked host | No |
| `OK` (with a `warnings` list) | Responded normally, possibly with redirect warnings | No |
| `BLOCKED_UNVERIFIED` | Private/non-HTTP target or `file:` outside the scanned tree — not contacted | No |

Use `--fail-on-warnings` if you want bot blocks and redirect warnings to fail the job too.

## Install

```bash
pipx install .                    # isolated CLI
uvx --from . linkpulse --help     # no install (also works from a Git URL)
python3 -m pip install .
python3 linkpulse.py --help       # single-script mode
```

Python 3.9+ and the standard library only — no proxy service, no API key, no paid plan.

## Usage

```bash
# Markdown/HTML posts in a folder
linkpulse scan ./posts --format table

# One post, machine-readable output
linkpulse scan ./posts/deal-post.md --format json

# Sitemap or RSS/Atom feed
linkpulse scan https://example.com/sitemap.xml --format markdown
linkpulse scan https://example.com/feed.xml --format table
```

Options worth knowing:

```bash
--soft-phrase "out for delivery"     # add a domain-specific soft-failure phrase
--no-default-soft-phrases            # use only your own phrases
--affiliate-param utm_source         # track another param besides tag/ref/via
--delay 0.5 --jitter 0.25            # per-domain pacing (default 0.3 + jitter)
--workers 8                          # bounded concurrency
--max-retries 3                      # exponential backoff on HTTP 429
--fail-on-warnings                   # also exit 1 on warnings
```

Browser-like headers, per-domain jittered pacing and exponential backoff on `429` are built in so Cloudflare/Amazon blocks do not masquerade as broken links. Only public HTTP(S) destinations are fetched: private, loopback, link-local and non-HTTP targets are refused, including redirect destinations.

## Real output

From the offline fixtures in `examples/` (no network needed):

```text
linkpulse: 1 link(s) checked — SOFT_FAILURE=1
STATUS        SOURCE           LINK                                  REASON                                    FIX
------------  ---------------  ------------------------------------  ----------------------------------------  ---------------------------------------------
SOFT_FAILURE  soft-post.md:7   file:///.../examples/demo/soft-page  HTTP 200 but page text says: currently    Product/page is unavailable despite HTTP 200.
                                .html                                unavailable                              Replace with a live URL or remove the link.

Exit code 1 — broken links found
```

JSON output includes the full hop evidence:

```json
{
  "classification": "BOT_BLOCKED_UNVERIFIED",
  "reason": "HTTP 403 from anti-bot/WAF; link status cannot be verified automatically",
  "fix": "Open the link in a real browser to verify. Not counted as a dead link.",
  "redirect_chain": [
    {"from": "https://blog.test/out", "to": "https://shop.test/item?tag=abc",
     "status": 302, "kind": "http_redirect", "params_removed": [], "params_added": ["tag"]},
    {"from": "https://shop.test/item?tag=abc", "to": "https://final.test/item",
     "status": 301, "kind": "http_redirect", "params_removed": ["tag"], "params_added": []}
  ],
  "stripped_params": ["tag"]
}
```

Every finding also carries `sources` (file, line, and feed post title when available), `http_status`, `final_url`, `soft_phrases` and `checked_at`.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | No broken links (warnings allowed) |
| `1` | Dead, soft-failed or server-errored links found |
| `2` | Runtime error (missing target, malformed XML/HTML, unreadable file) |

## Free GitHub Actions setup

Copy [`.github/workflows/check-links.yml`](.github/workflows/check-links.yml) into your Markdown repo. It installs nothing beyond Python, runs on free hosted runners, and fails the build only on real link failures. For a feed-based check, add a step:

```yaml
- name: Check newsletter feed
  run: python linkpulse.py scan "${{ vars.FEED_URL }}" --format markdown
```

Keep tokens and private URLs in GitHub Secrets/Variables, never in posts.

## Hosted monitoring for non-technical creators

Not everyone wants to run a CLI. Paste a Substack/RSS feed or sitemap into a hosted dashboard for daily checks, shared history, and email alerts without touching a terminal. That hosted layer is not part of this open-source CLI — this repository stays free, local and stateless.

## Limitations

- Soft-failure detection is phrase-based; add `--soft-phrase` for site-specific wording, or `--no-default-soft-phrases` to avoid false positives.
- A `403`/`503` is never called dead; manual verification is the honest result.
- Redirect "hijack" detection is a cross-domain warning with evidence, not proof of malicious intent.
- Only `<a href>` and standard Markdown inline links are extracted; JS-rendered links are invisible.
- XML parsing rejects DOCTYPE declarations and caps input at 2 MB.
- DNS rebinding between validation and connection is a residual risk (documented in SECURITY_AUDIT.md).

## Tests

```bash
python3 -m pip install -e '.[dev]'
python3 -m unittest discover -v     # 35 tests: redirects, bot blocks, soft 200s,
                                    # XML safety, SSRF/egress controls, exit codes
python3 -m ruff check .
```

## Project documentation

- [Engineering audit](ENGINEERING_AUDIT.md), [Security audit](SECURITY_AUDIT.md), [Test report](TEST_REPORT.md), [Real-world validation](REAL_WORLD_VALIDATION.md)
- [Changelog](CHANGELOG.md), [Release checklist](RELEASE_CHECKLIST.md), [Contributing](CONTRIBUTING.md), [Security policy](SECURITY.md)

## License

MIT — see [LICENSE](LICENSE).
