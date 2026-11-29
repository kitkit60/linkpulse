# Changelog

## 0.1.1 — 2026-11-29

### Security
- Block SSRF: only public HTTP(S) destinations are fetched; private, loopback, link-local, multicast and reserved addresses and non-HTTP schemes are rejected on every hop, including redirects and meta refreshes.
- Reject remote `http(s) → file:` transitions; scope local file reads to the scanned tree.

### Fixed
- Invalid pacing/concurrency CLI values are rejected.
- CI adds lint, dependency audit, wheel build/install and least-privilege permissions; matrix covers 3.9-3.13.

### Added
- 8 adversarial regression tests (35 total).

## 0.1.0 — 2026-11-28

- Initial release: link extraction, redirect evidence, soft-failure and bot-block classification.
