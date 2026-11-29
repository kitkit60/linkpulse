# linkpulse — Security Audit

2026-11-29.

## Automated checks

- Bandit: 0 high/medium severity. Two low findings: B405 (ElementTree) — mitigated by rejecting DOCTYPE in `xml_links`; B311 (`random` for jitter/backoff) — not used for security tokens.
- Ruff (`E4,E7,E9,F,W`, py39): 0 findings after removing six unused imports.
- pip-audit: no known vulnerabilities (stdlib-only runtime).
- Secret scan: no credentials in tracked source/history; examples use `.test` hosts.
- Workflows: `permissions: contents: read` on both workflows; no untrusted `run:` interpolation; first-party tag-pinned actions only (low residual supply-chain risk).

## Controls

| Threat | Control | Evidence |
|---|---|---|
| SSRF to internal services / cloud metadata | scheme allowlist + resolved-address rejection on every hop | 3 adversarial tests + live loopback probe: exit 2, `BLOCKED_TARGET` |
| Remote → local file read | reject `http(s) → file:`; CLI file root scoping | 2 adversarial tests |
| Redirect to private address | destination revalidated before next request | `test_redirect_to_private_address_is_revalidated` |
| XXE / XML entity expansion | DOCTYPE rejected before `ET.fromstring` | existing unit test |
| Rate-limit bypass | validated non-negative pacing, bounded workers, 429 backoff | adversarial CLI test + source review |
| False dead-link claims for bot blocks | `BOT_BLOCKED_UNVERIFIED` warning | existing unit test |
| HTML injection in reports | JSON/table output only; markdown pipes escaped | source review |

## Residual risks

- Medium: DNS rebinding between validation and connection (stdlib urllib re-resolves). Documented; not silently waived. Do not scan untrusted URLs from an environment where internal services must be protected without additional network-level controls.
- Low: `file://` handling in the library API is permissive by default for backwards compatibility; the CLI scopes it to the scanned tree.
- No unresolved critical or high-severity security issue after this patch.
