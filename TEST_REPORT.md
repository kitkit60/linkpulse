# linkpulse — Test Report

2026-11-29; Python 3.14.9, Linux 6.8.0-124-generic.

| Command | Result |
|---|---|
| `python -m unittest discover -q` (baseline) | 27 tests, OK |
| `python -m unittest discover -q` (final) | **35 tests, OK** in 1.3 s |
| `ruff check .` | 0 findings |
| `bandit -q -r linkpulse.py` | 0 high/medium (2 low, assessed) |
| `pip-audit -r requirements-audit.txt` | No known vulnerabilities |
| `python -m build` | wheel + sdist built |
| Fresh-venv wheel install | `linkpulse 0.1.1`; local fixture scan exit 0 / `OK`; live 127.0.0.1 target exit 2 `BLOCKED_TARGET` |

Adversarial coverage: loopback/RFC1918/link-local/IPv6 literals, cloud-metadata IP, unsupported schemes, malformed URLs (incl. surrogates), redirect and meta-refresh to private/file targets, file-root scoping, invalid CLI numbers, local-scan regression.

Mutation testing (scratch copies): disabling egress validation killed 6+ tests; disabling BLOCKED_TARGET classification killed the redirect test. **2/2 mutants killed**.

Fixed: LP-1..LP-5. No unresolved functional defect; DNS rebinding residual documented in SECURITY_AUDIT.md.
