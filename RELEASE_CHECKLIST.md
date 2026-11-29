# linkpulse — Release Checklist

`v0.1.0` exists (published 2026-11-28) and must not be overwritten. Security and validation repairs are backward-compatible, so the release is **v0.1.1**.

| Gate | Status | Evidence |
|---|---|---|
| Clean baseline tree / no destructive Git operations | PASS | Phase Zero inventory |
| Implementation audit | PASS | ENGINEERING_AUDIT.md |
| 35 tests pass | PASS | `python -m unittest discover -q` |
| Lint / SAST / dependency audit | PASS | ruff 0; bandit 0 high/medium; pip-audit clean |
| Mutation testing | PASS | 2/2 mutants killed |
| Clean install from built wheel + SSRF probe | PASS | fresh venv, loopback blocked |
| Documentation set complete | PASS | audit, security, test, validation, README, CHANGELOG, CONTRIBUTING, SECURITY |
| CI green on release commit | PASS | runs `46218232507` (CI, 5 matrix jobs) and `46218232504` (Check links) on `efd73eab8e6159829c0582bef2b0c1255d7b2e4b`; earlier failed runs superseded by the corrected green runs |
| Tag and Release v0.1.1 with artifacts/checksums | PASS | https://github.com/kitkit60/linkpulse/releases/tag/v0.1.1 (wheel, sdist, SHA256SUMS) |
| Clean install from published artifact | PASS | fresh venv, downloaded wheel scanned local fixture with `OK`; checksums verified |

Status: **PRODUCTION READY** — all functional, security, packaging, CI and published-artifact gates pass. DNS-rebinding residual risk is documented, not silently waived.
