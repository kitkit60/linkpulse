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
| CI green on release commit | PENDING | fill after push/watch |
| Tag and Release v0.1.1 with artifacts/checksums | PENDING | fill after publishing |
| Clean install from published artifact | PENDING | fill after publishing |

Status: **public beta ready** pending release gates. DNS-rebinding residual risk is documented, not silently waived.
