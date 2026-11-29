# linkpulse — Real-World Validation

2026-11-29.

- Fresh venv, installed `linkpulse-0.1.1-py3-none-any.whl`.
- `linkpulse --version` → `linkpulse 0.1.1`.
- Local fixture directory (Markdown → local HTML) scanned with the installed CLI: exit 0, classification `OK`.
- A real local HTTP server on 127.0.0.1 was used as a hostile target: the CLI refused it with exit 2 and `cannot load ... BLOCKED_TARGET`; no request reached the server.
- Redirect/meta-refresh behaviour was validated with injected fake openers (deterministic local simulations), not live third-party websites. No public internet site was scanned in this audit.
- Locally verified Python 3.10.12 and 3.14.9; CI covers 3.9-3.13 but those interpreters were not available locally.
