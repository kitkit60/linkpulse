# Contributing

```bash
python3 -m venv .venv && . .venv/bin/activate
python -m pip install -e '.[dev]'
python -m ruff check .
python -m unittest discover -v
```

Never add a dependency for a test. Use fake openers and local fixtures; do not scan third-party sites in tests. Any change to URL fetching must keep the egress checks and add a regression test for private addresses and redirect revalidation. Report vulnerabilities privately per SECURITY.md.
