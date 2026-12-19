# Contributing

## Setup

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Checks before pushing

```bash
ruff check .
mypy
pytest --cov
```

Optionally install the git hooks with `pre-commit install`.

CI runs the same checks plus `bandit` and `pip-audit` on Linux, macOS, and
Windows.

## Guidelines

- Keep the demo small and readable; prefer the standard library over new
  dependencies.
- Add tests for behavior changes (`tests/` covers the library, API, and CLI).
- Update the docs when behavior changes: `docs/architecture.md`,
  `docs/usage-guide.md`, and `docs/documentation.md`.
- Never commit `var/`, private keys, or other key material.
- For security-relevant changes, note the impact on the threat model in your
  description.
- This project is not production-ready; PRs that add operational hardening are
  welcome, but the "demo, not a product" boundary stays explicit.
