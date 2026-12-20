# Contributing to Zenith

## Development setup

Create a virtual environment and install Zenith in editable mode with development, documentation, and optional extras:

```bash
python -m venv .venv
# POSIX:
source .venv/bin/activate
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1

pip install -e ".[all]"
```

## Running checks

Run these checks before opening a pull request:

```bash
ruff check .
mypy src
pytest -q
python -m mkdocs build --strict
```

## Development workflow

- **Test-first:** Write a failing test that reproduces a bug or defines a new contract before implementing the fix or feature.
- **No weakening of tests or checks:** Do not delete, skip, or relax existing security assertions to make a suite pass.
- **Commit style:** Use conventional prefixes such as `feat:`, `fix:`, `docs:`, `test:`, `chore:`, and `build:`.
- **Plain documentation:** Keep documentation factual, concise, and free of unmeasured performance or security claims.

## Security issues

Do not open public GitHub issues for security vulnerabilities. Follow the private reporting process in [SECURITY.md](SECURITY.md).
