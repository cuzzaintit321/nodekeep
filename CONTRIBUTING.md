# Contributing to Nodekeep

Contributions should preserve Nodekeep's single-operator scope, strict input/SSRF boundaries, and zero-fabrication operational guarantees.

## Development Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt httpx ruff bandit pip-audit
```

## Verification Checks

Run all checks locally before opening a pull request:

```bash
ruff check app tests
bandit -r app
pip-audit -r requirements.txt
ADMIN_USER=operator ADMIN_PASSWORD=TemporaryTestPassword12345 \
  DATABASE_PATH=/tmp/nodekeep-test.sqlite3 \
  python -m unittest discover -s tests -v
docker compose config -q
docker build -t nodekeep-local .
```

## Guidelines

- Keep `app/main.py` and the frontend static assets compliant with strict CSP (`script-src 'self'`, `style-src 'self'`, no inline scripts or styles).
- Never weaken `safe_destination()` IP/domain checks or introduce `#nosec` / lint suppressions instead of fixing underlying code.
- Never commit `.env`, `.sqlite3` files, or private backup archives.
- Document any new environment variables in `.env.example` and `README.md`, and add regression tests in `tests/`.
- Note that this repository uses a proprietary notice in `LICENSE`; ensure contributions comply with its terms.
