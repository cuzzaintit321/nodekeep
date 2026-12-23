# Changelog

All notable changes to Nodekeep are documented in this file.

## [Unreleased]

### Security
- Added sliding-window rate limiting and constant-time dual-check validation for HTTP Basic operator authentication.
- Hardened CSRF checks with case-insensitive `Origin`/`Host` matching, `Origin: null` and `Sec-Fetch-Site: same-site` blocking, and `Referer` fallback verification.
- Expanded `safe_destination()` and `probe()` validation to reject control/whitespace/non-ASCII URL path characters, numeric TLDs, IPv6 zone IDs, and IPv4-mapped private IPv6 addresses.
- Added strict input sanitization rejecting whitespace-only names, control characters, and malformed contact emails.
- Added `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, `X-Permitted-Cross-Domain-Policies`, and `form-action 'self'` CSP directive.
- Eliminated CSP-violating inline `style="..."` attributes from the frontend dashboard (`app/static/app.js`) and added `/api/alerts/test` cooldown rate limiting.
- Hardened `compose.yaml` with `read_only: true`, `/tmp` `tmpfs`, `mem_limit`, `cpus`, `pids_limit`, and bounded JSON logging.

### Reliability & Quality
- Added SQLite readiness probe (`SELECT 1`) in `/health` returning HTTP `503` if database access fails.
- Tracked background alert tasks for graceful cancellation on shutdown and cleaned up `_probe_locks` on monitor/client deletion.
- Replaced bare `print()` statements with structured `logging`, switched to `datetime.UTC` and `Annotated` FastAPI dependencies, and fixed all Ruff and Bandit issues.
- Added `HEALTHCHECK` to `Dockerfile`, cleanup trap to `scripts/backup.sh`, and `required: false` on `compose.yaml` `.env` file loading.

### Accessibility, Testing & CI/CD
- Added skip-to-content link, `:focus-visible` keyboard focus rings, `aria-current="page"`, `aria-expanded`, `aria-labelledby`, `robots: noindex, nofollow`, and local SVG favicon.
- Expanded `tests/test_service.py` to 10 comprehensive unit, integration, and security regression tests.
- Upgraded `.github/workflows/tests.yml` with `ruff`, `bandit`, `pip-audit`, `docker compose config -q`, and workflow concurrency cancellation.
- Added `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `docs/ARCHITECTURE.md`, and `pyproject.toml`.

## [Initial Release] - 2026-12-23
- Initial launch of Nodekeep single-operator HTTP(S) availability monitoring console with SQLite persistence, DNS-pinned probes, incident tracking, SMTP alerts, and Docker Compose deployment.
