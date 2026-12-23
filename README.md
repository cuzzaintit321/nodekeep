![Nodekeep — Self-hosted IT Monitoring Platform](assets/nodekeep-cover.webp)

# Nodekeep — Remote Website Monitoring & Operations

[![Application tests](https://github.com/cuzzaintit321/nodekeep/actions/workflows/tests.yml/badge.svg)](https://github.com/cuzzaintit321/nodekeep/actions/workflows/tests.yml)

A **working, self-hosted single-operator managed-services application**, not a fictional dashboard. Built with FastAPI, SQLite, a DNS-pinned HTTPS probe, incident management, optional email alerts, and a responsive private admin panel.

### What actually works

- Add and remove **real clients**, service plan labels and quoted monthly fees. No sample data or fabricated revenue.
- Add authorized **public HTTP(S) monitors** on ports 80 and 443; run checks immediately or on a schedule (default five minutes).
- DNS-pinned checks connect only to validated **public IP addresses** and preserve the original TLS hostname, with no redirect following, reducing SSRF and DNS-rebinding exposure. Outbound requests and errors are bounded.
- Automatic incident opening after two consecutive failures (configurable), incident acknowledgement, and automatic closure after recovery.
- Record historical check timestamps, HTTP statuses, latency, TLS expiry days, and events in persistent SQLite storage (WAL mode with foreign keys enabled).
- Email operator on new incidents or recovery when SMTP credentials are configured; send a test alert from the dashboard.
- Generate a printable report using actual observed checks.
- Constant-time Basic Auth operator login with brute-force rate limiting, same-origin CSRF enforcement, strict CSP/security headers, and optional private SSH tunnel (not publicly exposed by default).
- Hardened container defaults (non-root UID `10001`, read-only root filesystem, `cap_drop: ALL`, `no-new-privileges`, memory/CPU/PID caps, and container `HEALTHCHECK`).
- Online backup script using SQLite's backup API (`scripts/backup.sh`).

**Limits:** This is an operational MVP for one trusted owner, **not** a production-hardened multi-tenant MSP/SaaS service, full RMM platform, payment gateway, or security product. No client agents, patch management, backup verification, 24/7 escalation, self-service customer accounts, real invoicing, SLA guarantees, or multi-region synthetic checks. Do not promise those features to customers. HTTP checks alone do not prove whole-app health. Run behind an SSH tunnel or independently reviewed TLS + access-control gateway. Use independently hosted probes for sites hosted behind your home Spectrum router to avoid NAT loopback false failures. Third-party domain owners must authorize your checks.

## Architecture & Project Docs

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the request/probe lifecycle, SSRF defense model, and SQLite schema overview.

- [`app/main.py`](app/main.py) — FastAPI service, auth/CSRF middleware, DNS-pinned probe engine, scheduler, and SQLite persistence.
- [`app/static/`](app/static) — CSP-compliant vanilla JS operator dashboard, CSS theme, and SVG favicon.
- [`compose.yaml`](compose.yaml) / [`Dockerfile`](Dockerfile) — Hardened container deployment and health check configuration.
- [`scripts/`](scripts) — Online SQLite backup (`backup.sh`) and initial GitHub publish helper (`publish_github.sh`).
- [`tests/test_service.py`](tests/test_service.py) — Automated unit, API integration, and security regression suite.
- [`SECURITY.md`](SECURITY.md) — Vulnerability disclosure policy and security boundaries.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Local development and verification standards.
- [`CHANGELOG.md`](CHANGELOG.md) — Release and hardening history.

## Install on `yeet` (without touching Reboot Syndicate)

```bash
# Extract package into your server home directory, then:
cd ~/nodekeep
cp .env.example .env
# Set a new random password. This command substitutes only the placeholder:
python3 - <<'PY'
from pathlib import Path
import secrets
p=Path('.env')
p.write_text(p.read_text().replace('REPLACE_WITH_A_LONG_RANDOM_PASSWORD', secrets.token_urlsafe(36)))
print('New random admin password stored in .env; use a local text editor to view it privately.')
PY
chmod 600 .env
docker compose up -d --build
docker compose ps
```

To read the password **on your own terminal**, run `grep '^ADMIN_PASSWORD=' .env` and do not paste it into chat. The default username is `operator`.

This project uses its own Docker Compose namespace `nodekeep`, volume `nodekeep_nodekeep_data`, and `127.0.0.1:8290`, independent of Reboot Syndicate.

**From Fedora** (in a separate shell): `ssh -N -L 8290:127.0.0.1:8290 yeet`, then open `http://localhost:8290`. Enter your `.env` administrator credentials when the browser prompts.

Do **not** add a Spectrum router port forward to port 8290. HTTP Basic credentials must not traverse unencrypted networks; the SSH tunnel is encrypted.

## Configuration Reference

Configure environment variables in `.env` (see [`.env.example`](.env.example)):

| Variable | Default | Description |
|---|---|---|
| `ADMIN_USER` | `operator` | Required operator username |
| `ADMIN_PASSWORD` | *(required)* | Required operator password (`>= 16` chars enforced at startup) |
| `DATABASE_PATH` | `/data/nodekeep.sqlite3` | SQLite database file path |
| `CHECK_INTERVAL_SECONDS` | `300` | Scheduled monitor check interval (minimum `60`) |
| `FAILURE_THRESHOLD` | `2` | Consecutive failed checks before opening an incident (minimum `1`) |
| `RETENTION_DAYS` | `90` | Days before old checks and events are pruned (minimum `7`) |
| `LOG_LEVEL` | `INFO` | Application logging level |
| `AUTH_RATE_LIMIT_MAX` | `15` | Failed Basic Auth attempts per IP allowed per window |
| `AUTH_RATE_LIMIT_WINDOW` | `60` | Auth failure rate-limit sliding window in seconds |
| `SMTP_HOST` | *(empty)* | Optional SMTP server hostname for outage/recovery alerts |
| `SMTP_PORT` | `587` | SMTP server port (`1`-`65535`) |
| `SMTP_USER` / `SMTP_PASSWORD` | *(empty)* | Optional SMTP authentication credentials |
| `SMTP_FROM` / `ALERT_EMAIL` | *(empty)* | Sender and recipient addresses for alert emails |
| `SMTP_STARTTLS` | `true` | Upgrade plain SMTP connection using `STARTTLS` |
| `SMTP_SSL` | `false` | Use implicit TLS (`SMTP_SSL`, typically port `465`) |

## API Endpoints

All routes except `GET /health` require HTTP Basic authentication. Mutating requests (`POST`, `PATCH`, `DELETE`) enforce same-origin checks.

| Method & Path | Description |
|---|---|
| `GET /health` | Unauthenticated liveness & SQLite readiness probe (`200` / `503`) |
| `GET /` | Authenticated operator web console |
| `GET /api/bootstrap` | Return clients, monitors, incidents, recent events, checks, and config summary |
| `POST /api/clients` | Create a client record |
| `DELETE /api/clients/{client_id}` | Delete a client and cascade-remove its monitors/history |
| `POST /api/monitors` | Register an authorized public HTTP(S) monitor |
| `POST /api/monitors/{monitor_id}/check` | Trigger an immediate probe (`10s` per-monitor cooldown) |
| `PATCH /api/monitors/{monitor_id}/enabled` | Enable or pause automated checks for a monitor |
| `DELETE /api/monitors/{monitor_id}` | Remove a monitor and its history |
| `POST /api/incidents/{incident_id}/ack` | Acknowledge an open incident |
| `GET /api/report/{client_id}` | Generate an observed availability JSON report for a client |
| `POST /api/alerts/test` | Send a test email via configured SMTP (`10s` cooldown) |

### Optional SMTP alerts

Set `SMTP_HOST`, `SMTP_FROM`, `ALERT_EMAIL`, and usually `SMTP_PORT`, `SMTP_USER`, `SMTP_PASSWORD` in `.env`; then `docker compose up -d --force-recreate`. Use an app-specific SMTP credential or separate service account. Test using **Operations → Send test alert**. Without SMTP, incidents are still recorded and visible in the dashboard but no external alerts are delivered.

### Commands

```bash
docker compose ps
docker compose logs --tail=100 operator
./scripts/backup.sh  # save a private SQLite backup, excluded from Git
# Stop container without deleting saved data:
docker compose down
```

**Do not run `docker compose down -v`** unless deliberately deleting Nodekeep's client history and monitor data.

### Billing and contracts

Monthly amounts are **quoted service fees**, not money earned. Connect real billing and signed service agreements separately. In particular, monitoring checks do not imply 24/7 remediation or alert response times. Do not store passwords or financial data in client names or URLs.

### Deploying beyond a private operator MVP

Before serving multiple real paying clients, add proper access-control roles, independent cloud-based multi-region checks, a job queue and durable alert retries, observability, automated encrypted offsite backups and restores, security review, audit logs, legal agreements, retention policies, incident procedures and insurance. Run redundant probes outside home infrastructure.

## Tests & Quality Checks

With Python 3.11+ and development tools installed (`pip install -r requirements.txt httpx ruff bandit pip-audit`):

```bash
ruff check app tests
bandit -r app
pip-audit -r requirements.txt
ADMIN_USER=operator ADMIN_PASSWORD=TemporaryTestPassword12345 DATABASE_PATH=/tmp/nodekeep-test.sqlite3 \
  python -m unittest discover -s tests -v
docker compose config -q
docker build -t nodekeep-local .
```

## Publish to GitHub

Because GitHub repository creation is not available through the connected GitHub integration, publish using GitHub CLI from your own authenticated machine:

```bash
cd ~/nodekeep
git init -b main
git add .
git commit -m "Launch Nodekeep real remote operations monitoring MVP"
gh repo create nodekeep --private --source=. --remote=origin --push
```

If the name is already taken in your account, use `gh repo create nodekeep-remote-operations --private --source=. --remote=origin --push`. Never commit `.env`. Change `--private` to `--public` only when you intentionally want the code publicly visible. You can also run `./scripts/publish_github.sh` to perform these steps with safety checks.

## Commercial Licensing

Original proprietary material is reserved to Jason Paul Edwards. Commercial use, redistribution, resale and white-label licensing require prior written authorization and agreed licensing fees, except where existing licenses, applicable law or GitHub terms permit otherwise. Third-party materials retain their respective licenses.

For pricing and licensing inquiries, visit [jasonpauledwards.com](https://jasonpauledwards.com/). See [LICENSE](LICENSE) for applicable terms.

## Automated Validation

[CI workflow](https://github.com/cuzzaintit321/nodekeep/actions/workflows/tests.yml): Python lint (`ruff`), SAST (`bandit`), dependency audit (`pip-audit`), regression tests (`unittest`), Docker Compose validation, and container image build; live SMTP and deployment require separate checks.
