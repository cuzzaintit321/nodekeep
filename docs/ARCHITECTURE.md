# Nodekeep Architecture

Nodekeep is a compact, single-process Python web service and background availability scheduler backed by SQLite.

## System Overview

```mermaid
flowchart LR
    Operator["Operator Browser (SSH Tunnel / TLS Gateway)"] -->|"HTTP Basic + Same-Origin CSRF"| FastAPI["FastAPI App (app/main.py)"]
    FastAPI -->|"Static UI & API"| UI["Vanilla JS Console (app/static/)"]
    FastAPI -->|"WAL Mode + FK Enforcement"| SQLite[("SQLite (/data/nodekeep.sqlite3)")]
    Scheduler["Asyncio Scheduler Loop"] -->|"Per-Monitor Lock + Semaphore(5)"| Probe["DNS-Pinned Probe (safe_destination + probe)"]
    Probe -->|"Validates Public IPv4/IPv6 + TLS SNI"| Targets["Public HTTP(S) Endpoints (80/443)"]
    FastAPI -->|"Background Thread (Optional)"| SMTP["SMTP / STARTTLS / SMTPS Server"]
```

## Components

1. **Web & API Layer (`app/main.py`)**
   - Serves the authenticated static console (`index.html`, `style.css`, `app.js`, `favicon.svg`) and JSON REST endpoints (`/api/*`), plus unauthenticated `/health` readiness check.
   - Enforces HTTP Basic Auth with constant-time UTF-8 comparison (`hmac.compare_digest`) and sliding-window failure rate limiting.
   - Applies CSRF checks (`Origin`, `Sec-Fetch-Site`, `Referer`) on `POST`, `PATCH`, `PUT`, and `DELETE` routes and sets strict security headers (`Content-Security-Policy`, `X-Frame-Options`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, `Permissions-Policy`).

2. **SSRF-Hardened Probe Engine (`safe_destination`, `probe`)**
   - Accepts only public domain names on HTTP (80) or HTTPS (443) without credentials, fragments, redirects, control characters, or non-ASCII path characters.
   - Resolves DNS via `getaddrinfo` with a 5-second timeout and rejects non-global, private, loopback, link-local, CGNAT, multicast, reserved, unspecified, zone-ID, or IPv4-mapped non-public addresses.
   - Connects directly to the validated global IP while supplying `server_hostname=host` for TLS certificate verification and `Host: {host}` header framing.
   - Reads only the bounded HTTP status line (`<= 512` bytes) and extracts TLS certificate expiration days (`cert_days`).

3. **Persistence Layer (`connect`, `init_db`)**
   - Uses SQLite in `WAL` journal mode with `PRAGMA foreign_keys=ON` and `PRAGMA busy_timeout=12000`.
   - Core tables:
     - `clients`: customer records, service tier label (`essential`, `managed`, `complete`), and quoted monthly amount.
     - `monitors`: endpoint configuration, enabled flag, status (`pending`, `up`, `degraded`, `down`), failure counter, last latency/HTTP code/TLS days.
     - `checks`: historical probe samples pruned automatically after `RETENTION_DAYS`.
     - `incidents`: outage records opened at `FAILURE_THRESHOLD` consecutive failures, operator-acknowledged, and auto-resolved upon healthy check.
     - `events`: audit-style feed of client, monitor, and incident transitions pruned after `RETENTION_DAYS`.

4. **Scheduler & Alerting (`scheduler`, `check_one`, `send_alert`)**
   - Polls enabled monitors due for check (`CHECK_INTERVAL_SECONDS`), limiting concurrency with `asyncio.Semaphore(5)` and per-monitor `asyncio.Lock`.
   - Dispatches outage/recovery notifications via tracked background thread tasks when `SMTP_HOST`, `SMTP_FROM`, and `ALERT_EMAIL` are configured.

5. **Container Runtime (`Dockerfile`, `compose.yaml`)**
   - Non-root UID `10001` (`nodekeep`) in `python:3.12-slim`, read-only root filesystem, `/tmp` `tmpfs`, `cap_drop: ALL`, `no-new-privileges: true`, resource/PID caps, and `127.0.0.1:8290` host binding.
