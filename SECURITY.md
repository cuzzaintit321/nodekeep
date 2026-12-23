# Security Policy

## Supported Scope

Nodekeep is maintained as an authenticated single-operator availability monitoring application. Security fixes target the active `main` branch.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for suspected security vulnerabilities, credential disclosures, or SSRF/authentication bypasses.

Instead, report security concerns privately through the contact channel listed at [jasonpauledwards.com](https://jasonpauledwards.com/) or via GitHub Private Vulnerability Reporting if enabled on the repository.

Please include:

- A description of the vulnerability and potential impact
- Steps to reproduce or a minimal proof of concept
- Any affected endpoint, configuration option, or deployment assumption

## Security Design Expectations

- **Private network binding by default:** `compose.yaml` binds the container to `127.0.0.1:8290` and expects an SSH tunnel or an independently hardened TLS reverse proxy for remote access.
- **Credential strength:** Startup fails unless `ADMIN_USER` is configured and `ADMIN_PASSWORD` is at least 16 characters.
- **SSRF & DNS rebinding defense:** Monitors only accept public HTTP(S) domains on ports 80 and 443 without credentials, redirects, or fragments, and probes pin the validated global IP while preserving TLS SNI.
- **Browser defenses:** Mutating API routes validate `Origin` / `Sec-Fetch-Site` / `Referer` against `Host`, and responses enforce strict `Content-Security-Policy`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, and `Permissions-Policy`.
- **Container isolation:** Runs as unprivileged user `nodekeep` (UID `10001`), read-only root filesystem, `cap_drop: ALL`, `no-new-privileges: true`, and bounded memory/CPU/PID limits.
