import asyncio
import os
import smtplib
import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

os.environ["ADMIN_USER"] = "operator"
os.environ["ADMIN_PASSWORD"] = "TemporaryTestPassword12345"

from fastapi.testclient import TestClient

from app import main


class _FakeStreamReader:
    def __init__(self, line: bytes) -> None:
        self._line = line

    async def readline(self) -> bytes:
        return self._line


class _FakeSSLObject:
    def __init__(self, not_after: str | None) -> None:
        self._not_after = not_after

    def getpeercert(self) -> dict | None:
        return {"notAfter": self._not_after} if self._not_after else None


class _FakeStreamWriter:
    def __init__(self, *, ssl_obj=None, close_error: Exception | None = None) -> None:
        self.written = bytearray()
        self.closed = False
        self._ssl_obj = ssl_obj
        self._close_error = close_error

    def write(self, data: bytes) -> None:
        self.written.extend(data)

    async def drain(self) -> None:
        return None

    def get_extra_info(self, name: str):
        if name == "ssl_object":
            return self._ssl_obj
        return None

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        if self._close_error is not None:
            raise self._close_error


class NodekeepServiceTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        main.DB_FILE = str(Path(self.tmp.name) / "test.sqlite3")
        main._probe_locks.clear()
        main._failed_auth_attempts.clear()
        main._last_test_alert_at = 0.0
        self.client = TestClient(main.app, raise_server_exceptions=False)
        self.client.__enter__()
        self.addCleanup(lambda: self.client.__exit__(None, None, None))
        self.auth = ("operator", "TemporaryTestPassword12345")

    def test_auth_and_empty_database(self):
        self.assertEqual(self.client.get("/api/bootstrap").status_code, 401)
        self.assertEqual(self.client.get("/static/app.js").status_code, 401)
        self.assertEqual(self.client.get("/static/style.css").status_code, 401)
        self.assertEqual(self.client.get("/static/favicon.svg").status_code, 401)
        self.assertEqual(self.client.get("/").status_code, 401)

        health_res = self.client.get("/health")
        self.assertEqual(health_res.status_code, 200)
        self.assertEqual(health_res.json(), {"ok": True, "service": "nodekeep"})

        boot = self.client.get("/api/bootstrap", auth=self.auth)
        self.assertEqual(boot.status_code, 200)
        self.assertEqual(boot.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(boot.headers["X-Frame-Options"], "DENY")
        self.assertEqual(boot.headers["Referrer-Policy"], "no-referrer")
        self.assertEqual(boot.headers["Cache-Control"], "no-store")
        self.assertIn("form-action 'self'", boot.headers["Content-Security-Policy"])
        self.assertIn("Permissions-Policy", boot.headers)
        self.assertEqual(boot.headers["Cross-Origin-Opener-Policy"], "same-origin")
        self.assertEqual(boot.headers["Cross-Origin-Resource-Policy"], "same-origin")

        data = boot.json()
        self.assertEqual(data["clients"], [])
        self.assertEqual(data["monitors"], [])
        self.assertFalse(data["billing_connected"])

        html_res = self.client.get("/", auth=self.auth)
        js_res = self.client.get("/static/app.js", auth=self.auth)
        css_res = self.client.get("/static/style.css", auth=self.auth)
        svg_res = self.client.get("/static/favicon.svg", auth=self.auth)
        self.assertEqual(html_res.status_code, 200)
        self.assertEqual(js_res.status_code, 200)
        self.assertEqual(css_res.status_code, 200)
        self.assertEqual(svg_res.status_code, 200)
        # Verify strict CSP compliance: no inline <script> body or inline style="..." attributes.
        self.assertNotRegex(html_res.text, r"<script(?![^>]*\bsrc=)[^>]*>")
        self.assertNotIn("style=", html_res.text)
        self.assertNotIn('style="', js_res.text)

    def test_health_reports_503_when_db_unavailable(self):
        with patch.object(main, "connect", side_effect=sqlite3.OperationalError("disk error")):
            res = self.client.get("/health")
        self.assertEqual(res.status_code, 503)
        self.assertEqual(res.json(), {"ok": False, "service": "nodekeep"})

    def test_auth_rate_limiting_unicode_and_startup_guard(self):
        with patch.dict(os.environ, {"ADMIN_USER": "operatör", "ADMIN_PASSWORD": "Str0ngUnicödePassword!"}):
            # Non-ASCII environment credentials must not crash hmac.compare_digest with TypeError.
            mismatch_res = self.client.get("/api/bootstrap", auth=self.auth)
            self.assertEqual(mismatch_res.status_code, 401)
            direct = main.auth(
                MagicMock(client=MagicMock(host="127.0.0.1")),
                main.HTTPBasicCredentials(username="operatör", password="Str0ngUnicödePassword!"),
            )
            self.assertEqual(direct, "operatör")
        main._failed_auth_attempts.clear()

        with patch.dict(os.environ, {"ADMIN_PASSWORD": "short"}):
            self.assertEqual(self.client.get("/api/bootstrap", auth=self.auth).status_code, 503)
            with self.assertRaises(RuntimeError):
                asyncio.run(main.lifespan(main.app).__aenter__())

        for _ in range(main.AUTH_RATE_LIMIT_MAX):
            fail = self.client.get("/api/bootstrap", auth=("operator", "wrong-password-123456"))
            self.assertEqual(fail.status_code, 401)
        limited = self.client.get("/api/bootstrap", auth=self.auth)
        self.assertEqual(limited.status_code, 429)
        self.assertIn("Retry-After", limited.headers)

    def test_client_record_add_delete_and_cross_origin_write_blocked(self):
        response = self.client.post(
            "/api/clients",
            auth=self.auth,
            json={"name": "  Actual Company  ", "email": "ops@example.com", "plan": "essential", "monthly_quote": 99},
        )
        self.assertEqual(response.status_code, 201, response.text)
        rid = response.json()["id"]
        data = self.client.get("/api/bootstrap", auth=self.auth).json()
        self.assertEqual(data["clients"][0]["name"], "Actual Company")
        self.assertEqual(data["clients"][0]["monthly_quote"], 99)

        # Cross-origin and cross-site write protection checks
        for bad_headers in [
            {"Origin": "https://evil.example"},
            {"Origin": "null"},
            {"Sec-Fetch-Site": "cross-site"},
            {"Sec-Fetch-Site": "same-site"},
            {"Referer": "https://evil.example/form"},
        ]:
            blocked = self.client.post(
                "/api/clients",
                auth=self.auth,
                headers=bad_headers,
                json={"name": "Bad Co", "plan": "essential"},
            )
            self.assertEqual(blocked.status_code, 403, f"Expected 403 for {bad_headers}")

        same_origin = self.client.post(
            "/api/clients",
            auth=self.auth,
            headers={"Origin": "http://testserver"},
            json={"name": "Valid Same Origin Co", "plan": "managed"},
        )
        self.assertEqual(same_origin.status_code, 201)

        # Validation rejects blank/control-char/bad-email/unknown-plan inputs
        for bad_payload in [
            {"name": "   ", "plan": "essential"},
            {"name": "Bad\nName", "plan": "essential"},
            {"name": "Good Co", "email": "not-an-email", "plan": "essential"},
            {"name": "Good Co", "plan": "enterprise"},
        ]:
            self.assertEqual(self.client.post("/api/clients", auth=self.auth, json=bad_payload).status_code, 422)

        self.assertEqual(self.client.delete(f"/api/clients/{rid}", auth=self.auth).status_code, 200)
        same_id = same_origin.json()["id"]
        self.assertEqual(self.client.delete(f"/api/clients/{same_id}", auth=self.auth).status_code, 200)
        self.assertEqual(self.client.get("/api/bootstrap", auth=self.auth).json()["clients"], [])

    def test_real_monitor_incident_and_recovery(self):
        c = self.client.post(
            "/api/clients",
            auth=self.auth,
            json={"name": "Actual Company", "plan": "managed", "monthly_quote": 249},
        ).json()["id"]
        with patch.object(
            main,
            "safe_destination",
            AsyncMock(return_value=("example.com", "93.184.215.14", 443, "/", "https")),
        ):
            r = self.client.post(
                "/api/monitors",
                auth=self.auth,
                json={"client_id": c, "name": "Public website", "url": "https://example.com", "authorized": False},
            )
            self.assertEqual(r.status_code, 422)
            r = self.client.post(
                "/api/monitors",
                auth=self.auth,
                json={"client_id": c, "name": "Public website", "url": "https://example.com", "authorized": True},
            )
            self.assertEqual(r.status_code, 201, r.text)
        mid = r.json()["id"]
        failure = {"state": "down", "http_code": 503, "latency_ms": 50, "cert_days": 15, "error": "HTTP 503"}
        success = {"state": "up", "http_code": 200, "latency_ms": 38, "cert_days": 15, "error": None}
        with patch.object(main, "probe", AsyncMock(return_value=failure)):
            v = asyncio.run(main.check_one(mid))
            self.assertEqual(v["state"], "degraded")
            v = asyncio.run(main.check_one(mid))
            self.assertEqual(v["state"], "down")
        d = self.client.get("/api/bootstrap", auth=self.auth).json()
        self.assertEqual(d["monitors"][0]["state"], "down")
        self.assertEqual(len(d["incidents"]), 1)
        incident = d["incidents"][0]["id"]
        self.assertEqual(self.client.post(f"/api/incidents/{incident}/ack", auth=self.auth).status_code, 200)
        with patch.object(main, "probe", AsyncMock(return_value=success)):
            v = asyncio.run(main.check_one(mid))
        self.assertEqual(v["state"], "up")
        d = self.client.get("/api/bootstrap", auth=self.auth).json()
        self.assertEqual(d["incidents"][0]["state"], "resolved")
        self.assertEqual(len(d["checks"]), 3)
        self.assertEqual(self.client.post(f"/api/incidents/{incident}/ack", auth=self.auth).status_code, 422)
        report = self.client.get(f"/api/report/{c}", auth=self.auth).json()
        self.assertEqual(len(report["checks"]), 3)
        self.assertIn("not a validated monthly uptime SLA", report["note"])

        # Deleting monitor cleans up probe lock tracking
        self.assertIn(mid, main._probe_locks)
        self.assertEqual(self.client.delete(f"/api/monitors/{mid}", auth=self.auth).status_code, 200)
        self.assertNotIn(mid, main._probe_locks)

    def test_monitor_toggle_manual_cooldown_and_404_paths(self):
        c = self.client.post(
            "/api/clients",
            auth=self.auth,
            json={"name": "Cooldown Client", "plan": "essential"},
        ).json()["id"]
        with patch.object(
            main,
            "safe_destination",
            AsyncMock(return_value=("example.com", "93.184.215.14", 443, "/", "https")),
        ):
            mid = self.client.post(
                "/api/monitors",
                auth=self.auth,
                json={"client_id": c, "name": "Primary Site", "url": "https://example.com", "authorized": True},
            ).json()["id"]

        success = {"state": "up", "http_code": 200, "latency_ms": 22, "cert_days": 30, "error": None}
        with patch.object(main, "probe", AsyncMock(return_value=success)):
            first = self.client.post(f"/api/monitors/{mid}/check", auth=self.auth)
            self.assertEqual(first.status_code, 200)
            second = self.client.post(f"/api/monitors/{mid}/check", auth=self.auth)
            self.assertEqual(second.status_code, 429)

        pause_url = f"/api/monitors/{mid}/enabled?enabled=false"
        self.assertEqual(self.client.patch(pause_url, auth=self.auth).status_code, 200)
        with self.assertRaises(main.HTTPException) as ctx:
            asyncio.run(main.check_one(mid))
        self.assertEqual(ctx.exception.status_code, 404)
        resume_url = f"/api/monitors/{mid}/enabled?enabled=true"
        self.assertEqual(self.client.patch(resume_url, auth=self.auth).status_code, 200)

        self.assertEqual(self.client.get("/api/report/99999", auth=self.auth).status_code, 404)
        self.assertEqual(self.client.post("/api/incidents/99999/ack", auth=self.auth).status_code, 404)
        self.assertEqual(self.client.delete("/api/monitors/99999", auth=self.auth).status_code, 404)
        self.assertEqual(self.client.delete("/api/clients/99999", auth=self.auth).status_code, 404)

    def test_destination_rejects_private_or_reserved_hosts(self):
        for bad_url in [
            "http://127.0.0.1",
            "http://10.0.0.1",
            "http://localhost",
            "http://evil.local",
            "http://meta.internal",
            "file:///etc/passwd",
            "https://user:pass@example.com",
            "http://example.com:8080",
            "https://example.com/#frag",
            "https://example.com/path with spaces",
            "https://example.com/\x7f",
            "https://example.com/ümlaut",
            "http://0177.0.0.1",
        ]:
            with self.assertRaises(ValueError, msg=bad_url):
                asyncio.run(main.safe_destination(bad_url))

        for bad_resolved_ips in [
            [(2, 1, 6, "", ("192.168.1.1", 443))],
            [(2, 1, 6, "", ("100.64.0.1", 443))],
            [(2, 1, 6, "", ("169.254.169.254", 443))],
            [(10, 1, 6, "", ("::1", 443, 0, 0))],
            [(10, 1, 6, "", ("::ffff:127.0.0.1", 443, 0, 0))],
            [(2, 1, 6, "", ("93.184.215.14", 443)), (2, 1, 6, "", ("10.0.0.5", 443))],
        ]:
            with (
                patch(
                    "asyncio.base_events.BaseEventLoop.getaddrinfo",
                    new_callable=AsyncMock,
                    return_value=bad_resolved_ips,
                ),
                self.assertRaises(ValueError),
            ):
                asyncio.run(main.safe_destination("https://public.example.org"))

        with patch(
            "asyncio.base_events.BaseEventLoop.getaddrinfo",
            new_callable=AsyncMock,
            return_value=[
                (10, 1, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 443, 0, 0)),
                (2, 1, 6, "", ("93.184.215.14", 443)),
            ],
        ):
            host, ip, port, path, scheme = asyncio.run(main.safe_destination("https://example.com/status?v=1"))
            self.assertEqual(
                (host, ip, port, path, scheme),
                ("example.com", "93.184.215.14", 443, "/status?v=1", "https"),
            )

    def test_probe_http_tls_and_error_paths(self):
        future = (datetime.now(UTC) + timedelta(days=20)).strftime("%b %d %H:%M:%S %Y GMT")
        writer = _FakeStreamWriter(ssl_obj=_FakeSSLObject(future))
        reader = _FakeStreamReader(b"HTTP/1.1 200 OK\r\n")
        https_dest = ("example.com", "93.184.215.14", 443, "/", "https")
        http_dest = ("example.com", "93.184.215.14", 80, "/", "http")
        with (
            patch.object(main, "safe_destination", AsyncMock(return_value=https_dest)),
            patch("asyncio.open_connection", AsyncMock(return_value=(reader, writer))),
        ):
            res = asyncio.run(main.probe("https://example.com"))
        self.assertEqual(res["state"], "up")
        self.assertEqual(res["http_code"], 200)
        self.assertGreaterEqual(res["cert_days"], 19)
        self.assertTrue(writer.closed)
        self.assertIn(b"GET / HTTP/1.1\r\nHost: example.com\r\n", bytes(writer.written))

        writer_err = _FakeStreamWriter(close_error=OSError("close failed"))
        reader_bad = _FakeStreamReader(b"GARBAGE_STATUS\r\n")
        with (
            patch.object(main, "safe_destination", AsyncMock(return_value=http_dest)),
            patch("asyncio.open_connection", AsyncMock(return_value=(reader_bad, writer_err))),
        ):
            bad_res = asyncio.run(main.probe("http://example.com"))
        self.assertEqual(bad_res["state"], "down")
        self.assertIn("Invalid HTTP status line", bad_res["error"])

        with (
            patch.object(main, "safe_destination", AsyncMock(return_value=https_dest)),
            patch("asyncio.open_connection", AsyncMock(side_effect=TimeoutError("timed out"))),
        ):
            to_res = asyncio.run(main.probe("https://example.com"))
        self.assertEqual(to_res["state"], "down")
        self.assertIn("TimeoutError", to_res["error"])

    def test_smtp_alerts_and_ssl_paths(self):
        with patch.dict(os.environ, {"SMTP_HOST": "", "SMTP_FROM": "", "ALERT_EMAIL": ""}):
            self.assertEqual(self.client.post("/api/alerts/test", auth=self.auth).status_code, 422)

        smtp_env = {
            "SMTP_HOST": "smtp.example.com",
            "SMTP_PORT": "587",
            "SMTP_USER": "mailer",
            "SMTP_PASSWORD": "secret-smtp-password",
            "SMTP_FROM": "alerts@example.com",
            "ALERT_EMAIL": "ops@example.com",
            "SMTP_STARTTLS": "true",
            "SMTP_SSL": "false",
        }
        mock_server = MagicMock()
        with (
            patch.dict(os.environ, smtp_env),
            patch("smtplib.SMTP", return_value=mock_server) as smtp_cls,
        ):
            res = self.client.post("/api/alerts/test", auth=self.auth)
            self.assertEqual(res.status_code, 200)
            smtp_cls.assert_called_once()
            mock_server.starttls.assert_called_once()
            mock_server.login.assert_called_once_with("mailer", "secret-smtp-password")
            mock_server.send_message.assert_called_once()
            mock_server.quit.assert_called_once()
            # Cooldown prevents back-to-back test alert spamming
            self.assertEqual(self.client.post("/api/alerts/test", auth=self.auth).status_code, 429)

        main._last_test_alert_at = 0.0
        ssl_server = MagicMock()
        with (
            patch.dict(os.environ, {**smtp_env, "SMTP_PORT": "465", "SMTP_SSL": "true"}),
            patch("smtplib.SMTP_SSL", return_value=ssl_server) as ssl_cls,
        ):
            self.assertTrue(main.send_alert("Header\r\nInject", "body"))
            ssl_cls.assert_called_once()
            sent_msg = ssl_server.send_message.call_args[0][0]
            self.assertNotIn("\n", sent_msg["Subject"])
            self.assertNotIn("\r", sent_msg["Subject"])

        main._last_test_alert_at = 0.0
        with (
            patch.dict(os.environ, smtp_env),
            patch("smtplib.SMTP", side_effect=smtplib.SMTPConnectError(421, "secret-smtp-password leaked")),
        ):
            err_res = self.client.post("/api/alerts/test", auth=self.auth)
            self.assertEqual(err_res.status_code, 502)
            self.assertNotIn("secret-smtp-password", err_res.text)

    def test_sqlite_pragmas_and_generic_500_handler(self):
        with main.connect() as c:
            fk = c.execute("PRAGMA foreign_keys").fetchone()[0]
            jm = c.execute("PRAGMA journal_mode").fetchone()[0]
        self.assertEqual(fk, 1)
        self.assertEqual(jm.lower(), "wal")

        with patch.object(main, "connect", side_effect=RuntimeError("sensitive-internal-detail")):
            res = self.client.get("/api/bootstrap", auth=self.auth)
        self.assertEqual(res.status_code, 500)
        self.assertEqual(res.json(), {"detail": "Internal server error"})
        self.assertNotIn("sensitive-internal-detail", res.text)

    def test_scheduled_check_handles_deleted_monitor_gracefully(self):
        async def run_check():
            sem = asyncio.Semaphore(2)
            await main._run_scheduled_check(99999, sem)

        asyncio.run(run_check())


if __name__ == "__main__":
    unittest.main()
