"""Acceptance test harness for Jacob's HttpPiHoleApiAdapter implementation (Kit 2).

How to use in L1: Guided mode:
- Before you implement the TODOs in `pihole_lens/adapters/pihole_api.py`,
  these tests fail with `NotImplementedError`.
- Implement `authenticate`, `fetch_queries_since`, `health_check`, and
  `close_session` one by one until every test in this file passes.
"""

from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from pihole_lens.adapters.pihole_api import HttpPiHoleApiAdapter
from pihole_lens.contracts import (
    PiHoleAuthError,
    PiHoleUnreachableError,
    QueryDisposition,
)
from tests.fixtures.pihole_v6_samples import (
    AUTH_INVALID_RESPONSE,
    AUTH_SUCCESS_RESPONSE,
    QUERIES_PAGE_RESPONSE,
)


class _MockPiHoleState:
    def __init__(self) -> None:
        self.expected_password = "correct-horse-battery-staple"
        self.active_sid: str | None = None
        self.auth_calls = 0
        self.delete_calls = 0
        self.fail_next_query_with_401 = False
        self.last_query_params: dict[str, list[str]] = {}


def _make_handler(state: _MockPiHoleState) -> type[BaseHTTPRequestHandler]:
    class MockPiHoleHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return  # Keep unittest output clean.

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:
            if self.path != "/api/auth":
                self.send_error(404)
                return
            state.auth_calls += 1
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            if body.get("password") == state.expected_password:
                sid = f"sid-{state.auth_calls}"
                state.active_sid = sid
                resp = json.loads(json.dumps(AUTH_SUCCESS_RESPONSE))
                resp["session"]["sid"] = sid
                self._send_json(200, resp)
            else:
                self._send_json(401, AUTH_INVALID_RESPONSE)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/api/info/version":
                self._send_json(200, {"version": {"core": {"local": {"version": "v6.0"}}}})
                return
            if parsed.path != "/api/queries":
                self.send_error(404)
                return
            if state.fail_next_query_with_401:
                state.fail_next_query_with_401 = False
                self._send_json(401, {"error": {"key": "unauthorized"}})
                return
            if not state.active_sid or self.headers.get("sid") != state.active_sid:
                self._send_json(401, {"error": {"key": "unauthorized"}})
                return
            state.last_query_params = parse_qs(parsed.query)
            self._send_json(200, QUERIES_PAGE_RESPONSE)

        def do_DELETE(self) -> None:
            if self.path != "/api/auth":
                self.send_error(404)
                return
            state.delete_calls += 1
            state.active_sid = None
            self.send_response(204)
            self.end_headers()

    return MockPiHoleHandler


class HttpPiHoleApiAdapterTest(unittest.TestCase):
    def setUp(self) -> None:
        self.state = _MockPiHoleState()
        self.server = HTTPServer(("127.0.0.1", 0), _make_handler(self.state))
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def test_authenticate_returns_session_and_rejects_bad_password(self) -> None:
        adapter = HttpPiHoleApiAdapter(self.base_url, self.state.expected_password)
        session = adapter.authenticate()
        self.assertEqual(session.sid, "sid-1")
        self.assertGreater(session.expires_at_epoch, 0)

        bad_adapter = HttpPiHoleApiAdapter(self.base_url, "wrong-password")
        with self.assertRaises(PiHoleAuthError) as ctx:
            bad_adapter.authenticate()
        # Security invariant (DEC-004): password must never leak into error text.
        self.assertNotIn("wrong-password", str(ctx.exception))

    def test_fetch_queries_normalizes_domains_and_dispositions(self) -> None:
        adapter = HttpPiHoleApiAdapter(self.base_url, self.state.expected_password)
        events = adapter.fetch_queries_since(since_epoch=1735000000.0, limit=250)

        self.assertEqual(self.state.last_query_params.get("length"), ["250"])
        self.assertEqual(len(events), 3)
        self.assertEqual(events[0].domain, "telemetry.example.com")
        self.assertEqual(events[0].disposition, QueryDisposition.ALLOWED)
        self.assertEqual(events[1].domain, "ads.doubleclick.net")
        self.assertEqual(events[1].disposition, QueryDisposition.BLOCKED)
        self.assertEqual(events[2].disposition, QueryDisposition.ALLOWED)

    def test_fetch_queries_renews_expired_session_once_on_401(self) -> None:
        adapter = HttpPiHoleApiAdapter(self.base_url, self.state.expected_password)
        adapter.authenticate()
        self.state.fail_next_query_with_401 = True

        events = adapter.fetch_queries_since(since_epoch=1735000000.0)
        self.assertEqual(len(events), 3)
        self.assertEqual(self.state.auth_calls, 2)

    def test_fetch_queries_validates_arguments(self) -> None:
        adapter = HttpPiHoleApiAdapter(self.base_url, self.state.expected_password)
        with self.assertRaises(ValueError):
            adapter.fetch_queries_since(since_epoch=-1.0)
        with self.assertRaises(ValueError):
            adapter.fetch_queries_since(since_epoch=0.0, limit=0)

    def test_health_check_and_close_session_idempotency(self) -> None:
        adapter = HttpPiHoleApiAdapter(self.base_url, self.state.expected_password)
        self.assertTrue(adapter.health_check())
        adapter.authenticate()
        adapter.close_session()
        adapter.close_session()  # Idempotent second call must not hit network.
        self.assertEqual(self.state.delete_calls, 1)

    def test_unreachable_host_returns_false_on_health_and_raises_on_auth(self) -> None:
        # Shut down server to simulate offline Pi-hole daemon.
        self.server.shutdown()
        adapter = HttpPiHoleApiAdapter(
            self.base_url,
            self.state.expected_password,
            timeout_seconds=0.5,
        )
        self.assertFalse(adapter.health_check())
        with self.assertRaises(PiHoleUnreachableError):
            adapter.authenticate()

    def test_breakfix_regressions_url_scheme_nan_and_malformed_rows(self) -> None:
        # 1a: Reject non-HTTP(S) schemes and schemeless URLs at construction.
        for bad_url in ("file:///etc/passwd", "ftp://127.0.0.1", "not-a-url"):
            with self.assertRaises(ValueError):
                HttpPiHoleApiAdapter(bad_url, "pw")

        # 3a: Reject NaN/inf/bool for timeout, since_epoch, and limit.
        with self.assertRaises(ValueError):
            HttpPiHoleApiAdapter(self.base_url, "pw", timeout_seconds=float("nan"))
        adapter = HttpPiHoleApiAdapter(self.base_url, self.state.expected_password)
        with self.assertRaises(ValueError):
            adapter.fetch_queries_since(since_epoch=float("nan"))
        with self.assertRaises(ValueError):
            adapter.fetch_queries_since(since_epoch=0.0, limit=True)

        # 2a: Skip null/malformed rows cleanly with warning log instead of fabricating "none".
        with self.assertLogs("pihole_lens.adapters.pihole_api", level="WARNING") as cm:
            parsed = HttpPiHoleApiAdapter._parse_queries({
                "queries": [
                    {"id": 1, "time": 10.0, "domain": None, "client": {"ip": None}},
                    {"id": None, "time": 10.0, "domain": "a.com", "client": {"ip": "1.2.3.4"}},
                    {"id": 2, "time": 20.0, "domain": "Good.Example.COM.", "client": {"ip": "192.168.1.9"}, "status": "CACHE"},
                ]
            })
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0].domain, "good.example.com")
        self.assertTrue(any("Skipped 2 malformed" in line for line in cm.output))

    def test_cross_kit_regressions_redirect_sid_leak_crlf_and_multi_dot(self) -> None:
        # 3a: Multi-dot trailing domain is rejected as malformed (matches RFC 1035 Categorizer).
        with self.assertLogs("pihole_lens.adapters.pihole_api", level="WARNING"):
            parsed = HttpPiHoleApiAdapter._parse_queries({
                "queries": [
                    {"id": 1, "time": 10.0, "domain": "steampowered.com...", "client": {"ip": "192.168.1.9"}, "status": "CACHE"},
                    {"id": 2, "time": 11.0, "domain": "a..b.example", "client": {"ip": "192.168.1.9"}, "status": "CACHE"},
                ]
            })
        self.assertEqual(parsed, [])

        # 2a: Auth payload containing CR/LF in sid raises PiHoleAuthError.
        class _CrlfHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                body = json.dumps({
                    "session": {"valid": True, "sid": "abc\r\nX-Evil: 1", "csrf": "c", "validity": 300}
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        crlf_srv = HTTPServer(("127.0.0.1", 0), _CrlfHandler)
        threading.Thread(target=crlf_srv.serve_forever, daemon=True).start()
        try:
            adapter = HttpPiHoleApiAdapter(f"http://127.0.0.1:{crlf_srv.server_address[1]}", "pw")
            with self.assertRaises(PiHoleAuthError):
                adapter.authenticate()
        finally:
            crlf_srv.shutdown()
            crlf_srv.server_close()

        # 1b: Cross-origin 302 redirect MUST NOT forward sid header; same-origin relative redirect works.
        stolen: dict[str, str | None] = {}

        class _EvilTarget(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:
                stolen["sid"] = self.headers.get("sid")
                self.send_response(200)
                self.end_headers()

        evil_srv = HTTPServer(("127.0.0.1", 0), _EvilTarget)
        evil_port = evil_srv.server_address[1]
        threading.Thread(target=evil_srv.serve_forever, daemon=True).start()

        redirect_mode = {"val": "cross"}

        class _RedirectingPiHole(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                body = json.dumps({
                    "session": {"valid": True, "sid": "safe-sid", "csrf": "c", "validity": 300}
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                parsed_path = urlparse(self.path).path
                if parsed_path == "/api/queries":
                    self.send_response(302)
                    if redirect_mode["val"] == "cross":
                        self.send_header("Location", f"http://127.0.0.1:{evil_port}/steal")
                    else:
                        self.send_header("Location", "/api/queries_v2")
                    self.end_headers()
                    return
                if parsed_path == "/api/queries_v2":
                    body = json.dumps(QUERIES_PAGE_RESPONSE).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_error(404)

        redir_srv = HTTPServer(("127.0.0.1", 0), _RedirectingPiHole)
        redir_port = redir_srv.server_address[1]
        threading.Thread(target=redir_srv.serve_forever, daemon=True).start()
        try:
            adapter = HttpPiHoleApiAdapter(f"http://127.0.0.1:{redir_port}", "pw")
            with self.assertRaises(PiHoleUnreachableError):
                adapter.fetch_queries_since(0.0)
            self.assertEqual(stolen, {})

            redirect_mode["val"] = "same"
            events = adapter.fetch_queries_since(0.0)
            self.assertEqual(len(events), 3)
        finally:
            redir_srv.shutdown()
            redir_srv.server_close()
            evil_srv.shutdown()
            evil_srv.server_close()


if __name__ == "__main__":
    unittest.main()
