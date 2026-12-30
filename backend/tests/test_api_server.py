"""Sprint 2 — Kit 3 tests: Local HTTPS /api/v1/* server integration tests."""

from __future__ import annotations

import json
import ssl
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from pihole_lens.contracts import Category, QueryDisposition, QueryEvent
from pihole_lens.security.lan_security import (
    LanSecurityMiddleware,
    generate_self_signed_cert,
    load_tls_context,
)
from pihole_lens.security.token_store import SqliteTokenStore
from pihole_lens.server.api_server import PiHoleLensApiServer
from pihole_lens.storage.rollup_store import SqliteRollupStore
from tests.fixtures.pihole_v6_samples import FakePiHoleApiAdapter


class LocalHttpsApiServerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        tmp = Path(self.tmpdir.name)
        self.cert_path = tmp / "server.pem"
        self.key_path = tmp / "server.key"
        generate_self_signed_cert(
            self.cert_path,
            self.key_path,
            hostnames=("localhost",),
            ips=("127.0.0.1",),
            days=30,
        )
        server_tls, self.cert_info = load_tls_context(self.cert_path, self.key_path)

        # Client SSLContext pinning our generated self-signed cert (simulates TOFU).
        self.client_tls = ssl.create_default_context(cafile=str(self.cert_path))
        self.client_tls.minimum_version = ssl.TLSVersion.TLSv1_2

        self.token_store = SqliteTokenStore(tmp / "tokens.db")
        self.rollup_store = SqliteRollupStore(tmp / "rollups.db")
        self.security = LanSecurityMiddleware(self.token_store, max_payload_bytes=4096)
        self.pihole_adapter = FakePiHoleApiAdapter(healthy=True)

        now = time.time()
        self.rollup_store.set_cursor("last_poll_epoch", now - 2.0)
        self.rollup_store.ingest_events([
            (
                QueryEvent(
                    query_id=101,
                    timestamp_epoch=now - 30.0,
                    domain="ads.doubleclick.net",
                    query_type="A",
                    client_ip="192.168.1.50",
                    client_name="pixel.lan",
                    disposition=QueryDisposition.BLOCKED,
                    raw_status="GRAVITY",
                ),
                Category.ADS_TRACKERS,
            ),
            (
                QueryEvent(
                    query_id=102,
                    timestamp_epoch=now - 20.0,
                    domain="store.steampowered.com",
                    query_type="HTTPS",
                    client_ip="192.168.1.10",
                    client_name="gaming-pc.lan",
                    disposition=QueryDisposition.ALLOWED,
                    raw_status="CACHE",
                ),
                Category.GAMING,
            ),
        ])

        self.server = PiHoleLensApiServer(
            "127.0.0.1",
            0,
            security=self.security,
            rollup_store=self.rollup_store,
            pihole_adapter=self.pihole_adapter,
            tls_context=server_tls,
            max_body_bytes=4096,
        )
        self.server.start_in_thread()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.rollup_store.close()
        self.token_store.close()
        self.tmpdir.cleanup()

    def _request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        req_headers = dict(headers or {})
        if body is not None:
            req_headers.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(
            url=f"{self.server.base_url}{path}",
            data=body,
            headers=req_headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, context=self.client_tls, timeout=5.0) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, hdrs, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            hdrs = {k.lower(): v for k, v in exc.headers.items()}
            return exc.code, hdrs, json.loads(exc.read().decode("utf-8"))

    def test_health_endpoint_ok_and_degraded_with_security_headers(self) -> None:
        status, hdrs, data = self._request("GET", "/api/v1/health")
        self.assertEqual(status, 200)
        self.assertEqual(data["status"], "ok")
        self.assertTrue(data["pihole_reachable"])
        self.assertIsNotNone(data["last_poll_epoch"])
        self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
        self.assertEqual(hdrs.get("cache-control"), "no-store")
        self.assertEqual(hdrs.get("server"), "pihole-lens")

        self.pihole_adapter._healthy = False
        status2, _, data2 = self._request("GET", "/api/v1/health")
        self.assertEqual(status2, 200)
        self.assertEqual(data2["status"], "degraded")
        self.assertFalse(data2["pihole_reachable"])

    def test_pair_then_authenticated_summary_and_revocation(self) -> None:
        # Unauthenticated summary fails with 401.
        st_unauth, hdrs_unauth, _ = self._request("GET", "/api/v1/summary?window=24h")
        self.assertEqual(st_unauth, 401)
        self.assertEqual(hdrs_unauth.get("www-authenticate"), "Bearer")

        # Pair over HTTPS using a single-use CLI code.
        grant = self.security.create_pairing_code(ttl_seconds=120)
        pair_body = json.dumps({"code": grant.code, "device_label": "Pixel 9"}).encode("utf-8")
        st_pair, _, pair_data = self._request("POST", "/api/v1/pair", body=pair_body)
        self.assertEqual(st_pair, 201)
        token = pair_data["bearer_token"]
        token_id = pair_data["token_id"]

        # Replay of pairing code fails with 401.
        st_replay, _, _ = self._request("POST", "/api/v1/pair", body=pair_body)
        self.assertEqual(st_replay, 401)

        # Authenticated summary returns categories + top_clients.
        auth_hdr = {"Authorization": f"Bearer {token}"}
        st_sum, _, summary = self._request("GET", "/api/v1/summary?window=24h", headers=auth_hdr)
        self.assertEqual(st_sum, 200)
        self.assertEqual(summary["total_queries"], 2)
        self.assertEqual(summary["blocked_queries"], 1)
        self.assertEqual(summary["blocked_percent"], 50.0)
        self.assertEqual(len(summary["categories"]), 2)
        self.assertEqual(len(summary["top_clients"]), 2)

        # Client-filtered summary works.
        st_cli, _, cli_sum = self._request(
            "GET",
            "/api/v1/summary?window=24h&client_ip=192.168.1.50",
            headers=auth_hdr,
        )
        self.assertEqual(st_cli, 200)
        self.assertEqual(cli_sum["total_queries"], 1)
        self.assertEqual(cli_sum["blocked_queries"], 1)

        # Revoking token immediately blocks further requests with 401.
        self.assertTrue(self.token_store.revoke_token(token_id))
        st_revoked, _, _ = self._request("GET", "/api/v1/summary?window=24h", headers=auth_hdr)
        self.assertEqual(st_revoked, 401)

    def test_error_handling_bad_inputs_methods_and_oversized_body(self) -> None:
        _, token = self.token_store.issue_token("Tester")
        auth_hdr = {"Authorization": f"Bearer {token}"}

        self.assertEqual(self._request("GET", "/api/v1/summary?window=30d", headers=auth_hdr)[0], 400)
        self.assertEqual(self._request("GET", "/api/v1/summary?top_clients_limit=0", headers=auth_hdr)[0], 400)
        self.assertEqual(self._request("GET", "/api/v1/summary?top_clients_limit=999", headers=auth_hdr)[0], 400)
        self.assertEqual(self._request("GET", "/api/v1/unknown", headers=auth_hdr)[0], 404)
        st_405, hdrs_405, _ = self._request("DELETE", "/api/v1/health", headers=auth_hdr)
        self.assertEqual(st_405, 405)
        self.assertEqual(hdrs_405.get("allow"), "GET")

        self.assertEqual(self._request("POST", "/api/v1/pair", body=b"{bad json")[0], 400)
        self.assertEqual(self._request("POST", "/api/v1/pair", body=b"[]")[0], 400)
        self.assertEqual(self._request("POST", "/api/v1/pair", body=b"x" * 5000)[0], 413)

        # Whole-project Break/Fix regression: reject NaN/inf request_timeout_seconds.
        with self.assertRaises(ValueError):
            PiHoleLensApiServer(
                "127.0.0.1",
                0,
                security=self.security,
                rollup_store=self.rollup_store,
                pihole_adapter=self.pihole_adapter,
                request_timeout_seconds=float("nan"),
            )


if __name__ == "__main__":
    unittest.main()
