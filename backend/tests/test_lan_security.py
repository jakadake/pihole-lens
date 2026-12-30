"""Sprint 2 — Kit 2 tests: LanSecurityMiddleware, TokenStore & TLS TOFU pinning."""

from __future__ import annotations

import concurrent.futures
import json
import ssl
import tempfile
import unittest
from pathlib import Path

from pihole_lens.security.lan_security import (
    LanCidrPolicy,
    LanSecurityMiddleware,
    PairingRejectedError,
    SlidingWindowRateLimiter,
    build_pairing_payload,
    compute_cert_sha256_fingerprint,
    generate_self_signed_cert,
    load_tls_context,
)
from pihole_lens.security.token_store import SecurityStoreError, SqliteTokenStore


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class LanCidrPolicyTest(unittest.TestCase):
    def test_allows_rfc1918_loopback_ula_and_ipv4_mapped_lan(self) -> None:
        policy = LanCidrPolicy()
        for ip in (
            "192.168.1.42",
            "10.0.0.5",
            "172.16.4.9",
            "127.0.0.1",
            "::1",
            "fd12:3456:789a::1",
            "fe80::1%eth0",
            "::ffff:192.168.1.55",
        ):
            self.assertTrue(policy.is_allowed(ip), msg=f"expected allowed: {ip}")

    def test_rejects_public_ipv4_mapped_public_invalid_and_non_linklocal_zone(self) -> None:
        policy = LanCidrPolicy()
        for ip in (
            "8.8.8.8",
            "1.1.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "::ffff:8.8.8.8",
            "2001:db8::1",
            "2001:db8::1%eth0",
            "fe80::1%bad zone",
            "not-an-ip",
            "",
        ):
            self.assertFalse(policy.is_allowed(ip), msg=f"expected denied: {ip}")


class SlidingWindowRateLimiterTest(unittest.TestCase):
    def test_sliding_window_and_bounded_ip_eviction(self) -> None:
        clock = _FakeClock()
        limiter = SlidingWindowRateLimiter(
            max_requests=2,
            window_seconds=60.0,
            max_tracked_ips=2,
            clock=clock,
        )
        self.assertTrue(limiter.allow("192.168.1.1"))
        self.assertTrue(limiter.allow("192.168.1.1"))
        self.assertFalse(limiter.allow("192.168.1.1"))

        clock.advance(61.0)
        self.assertTrue(limiter.allow("192.168.1.1"))

        # Bounded IP table must not exceed max_tracked_ips.
        self.assertTrue(limiter.allow("192.168.1.2"))
        self.assertTrue(limiter.allow("192.168.1.3"))
        self.assertLessEqual(len(limiter._buckets), 2)


class SqliteTokenStoreTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "tokens.db"

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_plaintext_token_never_written_to_disk_and_survives_reopen(self) -> None:
        with SqliteTokenStore(self.db_path) as store:
            device, raw_token = store.issue_token("Pixel 9 Pro", now_epoch=1735700000.0)
            self.assertEqual(device.device_label, "Pixel 9 Pro")
            self.assertFalse(device.revoked)

            verified = store.verify_token(raw_token, now_epoch=1735700010.0)
            self.assertIsNotNone(verified)
            assert verified is not None
            self.assertEqual(verified.token_id, device.token_id)
            self.assertEqual(verified.last_used_epoch, 1735700010.0)
            self.assertIsNone(store.verify_token("wrong-" + raw_token))

        # Verify raw plaintext bearer token is absent from SQLite files on disk.
        for path in Path(self.tmpdir.name).iterdir():
            if path.is_file():
                self.assertNotIn(raw_token.encode("utf-8"), path.read_bytes())

        with SqliteTokenStore(self.db_path) as reopened:
            self.assertIsNotNone(reopened.verify_token(raw_token, now_epoch=1735700100.0))
            self.assertTrue(reopened.revoke_token(device.token_id))
            self.assertFalse(reopened.revoke_token(device.token_id))
            self.assertIsNone(reopened.verify_token(raw_token, now_epoch=1735700120.0))

        with self.assertRaises(SecurityStoreError):
            reopened.list_devices()


class LanSecurityMiddlewareTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.clock = _FakeClock(start=500.0)
        self.wall = _FakeClock(start=1735700000.0)
        self.store = SqliteTokenStore(Path(self.tmpdir.name) / "sec.db")
        self.mw = LanSecurityMiddleware(
            self.store,
            max_payload_bytes=1024,
            max_pending_codes=3,
            clock=self.clock,
            wall_clock=self.wall,
        )

    def tearDown(self) -> None:
        self.store.close()
        self.tmpdir.cleanup()

    def test_pairing_flow_single_use_and_authorization(self) -> None:
        grant = self.mw.create_pairing_code(ttl_seconds=120)
        result = self.mw.redeem_pairing_code("192.168.1.50", grant.code, "Jacob Phone")
        self.assertEqual(result.device.device_label, "Jacob Phone")

        # Replay of the same pairing code must fail.
        with self.assertRaises(PairingRejectedError) as ctx:
            self.mw.redeem_pairing_code("192.168.1.50", grant.code, "Replay Phone")
        self.assertEqual(ctx.exception.status_code, 401)

        # Public endpoints work on LAN without token; protected endpoint requires Bearer token.
        self.assertTrue(self.mw.authorize_request("192.168.1.50", "/api/v1/health", None).allowed)
        unauth = self.mw.authorize_request("192.168.1.50", "/api/v1/summary?window=24h", None)
        self.assertFalse(unauth.allowed)
        self.assertEqual(unauth.status_code, 401)

        ok = self.mw.authorize_request(
            "192.168.1.50",
            "/api/v1/summary?window=24h",
            f"Bearer {result.bearer_token}",
        )
        self.assertTrue(ok.allowed)
        self.assertIsNotNone(ok.device)

        # Non-LAN IP is blocked even on /api/v1/health.
        non_lan = self.mw.authorize_request("8.8.8.8", "/api/v1/health", None)
        self.assertFalse(non_lan.allowed)
        self.assertEqual(non_lan.status_code, 403)

        # Oversized payload rejected with 413.
        too_big = self.mw.authorize_request(
            "192.168.1.50",
            "/api/v1/summary",
            f"Bearer {result.bearer_token}",
            content_length=2048,
        )
        self.assertFalse(too_big.allowed)
        self.assertEqual(too_big.status_code, 413)

    def test_concurrent_pairing_code_redemption_allows_only_one_winner(self) -> None:
        grant = self.mw.create_pairing_code(ttl_seconds=120)
        mw = LanSecurityMiddleware(
            self.store,
            pair_limiter=SlidingWindowRateLimiter(max_requests=50, window_seconds=60.0),
        )
        grant = mw.create_pairing_code(ttl_seconds=120)

        def attempt(idx: int) -> bool:
            try:
                mw.redeem_pairing_code("192.168.1.60", grant.code, f"Phone-{idx}")
                return True
            except PairingRejectedError:
                return False

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            winners = sum(ex.map(attempt, range(8)))
        self.assertEqual(winners, 1)

    def test_pairing_expiry_and_rate_limiting(self) -> None:
        grant = self.mw.create_pairing_code(ttl_seconds=30)
        self.clock.advance(31.0)
        with self.assertRaises(PairingRejectedError) as ctx:
            self.mw.redeem_pairing_code("192.168.1.70", grant.code, "Late Phone")
        self.assertEqual(ctx.exception.status_code, 401)

        # Trigger 429 rate limit after 5 attempts from same IP.
        for _ in range(4):
            with self.assertRaises(PairingRejectedError) as c:
                self.mw.redeem_pairing_code("192.168.1.70", "bad-code", "Brute")
            self.assertEqual(c.exception.status_code, 401)
        with self.assertRaises(PairingRejectedError) as limited:
            self.mw.redeem_pairing_code("192.168.1.70", "bad-code", "Brute")
        self.assertEqual(limited.exception.status_code, 429)

    def test_kit2_breakfix_regressions_ip_norm_code_preservation_and_headers(self) -> None:
        # 1a: IPv4 vs whitespace vs ::ffff: IPv4-mapped IPv6 share one rate-limit bucket.
        limiter = SlidingWindowRateLimiter(max_requests=2, window_seconds=60.0, clock=self.clock)
        mw = LanSecurityMiddleware(self.store, pair_limiter=limiter, clock=self.clock, wall_clock=self.wall)
        for variant in ("192.168.1.7", " 192.168.1.7 "):
            with self.assertRaises(PairingRejectedError) as exc:
                mw.redeem_pairing_code(variant, "bad", "Phone")
            self.assertEqual(exc.exception.status_code, 401)
        with self.assertRaises(PairingRejectedError) as exc:
            mw.redeem_pairing_code("::ffff:192.168.1.7", "bad", "Phone")
        self.assertEqual(exc.exception.status_code, 429)

        # 2a: Invalid device_label returns 400 and does NOT burn the pairing code.
        grant = self.mw.create_pairing_code(ttl_seconds=120)
        with self.assertRaises(PairingRejectedError) as bad_lbl:
            self.mw.redeem_pairing_code("192.168.1.80", grant.code, "   ")
        self.assertEqual(bad_lbl.exception.status_code, 400)
        paired = self.mw.redeem_pairing_code("192.168.1.80", grant.code, "Recovered Phone")
        self.assertEqual(paired.device.device_label, "Recovered Phone")

        # 3a: CRLF in Authorization header is rejected with 401.
        crlf_auth = self.mw.authorize_request(
            "192.168.1.80",
            "/api/v1/summary",
            f"Bearer {paired.bearer_token}\r\n",
        )
        self.assertFalse(crlf_auth.allowed)
        self.assertEqual(crlf_auth.status_code, 401)

        # 5a: Path traversal and control chars are rejected with 400 even with valid token.
        for bad_path in ("/api/v1/health/../summary", "/api/v1/%2e%2e/summary", "/api/v1/health\r\nX: 1"):
            dec = self.mw.authorize_request(
                "192.168.1.80",
                bad_path,
                f"Bearer {paired.bearer_token}",
            )
            self.assertFalse(dec.allowed)
            self.assertEqual(dec.status_code, 400)

        # 4a: build_pairing_payload rejects embedded credentials, queries, and fragments.
        fp = "AA:" * 31 + "AA"
        for bad_ep in ("https://user:pass@192.168.1.2:8443", "https://192.168.1.2:8443?x=1", "https://192.168.1.2:8443#frag"):
            with self.assertRaises(ValueError):
                build_pairing_payload(bad_ep, fp, "code123")


class TlsHelpersTest(unittest.TestCase):
    def test_generate_self_signed_cert_fingerprint_tls_context_and_qr_payload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cert_path = Path(tmp) / "cert.pem"
            key_path = Path(tmp) / "key.pem"

            info = generate_self_signed_cert(
                cert_path,
                key_path,
                hostnames=("pihole-lens.local", "localhost"),
                ips=("127.0.0.1", "192.168.1.2"),
                days=365,
            )
            self.assertEqual(
                info.sha256_fingerprint,
                compute_cert_sha256_fingerprint(cert_path.read_text(encoding="utf-8")),
            )

            ctx, loaded_info = load_tls_context(cert_path, key_path)
            self.assertEqual(ctx.minimum_version, ssl.TLSVersion.TLSv1_2)
            self.assertEqual(loaded_info.sha256_fingerprint, info.sha256_fingerprint)

            qr = json.loads(
                build_pairing_payload(
                    "https://192.168.1.2:8443/",
                    info.sha256_fingerprint,
                    "pair-code-xyz",
                )
            )
            self.assertEqual(qr["v"], 1)
            self.assertEqual(qr["endpoint"], "https://192.168.1.2:8443")
            self.assertEqual(qr["cert_sha256"], info.sha256_fingerprint)
            self.assertEqual(qr["code"], "pair-code-xyz")

            # Reject SAN injection attempts.
            with self.assertRaises(ValueError):
                generate_self_signed_cert(
                    cert_path,
                    key_path,
                    hostnames=("evil.com,IP:1.2.3.4",),
                )


if __name__ == "__main__":
    unittest.main()
