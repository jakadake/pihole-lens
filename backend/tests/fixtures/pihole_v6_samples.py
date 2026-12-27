"""Realistic Pi-hole v6 REST API mock fixtures and in-memory FakePiHoleApiAdapter.

Intent note:
- Kit 1 (live Pi-hole v6 recon) was deferred because the Pi is currently offline.
- These payloads mirror Pi-hole v6's documented REST schema (/api/auth, /api/queries).
- Once the Pi Zero 2 W is back online, diff one live /api/queries response against
  QUERIES_PAGE_RESPONSE to verify exact status strings and field types.
"""

from __future__ import annotations

import time
from typing import Any

from pihole_lens.adapters.pihole_api import PiHoleApiAdapter
from pihole_lens.contracts import (
    PiHoleAuthError,
    PiHoleSession,
    QueryDisposition,
    QueryEvent,
)

AUTH_SUCCESS_RESPONSE: dict[str, Any] = {
    "session": {
        "valid": True,
        "totp": False,
        "sid": "test-sid-0123456789abcdef",
        "csrf": "test-csrf-fedcba9876543210",
        "validity": 300,
        "message": "correct password",
    }
}

AUTH_INVALID_RESPONSE: dict[str, Any] = {
    "session": {
        "valid": False,
        "totp": False,
        "sid": None,
        "csrf": None,
        "validity": -1,
        "message": "password incorrect",
    }
}

QUERIES_PAGE_RESPONSE: dict[str, Any] = {
    "queries": [
        {
            "id": 1001,
            "time": 1735000010.25,
            "type": "A",
            "domain": "Telemetry.Example.COM.",
            "client": {"ip": "192.168.1.42", "name": "living-room-tv.lan"},
            "status": "FORWARDED",
        },
        {
            "id": 1002,
            "time": 1735000012.50,
            "type": "AAAA",
            "domain": "ads.doubleclick.net",
            "client": {"ip": "192.168.1.55", "name": "pixel-phone.lan"},
            "status": "GRAVITY",
        },
        {
            "id": 1003,
            "time": 1735000015.00,
            "type": "HTTPS",
            "domain": "store.steampowered.com",
            "client": {"ip": "192.168.1.10", "name": None},
            "status": "CACHE",
        },
    ],
    "recordsTotal": 3,
    "recordsFiltered": 3,
}


class FakePiHoleApiAdapter(PiHoleApiAdapter):
    """Deterministic in-memory Seam 1 double for downstream unit tests (Kits 3–4)."""

    def __init__(
        self,
        events: list[QueryEvent] | None = None,
        *,
        healthy: bool = True,
        fail_auth: bool = False,
    ) -> None:
        self._events = list(events or [])
        self._healthy = healthy
        self._fail_auth = fail_auth
        self._session: PiHoleSession | None = None

    def authenticate(self) -> PiHoleSession:
        if self._fail_auth:
            raise PiHoleAuthError("simulated auth failure")
        self._session = PiHoleSession(
            sid="fake-sid",
            csrf="fake-csrf",
            expires_at_epoch=time.time() + 300.0,
        )
        return self._session

    def fetch_queries_since(
        self,
        since_epoch: float,
        limit: int = 500,
    ) -> list[QueryEvent]:
        if since_epoch < 0:
            raise ValueError("since_epoch must be non-negative")
        if limit <= 0:
            raise ValueError("limit must be positive")
        if self._session is None:
            self.authenticate()
        return [
            event for event in self._events if event.timestamp_epoch >= since_epoch
        ][:limit]

    def health_check(self) -> bool:
        return self._healthy

    def close_session(self) -> None:
        self._session = None


def sample_query_events() -> list[QueryEvent]:
    """Pre-normalized QueryEvent fixtures corresponding to QUERIES_PAGE_RESPONSE."""
    return [
        QueryEvent(
            query_id=1001,
            timestamp_epoch=1735000010.25,
            domain="telemetry.example.com",
            query_type="A",
            client_ip="192.168.1.42",
            client_name="living-room-tv.lan",
            disposition=QueryDisposition.ALLOWED,
            raw_status="FORWARDED",
        ),
        QueryEvent(
            query_id=1002,
            timestamp_epoch=1735000012.50,
            domain="ads.doubleclick.net",
            query_type="AAAA",
            client_ip="192.168.1.55",
            client_name="pixel-phone.lan",
            disposition=QueryDisposition.BLOCKED,
            raw_status="GRAVITY",
        ),
        QueryEvent(
            query_id=1003,
            timestamp_epoch=1735000015.00,
            domain="store.steampowered.com",
            query_type="HTTPS",
            client_ip="192.168.1.10",
            client_name=None,
            disposition=QueryDisposition.ALLOWED,
            raw_status="CACHE",
        ),
    ]
