"""Seam 1: PiHoleApiAdapter — Local Pi-hole v6 REST API boundary.

Why this seam exists (DEC-002):
- Polls Pi-hole v6's local REST API (http://127.0.0.1/api/*) instead of reading
  pihole-FTL.db directly, eliminating SQLite write-lock contention with pihole-FTL
  and decoupling Pi-hole Lens from internal FTL schema migrations.

Security invariant (DEC-004):
- The Pi-hole admin password enters this adapter locally (env/config on the Pi)
  and NEVER leaves the Pi or appears in logs, exceptions, or /api/v1/* responses.

L1: Guided Ownership:
- `PiHoleApiAdapter` (ABC) is the seam contract.
- `HttpPiHoleApiAdapter` is the adopted stdlib HTTP implementation behind Seam 1.
"""

from __future__ import annotations

import http.client
import json
import logging
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from abc import ABC, abstractmethod
from typing import Any

from pihole_lens.contracts import (
    PiHoleAdapterError,
    PiHoleAuthError,
    PiHoleSession,
    PiHoleUnreachableError,
    QueryDisposition,
    QueryEvent,
    is_finite_number,
)

logger = logging.getLogger(__name__)

# Hard response size ceilings protect the 512 MB RAM Pi Zero 2 W envelope (DEC-007).
_MAX_AUTH_RESPONSE_BYTES = 64 * 1024
_MAX_QUERIES_RESPONSE_BYTES = 4 * 1024 * 1024

# Pi-hole v6 FTL status strings mapped onto our Pi-hole-agnostic QueryDisposition.
# Unknown future statuses fall back to QueryDisposition.UNKNOWN instead of crashing.
_BLOCKED_STATUSES = frozenset({
    "GRAVITY",
    "GRAVITY_CNAME",
    "REGEX",
    "REGEX_CNAME",
    "DENYLIST",
    "DENYLIST_CNAME",
    "EXTERNAL_BLOCKED_IP",
    "EXTERNAL_BLOCKED_NULL",
    "EXTERNAL_BLOCKED_EDE15",
    "EXTERNAL_BLOCKED_NXRA",
})

_ALLOWED_STATUSES = frozenset({
    "FORWARDED",
    "CACHE",
    "CACHE_STALE",
    "SPECIAL_DOMAIN",
    "RETRIED",
    "RETRIED_DNSSEC",
})


class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Permits redirects only within the configured Pi-hole origin (blocks sid leakage)."""

    def __init__(self, allowed_scheme: str, allowed_netloc: str) -> None:
        super().__init__()
        self._allowed_scheme = allowed_scheme
        self._allowed_netloc = allowed_netloc

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        target = urllib.parse.urlparse(urllib.parse.urljoin(req.full_url, newurl))
        if (
            target.scheme.lower() != self._allowed_scheme
            or target.netloc.lower() != self._allowed_netloc
        ):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class PiHoleApiAdapter(ABC):
    """Thin 4-method boundary between Pi-hole Lens and Pi-hole v6."""

    @abstractmethod
    def authenticate(self) -> PiHoleSession:
        """Obtain a fresh session ID (SID) via POST /api/auth.

        Preconditions:
            - Adapter is configured with a non-empty base URL and password.
        Postconditions:
            - Returns a valid PiHoleSession with positive expires_at_epoch.
            - Raises PiHoleAuthError on 401/403 or invalid session payload.
            - Raises PiHoleUnreachableError on timeout/connection failure.
        """

    @abstractmethod
    def fetch_queries_since(
        self,
        since_epoch: float,
        limit: int = 500,
    ) -> list[QueryEvent]:
        """Fetch DNS queries with timestamp >= since_epoch via GET /api/queries.

        Invariants:
            - Automatically authenticates if no active session exists.
            - On HTTP 401 (expired SID), renews the session ONCE and retries.
              Never loops infinitely on repeated 401s (raises PiHoleAuthError).
            - Normalizes each domain (strip, lowercase, strip single trailing root '.')
              before returning QueryEvent records.
            - Raises ValueError if `limit <= 0` or `since_epoch < 0`.
        """

    @abstractmethod
    def health_check(self) -> bool:
        """Return True iff the local Pi-hole v6 API is reachable and responsive.

        Must never raise on network failure; returns False so /api/v1/health
        can report degraded status cleanly (UI_STATES.md §3).
        """

    @abstractmethod
    def close_session(self) -> None:
        """Invalidate the active SID via DELETE /api/auth on graceful shutdown.

        Idempotent: no-op if no active session is held.
        """


class HttpPiHoleApiAdapter(PiHoleApiAdapter):
    """Stdlib HTTP implementation of PiHoleApiAdapter (Python 3, zero external deps).

    Design note:
    - Uses Python stdlib (`urllib.request`, `json`, `time`) to keep Pi Zero 2 W
      RSS footprint minimal and avoid third-party HTTP dependency sprawl.
    """

    def __init__(
        self,
        base_url: str,
        password: str,
        timeout_seconds: float = 5.0,
    ) -> None:
        """Store connection config without performing network I/O at init time.

        Preconditions:
            - `base_url` must be an HTTP(S) URL with a non-empty host (blocks file:///ftp:// SSRF).
            - `timeout_seconds` must be finite and > 0 so polling threads never hang.
        """
        cleaned_url = base_url.strip() if isinstance(base_url, str) else ""
        parsed = urllib.parse.urlparse(cleaned_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError("base_url must be a valid http:// or https:// URL")
        if not is_finite_number(timeout_seconds) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be finite and positive")

        self._base_url = cleaned_url.rstrip("/")
        self._password = password
        self._timeout_seconds = float(timeout_seconds)
        self._session: PiHoleSession | None = None
        self._session_lock = threading.Lock()
        self._opener = urllib.request.build_opener(
            _SameOriginRedirectHandler(parsed.scheme.lower(), parsed.netloc.lower())
        )

    @staticmethod
    def _read_bounded(resp: Any, max_bytes: int) -> bytes:
        data = resp.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise PiHoleAdapterError(
                f"Pi-hole v6 response exceeded {max_bytes}-byte safety cap"
            )
        return data

    def _authenticate_unlocked(self) -> PiHoleSession:
        payload = json.dumps({"password": self._password}).encode("utf-8")
        req = urllib.request.Request(
            url=f"{self._base_url}/api/auth",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with self._opener.open(req, timeout=self._timeout_seconds) as resp:
                raw_bytes = self._read_bounded(resp, _MAX_AUTH_RESPONSE_BYTES)
                body = json.loads(raw_bytes.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403):
                # Never include self._password or raw request body in error text (DEC-004).
                raise PiHoleAuthError(
                    f"Pi-hole v6 rejected authentication (HTTP {exc.code})"
                ) from None
            raise PiHoleUnreachableError(
                f"Pi-hole v6 auth endpoint returned HTTP {exc.code}"
            ) from exc
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            OSError,
        ) as exc:
            raise PiHoleUnreachableError("Pi-hole v6 auth endpoint unreachable") from exc
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise PiHoleAdapterError("Pi-hole v6 auth returned malformed JSON") from exc

        session_data = body.get("session") if isinstance(body, dict) else None
        if not isinstance(session_data, dict) or not session_data.get("valid"):
            raise PiHoleAuthError("Pi-hole v6 returned an invalid session")

        sid = session_data.get("sid")
        csrf = session_data.get("csrf") or ""
        validity = session_data.get("validity")
        if (
            not isinstance(sid, str)
            or not sid.strip()
            or not is_finite_number(validity)
            or validity <= 0
        ):
            raise PiHoleAuthError("Pi-hole v6 session payload missing valid sid/validity")

        try:
            session = PiHoleSession(
                sid=sid,
                csrf=str(csrf),
                expires_at_epoch=time.time() + float(validity),
            )
        except ValueError as exc:
            raise PiHoleAuthError(f"Pi-hole v6 returned invalid session: {exc}") from None
        self._session = session
        return session

    def authenticate(self) -> PiHoleSession:
        with self._session_lock:
            return self._authenticate_unlocked()

    def _get_active_session(self) -> PiHoleSession:
        with self._session_lock:
            if self._session is None or time.time() >= self._session.expires_at_epoch:
                return self._authenticate_unlocked()
            return self._session

    def _invalidate_session(self, expected_sid: str) -> None:
        with self._session_lock:
            if self._session is not None and self._session.sid == expected_sid:
                self._session = None

    def fetch_queries_since(
        self,
        since_epoch: float,
        limit: int = 500,
    ) -> list[QueryEvent]:
        if not is_finite_number(since_epoch) or since_epoch < 0:
            raise ValueError("since_epoch must be finite and non-negative")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise ValueError("limit must be a positive integer")

        params = urllib.parse.urlencode({"from": since_epoch, "length": limit})
        url = f"{self._base_url}/api/queries?{params}"

        # Bounded 2-attempt loop enforces single-retry renewal on expired SID (never infinite).
        for attempt in range(2):
            session = self._get_active_session()
            req = urllib.request.Request(
                url=url,
                headers={"sid": session.sid},
                method="GET",
            )
            try:
                with self._opener.open(req, timeout=self._timeout_seconds) as resp:
                    raw_bytes = self._read_bounded(resp, _MAX_QUERIES_RESPONSE_BYTES)
                    body = json.loads(raw_bytes.decode("utf-8"))
                return self._parse_queries(body)
            except urllib.error.HTTPError as exc:
                if exc.code == 401 and attempt == 0:
                    self._invalidate_session(session.sid)
                    continue
                if exc.code in (401, 403):
                    self._invalidate_session(session.sid)
                    raise PiHoleAuthError(
                        f"Pi-hole v6 rejected queries request after renewal (HTTP {exc.code})"
                    ) from None
                raise PiHoleUnreachableError(
                    f"Pi-hole v6 queries endpoint returned HTTP {exc.code}"
                ) from exc
            except (
                urllib.error.URLError,
                http.client.HTTPException,
                TimeoutError,
                OSError,
            ) as exc:
                raise PiHoleUnreachableError("Pi-hole v6 queries endpoint unreachable") from exc
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise PiHoleAdapterError("Pi-hole v6 queries returned malformed JSON") from exc

        raise PiHoleAuthError("Pi-hole v6 session renewal exhausted")

    def health_check(self) -> bool:
        req = urllib.request.Request(
            url=f"{self._base_url}/api/info/version",
            method="GET",
        )
        try:
            with self._opener.open(req, timeout=self._timeout_seconds) as resp:
                return 200 <= resp.status < 300
        except urllib.error.HTTPError as exc:
            # 401/403 still proves pihole-FTL's HTTP server is up and responding.
            return exc.code in (401, 403)
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            OSError,
        ):
            return False

    def close_session(self) -> None:
        with self._session_lock:
            if self._session is None:
                return
            sid = self._session.sid
            self._session = None

        req = urllib.request.Request(
            url=f"{self._base_url}/api/auth",
            headers={"sid": sid},
            method="DELETE",
        )
        try:
            with self._opener.open(req, timeout=self._timeout_seconds):
                pass
        except (
            urllib.error.HTTPError,
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            OSError,
        ):
            # Best-effort logout during shutdown; local SID state is already cleared.
            pass

    @staticmethod
    def _parse_queries(body: Any) -> list[QueryEvent]:
        if not isinstance(body, dict) or not isinstance(body.get("queries"), list):
            raise PiHoleAdapterError("Pi-hole v6 queries payload missing 'queries' list")

        events: list[QueryEvent] = []
        skipped = 0
        for raw in body["queries"]:
            if not isinstance(raw, dict):
                skipped += 1
                continue
            domain_val = raw.get("domain")
            client = raw.get("client") if isinstance(raw.get("client"), dict) else {}
            client_ip_val = client.get("ip")
            if not isinstance(domain_val, str) or not isinstance(client_ip_val, str):
                skipped += 1
                continue

            # RFC 1035 allows at most one trailing DNS root dot; multiple dots produce empty labels.
            raw_domain = domain_val.strip().lower().removesuffix(".")
            client_ip = client_ip_val.strip()
            if not raw_domain or any(not lbl for lbl in raw_domain.split(".")) or not client_ip:
                skipped += 1
                continue

            raw_id = raw.get("id", 0)
            raw_time = raw.get("time", 0.0)
            if isinstance(raw_id, bool) or isinstance(raw_time, bool):
                skipped += 1
                continue

            raw_status_val = raw.get("status")
            raw_status = raw_status_val.strip() if isinstance(raw_status_val, str) else ""
            raw_type_val = raw.get("type")
            query_type = raw_type_val.strip() if isinstance(raw_type_val, str) and raw_type_val.strip() else "UNKNOWN"
            client_name_val = client.get("name")
            client_name = client_name_val if isinstance(client_name_val, str) else None

            try:
                events.append(
                    QueryEvent(
                        query_id=int(raw_id),
                        timestamp_epoch=float(raw_time),
                        domain=raw_domain,
                        query_type=query_type,
                        client_ip=client_ip,
                        client_name=client_name,
                        disposition=HttpPiHoleApiAdapter._map_disposition(raw_status),
                        raw_status=raw_status,
                    )
                )
            except (TypeError, ValueError):
                skipped += 1

        if skipped > 0:
            logger.warning("Skipped %d malformed query rows from Pi-hole v6", skipped)
        return events

    @staticmethod
    def _map_disposition(raw_status: str) -> QueryDisposition:
        normalized = raw_status.upper()
        if normalized in _BLOCKED_STATUSES:
            return QueryDisposition.BLOCKED
        if normalized in _ALLOWED_STATUSES:
            return QueryDisposition.ALLOWED
        return QueryDisposition.UNKNOWN
