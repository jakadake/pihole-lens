"""Core immutable data contracts and error taxonomy for Pi-hole Lens.

Seam intent:
- Isolates all downstream domain modules (DomainCategorizer, RollupStore,
  RecommendationEngine, HTTP API) from Pi-hole v6's raw JSON schema.
- If Pi-hole v6 changes field names or nesting in a future update, only
  PiHoleApiAdapter changes; every contract here stays stable.
"""

from __future__ import annotations

import json
import logging
import math
import urllib.parse
from dataclasses import dataclass
from enum import Enum

logger = logging.getLogger(__name__)


def _is_strict_int(value: object) -> bool:
    """Return True iff value is an int and not a bool."""
    return isinstance(value, int) and not isinstance(value, bool)


def is_finite_number(value: object) -> bool:
    """Return True iff value is a real int/float (excluding bool, NaN, and +/-inf)."""
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(value)
    )


class Category(str, Enum):
    """Canonical traffic categories defined in ARCHITECTURE.md §2."""

    GAMING = "Gaming"
    TELEMETRY = "Telemetry"
    ADS_TRACKERS = "Ads/Trackers"
    STREAMING = "Streaming"
    SOCIAL = "Social"
    SYSTEM_OS = "System/OS"
    UNCATEGORIZED = "Uncategorized"


class QueryDisposition(str, Enum):
    """Normalized DNS resolution outcome, decoupled from Pi-hole v6 status strings.

    Pi-hole v6 exposes granular statuses (GRAVITY, REGEX, FORWARDED, CACHE, etc.).
    Domain logic only needs to know whether a query was blocked, allowed, or unknown
    so recommendation heuristics remain independent of Pi-hole internals.
    """

    ALLOWED = "allowed"
    BLOCKED = "blocked"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class PiHoleSession:
    """Short-lived Pi-hole v6 REST session token.

    Security invariant:
    - Holds only the ephemeral SID/CSRF issued by localhost POST /api/auth.
    - Must never be persisted to disk, logged, or returned over /api/v1/*.
    """

    sid: str
    csrf: str
    expires_at_epoch: float

    def __post_init__(self) -> None:
        if not isinstance(self.sid, str) or not self.sid or not self.sid.strip():
            raise ValueError("PiHoleSession.sid must be non-empty")
        # Printable ASCII non-space only: prevents HTTP header injection and latin-1 encode crashes.
        if any(not (0x21 <= ord(ch) <= 0x7E) for ch in self.sid):
            raise ValueError("PiHoleSession.sid must contain only printable non-space ASCII characters")
        if not is_finite_number(self.expires_at_epoch) or self.expires_at_epoch <= 0:
            raise ValueError("PiHoleSession.expires_at_epoch must be finite and positive")


@dataclass(frozen=True, slots=True)
class QueryEvent:
    """Single normalized DNS query event emitted by PiHoleApiAdapter.

    Invariants:
    - `domain` is normalized (stripped, lowercased, no trailing root dot) before
      crossing into DomainCategorizer so downstream matchers stay deterministic.
    - `timestamp_epoch` is UTC Unix epoch seconds; drives monotonic cursor polling.
    """

    query_id: int
    timestamp_epoch: float
    domain: str
    query_type: str
    client_ip: str
    client_name: str | None
    disposition: QueryDisposition
    raw_status: str

    def __post_init__(self) -> None:
        if not _is_strict_int(self.query_id):
            raise ValueError("QueryEvent.query_id must be a non-boolean integer")
        if not is_finite_number(self.timestamp_epoch) or self.timestamp_epoch < 0:
            raise ValueError("QueryEvent.timestamp_epoch must be finite and non-negative")
        if not isinstance(self.domain, str):
            raise ValueError("QueryEvent.domain must be a string")
        normalized = self.domain.strip().lower().removesuffix(".")
        if not normalized:
            raise ValueError("QueryEvent.domain must be non-empty")
        if normalized != self.domain:
            logger.warning(
                "QueryEvent.domain required contract-level normalization (%r -> %r): "
                "data is suspect (upstream adapter bypassed normalization or received "
                "malformed DNS input; downstream category/rollup stats for this event "
                "may be less reliable).",
                self.domain,
                normalized,
            )
            object.__setattr__(self, "domain", normalized)
        if not isinstance(self.client_ip, str) or not self.client_ip.strip():
            raise ValueError("QueryEvent.client_ip must be non-empty")
        cleaned_ip = self.client_ip.strip()
        if cleaned_ip != self.client_ip:
            object.__setattr__(self, "client_ip", cleaned_ip)


@dataclass(frozen=True, slots=True)
class CategoryCount:
    """Aggregated query volume for a single Category within a rollup window."""

    category: Category
    total_queries: int
    blocked_queries: int

    def __post_init__(self) -> None:
        if not _is_strict_int(self.total_queries) or not _is_strict_int(self.blocked_queries):
            raise ValueError("CategoryCount counts must be non-boolean integers")
        if self.total_queries < 0 or self.blocked_queries < 0:
            raise ValueError("CategoryCount counts must be non-negative")
        if self.blocked_queries > self.total_queries:
            raise ValueError(
                "CategoryCount.blocked_queries cannot exceed total_queries"
            )


@dataclass(frozen=True, slots=True)
class SummarySnapshot:
    """Read-model contract backing GET /api/v1/summary."""

    window: str
    total_queries: int
    blocked_queries: int
    categories: tuple[CategoryCount, ...]

    def __post_init__(self) -> None:
        if self.window not in {"1h", "24h", "7d"}:
            raise ValueError(f"Unsupported summary window: {self.window!r}")
        if not _is_strict_int(self.total_queries) or not _is_strict_int(self.blocked_queries):
            raise ValueError("SummarySnapshot counts must be non-boolean integers")
        if self.total_queries < 0 or self.blocked_queries < 0:
            raise ValueError("SummarySnapshot counts must be non-negative")
        if self.blocked_queries > self.total_queries:
            raise ValueError(
                "SummarySnapshot.blocked_queries cannot exceed total_queries"
            )
        seen_categories: set[Category] = set()
        sum_total = 0
        sum_blocked = 0
        for item in self.categories:
            if item.category in seen_categories:
                raise ValueError(
                    f"SummarySnapshot contains duplicate category: {item.category.value!r}"
                )
            seen_categories.add(item.category)
            sum_total += item.total_queries
            sum_blocked += item.blocked_queries
        if sum_total != self.total_queries or sum_blocked != self.blocked_queries:
            raise ValueError(
                "SummarySnapshot totals must equal the sum of category counts "
                f"(got total={self.total_queries}, blocked={self.blocked_queries}; "
                f"category sums total={sum_total}, blocked={sum_blocked})"
            )


class PiHoleAdapterError(Exception):
    """Base exception for all Seam 1 (PiHoleApiAdapter) failures."""


class PiHoleAuthError(PiHoleAdapterError):
    """Raised when Pi-hole v6 rejects credentials or an expired SID cannot renew."""


class PiHoleUnreachableError(PiHoleAdapterError):
    """Raised on network timeouts, connection refused, or 5xx from Pi-hole v6."""


_VALID_UNDO_ACTIONS = frozenset({"add_rule", "delete_rule", "toggle_rule"})
_VALID_INVERSE_METHODS = frozenset({"POST", "PATCH", "DELETE"})


@dataclass(frozen=True, slots=True)
class ClientCount:
    """Aggregated query volume for a single LAN client within a rollup window."""

    client_ip: str
    client_name: str | None
    total_queries: int
    blocked_queries: int

    def __post_init__(self) -> None:
        if not isinstance(self.client_ip, str) or not self.client_ip.strip():
            raise ValueError("ClientCount.client_ip must be non-empty")
        if self.client_name is not None and not isinstance(self.client_name, str):
            raise ValueError("ClientCount.client_name must be a string or None")
        if not _is_strict_int(self.total_queries) or not _is_strict_int(self.blocked_queries):
            raise ValueError("ClientCount counts must be non-boolean integers")
        if self.total_queries < 0 or self.blocked_queries < 0:
            raise ValueError("ClientCount counts must be non-negative")
        if self.blocked_queries > self.total_queries:
            raise ValueError("ClientCount.blocked_queries cannot exceed total_queries")


@dataclass(frozen=True, slots=True)
class UndoLogEntry:
    """Inverse mutation record enabling idempotent one-tap rollback (ARCHITECTURE.md §2).

    Invariants:
    - `inverse_endpoint` must stay strictly within local `/api/` without whitespace
      or control characters so rollback replay cannot be redirected off-API.
    - `inverse_payload_json` must be valid serialized JSON so replay never fails mid-flight.
    """

    entry_id: int | None
    created_at_epoch: float
    action: str
    inverse_method: str
    inverse_endpoint: str
    inverse_payload_json: str
    target_summary: str
    rolled_back: bool = False
    rolled_back_at_epoch: float | None = None

    def __post_init__(self) -> None:
        if self.entry_id is not None and (
            not _is_strict_int(self.entry_id) or self.entry_id <= 0
        ):
            raise ValueError("UndoLogEntry.entry_id must be None or a positive integer")
        if not is_finite_number(self.created_at_epoch) or self.created_at_epoch < 0:
            raise ValueError("UndoLogEntry.created_at_epoch must be finite and non-negative")
        if self.action not in _VALID_UNDO_ACTIONS:
            raise ValueError(f"Unsupported undo action: {self.action!r}")
        if self.inverse_method not in _VALID_INVERSE_METHODS:
            raise ValueError(f"Unsupported inverse HTTP method: {self.inverse_method!r}")
        if (
            not isinstance(self.inverse_endpoint, str)
            or not self.inverse_endpoint.startswith("/api/")
            or any(not (0x21 <= ord(ch) <= 0x7E) for ch in self.inverse_endpoint)
        ):
            raise ValueError("UndoLogEntry.inverse_endpoint must be a printable '/api/' path")
        unquoted_endpoint = urllib.parse.unquote(self.inverse_endpoint)
        raw_path = urllib.parse.urlparse(self.inverse_endpoint).path
        unquoted_path = urllib.parse.urlparse(unquoted_endpoint).path
        if (
            "#" in self.inverse_endpoint
            or "#" in unquoted_endpoint
            or "\\" in self.inverse_endpoint
            or "\\" in unquoted_endpoint
            or not unquoted_path.startswith("/api/")
            or ".." in raw_path.split("/")
            or ".." in unquoted_path.split("/")
        ):
            raise ValueError(
                "UndoLogEntry.inverse_endpoint must not contain path traversal, backslashes, or fragments"
            )
        if not isinstance(self.inverse_payload_json, str):
            raise ValueError("UndoLogEntry.inverse_payload_json must be a JSON string")
        try:
            parsed_payload = json.loads(self.inverse_payload_json)
        except json.JSONDecodeError as exc:
            raise ValueError("UndoLogEntry.inverse_payload_json must be valid JSON") from exc
        if not isinstance(parsed_payload, dict):
            raise ValueError("UndoLogEntry.inverse_payload_json must decode to a JSON object")
        if not isinstance(self.target_summary, str) or not self.target_summary.strip():
            raise ValueError("UndoLogEntry.target_summary must be non-empty")
        if not isinstance(self.rolled_back, bool):
            raise ValueError("UndoLogEntry.rolled_back must be a boolean")
        if self.rolled_back_at_epoch is not None and (
            not is_finite_number(self.rolled_back_at_epoch)
            or self.rolled_back_at_epoch < 0
        ):
            raise ValueError(
                "UndoLogEntry.rolled_back_at_epoch must be None or finite non-negative"
            )
        if self.rolled_back != (self.rolled_back_at_epoch is not None):
            raise ValueError(
                "UndoLogEntry.rolled_back_at_epoch must be set iff rolled_back is True"
            )


class RollupStoreError(Exception):
    """Base exception for all Seam 2 (RollupStore) persistence failures."""
