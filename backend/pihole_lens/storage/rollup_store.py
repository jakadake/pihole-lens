"""Seam 2: RollupStore — Embedded SQLite WAL persistence for rollups & undo history.

Why this seam exists (DEC-003):
- Stores pre-aggregated 5-minute traffic buckets instead of raw query logs so
  Pi-hole Lens stays inside the Raspberry Pi Zero 2 W RAM envelope and limits
  SD card write amplification.
- Isolates all SQL and schema choices behind `RollupStore` so a future backend
  rewrite or alternative storage engine is drop-in.

Simulated L3: Sovereign implementation note:
- Uses Python stdlib `sqlite3` (zero external dependencies) with WAL mode,
  `synchronous = NORMAL`, in-memory temp tables, and a bounded 2 MB page cache.
- All database access is serialized through an `RLock` for safe sharing between
  the background polling thread and the local HTTPS server threads.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Sequence
from pathlib import Path

from pihole_lens.contracts import (
    Category,
    CategoryCount,
    ClientCount,
    QueryDisposition,
    QueryEvent,
    RollupStoreError,
    SummarySnapshot,
    UndoLogEntry,
    is_finite_number,
)
from pihole_lens.pipeline import WINDOW_SECONDS

# 5-minute buckets balance chart resolution against SQLite row count and SD writes.
BUCKET_SECONDS = 300
DEFAULT_RETENTION_SECONDS = 7 * 86400


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class RollupStore(ABC):
    """Thin boundary for pre-aggregated DNS rollups, cursors, and rollback history."""

    @abstractmethod
    def ingest_events(self, events: Sequence[tuple[QueryEvent, Category]]) -> int:
        """Persist pre-aggregated bucket deltas and latest client metadata.

        Returns the number of QueryEvent items ingested.
        """

    @abstractmethod
    def query_summary(
        self,
        window: str,
        now_epoch: float | None = None,
        client_ip: str | None = None,
    ) -> SummarySnapshot:
        """Return aggregated category totals for `window`, optionally scoped to one client."""

    @abstractmethod
    def query_top_clients(
        self,
        window: str,
        now_epoch: float | None = None,
        limit: int = 20,
    ) -> tuple[ClientCount, ...]:
        """Return clients ranked by descending query volume within `window`."""

    @abstractmethod
    def record_undo(self, entry: UndoLogEntry) -> UndoLogEntry:
        """Persist an inverse mutation entry and enforce bounded `undo_log` retention."""

    @abstractmethod
    def list_undo_entries(self, limit: int = 50) -> tuple[UndoLogEntry, ...]:
        """Return recent undo log entries ordered newest-first."""

    @abstractmethod
    def mark_rolled_back(self, entry_id: int, rolled_back_at_epoch: float) -> bool:
        """Mark an undo entry as rolled back once. Returns True iff state transitioned."""

    @abstractmethod
    def get_cursor(self, key: str) -> float | None:
        """Retrieve a persisted monotonic cursor value, or None if absent."""

    @abstractmethod
    def set_cursor(self, key: str, value: float) -> None:
        """Persist a monotonic cursor value atomically."""

    @abstractmethod
    def prune_expired(
        self,
        now_epoch: float | None = None,
        retention_seconds: int = DEFAULT_RETENTION_SECONDS,
    ) -> int:
        """Delete rollup buckets older than retention cutoff. Returns deleted row count."""

    @abstractmethod
    def close(self) -> None:
        """Release underlying storage handles idempotently."""


class SqliteRollupStore(RollupStore):
    """Stdlib SQLite WAL implementation tuned for 512 MB RAM and low SD wear."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        max_undo_entries: int = 100,
    ) -> None:
        if not _is_strict_int(max_undo_entries) or max_undo_entries <= 0:
            raise ValueError("max_undo_entries must be a positive integer")

        raw_path = str(db_path).strip()
        if not raw_path:
            raise ValueError("db_path must be non-empty")

        self._db_path = raw_path
        self._max_undo_entries = max_undo_entries
        self._lock = threading.RLock()
        self._closed = False

        if raw_path != ":memory:":
            parent = Path(raw_path).expanduser().resolve().parent
            parent.mkdir(parents=True, exist_ok=True)

        try:
            self._conn = sqlite3.connect(
                raw_path,
                timeout=5.0,
                check_same_thread=False,
            )
            self._conn.row_factory = sqlite3.Row
            self._configure_pragmas()
            self._init_schema()
        except sqlite3.Error as exc:
            raise RollupStoreError(f"Failed to initialize SQLite RollupStore: {exc}") from exc

    def _configure_pragmas(self) -> None:
        # WAL + NORMAL avoids fsync per transaction while preserving crash consistency.
        # Negative cache_size sets an exact ~2 MB cap for the Pi Zero 2 W RAM budget.
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA synchronous = NORMAL")
        self._conn.execute("PRAGMA temp_store = MEMORY")
        self._conn.execute("PRAGMA cache_size = -2000")
        self._conn.execute("PRAGMA busy_timeout = 5000")
        self._conn.execute("PRAGMA wal_autocheckpoint = 200")

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS rollup_buckets (
                    bucket_epoch INTEGER NOT NULL,
                    client_ip TEXT NOT NULL,
                    category TEXT NOT NULL,
                    total_queries INTEGER NOT NULL,
                    blocked_queries INTEGER NOT NULL,
                    PRIMARY KEY (bucket_epoch, client_ip, category)
                )
                """
            )
            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_rollup_buckets_epoch
                ON rollup_buckets (bucket_epoch)
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS clients (
                    client_ip TEXT PRIMARY KEY,
                    client_name TEXT,
                    last_seen_epoch REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS undo_log (
                    entry_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at_epoch REAL NOT NULL,
                    action TEXT NOT NULL,
                    inverse_method TEXT NOT NULL,
                    inverse_endpoint TEXT NOT NULL,
                    inverse_payload_json TEXT NOT NULL,
                    target_summary TEXT NOT NULL,
                    rolled_back INTEGER NOT NULL DEFAULT 0,
                    rolled_back_at_epoch REAL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cursors (
                    key TEXT PRIMARY KEY,
                    value REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS seen_events (
                    query_id INTEGER PRIMARY KEY,
                    timestamp_epoch REAL NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_seen_events_ts
                ON seen_events (timestamp_epoch)
                """
            )

    def _ensure_open(self) -> None:
        if self._closed:
            raise RollupStoreError("RollupStore is closed")

    @staticmethod
    def _resolve_now(now_epoch: float | None) -> float:
        if now_epoch is None:
            return time.time()
        if not is_finite_number(now_epoch) or now_epoch < 0:
            raise ValueError("now_epoch must be finite and non-negative")
        return float(now_epoch)

    @staticmethod
    def _cutoff_bucket(window: str, now_epoch: float) -> int:
        if window not in WINDOW_SECONDS:
            raise ValueError(f"Unsupported summary window: {window!r}")
        cutoff = now_epoch - WINDOW_SECONDS[window]
        return int(cutoff // BUCKET_SECONDS) * BUCKET_SECONDS

    def ingest_events(self, events: Sequence[tuple[QueryEvent, Category]]) -> int:
        if not events:
            with self._lock:
                self._ensure_open()
            return 0

        validated: list[tuple[QueryEvent, Category]] = []
        for event, category in events:
            if not isinstance(event, QueryEvent):
                raise ValueError(f"Expected QueryEvent instance, got {event!r}")
            if not isinstance(category, Category):
                raise ValueError(f"Expected Category instance, got {category!r}")
            validated.append((event, category))

        ingested_count = 0
        with self._lock:
            self._ensure_open()
            try:
                with self._conn:
                    # Deduplicate by query_id atomically inside the same transaction so
                    # overlapping >= since_epoch poll windows never double-count events.
                    bucket_deltas: dict[tuple[int, str, str], list[int]] = {}
                    client_updates: dict[str, tuple[str | None, float]] = {}

                    for event, category in validated:
                        cursor = self._conn.execute(
                            """
                            INSERT OR IGNORE INTO seen_events (query_id, timestamp_epoch)
                            VALUES (?, ?)
                            """,
                            (event.query_id, event.timestamp_epoch),
                        )
                        if cursor.rowcount != 1:
                            continue

                        ingested_count += 1
                        client_ip = event.client_ip.strip()
                        bucket_epoch = int(event.timestamp_epoch // BUCKET_SECONDS) * BUCKET_SECONDS
                        key = (bucket_epoch, client_ip, category.value)
                        is_blocked = 1 if event.disposition == QueryDisposition.BLOCKED else 0
                        delta = bucket_deltas.get(key)
                        if delta is None:
                            bucket_deltas[key] = [1, is_blocked]
                        else:
                            delta[0] += 1
                            delta[1] += is_blocked

                        prev = client_updates.get(client_ip)
                        if prev is None:
                            client_updates[client_ip] = (event.client_name, event.timestamp_epoch)
                        else:
                            prev_name, prev_seen = prev
                            latest_seen = max(prev_seen, event.timestamp_epoch)
                            if event.client_name is not None and event.timestamp_epoch >= prev_seen:
                                latest_name = event.client_name
                            else:
                                latest_name = prev_name if prev_name is not None else event.client_name
                            client_updates[client_ip] = (latest_name, latest_seen)

                    if bucket_deltas:
                        bucket_rows = [
                            (bucket_epoch, client_ip, category_val, counts[0], counts[1])
                            for (bucket_epoch, client_ip, category_val), counts in bucket_deltas.items()
                        ]
                        client_rows = [
                            (client_ip, info[0], info[1])
                            for client_ip, info in client_updates.items()
                        ]
                        self._conn.executemany(
                            """
                            INSERT INTO rollup_buckets (
                                bucket_epoch, client_ip, category, total_queries, blocked_queries
                            )
                            VALUES (?, ?, ?, ?, ?)
                            ON CONFLICT(bucket_epoch, client_ip, category) DO UPDATE SET
                                total_queries = total_queries + excluded.total_queries,
                                blocked_queries = blocked_queries + excluded.blocked_queries
                            """,
                            bucket_rows,
                        )
                        self._conn.executemany(
                            """
                            INSERT INTO clients (client_ip, client_name, last_seen_epoch)
                            VALUES (?, ?, ?)
                            ON CONFLICT(client_ip) DO UPDATE SET
                                client_name = CASE
                                    WHEN excluded.last_seen_epoch >= clients.last_seen_epoch
                                    THEN COALESCE(excluded.client_name, clients.client_name)
                                    ELSE COALESCE(clients.client_name, excluded.client_name)
                                END,
                                last_seen_epoch = MAX(clients.last_seen_epoch, excluded.last_seen_epoch)
                            """,
                            client_rows,
                        )
            except sqlite3.Error as exc:
                raise RollupStoreError(f"Failed to ingest rollup events: {exc}") from exc

        return ingested_count

    def query_summary(
        self,
        window: str,
        now_epoch: float | None = None,
        client_ip: str | None = None,
    ) -> SummarySnapshot:
        resolved_now = self._resolve_now(now_epoch)
        cutoff_bucket = self._cutoff_bucket(window, resolved_now)
        max_bucket = int(resolved_now // BUCKET_SECONDS) * BUCKET_SECONDS

        if client_ip is not None:
            if not isinstance(client_ip, str) or not client_ip.strip():
                raise ValueError("client_ip must be a non-empty string when provided")
            cleaned_client = client_ip.strip()
        else:
            cleaned_client = None

        with self._lock:
            self._ensure_open()
            try:
                if cleaned_client is None:
                    rows = self._conn.execute(
                        """
                        SELECT category,
                               SUM(total_queries) AS total_queries,
                               SUM(blocked_queries) AS blocked_queries
                        FROM rollup_buckets
                        WHERE bucket_epoch >= ? AND bucket_epoch <= ?
                        GROUP BY category
                        """,
                        (cutoff_bucket, max_bucket),
                    ).fetchall()
                else:
                    rows = self._conn.execute(
                        """
                        SELECT category,
                               SUM(total_queries) AS total_queries,
                               SUM(blocked_queries) AS blocked_queries
                        FROM rollup_buckets
                        WHERE bucket_epoch >= ? AND bucket_epoch <= ? AND client_ip = ?
                        GROUP BY category
                        """,
                        (cutoff_bucket, max_bucket, cleaned_client),
                    ).fetchall()
            except sqlite3.Error as exc:
                raise RollupStoreError(f"Failed to query summary: {exc}") from exc

        category_counts: list[CategoryCount] = []
        total_queries = 0
        blocked_queries = 0
        for row in rows:
            row_total = int(row["total_queries"])
            row_blocked = int(row["blocked_queries"])
            if row_total <= 0:
                continue
            category_counts.append(
                CategoryCount(
                    category=Category(row["category"]),
                    total_queries=row_total,
                    blocked_queries=row_blocked,
                )
            )
            total_queries += row_total
            blocked_queries += row_blocked

        category_counts.sort(key=lambda c: (-c.total_queries, c.category.value))
        return SummarySnapshot(
            window=window,
            total_queries=total_queries,
            blocked_queries=blocked_queries,
            categories=tuple(category_counts),
        )

    def query_top_clients(
        self,
        window: str,
        now_epoch: float | None = None,
        limit: int = 20,
    ) -> tuple[ClientCount, ...]:
        resolved_now = self._resolve_now(now_epoch)
        cutoff_bucket = self._cutoff_bucket(window, resolved_now)
        max_bucket = int(resolved_now // BUCKET_SECONDS) * BUCKET_SECONDS
        if not _is_strict_int(limit) or limit <= 0:
            raise ValueError("limit must be a positive integer")

        with self._lock:
            self._ensure_open()
            try:
                rows = self._conn.execute(
                    """
                    SELECT b.client_ip,
                           c.client_name,
                           SUM(b.total_queries) AS total_queries,
                           SUM(b.blocked_queries) AS blocked_queries
                    FROM rollup_buckets AS b
                    LEFT JOIN clients AS c ON c.client_ip = b.client_ip
                    WHERE b.bucket_epoch >= ? AND b.bucket_epoch <= ?
                    GROUP BY b.client_ip, c.client_name
                    ORDER BY total_queries DESC, b.client_ip ASC
                    LIMIT ?
                    """,
                    (cutoff_bucket, max_bucket, limit),
                ).fetchall()
            except sqlite3.Error as exc:
                raise RollupStoreError(f"Failed to query top clients: {exc}") from exc

        return tuple(
            ClientCount(
                client_ip=str(row["client_ip"]),
                client_name=row["client_name"],
                total_queries=int(row["total_queries"]),
                blocked_queries=int(row["blocked_queries"]),
            )
            for row in rows
        )

    def record_undo(self, entry: UndoLogEntry) -> UndoLogEntry:
        with self._lock:
            self._ensure_open()
            try:
                with self._conn:
                    cursor = self._conn.execute(
                        """
                        INSERT INTO undo_log (
                            created_at_epoch,
                            action,
                            inverse_method,
                            inverse_endpoint,
                            inverse_payload_json,
                            target_summary,
                            rolled_back,
                            rolled_back_at_epoch
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            entry.created_at_epoch,
                            entry.action,
                            entry.inverse_method,
                            entry.inverse_endpoint,
                            entry.inverse_payload_json,
                            entry.target_summary,
                            1 if entry.rolled_back else 0,
                            entry.rolled_back_at_epoch,
                        ),
                    )
                    assigned_id = int(cursor.lastrowid)
                    # Keep undo_log bounded so SD usage cannot grow indefinitely.
                    self._conn.execute(
                        """
                        DELETE FROM undo_log
                        WHERE entry_id NOT IN (
                            SELECT entry_id
                            FROM undo_log
                            ORDER BY entry_id DESC
                            LIMIT ?
                        )
                        """,
                        (self._max_undo_entries,),
                    )
            except sqlite3.Error as exc:
                raise RollupStoreError(f"Failed to record undo log entry: {exc}") from exc

        return UndoLogEntry(
            entry_id=assigned_id,
            created_at_epoch=entry.created_at_epoch,
            action=entry.action,
            inverse_method=entry.inverse_method,
            inverse_endpoint=entry.inverse_endpoint,
            inverse_payload_json=entry.inverse_payload_json,
            target_summary=entry.target_summary,
            rolled_back=entry.rolled_back,
            rolled_back_at_epoch=entry.rolled_back_at_epoch,
        )

    def list_undo_entries(self, limit: int = 50) -> tuple[UndoLogEntry, ...]:
        if not _is_strict_int(limit) or limit <= 0:
            raise ValueError("limit must be a positive integer")

        with self._lock:
            self._ensure_open()
            try:
                rows = self._conn.execute(
                    """
                    SELECT entry_id,
                           created_at_epoch,
                           action,
                           inverse_method,
                           inverse_endpoint,
                           inverse_payload_json,
                           target_summary,
                           rolled_back,
                           rolled_back_at_epoch
                    FROM undo_log
                    ORDER BY entry_id DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            except sqlite3.Error as exc:
                raise RollupStoreError(f"Failed to list undo log entries: {exc}") from exc

        return tuple(
            UndoLogEntry(
                entry_id=int(row["entry_id"]),
                created_at_epoch=float(row["created_at_epoch"]),
                action=str(row["action"]),
                inverse_method=str(row["inverse_method"]),
                inverse_endpoint=str(row["inverse_endpoint"]),
                inverse_payload_json=str(row["inverse_payload_json"]),
                target_summary=str(row["target_summary"]),
                rolled_back=bool(row["rolled_back"]),
                rolled_back_at_epoch=(
                    float(row["rolled_back_at_epoch"])
                    if row["rolled_back_at_epoch"] is not None
                    else None
                ),
            )
            for row in rows
        )

    def mark_rolled_back(self, entry_id: int, rolled_back_at_epoch: float) -> bool:
        if not _is_strict_int(entry_id) or entry_id <= 0:
            raise ValueError("entry_id must be a positive integer")
        if not is_finite_number(rolled_back_at_epoch) or rolled_back_at_epoch < 0:
            raise ValueError("rolled_back_at_epoch must be finite and non-negative")

        with self._lock:
            self._ensure_open()
            try:
                with self._conn:
                    cursor = self._conn.execute(
                        """
                        UPDATE undo_log
                        SET rolled_back = 1, rolled_back_at_epoch = ?
                        WHERE entry_id = ? AND rolled_back = 0
                        """,
                        (float(rolled_back_at_epoch), entry_id),
                    )
                return cursor.rowcount == 1
            except sqlite3.Error as exc:
                raise RollupStoreError(f"Failed to mark undo entry rolled back: {exc}") from exc

    def get_cursor(self, key: str) -> float | None:
        if not isinstance(key, str) or not key.strip():
            raise ValueError("cursor key must be a non-empty string")
        cleaned_key = key.strip()

        with self._lock:
            self._ensure_open()
            try:
                row = self._conn.execute(
                    "SELECT value FROM cursors WHERE key = ?",
                    (cleaned_key,),
                ).fetchone()
            except sqlite3.Error as exc:
                raise RollupStoreError(f"Failed to read cursor {cleaned_key!r}: {exc}") from exc

        return float(row["value"]) if row is not None else None

    def set_cursor(self, key: str, value: float) -> None:
        if not isinstance(key, str) or not key.strip():
            raise ValueError("cursor key must be a non-empty string")
        if not is_finite_number(value) or value < 0:
            raise ValueError("cursor value must be finite and non-negative")
        cleaned_key = key.strip()

        with self._lock:
            self._ensure_open()
            try:
                with self._conn:
                    self._conn.execute(
                        """
                        INSERT INTO cursors (key, value)
                        VALUES (?, ?)
                        ON CONFLICT(key) DO UPDATE SET value = excluded.value
                        """,
                        (cleaned_key, float(value)),
                    )
            except sqlite3.Error as exc:
                raise RollupStoreError(f"Failed to persist cursor {cleaned_key!r}: {exc}") from exc

    def prune_expired(
        self,
        now_epoch: float | None = None,
        retention_seconds: int = DEFAULT_RETENTION_SECONDS,
    ) -> int:
        resolved_now = self._resolve_now(now_epoch)
        if not _is_strict_int(retention_seconds) or retention_seconds <= 0:
            raise ValueError("retention_seconds must be a positive integer")
        cutoff_bucket = int((resolved_now - retention_seconds) // BUCKET_SECONDS) * BUCKET_SECONDS

        with self._lock:
            self._ensure_open()
            try:
                with self._conn:
                    cursor = self._conn.execute(
                        "DELETE FROM rollup_buckets WHERE bucket_epoch < ?",
                        (cutoff_bucket,),
                    )
                    self._conn.execute(
                        "DELETE FROM clients WHERE last_seen_epoch < ?",
                        (resolved_now - retention_seconds,),
                    )
                    self._conn.execute(
                        "DELETE FROM seen_events WHERE timestamp_epoch < ?",
                        (resolved_now - retention_seconds,),
                    )
                return cursor.rowcount
            except sqlite3.Error as exc:
                raise RollupStoreError(f"Failed to prune expired rollups: {exc}") from exc

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._conn.close()

    def __enter__(self) -> SqliteRollupStore:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()
