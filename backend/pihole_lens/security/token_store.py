"""Hashed bearer token persistence behind a thin TokenStore seam (DEC-004).

Security invariants:
- Plaintext bearer tokens (256-bit `secrets.token_urlsafe(32)`) are returned ONCE
  at pairing time and NEVER persisted to disk, logged, or exposed via list_devices().
- SQLite stores only a short lookup prefix, a per-token 16-byte random salt, and
  SHA-256(salt || token_bytes), verified via constant-time `hmac.compare_digest`.
- Revoking a device token isolates compromise to that single phone without touching
  the local Pi-hole admin password.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import threading
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path

from pihole_lens.contracts import is_finite_number

_TOKEN_PREFIX_LEN = 8
_MAX_DEVICE_LABEL_LEN = 128


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_device_label(device_label: str) -> str:
    """Validate and normalize a paired mobile device label."""
    if not isinstance(device_label, str):
        raise ValueError("device_label must be a string")
    cleaned = device_label.strip()
    if not cleaned:
        raise ValueError("device_label must be non-empty")
    if len(cleaned) > _MAX_DEVICE_LABEL_LEN:
        raise ValueError(f"device_label must be at most {_MAX_DEVICE_LABEL_LEN} characters")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ValueError("device_label must not contain control characters")
    return cleaned


def _hash_token(salt: bytes, raw_token: str) -> str:
    return hashlib.sha256(salt + raw_token.encode("utf-8")).hexdigest()


class SecurityStoreError(Exception):
    """Base exception for TokenStore persistence failures."""


@dataclass(frozen=True, slots=True)
class PairedDevice:
    """Public metadata for a paired mobile client (never contains token or hash)."""

    token_id: int
    device_label: str
    created_at_epoch: float
    last_used_epoch: float | None
    revoked: bool

    def __post_init__(self) -> None:
        if not _is_strict_int(self.token_id) or self.token_id <= 0:
            raise ValueError("PairedDevice.token_id must be a positive integer")
        if not isinstance(self.device_label, str) or not self.device_label.strip():
            raise ValueError("PairedDevice.device_label must be non-empty")
        if not is_finite_number(self.created_at_epoch) or self.created_at_epoch < 0:
            raise ValueError("PairedDevice.created_at_epoch must be finite and non-negative")
        if self.last_used_epoch is not None and (
            not is_finite_number(self.last_used_epoch) or self.last_used_epoch < 0
        ):
            raise ValueError("PairedDevice.last_used_epoch must be None or finite non-negative")
        if not isinstance(self.revoked, bool):
            raise ValueError("PairedDevice.revoked must be a boolean")


class TokenStore(ABC):
    """Thin seam for issuing, verifying, listing, and revoking hashed bearer tokens."""

    @abstractmethod
    def issue_token(
        self,
        device_label: str,
        now_epoch: float | None = None,
    ) -> tuple[PairedDevice, str]:
        """Mint a 256-bit bearer token, persist only its salted hash, return (device, plaintext)."""

    @abstractmethod
    def verify_token(
        self,
        raw_token: str,
        now_epoch: float | None = None,
    ) -> PairedDevice | None:
        """Verify a bearer token in constant time. Returns PairedDevice or None."""

    @abstractmethod
    def revoke_token(self, token_id: int) -> bool:
        """Idempotently revoke a paired device token. Returns True iff transitioned."""

    @abstractmethod
    def list_devices(self) -> tuple[PairedDevice, ...]:
        """Return paired device metadata ordered newest-first (never exposes secrets)."""

    @abstractmethod
    def close(self) -> None:
        """Release underlying storage handles idempotently."""


class SqliteTokenStore(TokenStore):
    """SQLite WAL token store surviving Pi reboots with minimal RAM/SD footprint."""

    def __init__(self, db_path: Path | str) -> None:
        raw_path = str(db_path).strip()
        if not raw_path:
            raise ValueError("db_path must be non-empty")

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
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute("PRAGMA synchronous = NORMAL")
            self._conn.execute("PRAGMA temp_store = MEMORY")
            self._conn.execute("PRAGMA cache_size = -1000")
            self._conn.execute("PRAGMA busy_timeout = 5000")
            with self._conn:
                self._conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS paired_tokens (
                        token_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        device_label TEXT NOT NULL,
                        token_prefix TEXT NOT NULL,
                        token_salt BLOB NOT NULL,
                        token_hash TEXT NOT NULL,
                        created_at_epoch REAL NOT NULL,
                        last_used_epoch REAL,
                        revoked INTEGER NOT NULL DEFAULT 0
                    )
                    """
                )
                self._conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_paired_tokens_prefix
                    ON paired_tokens (token_prefix)
                    WHERE revoked = 0
                    """
                )
        except sqlite3.Error as exc:
            raise SecurityStoreError(f"Failed to initialize SqliteTokenStore: {exc}") from exc

    def _ensure_open(self) -> None:
        if self._closed:
            raise SecurityStoreError("TokenStore is closed")

    @staticmethod
    def _resolve_now(now_epoch: float | None) -> float:
        if now_epoch is None:
            return time.time()
        if not is_finite_number(now_epoch) or now_epoch < 0:
            raise ValueError("now_epoch must be finite and non-negative")
        return float(now_epoch)

    def issue_token(
        self,
        device_label: str,
        now_epoch: float | None = None,
    ) -> tuple[PairedDevice, str]:
        cleaned_label = validate_device_label(device_label)
        created_at = self._resolve_now(now_epoch)

        raw_token = secrets.token_urlsafe(32)
        prefix = raw_token[:_TOKEN_PREFIX_LEN]
        salt = secrets.token_bytes(16)
        digest = _hash_token(salt, raw_token)

        with self._lock:
            self._ensure_open()
            try:
                with self._conn:
                    cursor = self._conn.execute(
                        """
                        INSERT INTO paired_tokens (
                            device_label,
                            token_prefix,
                            token_salt,
                            token_hash,
                            created_at_epoch,
                            last_used_epoch,
                            revoked
                        )
                        VALUES (?, ?, ?, ?, ?, NULL, 0)
                        """,
                        (cleaned_label, prefix, salt, digest, created_at),
                    )
                    token_id = int(cursor.lastrowid)
            except sqlite3.Error as exc:
                raise SecurityStoreError(f"Failed to issue bearer token: {exc}") from exc

        device = PairedDevice(
            token_id=token_id,
            device_label=cleaned_label,
            created_at_epoch=created_at,
            last_used_epoch=None,
            revoked=False,
        )
        return device, raw_token

    def verify_token(
        self,
        raw_token: str,
        now_epoch: float | None = None,
    ) -> PairedDevice | None:
        if not isinstance(raw_token, str) or len(raw_token) < _TOKEN_PREFIX_LEN:
            return None
        if any(not (0x21 <= ord(ch) <= 0x7E) for ch in raw_token):
            return None

        resolved_now = self._resolve_now(now_epoch)
        prefix = raw_token[:_TOKEN_PREFIX_LEN]

        with self._lock:
            self._ensure_open()
            try:
                rows = self._conn.execute(
                    """
                    SELECT token_id,
                           device_label,
                           token_salt,
                           token_hash,
                           created_at_epoch,
                           last_used_epoch
                    FROM paired_tokens
                    WHERE token_prefix = ? AND revoked = 0
                    """,
                    (prefix,),
                ).fetchall()

                matched_row: sqlite3.Row | None = None
                for row in rows:
                    expected_hash = str(row["token_hash"])
                    candidate_hash = _hash_token(bytes(row["token_salt"]), raw_token)
                    if hmac.compare_digest(expected_hash, candidate_hash):
                        matched_row = row
                        break

                if matched_row is None:
                    return None

                token_id = int(matched_row["token_id"])
                prev_used = (
                    float(matched_row["last_used_epoch"])
                    if matched_row["last_used_epoch"] is not None
                    else None
                )
                # Throttle last_used_epoch writes to once per 60s to minimize SD writes.
                if prev_used is None or (resolved_now - prev_used) >= 60.0:
                    with self._conn:
                        self._conn.execute(
                            "UPDATE paired_tokens SET last_used_epoch = ? WHERE token_id = ?",
                            (resolved_now, token_id),
                        )
                    effective_used = resolved_now
                else:
                    effective_used = prev_used

                return PairedDevice(
                    token_id=token_id,
                    device_label=str(matched_row["device_label"]),
                    created_at_epoch=float(matched_row["created_at_epoch"]),
                    last_used_epoch=effective_used,
                    revoked=False,
                )
            except sqlite3.Error as exc:
                raise SecurityStoreError(f"Failed to verify bearer token: {exc}") from exc

    def revoke_token(self, token_id: int) -> bool:
        if not _is_strict_int(token_id) or token_id <= 0:
            raise ValueError("token_id must be a positive integer")

        with self._lock:
            self._ensure_open()
            try:
                with self._conn:
                    cursor = self._conn.execute(
                        "UPDATE paired_tokens SET revoked = 1 WHERE token_id = ? AND revoked = 0",
                        (token_id,),
                    )
                return cursor.rowcount == 1
            except sqlite3.Error as exc:
                raise SecurityStoreError(f"Failed to revoke token: {exc}") from exc

    def list_devices(self) -> tuple[PairedDevice, ...]:
        with self._lock:
            self._ensure_open()
            try:
                rows = self._conn.execute(
                    """
                    SELECT token_id,
                           device_label,
                           created_at_epoch,
                           last_used_epoch,
                           revoked
                    FROM paired_tokens
                    ORDER BY token_id DESC
                    """
                ).fetchall()
            except sqlite3.Error as exc:
                raise SecurityStoreError(f"Failed to list paired devices: {exc}") from exc

        return tuple(
            PairedDevice(
                token_id=int(row["token_id"]),
                device_label=str(row["device_label"]),
                created_at_epoch=float(row["created_at_epoch"]),
                last_used_epoch=(
                    float(row["last_used_epoch"])
                    if row["last_used_epoch"] is not None
                    else None
                ),
                revoked=bool(row["revoked"]),
            )
            for row in rows
        )

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._conn.close()

    def __enter__(self) -> SqliteTokenStore:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()
