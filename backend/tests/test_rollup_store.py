"""Sprint 2 — Kit 1 tests: RollupStore seam & SqliteRollupStore WAL persistence."""

from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from pihole_lens.contracts import (
    Category,
    CategoryCount,
    QueryDisposition,
    QueryEvent,
    RollupStoreError,
    UndoLogEntry,
)
from pihole_lens.storage.rollup_store import (
    BUCKET_SECONDS,
    DEFAULT_RETENTION_SECONDS,
    RollupStore,
    SqliteRollupStore,
)


def _make_event(
    query_id: int,
    timestamp_epoch: float,
    domain: str,
    client_ip: str,
    *,
    client_name: str | None = None,
    blocked: bool = False,
) -> QueryEvent:
    return QueryEvent(
        query_id=query_id,
        timestamp_epoch=timestamp_epoch,
        domain=domain,
        query_type="A",
        client_ip=client_ip,
        client_name=client_name,
        disposition=QueryDisposition.BLOCKED if blocked else QueryDisposition.ALLOWED,
        raw_status="GRAVITY" if blocked else "FORWARDED",
    )


class SqliteRollupStoreTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "nested" / "rollups.db"

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_enables_wal_mode_and_persists_across_reopen(self) -> None:
        now = 1735000000.0
        with SqliteRollupStore(self.db_path) as store:
            self.assertIsInstance(store, RollupStore)
            row = store._conn.execute("PRAGMA journal_mode").fetchone()
            self.assertEqual(str(row[0]).lower(), "wal")

            count = store.ingest_events([
                (_make_event(1, now - 10, "ads.doubleclick.net", "192.168.1.10", client_name="tv.lan", blocked=True), Category.ADS_TRACKERS),
                (_make_event(2, now - 5, "store.steampowered.com", "192.168.1.20", client_name="pc.lan", blocked=False), Category.GAMING),
            ])
            self.assertEqual(count, 2)
            store.set_cursor("last_poll_epoch", now - 5)

        with SqliteRollupStore(self.db_path) as reopened:
            summary = reopened.query_summary("1h", now_epoch=now)
            self.assertEqual(summary.total_queries, 2)
            self.assertEqual(summary.blocked_queries, 1)
            self.assertEqual(reopened.get_cursor("last_poll_epoch"), now - 5)
            self.assertIsNone(reopened.get_cursor("missing"))

    def test_window_and_client_filtering_in_query_summary(self) -> None:
        now = 1735700000.0
        events = [
            (_make_event(1, now - 60, "ads.doubleclick.net", "192.168.1.10", client_name="tv.lan", blocked=True), Category.ADS_TRACKERS),
            (_make_event(2, now - 7200, "telemetry.microsoft.com", "192.168.1.10", client_name=None, blocked=False), Category.TELEMETRY),
            (_make_event(3, now - 2 * 86400, "netflix.com", "192.168.1.20", client_name="phone.lan", blocked=False), Category.STREAMING),
            (_make_event(4, now - 10 * 86400, "old.example.com", "192.168.1.30", blocked=False), Category.UNCATEGORIZED),
        ]
        with SqliteRollupStore(self.db_path) as store:
            store.ingest_events(events)

            s_1h = store.query_summary("1h", now_epoch=now)
            self.assertEqual(s_1h.total_queries, 1)
            self.assertEqual(s_1h.blocked_queries, 1)
            self.assertEqual(s_1h.categories, (CategoryCount(Category.ADS_TRACKERS, 1, 1),))

            s_24h = store.query_summary("24h", now_epoch=now)
            self.assertEqual(s_24h.total_queries, 2)
            self.assertEqual(s_24h.blocked_queries, 1)

            s_7d = store.query_summary("7d", now_epoch=now)
            self.assertEqual(s_7d.total_queries, 3)

            s_client = store.query_summary("7d", now_epoch=now, client_ip="192.168.1.20")
            self.assertEqual(s_client.total_queries, 1)
            self.assertEqual(s_client.categories, (CategoryCount(Category.STREAMING, 1, 0),))

    def test_top_clients_and_latest_non_null_hostname_retention(self) -> None:
        now = 1735700000.0
        with SqliteRollupStore(self.db_path) as store:
            store.ingest_events([
                (_make_event(1, now - 100, "a.example", "192.168.1.10", client_name="old-tv.lan"), Category.STREAMING),
                (_make_event(2, now - 50, "b.example", "192.168.1.10", client_name=None, blocked=True), Category.ADS_TRACKERS),
                (_make_event(3, now - 40, "c.example", "192.168.1.20", client_name="laptop.lan"), Category.GAMING),
                (_make_event(4, now - 30, "d.example", "192.168.1.10", client_name="living-tv.lan"), Category.STREAMING),
            ])
            clients = store.query_top_clients("1h", now_epoch=now, limit=10)
            self.assertEqual(len(clients), 2)
            self.assertEqual(clients[0].client_ip, "192.168.1.10")
            self.assertEqual(clients[0].client_name, "living-tv.lan")
            self.assertEqual(clients[0].total_queries, 3)
            self.assertEqual(clients[0].blocked_queries, 1)
            self.assertEqual(clients[1].client_ip, "192.168.1.20")
            self.assertEqual(clients[1].total_queries, 1)

    def test_prune_expired_removes_only_stale_buckets(self) -> None:
        now = 1735700000.0
        with SqliteRollupStore(self.db_path) as store:
            store.ingest_events([
                (_make_event(1, now - DEFAULT_RETENTION_SECONDS - 2 * BUCKET_SECONDS, "old.example", "192.168.1.10"), Category.UNCATEGORIZED),
                (_make_event(2, now - 120, "fresh.example", "192.168.1.20"), Category.GAMING),
            ])
            deleted = store.prune_expired(now_epoch=now)
            self.assertEqual(deleted, 1)
            remaining = store.query_summary("7d", now_epoch=now)
            self.assertEqual(remaining.total_queries, 1)
            self.assertEqual(remaining.categories[0].category, Category.GAMING)

    def test_undo_log_bounded_retention_and_idempotent_rollback(self) -> None:
        with SqliteRollupStore(self.db_path, max_undo_entries=2) as store:
            ids: list[int] = []
            for idx in range(3):
                saved = store.record_undo(
                    UndoLogEntry(
                        entry_id=None,
                        created_at_epoch=1735700000.0 + idx,
                        action="add_rule",
                        inverse_method="DELETE",
                        inverse_endpoint=f"/api/domains/deny/exact/rule-{idx}.example",
                        inverse_payload_json=json.dumps({"domain": f"rule-{idx}.example"}),
                        target_summary=f"Blocked rule-{idx}.example",
                    )
                )
                assert saved.entry_id is not None
                ids.append(saved.entry_id)

            entries = store.list_undo_entries(limit=10)
            self.assertEqual([e.entry_id for e in entries], [ids[2], ids[1]])

            self.assertTrue(store.mark_rolled_back(ids[2], 1735700050.0))
            self.assertFalse(store.mark_rolled_back(ids[2], 1735700060.0))
            self.assertFalse(store.mark_rolled_back(99999, 1735700060.0))

            updated = store.list_undo_entries(limit=1)[0]
            self.assertTrue(updated.rolled_back)
            self.assertEqual(updated.rolled_back_at_epoch, 1735700050.0)

    def test_validation_and_closed_store_guards(self) -> None:
        with self.assertRaises(ValueError):
            SqliteRollupStore(self.db_path, max_undo_entries=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            UndoLogEntry(
                entry_id=None,
                created_at_epoch=10.0,
                action="add_rule",
                inverse_method="DELETE",
                inverse_endpoint="http://evil.example/api/domains",
                inverse_payload_json="{}",
                target_summary="bad endpoint",
            )
        with self.assertRaises(ValueError):
            UndoLogEntry(
                entry_id=None,
                created_at_epoch=10.0,
                action="add_rule",
                inverse_method="DELETE",
                inverse_endpoint="/api/domains/deny/exact/a.example",
                inverse_payload_json="{not json",
                target_summary="bad json",
            )

        store = SqliteRollupStore(self.db_path)
        with self.assertRaises(ValueError):
            store.query_summary("30d", now_epoch=100.0)
        with self.assertRaises(ValueError):
            store.query_summary("1h", now_epoch=float("nan"))
        with self.assertRaises(ValueError):
            store.set_cursor("last_poll", float("inf"))
        store.close()
        store.close()  # Idempotent close.
        with self.assertRaises(RollupStoreError):
            store.query_summary("1h", now_epoch=100.0)

    def test_kit1_breakfix_regressions_dedupe_bounds_undo_and_client_metadata(self) -> None:
        now = 1735700000.0
        # 2a: UndoLogEntry rejects traversal, encoded traversal, fragments, non-object JSON, and state mismatch.
        for bad_kwargs in (
            dict(entry_id=None, created_at_epoch=1.0, action="add_rule", inverse_method="DELETE", inverse_endpoint="/api/../etc/passwd", inverse_payload_json="{}", target_summary="x"),
            dict(entry_id=None, created_at_epoch=1.0, action="add_rule", inverse_method="DELETE", inverse_endpoint="/api/%2e%2e/etc", inverse_payload_json="{}", target_summary="x"),
            dict(entry_id=None, created_at_epoch=1.0, action="add_rule", inverse_method="DELETE", inverse_endpoint="/api/domains?x=1#y", inverse_payload_json="{}", target_summary="x"),
            dict(entry_id=None, created_at_epoch=1.0, action="add_rule", inverse_method="DELETE", inverse_endpoint="/api/domains/deny/exact/a.com", inverse_payload_json="[]", target_summary="x"),
            dict(entry_id=None, created_at_epoch=1.0, action="add_rule", inverse_method="DELETE", inverse_endpoint="/api/domains/deny/exact/a.com", inverse_payload_json="{}", target_summary="x", rolled_back=True, rolled_back_at_epoch=None),
            dict(entry_id=None, created_at_epoch=1.0, action="add_rule", inverse_method="DELETE", inverse_endpoint="/api/domains/deny/exact/a.com", inverse_payload_json="{}", target_summary="x", rolled_back=False, rolled_back_at_epoch=5.0),
        ):
            with self.assertRaises(ValueError):
                UndoLogEntry(**bad_kwargs)

        with SqliteRollupStore(self.db_path) as store:
            # 1a: Duplicate query_id across overlapping polls is deduplicated atomically.
            ev = _make_event(500, now - 10, "ads.doubleclick.net", " 192.168.1.9 ", client_name="new-name.lan", blocked=True)
            self.assertEqual(ev.client_ip, "192.168.1.9")  # 5a
            self.assertEqual(store.ingest_events([(ev, Category.ADS_TRACKERS)]), 1)
            self.assertEqual(store.ingest_events([(ev, Category.ADS_TRACKERS)]), 0)

            # 3a: Out-of-order older event must not overwrite newer client_name.
            older = _make_event(501, now - 100, "a.example", "192.168.1.9", client_name="stale-old-name.lan")
            self.assertEqual(store.ingest_events([(older, Category.UNCATEGORIZED)]), 1)
            top = store.query_top_clients("1h", now_epoch=now)
            self.assertEqual(top[0].client_name, "new-name.lan")

            # 4a: Future-dated events are excluded by upper bucket bound.
            future = _make_event(502, now + 86400, "future.example", "192.168.1.9")
            self.assertEqual(store.ingest_events([(future, Category.GAMING)]), 1)
            summary = store.query_summary("1h", now_epoch=now, client_ip="192.168.1.9")
            self.assertEqual(summary.total_queries, 2)
            self.assertEqual(summary.blocked_queries, 1)

            # 6a: Non-QueryEvent raises ValueError instead of AttributeError.
            with self.assertRaises(ValueError):
                store.ingest_events([("not-an-event", Category.GAMING)])  # type: ignore[list-item]


if __name__ == "__main__":
    unittest.main()
