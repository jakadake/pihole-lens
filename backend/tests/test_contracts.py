"""Contract & seam verification tests (must pass immediately in Kit 2)."""

from __future__ import annotations

import dataclasses
import unittest

from pihole_lens.adapters.pihole_api import HttpPiHoleApiAdapter, PiHoleApiAdapter
from pihole_lens.contracts import (
    Category,
    CategoryCount,
    PiHoleAuthError,
    PiHoleSession,
    QueryDisposition,
    QueryEvent,
    SummarySnapshot,
)
from tests.fixtures.pihole_v6_samples import FakePiHoleApiAdapter, sample_query_events


class ContractInvariantsTest(unittest.TestCase):
    def test_category_enum_matches_architecture_spec(self) -> None:
        expected = {
            "Gaming",
            "Telemetry",
            "Ads/Trackers",
            "Streaming",
            "Social",
            "System/OS",
            "Uncategorized",
        }
        self.assertEqual({c.value for c in Category}, expected)

    def test_query_event_is_immutable_and_rejects_blank_domain(self) -> None:
        event = sample_query_events()[0]
        with self.assertRaises(dataclasses.FrozenInstanceError):
            event.domain = "mutated.example.com"  # type: ignore[misc]

        with self.assertRaises(ValueError):
            QueryEvent(
                query_id=1,
                timestamp_epoch=100.0,
                domain="   ",
                query_type="A",
                client_ip="192.168.1.1",
                client_name=None,
                disposition=QueryDisposition.ALLOWED,
                raw_status="FORWARDED",
            )

    def test_pihole_session_rejects_empty_sid(self) -> None:
        with self.assertRaises(ValueError):
            PiHoleSession(sid="", csrf="abc", expires_at_epoch=100.0)

    def test_summary_snapshot_rejects_invalid_window_or_impossible_counts(self) -> None:
        with self.assertRaises(ValueError):
            SummarySnapshot(
                window="30d",
                total_queries=10,
                blocked_queries=2,
                categories=(),
            )
        with self.assertRaises(ValueError):
            CategoryCount(
                category=Category.ADS_TRACKERS,
                total_queries=5,
                blocked_queries=6,
            )

    def test_cross_kit_breakfix_regressions_session_counts_and_domain_disclosure(self) -> None:
        # 2a: PiHoleSession rejects CR/LF, tab, space, DEL, non-ASCII control, and unicode space in sid.
        for bad_sid in ("abc\r\nX-Evil: 1", "abc def", "abc\tdef", "abc\x7f", "a\u0085b", "a\u00a0b"):
            with self.assertRaises(ValueError):
                PiHoleSession(sid=bad_sid, csrf="c", expires_at_epoch=100.0)

        # 4a: CategoryCount & SummarySnapshot reject booleans, duplicates, and mismatched totals.
        with self.assertRaises(ValueError):
            CategoryCount(category=Category.GAMING, total_queries=True, blocked_queries=False)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            SummarySnapshot(
                window="24h",
                total_queries=True,  # type: ignore[arg-type]
                blocked_queries=False,  # type: ignore[arg-type]
                categories=(),
            )
        with self.assertRaises(ValueError):
            SummarySnapshot(
                window="24h",
                total_queries=5,
                blocked_queries=3,
                categories=(
                    CategoryCount(Category.GAMING, 2, 1),
                    CategoryCount(Category.GAMING, 3, 2),
                ),
            )
        with self.assertRaises(ValueError):
            SummarySnapshot(
                window="24h",
                total_queries=999,
                blocked_queries=0,
                categories=(CategoryCount(Category.GAMING, 2, 1),),
            )

        # 5b: QueryEvent rejects bool query_id and auto-normalizes domain with suspect-data disclosure.
        with self.assertRaises(ValueError):
            QueryEvent(
                query_id=True,  # type: ignore[arg-type]
                timestamp_epoch=10.0,
                domain="example.com",
                query_type="A",
                client_ip="192.168.1.1",
                client_name=None,
                disposition=QueryDisposition.ALLOWED,
                raw_status="CACHE",
            )
        with self.assertLogs("pihole_lens.contracts", level="WARNING") as cm:
            event = QueryEvent(
                query_id=7,
                timestamp_epoch=10.0,
                domain="  FOO.Example.COM.  ",
                query_type="A",
                client_ip="192.168.1.1",
                client_name=None,
                disposition=QueryDisposition.ALLOWED,
                raw_status="CACHE",
            )
        self.assertEqual(event.domain, "foo.example.com")
        self.assertTrue(any("data is suspect" in msg for msg in cm.output))


class SeamContractTest(unittest.TestCase):
    def test_http_adapter_validates_constructor_preconditions(self) -> None:
        self.assertTrue(issubclass(HttpPiHoleApiAdapter, PiHoleApiAdapter))
        with self.assertRaises(ValueError):
            HttpPiHoleApiAdapter(base_url="   ", password="secret")
        with self.assertRaises(ValueError):
            HttpPiHoleApiAdapter(
                base_url="http://127.0.0.1",
                password="secret",
                timeout_seconds=0,
            )

    def test_fake_adapter_satisfies_cursor_and_auth_contract(self) -> None:
        adapter = FakePiHoleApiAdapter(sample_query_events())
        self.assertTrue(adapter.health_check())
        filtered = adapter.fetch_queries_since(since_epoch=1735000012.0, limit=10)
        self.assertEqual([e.query_id for e in filtered], [1002, 1003])
        adapter.close_session()

    def test_fake_adapter_surfaces_auth_error(self) -> None:
        adapter = FakePiHoleApiAdapter(fail_auth=True)
        with self.assertRaises(PiHoleAuthError):
            adapter.authenticate()


if __name__ == "__main__":
    unittest.main()
