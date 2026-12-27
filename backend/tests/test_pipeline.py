"""Kit 4 test harness: window contract + SummaryPipeline & smoke CLI acceptance tests.

How to use in L1: Guided mode:
- `WindowContractTest` passes immediately (verifies window constants & DI seam).
- `SummaryPipelineTest` fails with `NotImplementedError` until you implement
  `SummaryPipeline.build_summary` in `pihole_lens/pipeline.py`.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import tracemalloc
import unittest
from pathlib import Path

from pihole_lens import cli
from pihole_lens.contracts import Category, QueryDisposition, QueryEvent
from pihole_lens.domain.categorizer import CategoryRuleSet, TrieDomainCategorizer
from pihole_lens.pipeline import WINDOW_SECONDS, SummaryPipeline
from tests.fixtures.pihole_v6_samples import FakePiHoleApiAdapter

DEFAULT_RULES_PATH = (
    Path(__file__).resolve().parent.parent / "pihole_lens" / "data" / "default_rules.json"
)


class _SpyNoFetchAdapter(FakePiHoleApiAdapter):
    """Fails immediately if SummaryPipeline fetches before validating window."""

    def fetch_queries_since(
        self,
        since_epoch: float,
        limit: int = 500,
    ) -> list[QueryEvent]:
        raise AssertionError("fetch_queries_since must not be called for invalid window")


class WindowContractTest(unittest.TestCase):
    def test_window_seconds_matches_supported_windows(self) -> None:
        self.assertEqual(set(WINDOW_SECONDS.keys()), {"1h", "24h", "7d"})
        self.assertEqual(WINDOW_SECONDS["1h"], 3600)
        self.assertEqual(WINDOW_SECONDS["24h"], 86400)
        self.assertEqual(WINDOW_SECONDS["7d"], 7 * 86400)
        with self.assertRaises(TypeError):
            WINDOW_SECONDS["30d"] = 30 * 86400  # type: ignore[index]

    def test_pipeline_accepts_any_adapter_and_categorizer_seams(self) -> None:
        rules = CategoryRuleSet.from_json_file(DEFAULT_RULES_PATH)
        pipeline = SummaryPipeline(
            adapter=FakePiHoleApiAdapter(),
            categorizer=TrieDomainCategorizer(rules),
        )
        self.assertIsInstance(pipeline, SummaryPipeline)


class SummaryPipelineTest(unittest.TestCase):
    def setUp(self) -> None:
        rules = CategoryRuleSet.from_json_file(DEFAULT_RULES_PATH)
        self.categorizer = TrieDomainCategorizer(rules)

    def test_build_summary_aggregates_totals_and_sorts_categories_deterministically(self) -> None:
        events = [
            QueryEvent(
                query_id=1,
                timestamp_epoch=1735000001.0,
                domain="ads.doubleclick.net",
                query_type="A",
                client_ip="192.168.1.10",
                client_name=None,
                disposition=QueryDisposition.BLOCKED,
                raw_status="GRAVITY",
            ),
            QueryEvent(
                query_id=2,
                timestamp_epoch=1735000002.0,
                domain="track.taboola.com",
                query_type="A",
                client_ip="192.168.1.11",
                client_name=None,
                disposition=QueryDisposition.BLOCKED,
                raw_status="REGEX",
            ),
            QueryEvent(
                query_id=3,
                timestamp_epoch=1735000003.0,
                domain="store.steampowered.com",
                query_type="HTTPS",
                client_ip="192.168.1.12",
                client_name=None,
                disposition=QueryDisposition.ALLOWED,
                raw_status="CACHE",
            ),
            QueryEvent(
                query_id=4,
                timestamp_epoch=1735000004.0,
                domain="mystery.home.example",
                query_type="A",
                client_ip="192.168.1.13",
                client_name=None,
                disposition=QueryDisposition.ALLOWED,
                raw_status="FORWARDED",
            ),
        ]
        pipeline = SummaryPipeline(FakePiHoleApiAdapter(events), self.categorizer)
        snapshot = pipeline.build_summary(window="24h", since_epoch=1735000000.0)

        self.assertEqual(snapshot.window, "24h")
        self.assertEqual(snapshot.total_queries, 4)
        self.assertEqual(snapshot.blocked_queries, 2)
        self.assertEqual(
            [
                (c.category, c.total_queries, c.blocked_queries)
                for c in snapshot.categories
            ],
            [
                (Category.ADS_TRACKERS, 2, 2),
                (Category.GAMING, 1, 0),
                (Category.UNCATEGORIZED, 1, 0),
            ],
        )

    def test_build_summary_handles_empty_batch(self) -> None:
        pipeline = SummaryPipeline(FakePiHoleApiAdapter([]), self.categorizer)
        snapshot = pipeline.build_summary(window="1h", since_epoch=0.0)

        self.assertEqual(snapshot.window, "1h")
        self.assertEqual(snapshot.total_queries, 0)
        self.assertEqual(snapshot.blocked_queries, 0)
        self.assertEqual(snapshot.categories, ())

    def test_build_summary_rejects_invalid_window_before_calling_adapter(self) -> None:
        pipeline = SummaryPipeline(_SpyNoFetchAdapter(), self.categorizer)
        with self.assertRaises(ValueError):
            pipeline.build_summary(window="30d", since_epoch=0.0)

    def test_cli_mock_smoke_outputs_valid_json_summary(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = cli.main(["--mock", "--window", "24h"])

        self.assertEqual(code, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["window"], "24h")
        self.assertEqual(data["total_queries"], 3)
        self.assertEqual(data["blocked_queries"], 1)
        self.assertEqual(len(data["categories"]), 3)

    def test_breakfix_regressions_pipeline_guards_cli_errors_and_tracemalloc(self) -> None:
        # 4a: SummaryPipeline validates since_epoch and limit before touching adapter.
        pipeline = SummaryPipeline(_SpyNoFetchAdapter(), self.categorizer)
        with self.assertRaises(ValueError):
            pipeline.build_summary("1h", float("nan"))
        with self.assertRaises(ValueError):
            pipeline.build_summary("1h", 0.0, limit=True)

        # 3a: _SmokeMockAdapter matches HttpPiHoleApiAdapter numeric boundary checks.
        mock = cli._SmokeMockAdapter()
        with self.assertRaisesRegex(ValueError, "since_epoch"):
            mock.fetch_queries_since(since_epoch=float("nan"), limit=5)
        with self.assertRaisesRegex(ValueError, "limit"):
            mock.fetch_queries_since(since_epoch=0.0, limit=True)

        # 1a + 2a: Invalid --limit returns 1 cleanly and stops tracemalloc.
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            code = cli.main(["--mock", "--limit", "0", "--measure-mem"])
        self.assertEqual(code, 1)
        self.assertIn("--limit", err_buf.getvalue())
        self.assertFalse(tracemalloc.is_tracing())

        # 1a + 2a: Invalid --base-url returns 1 cleanly without leaking tracemalloc.
        prev_pw = os.environ.get("PIHOLE_PASSWORD")
        os.environ["PIHOLE_PASSWORD"] = "dummy"
        try:
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                code = cli.main(["--base-url", "not-a-url", "--measure-mem"])
        finally:
            if prev_pw is None:
                os.environ.pop("PIHOLE_PASSWORD", None)
            else:
                os.environ["PIHOLE_PASSWORD"] = prev_pw
        self.assertEqual(code, 1)
        self.assertIn("base_url", err_buf.getvalue())
        self.assertFalse(tracemalloc.is_tracing())

        # 1a: Caller-owned tracemalloc session stays active after cli.main returns.
        tracemalloc.start()
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                code = cli.main(["--mock", "--measure-mem"])
            self.assertEqual(code, 0)
            self.assertTrue(tracemalloc.is_tracing())
        finally:
            if tracemalloc.is_tracing():
                tracemalloc.stop()


if __name__ == "__main__":
    unittest.main()
