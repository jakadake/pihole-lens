"""Zero-dependency smoke CLI for the Sprint 1 backend vertical slice.

Security invariant (DEC-004):
- Live mode reads the Pi-hole admin password exclusively from an environment
  variable (`--password-env`, default `PIHOLE_PASSWORD`). There is intentionally
  NO `--password` CLI flag so secrets never leak into shell history or `ps`.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import tracemalloc
from pathlib import Path

from pihole_lens.adapters.pihole_api import HttpPiHoleApiAdapter, PiHoleApiAdapter
from pihole_lens.contracts import (
    PiHoleAdapterError,
    PiHoleSession,
    QueryDisposition,
    QueryEvent,
    is_finite_number,
)
from pihole_lens.domain.categorizer import CategoryRuleSet, TrieDomainCategorizer
from pihole_lens.pipeline import WINDOW_SECONDS, SummaryPipeline

_DEFAULT_RULES_PATH = Path(__file__).resolve().parent / "data" / "default_rules.json"


class _SmokeMockAdapter(PiHoleApiAdapter):
    """Self-contained offline adapter for `--mock` smoke runs (no tests/ import)."""

    def __init__(self) -> None:
        self._session: PiHoleSession | None = None

    def authenticate(self) -> PiHoleSession:
        self._session = PiHoleSession(
            sid="mock-smoke-sid",
            csrf="mock-smoke-csrf",
            expires_at_epoch=time.time() + 300.0,
        )
        return self._session

    def fetch_queries_since(
        self,
        since_epoch: float,
        limit: int = 500,
    ) -> list[QueryEvent]:
        if not is_finite_number(since_epoch) or since_epoch < 0:
            raise ValueError("since_epoch must be finite and non-negative")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise ValueError("limit must be a positive integer")
        if self._session is None:
            self.authenticate()

        now = time.time()
        base_time = max(since_epoch, now - 60.0)
        events = [
            QueryEvent(
                query_id=1,
                timestamp_epoch=base_time + 1.0,
                domain="telemetry.example.com",
                query_type="A",
                client_ip="192.168.1.42",
                client_name="living-room-tv.lan",
                disposition=QueryDisposition.ALLOWED,
                raw_status="FORWARDED",
            ),
            QueryEvent(
                query_id=2,
                timestamp_epoch=base_time + 2.0,
                domain="ads.doubleclick.net",
                query_type="AAAA",
                client_ip="192.168.1.55",
                client_name="pixel-phone.lan",
                disposition=QueryDisposition.BLOCKED,
                raw_status="GRAVITY",
            ),
            QueryEvent(
                query_id=3,
                timestamp_epoch=base_time + 3.0,
                domain="store.steampowered.com",
                query_type="HTTPS",
                client_ip="192.168.1.10",
                client_name=None,
                disposition=QueryDisposition.ALLOWED,
                raw_status="CACHE",
            ),
        ]
        return [e for e in events if e.timestamp_epoch >= since_epoch][:limit]

    def health_check(self) -> bool:
        return True

    def close_session(self) -> None:
        self._session = None


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pihole-lens-smoke",
        description="Run the Pi-hole Lens Sprint 1 Auth -> Fetch -> Categorize smoke slice.",
    )
    parser.add_argument(
        "--window",
        choices=("1h", "24h", "7d"),
        default="24h",
        help="Rollup window to query.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=500,
        help="Maximum number of query events to fetch.",
    )
    parser.add_argument(
        "--mock",
        action="store_true",
        help="Use built-in offline mock query events instead of contacting Pi-hole v6.",
    )
    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1",
        help="Local Pi-hole v6 base URL (live mode only).",
    )
    parser.add_argument(
        "--password-env",
        default="PIHOLE_PASSWORD",
        help="Environment variable holding the Pi-hole admin password (live mode only).",
    )
    parser.add_argument(
        "--measure-mem",
        action="store_true",
        help="Print current and peak Python allocation (KB) via tracemalloc to stderr.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    started_tracing = False
    if args.measure_mem and not tracemalloc.is_tracing():
        tracemalloc.start()
        started_tracing = True

    adapter: PiHoleApiAdapter | None = None
    try:
        if args.limit <= 0:
            print("error: --limit must be a positive integer", file=sys.stderr)
            return 1

        if args.mock:
            adapter = _SmokeMockAdapter()
        else:
            password = os.environ.get(args.password_env, "")
            if not password:
                print(
                    f"error: environment variable {args.password_env!r} is not set",
                    file=sys.stderr,
                )
                return 1
            adapter = HttpPiHoleApiAdapter(base_url=args.base_url, password=password)

        rules = CategoryRuleSet.from_json_file(_DEFAULT_RULES_PATH)
        categorizer = TrieDomainCategorizer(rules)
        pipeline = SummaryPipeline(adapter=adapter, categorizer=categorizer)
        since_epoch = max(0.0, time.time() - WINDOW_SECONDS[args.window])

        snapshot = pipeline.build_summary(
            window=args.window,
            since_epoch=since_epoch,
            limit=args.limit,
        )
    except (ValueError, PiHoleAdapterError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        if adapter is not None:
            adapter.close_session()
        if args.measure_mem:
            current_bytes, peak_bytes = tracemalloc.get_traced_memory()
            print(
                f"tracemalloc: current={current_bytes / 1024:.1f} KiB, "
                f"peak={peak_bytes / 1024:.1f} KiB",
                file=sys.stderr,
            )
        if started_tracing:
            tracemalloc.stop()

    payload = {
        "window": snapshot.window,
        "total_queries": snapshot.total_queries,
        "blocked_queries": snapshot.blocked_queries,
        "categories": [
            {
                "category": item.category.value,
                "total_queries": item.total_queries,
                "blocked_queries": item.blocked_queries,
            }
            for item in snapshot.categories
        ],
    }
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
