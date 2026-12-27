"""Kit 4: SummaryPipeline — Thin Auth -> Fetch -> Categorize vertical slice (Code Joinery).

Why this seam exists (ARCHITECTURE.md §2, DEC-006):
- Orchestrates Seam 1 (PiHoleApiAdapter) and DomainCategorizer into a single
  SummarySnapshot read model without coupling either module to the other or
  to any HTTP/CLI transport.
- Dependency injection via constructor keeps offline testing and future
  RollupStore caching drop-in replacements.

L1: Guided Ownership:
- `WINDOW_SECONDS` and the `SummaryPipeline` signature are the seam contracts.
- `SummaryPipeline` is the adopted vertical-slice orchestrator behind this seam.
"""

from __future__ import annotations

from types import MappingProxyType

from pihole_lens.adapters.pihole_api import PiHoleApiAdapter
from pihole_lens.contracts import (
    Category,
    CategoryCount,
    QueryDisposition,
    SummarySnapshot,
    is_finite_number,
)
from pihole_lens.domain.categorizer import DomainCategorizer

# Canonical summary window durations matching ARCHITECTURE.md §3 (/api/v1/summary).
WINDOW_SECONDS: MappingProxyType[str, int] = MappingProxyType({
    "1h": 3600,
    "24h": 86400,
    "7d": 7 * 86400,
})


class SummaryPipeline:
    """Connects a PiHoleApiAdapter and DomainCategorizer into SummarySnapshot."""

    def __init__(
        self,
        adapter: PiHoleApiAdapter,
        categorizer: DomainCategorizer,
    ) -> None:
        self._adapter = adapter
        self._categorizer = categorizer

    def build_summary(
        self,
        window: str,
        since_epoch: float,
        limit: int = 500,
    ) -> SummarySnapshot:
        """Fetch queries since `since_epoch`, classify them, and aggregate totals.

        Preconditions:
            - `window` must be one of `WINDOW_SECONDS` keys ("1h", "24h", "7d").
              Validate fail-fast BEFORE calling `self._adapter.fetch_queries_since`
              so invalid inputs never trigger unnecessary network I/O.
        Postconditions:
            - Categories with zero queries are omitted.
            - `categories` are sorted deterministically by `(-total_queries, category.value)`.
            - `blocked_queries` counts only events where
              `event.disposition == QueryDisposition.BLOCKED`.
        """
        if window not in WINDOW_SECONDS:
            raise ValueError(f"Unsupported summary window: {window!r}")
        if not is_finite_number(since_epoch) or since_epoch < 0:
            raise ValueError("since_epoch must be finite and non-negative")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise ValueError("limit must be a positive integer")

        events = self._adapter.fetch_queries_since(
            since_epoch=since_epoch,
            limit=limit,
        )

        total_queries = 0
        blocked_queries = 0
        # Map each observed Category -> [total_queries, blocked_queries] in O(1) memory (<= 7 keys).
        counts: dict[Category, list[int]] = {}

        for event in events:
            total_queries += 1
            is_blocked = event.disposition == QueryDisposition.BLOCKED
            if is_blocked:
                blocked_queries += 1

            category = self._categorizer.categorize_event(event)
            bucket = counts.get(category)
            if bucket is None:
                counts[category] = [1, 1 if is_blocked else 0]
            else:
                bucket[0] += 1
                if is_blocked:
                    bucket[1] += 1

        categories = tuple(
            CategoryCount(
                category=category,
                total_queries=totals[0],
                blocked_queries=totals[1],
            )
            for category, totals in sorted(
                counts.items(),
                key=lambda item: (-item[1][0], item[0].value),
            )
        )

        return SummarySnapshot(
            window=window,
            total_queries=total_queries,
            blocked_queries=blocked_queries,
            categories=categories,
        )
