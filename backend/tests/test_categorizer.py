"""Kit 3 test harness: CategoryRuleSet loader + adversarial DomainCategorizer tests.

How to use in L1: Guided mode:
- `CategoryRuleSetLoaderTest` passes immediately (verifies the bundled JSON contract).
- `TrieDomainCategorizerTest` fails with `NotImplementedError` until you implement
  `TrieDomainCategorizer` in `pihole_lens/domain/categorizer.py`.
"""

from __future__ import annotations

import unittest
from pathlib import Path

from pihole_lens.contracts import Category, QueryDisposition, QueryEvent
from pihole_lens.domain.categorizer import CategoryRuleSet, TrieDomainCategorizer

DEFAULT_RULES_PATH = (
    Path(__file__).resolve().parent.parent / "pihole_lens" / "data" / "default_rules.json"
)


class CategoryRuleSetLoaderTest(unittest.TestCase):
    def test_default_rules_json_loads_all_active_categories(self) -> None:
        rules = CategoryRuleSet.from_json_file(DEFAULT_RULES_PATH)
        expected_active = {
            Category.GAMING,
            Category.TELEMETRY,
            Category.ADS_TRACKERS,
            Category.STREAMING,
            Category.SOCIAL,
            Category.SYSTEM_OS,
        }
        self.assertEqual(set(rules.suffix_rules.keys()), expected_active)
        self.assertIn("steampowered.com", rules.suffix_rules[Category.GAMING])
        self.assertIn("telemetry", rules.keyword_rules[Category.TELEMETRY])


class TrieDomainCategorizerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.rules = CategoryRuleSet.from_json_file(DEFAULT_RULES_PATH)

    def test_exact_and_subdomain_suffix_matching(self) -> None:
        cat = TrieDomainCategorizer(self.rules)
        self.assertEqual(cat.categorize("steampowered.com"), Category.GAMING)
        self.assertEqual(cat.categorize("store.steampowered.com"), Category.GAMING)
        self.assertEqual(cat.categorize("a.b.c.doubleclick.net"), Category.ADS_TRACKERS)
        self.assertEqual(cat.categorize("r3---sn.googlevideo.com"), Category.STREAMING)

    def test_label_boundary_prevents_partial_suffix_spoofing(self) -> None:
        """`evilsteampowered.com` MUST NOT match `steampowered.com`."""
        cat = TrieDomainCategorizer(self.rules)
        self.assertEqual(cat.categorize("evilsteampowered.com"), Category.UNCATEGORIZED)
        self.assertEqual(cat.categorize("notdoubleclick.net"), Category.UNCATEGORIZED)

    def test_longest_suffix_wins_over_parent_domain(self) -> None:
        """`metrics.icloud.com` (Telemetry) must beat `icloud.com` (System/OS)."""
        cat = TrieDomainCategorizer(self.rules)
        self.assertEqual(cat.categorize("icloud.com"), Category.SYSTEM_OS)
        self.assertEqual(cat.categorize("metrics.icloud.com"), Category.TELEMETRY)
        self.assertEqual(cat.categorize("eu.metrics.icloud.com"), Category.TELEMETRY)

    def test_defensive_normalization_and_empty_inputs(self) -> None:
        cat = TrieDomainCategorizer(self.rules)
        self.assertEqual(cat.categorize("  STORE.STEAMPOWERED.COM. "), Category.GAMING)
        self.assertEqual(cat.categorize(""), Category.UNCATEGORIZED)
        self.assertEqual(cat.categorize("   "), Category.UNCATEGORIZED)
        self.assertEqual(cat.categorize("..."), Category.UNCATEGORIZED)

    def test_keyword_fallback_only_when_no_suffix_matches(self) -> None:
        cat = TrieDomainCategorizer(self.rules)
        self.assertEqual(
            cat.categorize("telemetry.unknown-vendor.example"),
            Category.TELEMETRY,
        )
        # Suffix match must win over keyword fallback even if domain contains "metrics".
        self.assertEqual(
            cat.categorize("metrics.steampowered.com"),
            Category.GAMING,
        )

    def test_categorize_event_adapter(self) -> None:
        cat = TrieDomainCategorizer(self.rules)
        event = QueryEvent(
            query_id=42,
            timestamp_epoch=1735000000.0,
            domain="cdn.discord.com",
            query_type="A",
            client_ip="192.168.1.20",
            client_name="desktop.lan",
            disposition=QueryDisposition.ALLOWED,
            raw_status="FORWARDED",
        )
        self.assertEqual(cat.categorize_event(event), Category.SOCIAL)

    def test_breakfix_regressions_token_boundary_immutability_and_conflicts(self) -> None:
        cat = TrieDomainCategorizer(self.rules)
        # 1a: Token-boundary keyword matching prevents partial-word false positives.
        self.assertEqual(cat.categorize("backtracker.example"), Category.UNCATEGORIZED)
        self.assertEqual(cat.categorize("antimetrics.example"), Category.UNCATEGORIZED)
        self.assertEqual(cat.categorize("eu-metrics.vendor.example"), Category.TELEMETRY)

        # 4a: Multiple trailing dots are malformed (RFC 1035 allows at most one root dot).
        self.assertEqual(cat.categorize("steampowered.com..."), Category.UNCATEGORIZED)

        # 2a + 3a: Direct CategoryRuleSet normalizes keywords and blocks post-init mutation.
        direct = CategoryRuleSet(
            suffix_rules={},
            keyword_rules={Category.TELEMETRY: ("Telemetry",)},
        )
        self.assertEqual(
            TrieDomainCategorizer(direct).categorize("telemetry.foo.example"),
            Category.TELEMETRY,
        )
        with self.assertRaises(TypeError):
            direct.keyword_rules[Category.GAMING] = ("evil",)  # type: ignore[index]

        # 5a: Conflicting keyword across categories fails fast at init.
        conflicting = CategoryRuleSet(
            suffix_rules={},
            keyword_rules={
                Category.TELEMETRY: ("metrics",),
                Category.ADS_TRACKERS: ("Metrics",),
            },
        )
        with self.assertRaises(ValueError):
            TrieDomainCategorizer(conflicting)


if __name__ == "__main__":
    unittest.main()
