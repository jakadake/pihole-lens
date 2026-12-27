"""Kit 3: DomainCategorizer — Deterministic local domain classifier (Code Joinery).

Why this seam exists (ARCHITECTURE.md §2):
- Classifies DNS query domains strictly offline using bundled local rule sets
  (zero external lookups, zero cloud telemetry, constant-memory suffix trie).
- Keeps categorization pure and stateless so RollupStore and RecommendationEngine
  can re-classify or swap rule packs without touching PiHoleApiAdapter.

L1: Guided Ownership:
- `DomainCategorizer` (ABC) and `CategoryRuleSet` are the seam contracts.
- `TrieDomainCategorizer` is the adopted reversed-label suffix trie + token-boundary
  keyword classifier behind `DomainCategorizer`.
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from pihole_lens.contracts import Category, QueryEvent


@dataclass(frozen=True, slots=True)
class CategoryRuleSet:
    """Immutable local suffix & keyword rules loaded from JSON.

    Invariants:
    - `suffix_rules` maps each Category to normalized domain suffixes
      (lowercase, no leading/trailing dots), e.g. `steampowered.com`.
    - `keyword_rules` maps each Category to fallback tokens checked ONLY
      when no suffix matches (e.g. `"telemetry"`, `"metrics"`).
    - Both mappings are copied into read-only MappingProxyType instances at
      init so external mutation cannot cause split-brain state against a
      compiled TrieDomainCategorizer.
    """

    suffix_rules: Mapping[Category, tuple[str, ...]]
    keyword_rules: Mapping[Category, tuple[str, ...]]

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "suffix_rules",
            MappingProxyType({cat: tuple(vals) for cat, vals in self.suffix_rules.items()}),
        )
        object.__setattr__(
            self,
            "keyword_rules",
            MappingProxyType({cat: tuple(vals) for cat, vals in self.keyword_rules.items()}),
        )

    @classmethod
    def from_json_file(cls, path: Path) -> CategoryRuleSet:
        """Load and validate a bundled local rule-set JSON file."""
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Rule set JSON root must be an object")

        suffix_raw = raw.get("suffixes", {})
        keyword_raw = raw.get("keywords", {})
        if not isinstance(suffix_raw, dict) or not isinstance(keyword_raw, dict):
            raise ValueError("Rule set JSON must contain 'suffixes' and 'keywords' objects")

        suffix_rules: dict[Category, tuple[str, ...]] = {}
        for cat_name, domains in suffix_raw.items():
            category = Category(cat_name)
            if not isinstance(domains, list):
                raise ValueError(f"Suffix list for {cat_name!r} must be a JSON array")
            cleaned = tuple(
                d.strip().lower().strip(".")
                for d in domains
                if isinstance(d, str) and d.strip().strip(".")
            )
            suffix_rules[category] = cleaned

        keyword_rules: dict[Category, tuple[str, ...]] = {}
        for cat_name, keywords in keyword_raw.items():
            category = Category(cat_name)
            if not isinstance(keywords, list):
                raise ValueError(f"Keyword list for {cat_name!r} must be a JSON array")
            cleaned = tuple(
                k.strip().lower()
                for k in keywords
                if isinstance(k, str) and k.strip()
            )
            keyword_rules[category] = cleaned

        return cls(suffix_rules=suffix_rules, keyword_rules=keyword_rules)


class DomainCategorizer(ABC):
    """Thin 2-method seam for mapping normalized domains to canonical Categories."""

    @abstractmethod
    def categorize(self, domain: str) -> Category:
        """Classify a domain string into a canonical Category.

        Invariants:
            - Must normalize input defensively (strip, lowercase, strip trailing '.').
            - Blank, whitespace-only, or unparseable input returns Category.UNCATEGORIZED
              (never raises).
            - Suffix matching MUST respect DNS label boundaries:
              `steampowered.com` matches `store.steampowered.com` and `steampowered.com`,
              but NEVER `evilsteampowered.com`.
            - Longest-suffix-wins: if both `example.com` (System/OS) and
              `ads.example.com` (Ads/Trackers) exist, `sub.ads.example.com`
              MUST return Ads/Trackers.
            - Keyword fallback runs ONLY when no suffix matches.
        """

    def categorize_event(self, event: QueryEvent) -> Category:
        """Convenience seam adapter for classifying a QueryEvent."""
        return self.categorize(event.domain)


class _TrieNode:
    """Compact reversed-label trie node (slots minimize per-node RAM on Pi Zero 2 W)."""

    __slots__ = ("children", "category")

    def __init__(self) -> None:
        self.children: dict[str, _TrieNode] = {}
        self.category: Category | None = None


class TrieDomainCategorizer(DomainCategorizer):
    """Reversed-label suffix trie + keyword fallback classifier.

    Why a reversed-label trie instead of regex or `str.endswith` loops:
    - Reversing DNS labels (`ads.example.com` -> `['com', 'example', 'ads']`)
      gives O(number of labels) lookup (~3–5 dict lookups per query) with zero
      ReDoS risk and minimal RAM overhead on the Pi Zero 2 W.
    """

    def __init__(self, rules: CategoryRuleSet) -> None:
        self._root = _TrieNode()
        self._keyword_index: dict[str, Category] = {}

        for category, suffixes in rules.suffix_rules.items():
            for raw_suffix in suffixes:
                normalized = raw_suffix.strip().lower().strip(".")
                if not normalized:
                    continue
                labels = normalized.split(".")
                if any(not label for label in labels):
                    raise ValueError(f"Malformed suffix rule with empty label: {raw_suffix!r}")

                node = self._root
                for label in reversed(labels):
                    child = node.children.get(label)
                    if child is None:
                        child = _TrieNode()
                        node.children[label] = child
                    node = child

                if node.category is not None and node.category != category:
                    raise ValueError(
                        f"Conflicting suffix rule {normalized!r}: "
                        f"{node.category.value} vs {category.value}"
                    )
                node.category = category

        for category, keywords in rules.keyword_rules.items():
            for raw_keyword in keywords:
                normalized_kw = raw_keyword.strip().lower()
                if not normalized_kw:
                    continue
                existing = self._keyword_index.get(normalized_kw)
                if existing is not None and existing != category:
                    raise ValueError(
                        f"Conflicting keyword rule {normalized_kw!r}: "
                        f"{existing.value} vs {category.value}"
                    )
                self._keyword_index[normalized_kw] = category

    def categorize(self, domain: str) -> Category:
        if not isinstance(domain, str):
            return Category.UNCATEGORIZED

        # RFC 1035 allows at most one trailing DNS root dot; multiple dots are malformed.
        normalized = domain.strip().lower().removesuffix(".")
        if not normalized:
            return Category.UNCATEGORIZED

        labels = normalized.split(".")
        if any(not label for label in labels):
            return Category.UNCATEGORIZED

        # Walk deepest matching reversed label so more specific suffixes win
        # (e.g. metrics.icloud.com -> Telemetry beats icloud.com -> System/OS).
        node = self._root
        best_match: Category | None = None
        for label in reversed(labels):
            node = node.children.get(label)
            if node is None:
                break
            if node.category is not None:
                best_match = node.category

        if best_match is not None:
            return best_match

        # Token-boundary keyword fallback prevents partial-word false positives
        # (e.g. backtracker.example or notdoubleclick.net).
        for label in labels:
            for token in label.replace("_", "-").split("-"):
                matched = self._keyword_index.get(token)
                if matched is not None:
                    return matched

        return Category.UNCATEGORIZED
