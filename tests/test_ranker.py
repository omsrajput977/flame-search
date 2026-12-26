"""Offline unit tests for ranker.py using synthetic in-memory fixtures."""

from __future__ import annotations

import importlib.util
import re
import sys
import types
import unittest
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


@dataclass
class _StubSearchHit:
    url: str
    title: str
    snippet: str
    source_kind: str = "web"
    date: str | None = None
    rank_hint: int = 0


def _stub_extract_iso_date(text: str) -> str | None:
    if not text:
        return None
    iso_match = re.search(r"\b(\d{4}-\d{2}-\d{2})\b", text)
    if iso_match:
        return iso_match.group(1)
    for fmt in ("%B %d, %Y", "%B %d %Y", "%b %d, %Y", "%b %d %Y"):
        word_match = re.search(r"\b([A-Za-z]+\s+\d{1,2},?\s+\d{4})\b", text)
        if not word_match:
            return None
        try:
            return datetime.strptime(word_match.group(1), fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return None


def _load_ranker_offline() -> types.ModuleType:
    """Load ranker.py with temporary stubs so fetcher.py and slicer.py are never executed."""
    fetcher_stub = types.ModuleType("fetcher")
    fetcher_stub.SearchHit = _StubSearchHit

    slicer_stub = types.ModuleType("slicer")
    slicer_stub.extract_iso_date = _stub_extract_iso_date

    saved = {name: sys.modules.get(name) for name in ("fetcher", "slicer")}
    sys.modules["fetcher"] = fetcher_stub
    sys.modules["slicer"] = slicer_stub
    try:
        spec = importlib.util.spec_from_file_location("ranker_offline", ROOT / "ranker.py")
        if spec is None or spec.loader is None:
            raise RuntimeError("Could not load ranker.py spec")
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        return module
    finally:
        for name, previous in saved.items():
            if previous is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = previous


ranker = _load_ranker_offline()


class TestRankerOffline(unittest.TestCase):
    def test_date_and_freshness_filtering(self) -> None:
        today = datetime.now(timezone.utc).date()
        recent_date = (today - timedelta(days=5)).isoformat()
        stale_date = (today - timedelta(days=120)).isoformat()

        stale_hit = _StubSearchHit(
            url="https://docs.python.org/3/whatsnew/old-notes.html",
            title="Python release notes",
            snippet="Python release notes for an older release.",
            date=stale_date,
            rank_hint=0,
        )
        fresh_hit = _StubSearchHit(
            url="https://docs.python.org/3/whatsnew/new-notes.html",
            title="Python release notes",
            snippet="Python release notes for the current release.",
            date=recent_date,
            rank_hint=1,
        )

        fresh_results = ranker.rank_search_hits(
            [stale_hit, fresh_hit],
            query="Python release notes",
            freshness={"max_age_days": 30},
        )
        self.assertEqual(len(fresh_results), 1)
        self.assertEqual(fresh_results[0]["url"], fresh_hit.url)
        self.assertEqual(fresh_results[0]["date"], recent_date)
        self.assertIn("within 30d", fresh_results[0]["why"])

        after_cutoff_hit = _StubSearchHit(
            url="https://example.org/widget/after",
            title="Widget API changelog",
            snippet="Widget API changelog updates.",
            date="2025-06-15",
            rank_hint=0,
        )
        before_cutoff_hit = _StubSearchHit(
            url="https://example.org/widget/before",
            title="Widget API changelog",
            snippet="Widget API changelog updates.",
            date="2025-01-10",
            rank_hint=1,
        )

        cutoff_results = ranker.rank_search_hits(
            [after_cutoff_hit, before_cutoff_hit],
            query="Widget API changelog as of 2025-03-01",
        )
        self.assertEqual(len(cutoff_results), 2)
        self.assertEqual(cutoff_results[0]["url"], before_cutoff_hit.url)
        self.assertEqual(cutoff_results[1]["url"], after_cutoff_hit.url)
        self.assertIn("after cutoff (2025-06-15)", cutoff_results[1]["why"])

    def test_seo_demotion(self) -> None:
        spam_hit = _StubSearchHit(
            url="https://best-deals.example.com/top-postgres",
            title="Top 10 Best PostgreSQL Guides for 2026",
            snippet="We may earn a commission from affiliate links. Ultimate guide for PostgreSQL.",
            rank_hint=0,
        )
        primary_hit = _StubSearchHit(
            url="https://www.postgresql.org/docs/current/",
            title="PostgreSQL Documentation",
            snippet="Official PostgreSQL reference documentation.",
            rank_hint=3,
        )

        spam_trust, spam_reasons = ranker.compute_domain_trust(
            spam_hit.url,
            spam_hit.title,
            spam_hit.snippet,
            spam_hit.source_kind,
        )
        self.assertLess(spam_trust, 0.2)
        self.assertIn("demoted listicle/affiliate", spam_reasons)

        results = ranker.rank_search_hits([spam_hit, primary_hit], query="PostgreSQL")
        self.assertEqual(len(results), 2)
        self.assertEqual(results[0]["url"], primary_hit.url)
        self.assertGreater(results[0]["trust"], results[1]["trust"])
        self.assertIn("demoted listicle/affiliate", results[1]["why"])

    def test_role_conditioned_ranking(self) -> None:
        pricing_hit = _StubSearchHit(
            url="https://cloud.google.com/run/pricing",
            title="Cloud Run pricing",
            snippet="Cloud Run monthly billing cost, free tier quota, and USD pricing.",
            rank_hint=0,
        )
        security_hit = _StubSearchHit(
            url="https://cloud.google.com/run/security",
            title="Cloud Run security",
            snippet="Cloud Run security isolation, gVisor sandbox, KMS encryption, and tenant boundary.",
            rank_hint=0,
        )

        finance_results = ranker.rank_search_hits(
            [security_hit, pricing_hit],
            query="Cloud Run",
            role="finance",
        )
        self.assertEqual(len(finance_results), 2)
        self.assertEqual(finance_results[0]["url"], pricing_hit.url)
        self.assertIn("finance/pricing relevance", finance_results[0]["why"])

        security_results = ranker.rank_search_hits(
            [pricing_hit, security_hit],
            query="Cloud Run",
            role="security",
        )
        self.assertEqual(len(security_results), 2)
        self.assertEqual(security_results[0]["url"], security_hit.url)
        self.assertIn("security/isolation relevance", security_results[0]["why"])


if __name__ == "__main__":
    unittest.main()
