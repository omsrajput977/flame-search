"""Offline unit tests for slicer.py."""

import unittest

from slicer import COMPACT_PAGE_CHARS, estimate_tokens, parse_html_page, rank_slices


def _build_sample_html() -> str:
    overview = (
        "This report summarizes regional platform adoption, reliability targets, "
        "and capacity planning assumptions across the fiscal year. "
    ) * 6
    architecture = (
        "Services are organized into stateless ingestion workers backed by "
        "partitioned storage nodes and deterministic compaction pipelines. "
    ) * 6
    storage = (
        "Cold snapshots are archived after ninety days while hot indices remain "
        "pinned in memory for predictable tail latency under peak traffic. "
    ) * 4
    summary = (
        "Overall execution met latency goals while keeping operational overhead "
        "bounded across both primary regions. "
    ) * 3
    return f"""<!doctype html>
<html>
  <head><title>Sample Report</title></head>
  <body>
    <main>
      <h1>Overview</h1>
      <p>{overview}</p>
      <h2>Architecture</h2>
      <p>{architecture}</p>
      <h3>Storage</h3>
      <p>{storage}</p>
      <table>
        <caption>Quarterly Results</caption>
        <thead>
          <tr>
            <th rowspan="2">Region</th>
            <th colspan="2">Revenue</th>
            <th></th>
          </tr>
          <tr>
            <th>Q1</th>
            <th>Q2</th>
            <th></th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td>North | East</td>
            <td>120</td>
            <td>150</td>
            <td></td>
          </tr>
          <tr>
            <td>West</td>
            <td>95</td>
            <td>110</td>
            <td></td>
          </tr>
        </tbody>
      </table>
      <h2>Summary</h2>
      <p>{summary}</p>
    </main>
  </body>
</html>
"""


class TestSlicer(unittest.TestCase):
    def setUp(self) -> None:
        self.html = _build_sample_html()
        self.parsed = parse_html_page("https://example.com/report", self.html)

    def test_html_heading_splitting(self) -> None:
        total_chars = sum(len(sl.content) + 2 for sl in self.parsed.slices)
        self.assertGreater(total_chars, COMPACT_PAGE_CHARS)

        self.assertEqual(self.parsed.title, "Sample Report")
        self.assertEqual(
            [(sl.slice_id, sl.kind, sl.title) for sl in self.parsed.slices],
            [
                ("sec-1", "section", "Overview"),
                ("sec-2", "section", "Architecture (Overview)"),
                ("sec-3", "section", "Storage (Architecture)"),
                ("table-1", "table", "Quarterly Results (Storage)"),
                ("sec-4", "section", "Summary (Overview)"),
            ],
        )

        sections = [sl for sl in self.parsed.slices if sl.kind == "section"]
        self.assertTrue(sections[0].content.startswith("# Overview\n\n"))
        self.assertTrue(sections[1].content.startswith("## Architecture\n\n"))
        self.assertTrue(sections[2].content.startswith("### Storage\n\n"))
        self.assertTrue(sections[3].content.startswith("## Summary\n\n"))

    def test_markdown_table_alignment(self) -> None:
        tables = [sl for sl in self.parsed.slices if sl.kind == "table"]
        self.assertEqual(len(tables), 1)
        self.assertEqual(
            tables[0].content,
            "\n".join(
                [
                    "Storage Quarterly Results",
                    "| Region | Revenue / Q1 | Q2 |",
                    "| --- | --- | --- |",
                    r"| North \| East | 120 | 150 |",
                    "| West | 95 | 110 |",
                ]
            ),
        )

        table_lines = [ln for ln in tables[0].content.splitlines() if ln.startswith("|")]
        column_counts = [len(ln.replace(r"\|", "").strip("|").split("|")) for ln in table_lines]
        self.assertEqual(column_counts, [3, 3, 3, 3])

    def test_token_estimation(self) -> None:
        self.assertEqual(estimate_tokens(""), 0)
        self.assertEqual(estimate_tokens("a"), 1)
        self.assertEqual(estimate_tokens("abcd"), 1)
        self.assertEqual(estimate_tokens("abcde"), 2)
        self.assertEqual(estimate_tokens(self.html), (len(self.html) + 3) // 4)

        for sl in self.parsed.slices:
            expected = max(1, (len(sl.content) + 3) // 4)
            self.assertEqual(sl.tokens, expected)
            self.assertGreater(sl.tokens, 0)

    def test_chart_slice_extraction(self) -> None:
        padding = (
            "Telemetry collectors record request latency percentiles across every "
            "production cluster to track regressions after each release cycle. "
        ) * 16
        chart_html = f"""<!doctype html>
<html>
  <head><title>Metrics Dashboard</title></head>
  <body>
    <main>
      <h1>Telemetry</h1>
      <p>{padding}</p>
      <figure aria-label="Latency distribution" data-series="[12, 18, 25]">
        <figcaption>P95 Latency Trend</figcaption>
        <svg>
          <title>Monthly Latency</title>
          <desc>Latency measured in milliseconds from Jan to Mar.</desc>
          <text>Jan 12ms</text>
          <text>Feb 18ms</text>
          <text>Mar 25ms</text>
        </svg>
      </figure>
    </main>
  </body>
</html>
"""
        parsed = parse_html_page("https://example.com/metrics", chart_html)
        charts = [sl for sl in parsed.slices if sl.kind == "chart"]
        self.assertEqual(len(charts), 1)
        chart = charts[0]
        self.assertEqual(chart.slice_id, "chart-1")
        self.assertEqual(chart.title, "Telemetry > P95 Latency Trend")
        self.assertEqual(
            chart.content,
            "\n".join(
                [
                    "P95 Latency Trend",
                    "Latency distribution",
                    "Monthly Latency",
                    "Latency measured in milliseconds from Jan to Mar.",
                    "Jan 12ms | Feb 18ms | Mar 25ms",
                    "data-series: [12, 18, 25]",
                ]
            ),
        )
        self.assertEqual(chart.tokens, estimate_tokens(chart.content))

    def test_bm25_slice_ranking_order(self) -> None:
        latency_ranked = rank_slices(
            self.parsed.slices,
            "cold snapshots hot indices tail latency",
        )
        self.assertEqual(
            [sl.slice_id for sl in latency_ranked[:2]],
            ["sec-3", "sec-4"],
        )

        arch_ranked = rank_slices(
            self.parsed.slices,
            "compaction pipelines ingestion workers",
            max_slices=2,
        )
        self.assertEqual(len(arch_ranked), 2)
        self.assertEqual(arch_ranked[0].slice_id, "sec-2")

        table_ranked = rank_slices(
            self.parsed.slices,
            "Quarterly Results table revenue",
        )
        self.assertEqual(table_ranked[0].slice_id, "table-1")


if __name__ == "__main__":
    unittest.main()
