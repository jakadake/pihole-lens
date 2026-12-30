"""Sprint 2 — Kit 4 tests: DNS latency benchmark harness (zero Docker required)."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import sys
import unittest
from pathlib import Path

_BENCH_PATH = Path(__file__).resolve().parent.parent.parent / "bench" / "bench_dns_latency.py"
_SPEC = importlib.util.spec_from_file_location("bench_dns_latency", _BENCH_PATH)
assert _SPEC is not None and _SPEC.loader is not None
bench = importlib.util.module_from_spec(_SPEC)
sys.modules["bench_dns_latency"] = bench
_SPEC.loader.exec_module(bench)


class DnsBenchmarkHarnessTest(unittest.TestCase):
    def test_build_and_parse_dns_query_packet(self) -> None:
        txid, pkt = bench.build_dns_query("Example.COM.", txid=0x1234)
        self.assertEqual(txid, 0x1234)
        self.assertEqual(bench.parse_dns_response_id(pkt), 0x1234)
        self.assertIn(b"\x07example\x03com\x00", pkt)

        for bad_domain in ("", "a..b.com", "a" * 64 + ".com", "bad\ndomain.com", "é.com"):
            with self.assertRaises(ValueError):
                bench.build_dns_query(bad_domain)

    def test_compute_percentiles_deterministic(self) -> None:
        stats = bench.compute_percentiles([10.0, 20.0, 30.0, 40.0, 50.0])
        self.assertEqual(stats["min_ms"], 10.0)
        self.assertEqual(stats["p50_ms"], 30.0)
        self.assertEqual(stats["p95_ms"], 50.0)
        self.assertEqual(stats["max_ms"], 50.0)
        self.assertEqual(stats["mean_ms"], 30.0)

    def test_cli_loopback_self_test_outputs_valid_json(self) -> None:
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = bench.main(["--self-test", "--count", "10"])
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertEqual(payload["total_sent"], 10)
        self.assertEqual(payload["succeeded"], 10)
        self.assertEqual(payload["timeouts"], 0)
        self.assertEqual(payload["mismatched_ids"], 0)

        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            bad_rc = bench.main(["--self-test", "--count", "0"])
        self.assertEqual(bad_rc, 1)


if __name__ == "__main__":
    unittest.main()
