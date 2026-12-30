"""Zero-dependency UDP DNS latency benchmarker for the Docker Virtual Lab (DEC-011).

Why pure stdlib UDP sockets instead of dnspython/dnsperf:
- Runs identically on Windows, Linux, and Raspberry Pi without installing third-party
  packages, and supports an offline `--self-test` loopback responder for CI/unit tests.
"""

from __future__ import annotations

import argparse
import json
import math
import secrets
import socket
import struct
import sys
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass

DEFAULT_TEST_DOMAINS: tuple[str, ...] = (
    "example.com",
    "store.steampowered.com",
    "ads.doubleclick.net",
    "telemetry.microsoft.com",
    "netflix.com",
    "discord.com",
)


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def build_dns_query(domain: str, txid: int | None = None) -> tuple[int, bytes]:
    """Encode a minimal RFC 1035 standard UDP A-record query packet."""
    if not isinstance(domain, str):
        raise ValueError("domain must be a string")
    cleaned = domain.strip().lower().removesuffix(".")
    if not cleaned or len(cleaned) > 253:
        raise ValueError(f"Invalid DNS domain length: {domain!r}")

    labels = cleaned.split(".")
    encoded_labels: list[bytes] = []
    for label in labels:
        if not label or len(label) > 63:
            raise ValueError(f"Invalid DNS label {label!r} in domain {domain!r}")
        try:
            raw = label.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ValueError(f"Non-ASCII DNS label {label!r}; use punycode") from exc
        if any(not (0x21 <= b <= 0x7E) for b in raw):
            raise ValueError(f"Control/whitespace byte in DNS label {label!r}")
        encoded_labels.append(bytes([len(raw)]) + raw)

    if txid is None:
        query_id = secrets.randbelow(65536)
    else:
        if not _is_strict_int(txid) or not (0 <= txid <= 65535):
            raise ValueError("txid must be an integer between 0 and 65535")
        query_id = txid

    # Standard recursive query header: ID, Flags=0x0100 (RD=1), QDCOUNT=1.
    header = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    qname = b"".join(encoded_labels) + b"\x00"
    question = qname + struct.pack("!HH", 1, 1)  # QTYPE=A (1), QCLASS=IN (1)
    return query_id, header + question


def parse_dns_response_id(packet: bytes) -> int:
    """Extract the 16-bit transaction ID from a DNS UDP response packet."""
    if not isinstance(packet, (bytes, bytearray)) or len(packet) < 12:
        raise ValueError("DNS response packet must be at least 12 bytes")
    return int(struct.unpack("!H", packet[:2])[0])


def compute_percentiles(samples_ms: Sequence[float]) -> dict[str, float]:
    """Compute min, p50, p95, p99, max, and mean latency (ms) deterministically."""
    if not samples_ms:
        return {"min_ms": 0.0, "p50_ms": 0.0, "p95_ms": 0.0, "p99_ms": 0.0, "max_ms": 0.0, "mean_ms": 0.0}
    ordered = sorted(float(x) for x in samples_ms)

    def _pct(p: float) -> float:
        idx = max(0, min(len(ordered) - 1, math.ceil((p / 100.0) * len(ordered)) - 1))
        return round(ordered[idx], 3)

    return {
        "min_ms": round(ordered[0], 3),
        "p50_ms": _pct(50.0),
        "p95_ms": _pct(95.0),
        "p99_ms": _pct(99.0),
        "max_ms": round(ordered[-1], 3),
        "mean_ms": round(sum(ordered) / len(ordered), 3),
    }


@dataclass(frozen=True, slots=True)
class DnsBenchmarkResult:
    host: str
    port: int
    total_sent: int
    succeeded: int
    timeouts: int
    mismatched_ids: int
    latency_ms: dict[str, float]


def run_udp_benchmark(
    host: str,
    port: int,
    *,
    domains: Sequence[str] = DEFAULT_TEST_DOMAINS,
    count: int = 100,
    timeout_seconds: float = 2.0,
) -> DnsBenchmarkResult:
    """Send `count` sequential UDP A-record queries and measure round-trip latency."""
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host must be non-empty")
    if not _is_strict_int(port) or not (1 <= port <= 65535):
        raise ValueError("port must be an integer between 1 and 65535")
    if not _is_strict_int(count) or count <= 0:
        raise ValueError("count must be a positive integer")
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)) or not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be finite and positive")
    if not domains:
        raise ValueError("domains must be non-empty")

    latencies: list[float] = []
    timeouts = 0
    mismatched = 0

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(float(timeout_seconds))
        for i in range(count):
            domain = domains[i % len(domains)]
            txid, packet = build_dns_query(domain)
            t0 = time.perf_counter()
            sock.sendto(packet, (host.strip(), port))
            try:
                resp, _ = sock.recvfrom(4096)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                if parse_dns_response_id(resp) == txid:
                    latencies.append(elapsed_ms)
                else:
                    mismatched += 1
            except (socket.timeout, TimeoutError, ValueError):
                timeouts += 1

    return DnsBenchmarkResult(
        host=host.strip(),
        port=port,
        total_sent=count,
        succeeded=len(latencies),
        timeouts=timeouts,
        mismatched_ids=mismatched,
        latency_ms=compute_percentiles(latencies),
    )


def _run_loopback_self_test(count: int) -> DnsBenchmarkResult:
    """Spin up a tiny local UDP responder echoing valid DNS headers for offline testing."""
    stop_event = threading.Event()
    ready_event = threading.Event()
    bound_port: list[int] = []

    def _responder() -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.settimeout(0.1)
            bound_port.append(int(srv.getsockname()[1]))
            ready_event.set()
            while not stop_event.is_set():
                try:
                    data, addr = srv.recvfrom(4096)
                except (socket.timeout, TimeoutError):
                    continue
                if len(data) >= 12:
                    # Echo txid + QR=1 response header with zero answers.
                    reply = data[:2] + struct.pack("!HHHHH", 0x8180, 0, 0, 0, 0)
                    srv.sendto(reply, addr)

    thread = threading.Thread(target=_responder, daemon=True)
    thread.start()
    ready_event.wait(timeout=2.0)
    try:
        return run_udp_benchmark("127.0.0.1", bound_port[0], count=count, timeout_seconds=1.0)
    finally:
        stop_event.set()
        thread.join(timeout=2.0)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bench_dns_latency",
        description="Measure UDP DNS resolution latency (p50/p95/p99) against a virtual DNS blocker.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="DNS server IP (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5353, help="DNS server UDP port (default: 5353)")
    parser.add_argument("--count", type=int, default=100, help="Number of UDP queries to send")
    parser.add_argument("--timeout", type=float, default=2.0, help="Per-query UDP timeout in seconds")
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run offline against a temporary loopback UDP responder (no Docker required).",
    )
    args = parser.parse_args(argv)

    try:
        if args.self_test:
            res = _run_loopback_self_test(args.count)
        else:
            res = run_udp_benchmark(
                args.host,
                args.port,
                count=args.count,
                timeout_seconds=args.timeout,
            )
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "host": res.host,
                "port": res.port,
                "total_sent": res.total_sent,
                "succeeded": res.succeeded,
                "timeouts": res.timeouts,
                "mismatched_ids": res.mismatched_ids,
                "latency_ms": res.latency_ms,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
