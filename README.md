# Pi-hole Lens (`pihole-lens`)

> **Status: Active Development (Pre-Release)** — Sprint 1 (backend foundation) and Sprint 2 (SQLite WAL persistence, LAN security/TOFU pairing, local HTTPS `/api/v1/*`, and Docker benchmark lab) complete and verified. **No releases or tags have been published yet.**

A lightweight, strictly **LAN-only** monitoring and control companion for Pi-hole v6, designed to run on constrained Raspberry Pi hardware (starting with a Pi Zero 2 W, with planned benchmarking for hardware upgrades and minimal DNS latency) paired with a cross-platform **Flutter** mobile app.

Built under [The Joinery Method (v1.0.1)](https://github.com/joinery-method/joinery) (`L1: Guided`).

---

## Architecture Highlights

- **Zero External Runtime Dependencies (Sprints 1–2):** Pure Python 3.10+ stdlib backend (`urllib.request`, `sqlite3`, `ssl`, `http.server`, `ipaddress`, `hmac`, `hashlib`, `secrets`).
- **Out-of-Band Local REST Polling (`DEC-002`):** Polls `127.0.0.1/api/queries` asynchronously instead of sitting inline in the DNS UDP/53 path or reading `pihole-FTL.db` directly—avoiding SQLite lock contention and adding **0 ms** directly to DNS lookups.
- **Credential Isolation (`DEC-004` & `DEC-009`):** Pi-hole admin password stays local in environment variables on the Pi; paired mobile clients receive 256-bit bearer tokens stored strictly as salted SHA-256 hashes in SQLite WAL behind RFC 1918 CIDR enforcement, rate limiting, and TLS 1.2+ TOFU cert pinning.
- **Zero-Lock-In Seams:** `PiHoleApiAdapter`, `DomainCategorizer`, `SummaryPipeline`, `RollupStore`, `TokenStore`, `LanSecurityMiddleware`, and `PiHoleLensApiServer` communicate through immutable, validated contracts.
- **Virtual Lab Ready (`DEC-011`):** `bench/` includes multi-profile Docker Compose configs (`pihole`, `adguard`, `technitium`) with parameterized `MEM_LIMIT`/`CPU_LIMIT` caps and a zero-dependency UDP DNS latency benchmarker (`p50`/`p95`/`p99`).
- **Planned Sprint 3:** `RecommendationEngine`, `RuleMutationService`, `ConflictDetector` (Hard-Block `409 Conflict` per `DEC-010`), and `/api/v1/recommendations`, `/api/v1/rules`, `/api/v1/rollback`.

---

## Repository Layout

```text
pihole-lens/
├── AGENTS.md                        # The Joinery Method (v1.0.1) workflow protocol
├── README.md
├── docs/
│   ├── ARCHITECTURE.md              # System topology, REST v1 contract & Decision Log
│   ├── UI_STATES.md                 # Mobile UI surfaces & acceptance criteria matrix
│   └── ART_ASSET_MANIFEST.md        # Modular icon/illustration paint-over manifest
├── bench/
│   ├── docker-compose.bench.yml     # Pi-hole v6 / AdGuard Home / Technitium cgroup profiles
│   ├── bench_dns_latency.py         # Stdlib UDP DNS latency benchmarker (p50/p95/p99)
│   └── README.md                    # Virtual Lab runbook
└── backend/
    ├── pihole_lens/
    │   ├── contracts.py             # Immutable DTOs, validation & error taxonomy
    │   ├── adapters/
    │   │   └── pihole_api.py        # PiHoleApiAdapter seam + stdlib HTTP adapter
    │   ├── domain/
    │   │   └── categorizer.py       # Reversed-label suffix trie + token-boundary classifier
    │   ├── data/
    │   │   └── default_rules.json   # Local offline category suffix/keyword rules
    │   ├── storage/
    │   │   └── rollup_store.py      # SQLite WAL RollupStore (5-min buckets, dedupe, undo_log)
    │   ├── security/
    │   │   ├── token_store.py       # SQLite WAL salted SHA-256 bearer token store
    │   │   └── lan_security.py      # CIDR allowlist, rate limiter, TOFU TLS & pairing
    │   ├── server/
    │   │   └── api_server.py        # Local HTTPS /api/v1/* server (ThreadingHTTPServer)
    │   ├── pipeline.py              # SummaryPipeline vertical-slice orchestrator
    │   └── cli.py                   # Offline (--mock) & live smoke CLI (--measure-mem)
    └── tests/
        ├── fixtures/
        │   └── pihole_v6_samples.py # Mock Pi-hole v6 payloads & FakePiHoleApiAdapter
        ├── test_contracts.py
        ├── test_pihole_adapter.py
        ├── test_categorizer.py
        ├── test_pipeline.py
        ├── test_rollup_store.py
        ├── test_lan_security.py
        ├── test_api_server.py
        └── test_bench_harness.py
```

---

## Quickstart & Verification (Zero Installs Required)

Requires **Python 3.10+**.

```bash
cd backend

# Run the full Sprint 1 unit & adversarial regression test suite
python -m unittest discover -s tests -v

# Run the offline smoke slice with Python memory measurement
python -m pihole_lens.cli --mock --window 24h --measure-mem
```

For live Pi-hole v6 testing (password read strictly from environment):

```bash
PIHOLE_PASSWORD="<your-pihole-app-password>" \
  python -m pihole_lens.cli --base-url http://127.0.0.1 --window 24h
```

---

## Specifications & Governance

- [Architecture & Decision Log](docs/ARCHITECTURE.md)
- [UI States & Acceptance Criteria](docs/UI_STATES.md)
- [Modular Art Asset Manifest](docs/ART_ASSET_MANIFEST.md)
- [The Joinery Method (`AGENTS.md`)](AGENTS.md)

---

```markdown
<!-- Assembled with The Joinery Method (v1.0.1) -->
- **Autonomy Mode(s):** `L1: Guided` (Sprint 1) -> Simulated `L3: Sovereign` (Sprint 2)
- **Code Joinery (Human-Authored Core):** `backend/pihole_lens/domain/categorizer.py`, `backend/pihole_lens/pipeline.py`, `backend/pihole_lens/storage/rollup_store.py`, `backend/pihole_lens/security/*`, `backend/pihole_lens/server/api_server.py`
- **AI-Printed Parts:** `backend/pihole_lens/contracts.py`, `backend/pihole_lens/adapters/pihole_api.py`, `backend/pihole_lens/data/default_rules.json`, `backend/pihole_lens/cli.py`, `bench/*`, `backend/tests/*`
- **Fit-Check Command:** `python -m unittest discover -s tests -v; python -m pihole_lens.cli --mock --window 24h --measure-mem; python bench/bench_dns_latency.py --self-test --count 25` (`53 tests in 7.261s, exit 0; CLI peak 33.0 KiB; bench 25/25`)
- **Break/Fix Lab Status:** `PASS (Sprint 2 Kit 1: 7 resolved | Kit 2: 5 resolved | Whole-Project Lab: 3 auto-resolved; 0 open defects)`
```
