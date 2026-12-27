# Pi-hole Lens (`pihole-lens`)

> **Status: Active Development (Pre-Release)** — Sprint 1 backend foundation complete and verified. **No releases or tags have been published yet.**

A lightweight, strictly **LAN-only** monitoring and control companion for Pi-hole v6, designed to run on constrained Raspberry Pi hardware (starting with a Pi Zero 2 W, with planned benchmarking for hardware upgrades and minimal DNS latency) paired with a cross-platform **Flutter** mobile app.

Built under [The Joinery Method (v1.0.1)](https://github.com/joinery-method/joinery) (`L1: Guided`).

---

## Architecture Highlights

- **Zero External Runtime Dependencies (Sprint 1):** Pure Python 3.10+ stdlib backend (`urllib.request`, `json`, `threading`, `dataclasses`).
- **Out-of-Band Local REST Polling (`DEC-002`):** Polls `127.0.0.1/api/queries` asynchronously instead of sitting inline in the DNS UDP/53 path or reading `pihole-FTL.db` directly—avoiding SQLite lock contention and adding **0 ms** directly to DNS lookups.
- **Credential Isolation (`DEC-004`):** Pi-hole admin password stays local in environment variables on the Pi (never passed via CLI flags, never logged, never sent to the mobile client).
- **Zero-Lock-In Seams:** `PiHoleApiAdapter`, `DomainCategorizer`, and `SummaryPipeline` communicate through immutable, validated contracts (`QueryEvent`, `Category`, `SummarySnapshot`).
- **Planned Sprint 2:** SQLite WAL `RollupStore`, `LanSecurityMiddleware` (RFC 1918 allowlist + TOFU SHA-256 cert pinning + one-time pairing tokens), local HTTPS `/api/v1/*` server, and a multi-profile Docker Virtual Lab benchmarking DNS blocker engines and Pi hardware tiers.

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
└── backend/
    ├── pihole_lens/
    │   ├── contracts.py             # Immutable DTOs, validation & error taxonomy
    │   ├── adapters/
    │   │   └── pihole_api.py        # PiHoleApiAdapter seam + stdlib HTTP adapter
    │   ├── domain/
    │   │   └── categorizer.py       # Reversed-label suffix trie + token-boundary classifier
    │   ├── data/
    │   │   └── default_rules.json   # Local offline category suffix/keyword rules
    │   ├── pipeline.py              # SummaryPipeline vertical-slice orchestrator
    │   └── cli.py                   # Offline (--mock) & live smoke CLI (--measure-mem)
    └── tests/
        ├── fixtures/
        │   └── pihole_v6_samples.py # Mock Pi-hole v6 payloads & FakePiHoleApiAdapter
        ├── test_contracts.py
        ├── test_pihole_adapter.py
        ├── test_categorizer.py
        └── test_pipeline.py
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
- **Autonomy Mode(s):** `L1: Guided`
- **Code Joinery (Human-Authored Core):** `backend/pihole_lens/domain/categorizer.py`, `backend/pihole_lens/pipeline.py` (candidate drafts approved & applied with author)
- **AI-Printed Parts:** `backend/pihole_lens/contracts.py`, `backend/pihole_lens/adapters/pihole_api.py`, `backend/pihole_lens/data/default_rules.json`, `backend/pihole_lens/cli.py`, `backend/tests/*`
- **Fit-Check Command:** `python -m unittest discover -s tests -v; python -m pihole_lens.cli --mock --window 24h --measure-mem` (`31 tests in 5.728s, exit 0; peak 33.8 KiB`)
- **Break/Fix Lab Status:** `PASS (Kit 2: 7, Kit 3: 6, Kit 4: 5, Cross-Kit: 5 + 1 loop edge case — all resolved; adversarial_defects=0)`
```
