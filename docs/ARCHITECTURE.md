# Pi-hole Lens — Architecture & Living Technical Specification

- **Project Slug:** `pihole-lens`
- **GitHub Repository:** https://github.com/jakadake/pihole-lens
- **Local Dev Workspace (Offline SSD — Active Builds & Dependencies):** `<local-ssd-workspace>/pihole-lens/`
- **Cloud Sync Folder (Clean Docs, Transcripts & Proofs Only):** `<cloud-sync-folder>/pihole-lens/`
- **Core Methodology:** [The Joinery Method (v1.0.1)](https://github.com/joinery-method/joinery) — Initial Design Mode: `L1: Guided`
- **Status:** Sprint 1 Complete (Backend Foundation Verified) — Sprint 2 Kickoff
- **Date:** 2026-12-26

## 1. Product Vision & Hard Constraints

Pi-hole Lens is a lightweight, two-part, strictly LAN-only monitoring and control system for Pi-hole v6. It pairs a minimal-footprint companion daemon running directly on a hardwired Raspberry Pi Zero 2 W with a fast Android companion app for glanceable DNS traffic breakdowns, heuristic block/allow recommendations, and safe on-the-fly list management.

### Non-Negotiable Constraints
1. **512 MB RAM Hardware Envelope:** The backend service runs co-located with Pi-hole v6 (`pihole-FTL`) on a hardwired Raspberry Pi Zero 2 W (512 MB RAM, ARM64/ARMv7), with a planned future hardware upgrade to a more capable Pi. Target RSS is under **45–50 MB** (stdlib-first Python 3, minimal dependencies) with minimal SD card write amplification.
2. **Strictly LAN-Only (Zero Cloud):** Zero external API calls, zero cloud telemetry, zero remote relay servers. All traffic stays within RFC 1918 local network subnets.
3. **Encrypted & Isolated Local Authentication:** HTTPS over LAN (self-signed local cert with Trust-On-First-Use cert pinning or local CA) plus high-entropy hashed bearer token authentication. The Pi-hole admin password never leaves the Raspberry Pi.
4. **Offline SSD vs. Cloud Sync Rule:** All active code, `node_modules`, virtualenvs, Go/Gradle caches, builds, and test runs stay strictly inside the local offline SSD workspace (`<local-ssd-workspace>/pihole-lens/`). Sync only clean docs, transcripts, QA PDF reports, and dependency-free source snapshots to cloud storage.
5. **Zero-Lock-In Seams & Paint-Over Readiness:** Every module, adapter, and UI asset sits behind thin, swappable seams (1–2 interfaces per boundary, no speculative interface soup) assuming a human will eventually rewrite every AI-printed module and paint over every placeholder UI/art asset.
6. **Intent-Only Commentary:** Never narrate syntax or obvious control flow. Document *why* each seam exists, invariants that must hold, state transition preconditions/postconditions, and non-obvious trade-offs.
7. **Decision Ownership & Comprehension Gate:** Because this is a flagship career portfolio build governed by [The Joinery Method (v1.0.1)](https://github.com/joinery-method/joinery) in `L1: Guided` mode, Jacob defines and justifies stack, architecture, and core **Code Joinery** decisions before implementation and passes comprehension checks without AI assistance.

## 2. Two-Part System Topology & Seam Boundaries

### Part 1: Pi-hole Companion Service (Backend on Pi Zero 2 W)
- **`PiHoleApiAdapter` (Seam 1):** Polls Pi-hole v6's local REST API (`http://127.0.0.1/api/queries`) authenticated via `POST /api/auth` session IDs (SID) with automatic session renewal, using a rolling timestamp cursor every 5–10 seconds. Avoids direct reads against `pihole-FTL.db` to prevent SQLite lock contention and internal schema coupling.
- **`RollupStore` (Seam 2):** Embedded SQLite database in WAL mode storing pre-aggregated rollups (`1h`, `24h`, `7d`) by category and client IP/hostname, plus a bounded `undo_log` table for rollback history. Automatic retention pruning bounds disk usage and SD wear.
- **`DomainCategorizer` (Code Joinery — Human Core):** Deterministic local suffix trie + lightweight pattern classifier mapping domains into `Gaming`, `Telemetry`, `Ads/Trackers`, `Streaming`, `Social`, `System/OS`, and `Uncategorized` using bundled local rule sets (zero cloud lookups).
- **`RecommendationEngine` (Code Joinery — Human Core):** Local heuristic scorer operating on rollup windows to generate two prioritized queues:
  - *Block Candidates:* High-frequency unfiltered domains with beacon-like cadence or tracker/telemetry naming patterns slipping past OISD Small and AdGuard DNS Filter, annotated with hit count, client count, matched heuristic, and sample subdomains.
  - *False-Positive Candidates:* Blocked domains exhibiting rapid retry bursts ("retry storms") from a single client during active usage, flagged with the triggering block rule and allowlist impact preview.
- **`RuleMutationService` & `ConflictDetector` (Code Joinery — Human Core):** Proxies exact and regex allow/block mutations to Pi-hole v6's local domain API, runs pre-commit conflict detection (exact vs. regex overlap, allow vs. block contradiction, duplicate check, ReDoS safety check), and records inverse operations in `undo_log` for one-tap rollback.
- **`LanSecurityMiddleware` (Seam 3):** Enforces RFC 1918 / configured LAN CIDR allowlist, TLS termination, constant-time bearer token verification, and strict payload/rate limits.

### Part 2: Mobile Companion App (Flutter Frontend)
- **Pairing & Security Layer:** Stores Pi LAN endpoint, pinned TLS certificate SHA-256 fingerprint, and bearer token inside platform secure storage (`flutter_secure_storage` backed by Android Keystore / iOS Keychain), enforcing TOFU cert pinning in Dart's `HttpClient`.
- **Local Cache Layer:** Stores last-known dashboard summary and rule list snapshot to support read-only offline/stale-data viewing when off home Wi-Fi.
- **Three Core Surfaces (detailed in `UI_STATES.md`):** Dashboard (window/client category breakdown), Triage (recommendation cards with tap-to-expand rationale & impact previews), and Lists & History (exact/regex CRUD + one-tap undo/rollback).

## 3. Versioned Local REST API Contract (`v1`)

All endpoints live under `/api/v1/` over LAN HTTPS and require `Authorization: Bearer <token>` (except `/api/v1/health` and one-time `/api/v1/pair`).

| Endpoint | Method | Purpose | Key Contract / Invariants |
| :--- | :--- | :--- | :--- |
| `/api/v1/health` | `GET` | Liveness, Pi-hole v6 reachability, last poll timestamp | Returns degraded status if Pi-hole API is unreachable; never exposes secrets. |
| `/api/v1/pair` | `POST` | Exchange one-time pairing code for bearer token | Single-use short-TTL token generated via CLI on Pi; rate-limited. |
| `/api/v1/summary` | `GET` | Category & client traffic breakdown (`window=1h, 24h, 7d`) | Returns total queries, blocked %, category shares, and per-client totals. |
| `/api/v1/recommendations` | `GET` | Ranked block and false-positive suggestions | Each item includes confidence tier, hit count, client count, and human rationale. |
| `/api/v1/recommendations/{id}/dismiss` | `POST` | Snooze or dismiss a recommendation | Idempotent; persists dismissal to prevent immediate re-surfacing. |
| `/api/v1/rules` | `GET` / `POST` | List or preview/create exact or regex allow/block rule | Supports `dry_run=true` returning 24h matched domains, affected clients, conflicts, and ReDoS check. |
| `/api/v1/rules/{id}` | `PATCH` / `DELETE` | Toggle enabled state or remove rule | Writes inverse entry to `undo_log` atomically before returning. |
| `/api/v1/rollback` | `GET` / `POST` | List recent app mutations or undo mutation by ID | Replays inverse Pi-hole v6 API call; idempotent rollback state. |

## 4. Joinery Method Integration (`v1.0.1` — `L1: Guided` Initial Design)

This project adopts [The Joinery Method (v1.0.1)](https://github.com/joinery-method/joinery) as its core build discipline:
- **Initial Autonomy Mode:** `L1: Guided` (Draft / Greybox & Onboarding). AI prints typed stubs, seam interfaces, data contracts, test harnesses, and a **Parts & Wiring Brief** explaining where pieces connect and why. Jacob writes core module implementation logic inside the stubs and validates architecture early.
- **Zoom Progression:** Draft core backend vertical slice in `L1: Guided` -> refine modular adapters/UI in `L2: Modular` -> harden security, concurrency, and final human assets in `L3: Sovereign`.
- **Kits & 15-Second Fit-Checks:** Every task over 30 minutes or spanning more than 2 seams is divided into atomic Kits (`Kit 1`, `Kit 2`, ...). Each Kit opens with a **Kit List** and closes with a single runnable **Fit-Check** command completing in `<15 seconds`, followed by a **Next-Kit Guide**.
- **First Sprint Scope (Backend Foundation Only):** Lock `ARCHITECTURE.md` decisions, run live Pi-hole v6 REST API recon on the Pi Zero 2 W, and assemble a thin Auth -> Fetch -> Categorize vertical slice before touching Android UI.

## 5. Open Spec Decisions (Locked in Kickoff — See §6 `DEC-007`–`DEC-010`)

All four pre-code gate decisions were locked and justified before Sprint 1 Kit 1:
1. **Backend Language:** **Python 3** (stdlib-first / minimal dependencies) — see `DEC-007`.
2. **Mobile App Stack:** **Flutter** (cross-platform) — see `DEC-008`.
3. **LAN TLS & Pairing:** **Self-signed Pi cert + one-time pairing token with TOFU SHA-256 cert pinning** — see `DEC-009`.
4. **Conflict Resolution UX:** **Hard-block save (`409 Conflict`) until manually resolved** — see `DEC-010`.

## 6. Running "Why" Decision Log

| ID | Decision | Chosen Option | Alternatives Rejected | Rationale & Constraints | Date |
| :--- | :--- | :--- | :--- | :--- | :--- |
| DEC-001 | Project Folder & Containment | `<cloud-sync-folder>/pihole-lens/` (docs/proofs) + `<local-ssd-workspace>/pihole-lens/` (SSD) | Building inside a cloud-synced drive | Prevents sync corruption and lock errors from build artifacts/dependencies while keeping cloud storage clean for docs and proofs. | 2026-12-23 |
| DEC-002 | Pi-hole v6 Ingestion Seam | Local REST API polling (`127.0.0.1/api/queries` + SID auth) | Direct read-only SQLite access to `pihole-FTL.db` | Avoids SQLite write-lock contention with `pihole-FTL` and decouples from internal DB schema changes across Pi-hole updates. | 2026-12-23 |
| DEC-003 | Local Storage Engine | Embedded SQLite (WAL mode) with pre-aggregated rollups | In-memory only or external DB server (Postgres/Redis) | Fits strictly within 512 MB RAM budget, survives Pi reboots, and bounds SD card write wear via rollup pruning. | 2026-12-23 |
| DEC-004 | Credential Isolation | Hashed bearer token on Pi; Pi-hole admin password stays local | Storing Pi-hole admin password on Android | Limits blast radius if phone is lost; token can be revoked/rotated independently of Pi-hole admin access. | 2026-12-23 |
| DEC-005 | Core Build Methodology | The Joinery Method `v1.0.1` starting on `L1: Guided` | Unstructured Vibe Coding | Preserves human decision ownership, mental models, and interview-ready mastery for flagship portfolio build. | 2026-12-23 |
| DEC-006 | First Sprint Scope | Backend foundation vertical slice first (Recon + Auth/Fetch/Categorize) | Parallel backend + Android UI scaffolding | Validates real Pi-hole v6 API payloads and 512 MB RAM budget before committing Android data contracts. | 2026-12-23 |
| DEC-007 | Backend Language | Python 3 (stdlib-first / minimal dependencies) | Go (single static ARM binary) | Prioritizes rapid on-device iteration and readability; future Pi hardware upgrade planned so `< 45–50 MB` RSS budget is acceptable on current Pi Zero 2 W while keeping dependencies lean. | 2026-12-23 |
| DEC-008 | Mobile App Stack | Flutter (cross-platform) | Native Kotlin + Jetpack Compose | Diversifies portfolio beyond existing Kotlin project (WhimSafe) and enables cross-platform (Android/iOS) support while keeping secure storage (`flutter_secure_storage`) and TOFU pinning cleanly isolated behind seams. | 2026-12-23 |
| DEC-009 | LAN TLS & Pairing | Self-signed Pi cert + one-time pairing token + TOFU SHA-256 pinning | Private LAN Root CA | Zero CA lifecycle overhead while providing strong MITM/impersonation protection: out-of-band SHA-256 fingerprint pinning blocks rogue LAN hosts before bearer tokens are ever transmitted, with narrower trust blast radius than a device-wide Root CA. | 2026-12-23 |
| DEC-010 | Rule Conflict Resolution UX | Hard-block save (`409 Conflict`) until user resolves conflict | Warn + one-tap auto-disable conflicting rule | Prevents saving contradictory or broken DNS rule configurations; simplifies backend mutation invariant to single-rule atomic operations with 1-to-1 `undo_log` rollback entries. | 2026-12-23 |
| DEC-011 | Virtual Lab & Upgrade Path Benchmarking | Docker multi-profile lab (deferred until PC install approval): benchmark both DNS blocker engines (Pi-hole v6 vs. AdGuard Home / Technitium DNS) & companion stacks under simulated Pi cgroup caps (512 MB / 1 GB / 2 GB / 4 GB) | Physical Pi-only testing or mock-only benchmarking | Validates real DNS query latency (p50/p95/p99), combined RAM contention, and SD write volume to pick both the lowest-latency blocker engine and right-sized Pi upgrade without blocking Sprint 2 development. | 2026-12-26 |
