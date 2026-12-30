# Pi-hole Lens — Virtual DNS Blocker & Hardware-Envelope Benchmark Lab (`DEC-011`)

Compare **Pi-hole v6**, **AdGuard Home**, and **Technitium DNS** across simulated Raspberry Pi RAM/CPU caps (`512m` Pi Zero 2 W, `1g` Pi 3B+/4, `4g` Pi 4/5) to choose both the lowest-latency DNS blocker and the right-sized Pi upgrade.

## Prerequisites (On Your PC)
1. Initialize WSL2 (`wsl --update` in an elevated PowerShell).
2. Install Docker Desktop (or Rancher Desktop / Podman with Compose).

## Offline Self-Test (Works Immediately Without Docker)
```powershell
python bench/bench_dns_latency.py --self-test --count 50
```

## Benchmarking Profiles

| Profile | Container Port (Localhost Only) | Admin Web UI |
| :--- | :--- | :--- |
| `pihole` | `127.0.0.1:5353` (UDP/TCP) | `http://127.0.0.1:8080/admin` |
| `adguard` | `127.0.0.1:5354` (UDP/TCP) | `http://127.0.0.1:8081` |
| `technitium` | `127.0.0.1:5355` (UDP/TCP) | `http://127.0.0.1:5380` |

### Example Run (Pi Zero 2 W 512 MB Envelope vs. Pi 4 2 GB Envelope)
```powershell
# 1. Start Pi-hole v6 under a 512 MB / 1 vCPU cap
$env:MEM_LIMIT = "512m"; $env:CPU_LIMIT = "1.0"
docker compose -f bench/docker-compose.bench.yml --profile pihole up -d

# 2. Measure UDP DNS latency (p50 / p95 / p99)
python bench/bench_dns_latency.py --host 127.0.0.1 --port 5353 --count 200

# 3. Record container RSS / memory usage
docker stats --no-stream pihole-lens-bench-pihole

# 4. Tear down before switching profiles
docker compose -f bench/docker-compose.bench.yml --profile pihole down
```

Repeat with `--profile adguard` (port `5354`) and `--profile technitium` (port `5355`), then bump `MEM_LIMIT=1g` / `2g` / `4g` to compare headroom and latency stability.
