"""Seam 3: LanSecurityMiddleware — LAN CIDR allowlist, TLS TOFU pinning & pairing.

Why this seam exists (ARCHITECTURE.md §2, DEC-004, DEC-009):
- Enforces strict RFC 1918 / local-network isolation, TLS 1.2+ with self-signed
  SHA-256 TOFU pinning, single-use short-TTL pairing codes, and constant-time
  bearer token verification independent of the HTTP server transport (Kit 3).
- Pending pairing codes stay strictly in memory (never on disk) and are consumed
  atomically under a lock so concurrent pairing requests cannot race.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

from pihole_lens.contracts import is_finite_number
from pihole_lens.security.token_store import (
    PairedDevice,
    TokenStore,
    validate_device_label,
)

DEFAULT_LAN_CIDRS: tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)

_PUBLIC_EXACT_PATHS = frozenset({"/api/v1/health", "/api/v1/pair"})
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
_SHA256_FP_RE = re.compile(r"^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$")
_ZONE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
_IPV6_LINK_LOCAL = ipaddress.ip_network("fe80::/10")


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


class PairingRejectedError(Exception):
    """Raised when a pairing redemption fails CIDR, rate-limit, or code verification."""

    def __init__(self, status_code: int, reason: str) -> None:
        super().__init__(reason)
        self.status_code = status_code
        self.reason = reason


class LanCidrPolicy:
    """Evaluates raw TCP peer IPs against configured LAN subnets (never trusts XFF)."""

    def __init__(self, allowed_cidrs: Sequence[str] = DEFAULT_LAN_CIDRS) -> None:
        if not allowed_cidrs:
            raise ValueError("allowed_cidrs must contain at least one CIDR")
        networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for cidr in allowed_cidrs:
            if not isinstance(cidr, str) or not cidr.strip():
                raise ValueError(f"Invalid CIDR entry: {cidr!r}")
            networks.append(ipaddress.ip_network(cidr.strip(), strict=False))
        self._networks = tuple(networks)

    def normalize_if_allowed(self, peer_ip: str) -> str | None:
        """Return canonical compressed IP string if peer_ip is within LAN CIDRs, else None."""
        if not isinstance(peer_ip, str):
            return None
        raw = peer_ip.strip()
        if not raw:
            return None

        zone_id: str | None = None
        if "%" in raw:
            addr_part, zone_id = raw.split("%", 1)
            if not _ZONE_ID_RE.fullmatch(zone_id):
                return None
            raw = addr_part

        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            return None

        # Zone IDs are only valid on IPv6 link-local addresses (fe80::/10).
        if zone_id is not None and not (
            isinstance(addr, ipaddress.IPv6Address) and addr in _IPV6_LINK_LOCAL
        ):
            return None

        # Unwrap dual-stack IPv4-mapped IPv6 peers (e.g. ::ffff:192.168.1.50).
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped

        if any(addr in net for net in self._networks):
            return str(addr)
        return None

    def is_allowed(self, peer_ip: str) -> bool:
        return self.normalize_if_allowed(peer_ip) is not None


class SlidingWindowRateLimiter:
    """Bounded-memory per-IP sliding window rate limiter for 512 MB Pi hardware."""

    def __init__(
        self,
        max_requests: int,
        window_seconds: float,
        *,
        max_tracked_ips: int = 1024,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not _is_strict_int(max_requests) or max_requests <= 0:
            raise ValueError("max_requests must be a positive integer")
        if not is_finite_number(window_seconds) or window_seconds <= 0:
            raise ValueError("window_seconds must be finite and positive")
        if not _is_strict_int(max_tracked_ips) or max_tracked_ips <= 0:
            raise ValueError("max_tracked_ips must be a positive integer")

        self._max_requests = max_requests
        self._window_seconds = float(window_seconds)
        self._max_tracked_ips = max_tracked_ips
        self._clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}

    def allow(self, key: str) -> bool:
        now = self._clock()
        cutoff = now - self._window_seconds

        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                if len(self._buckets) >= self._max_tracked_ips:
                    self._evict_stale(cutoff)
                if len(self._buckets) >= self._max_tracked_ips:
                    # Evict oldest inserted key to keep memory strictly bounded.
                    oldest_key = next(iter(self._buckets))
                    del self._buckets[oldest_key]
                bucket = deque()
                self._buckets[key] = bucket

            while bucket and bucket[0] <= cutoff:
                bucket.popleft()

            if len(bucket) >= self._max_requests:
                return False

            bucket.append(now)
            return True

    def _evict_stale(self, cutoff: float) -> None:
        stale_keys = [
            k for k, dq in self._buckets.items() if not dq or dq[-1] <= cutoff
        ]
        for k in stale_keys:
            del self._buckets[k]


@dataclass(frozen=True, slots=True)
class TlsCertInfo:
    """Metadata for the local LAN HTTPS certificate (TOFU pin contract, DEC-009)."""

    cert_path: Path
    sha256_fingerprint: str

    def __post_init__(self) -> None:
        if not _SHA256_FP_RE.fullmatch(self.sha256_fingerprint):
            raise ValueError("sha256_fingerprint must be 32 colon-separated uppercase hex bytes")


def compute_cert_sha256_fingerprint(pem_cert_text: str) -> str:
    """Compute colon-separated uppercase SHA-256 TOFU fingerprint from a PEM cert."""
    if not isinstance(pem_cert_text, str) or "BEGIN CERTIFICATE" not in pem_cert_text:
        raise ValueError("Expected PEM-encoded X.509 certificate text")
    der_bytes = ssl.PEM_cert_to_DER_cert(pem_cert_text.strip())
    digest = hashlib.sha256(der_bytes).hexdigest().upper()
    return ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))


def load_tls_context(
    cert_path: Path | str,
    key_path: Path | str,
) -> tuple[ssl.SSLContext, TlsCertInfo]:
    """Load a hardened TLS 1.2+ server SSLContext and return its TOFU fingerprint."""
    cert = Path(cert_path)
    key = Path(key_path)
    if not cert.is_file():
        raise FileNotFoundError(f"TLS certificate not found: {cert}")
    if not key.is_file():
        raise FileNotFoundError(f"TLS private key not found: {key}")

    fingerprint = compute_cert_sha256_fingerprint(cert.read_text(encoding="utf-8"))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=str(cert), keyfile=str(key))
    return context, TlsCertInfo(cert_path=cert, sha256_fingerprint=fingerprint)


def _resolve_openssl_binary(openssl_bin: str | None) -> str:
    if openssl_bin is not None:
        return openssl_bin
    found = shutil.which("openssl")
    if found:
        return found
    git_openssl = Path(r"C:\Program Files\Git\usr\bin\openssl.exe")
    if git_openssl.is_file():
        return str(git_openssl)
    raise FileNotFoundError("openssl binary not found on PATH")


def generate_self_signed_cert(
    cert_path: Path | str,
    key_path: Path | str,
    *,
    hostnames: Sequence[str] = ("pihole-lens.local", "localhost"),
    ips: Sequence[str] = ("127.0.0.1",),
    days: int = 825,
    openssl_bin: str | None = None,
) -> TlsCertInfo:
    """Generate a local P-256 ECDSA self-signed TLS certificate via OpenSSL CLI.

    All SAN hostnames and IPs are strictly validated before writing a temporary
    OpenSSL config file, preventing config/SAN injection (shell=False).
    """
    if not _is_strict_int(days) or days <= 0 or days > 3650:
        raise ValueError("days must be an integer between 1 and 3650")

    san_entries: list[str] = []
    common_name = "pihole-lens.local"
    for idx, host in enumerate(hostnames):
        if not isinstance(host, str) or not _HOSTNAME_RE.fullmatch(host):
            raise ValueError(f"Invalid SAN hostname: {host!r}")
        if idx == 0:
            common_name = host
        san_entries.append(f"DNS:{host}")

    for raw_ip in ips:
        if not isinstance(raw_ip, str):
            raise ValueError(f"Invalid SAN IP: {raw_ip!r}")
        parsed_ip = ipaddress.ip_address(raw_ip.strip())
        san_entries.append(f"IP:{parsed_ip}")

    if not san_entries:
        raise ValueError("At least one SAN hostname or IP is required")

    cert = Path(cert_path)
    key = Path(key_path)
    cert.parent.mkdir(parents=True, exist_ok=True)
    key.parent.mkdir(parents=True, exist_ok=True)

    binary = _resolve_openssl_binary(openssl_bin)
    openssl_cfg = (
        "[req]\n"
        "distinguished_name = dn\n"
        "x509_extensions = v3_req\n"
        "prompt = no\n"
        "[dn]\n"
        f"CN = {common_name}\n"
        "[v3_req]\n"
        "basicConstraints = CA:FALSE\n"
        "keyUsage = critical, digitalSignature, keyEncipherment\n"
        "extendedKeyUsage = serverAuth\n"
        f"subjectAltName = {','.join(san_entries)}\n"
    )

    with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False, encoding="utf-8") as tmp:
        tmp.write(openssl_cfg)
        cfg_path = Path(tmp.name)

    try:
        result = subprocess.run(
            [
                binary,
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                str(days),
                "-keyout",
                str(key),
                "-out",
                str(cert),
                "-config",
                str(cfg_path),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
    finally:
        cfg_path.unlink(missing_ok=True)

    if result.returncode != 0:
        raise RuntimeError(f"openssl failed (exit {result.returncode}): {result.stderr.strip()}")

    if os.name == "posix":
        os.chmod(key, 0o600)

    fingerprint = compute_cert_sha256_fingerprint(cert.read_text(encoding="utf-8"))
    return TlsCertInfo(cert_path=cert, sha256_fingerprint=fingerprint)


def build_pairing_payload(
    endpoint_url: str,
    cert_sha256: str,
    pairing_code: str,
) -> str:
    """Build canonical QR / pasteable pairing JSON (UI_STATES.md §2.1, DEC-009)."""
    cleaned_url = endpoint_url.strip() if isinstance(endpoint_url, str) else ""
    parsed = urllib.parse.urlparse(cleaned_url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError("endpoint_url must be a valid https:// URL")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("endpoint_url must not contain credentials, query strings, or fragments")
    if not isinstance(cert_sha256, str) or not _SHA256_FP_RE.fullmatch(cert_sha256):
        raise ValueError("cert_sha256 must be a valid SHA-256 TOFU fingerprint")
    if not isinstance(pairing_code, str) or not pairing_code.strip():
        raise ValueError("pairing_code must be non-empty")

    return json.dumps(
        {
            "v": 1,
            "endpoint": cleaned_url.rstrip("/"),
            "cert_sha256": cert_sha256,
            "code": pairing_code.strip(),
        },
        separators=(",", ":"),
        sort_keys=True,
    )


@dataclass(frozen=True, slots=True)
class AuthDecision:
    """Result of LanSecurityMiddleware.authorize_request."""

    allowed: bool
    status_code: int
    error: str | None = None
    device: PairedDevice | None = None


@dataclass(frozen=True, slots=True)
class PairingCodeGrant:
    """Short-lived single-use pairing code issued via Pi CLI."""

    code: str
    expires_at_epoch: float


@dataclass(frozen=True, slots=True)
class PairedTokenResult:
    """Returned once on successful POST /api/v1/pair redemption."""

    device: PairedDevice
    bearer_token: str


@dataclass(slots=True)
class _PendingPairingCode:
    salt: bytes
    code_hash: str
    expires_at_mono: float


class LanSecurityMiddleware:
    """Transport-agnostic LAN security boundary (Seam 3)."""

    def __init__(
        self,
        token_store: TokenStore,
        *,
        cidr_policy: LanCidrPolicy | None = None,
        pair_limiter: SlidingWindowRateLimiter | None = None,
        api_limiter: SlidingWindowRateLimiter | None = None,
        max_payload_bytes: int = 64 * 1024,
        max_pending_codes: int = 5,
        clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        if not _is_strict_int(max_payload_bytes) or max_payload_bytes <= 0:
            raise ValueError("max_payload_bytes must be a positive integer")
        if not _is_strict_int(max_pending_codes) or max_pending_codes <= 0:
            raise ValueError("max_pending_codes must be a positive integer")

        self._token_store = token_store
        self._cidr_policy = cidr_policy or LanCidrPolicy()
        self._clock = clock
        self._wall_clock = wall_clock
        self._pair_limiter = pair_limiter or SlidingWindowRateLimiter(
            max_requests=5,
            window_seconds=60.0,
            clock=clock,
        )
        self._api_limiter = api_limiter or SlidingWindowRateLimiter(
            max_requests=120,
            window_seconds=60.0,
            clock=clock,
        )
        self._max_payload_bytes = max_payload_bytes
        self._max_pending_codes = max_pending_codes
        self._pair_lock = threading.Lock()
        self._pending_codes: list[_PendingPairingCode] = []

    def is_lan_peer(self, client_ip: str) -> bool:
        """Pure CIDR check without consuming rate-limit budget."""
        return self._cidr_policy.is_allowed(client_ip)

    def create_pairing_code(self, ttl_seconds: int = 300) -> PairingCodeGrant:
        """Mint an in-memory single-use pairing code (never written to disk)."""
        if not _is_strict_int(ttl_seconds) or ttl_seconds <= 0 or ttl_seconds > 3600:
            raise ValueError("ttl_seconds must be an integer between 1 and 3600")

        raw_code = secrets.token_urlsafe(18)
        salt = secrets.token_bytes(16)
        code_hash = hashlib.sha256(salt + raw_code.encode("utf-8")).hexdigest()
        now_mono = self._clock()
        expires_mono = now_mono + float(ttl_seconds)
        expires_wall = self._wall_clock() + float(ttl_seconds)

        with self._pair_lock:
            self._pending_codes = [
                c for c in self._pending_codes if c.expires_at_mono > now_mono
            ]
            while len(self._pending_codes) >= self._max_pending_codes:
                self._pending_codes.pop(0)
            self._pending_codes.append(
                _PendingPairingCode(
                    salt=salt,
                    code_hash=code_hash,
                    expires_at_mono=expires_mono,
                )
            )

        return PairingCodeGrant(code=raw_code, expires_at_epoch=expires_wall)

    def redeem_pairing_code(
        self,
        client_ip: str,
        pairing_code: str,
        device_label: str,
    ) -> PairedTokenResult:
        """Atomically exchange a valid single-use pairing code for a bearer token."""
        canonical_ip = self._cidr_policy.normalize_if_allowed(client_ip)
        if canonical_ip is None:
            raise PairingRejectedError(403, "forbidden_non_lan")
        if not self._pair_limiter.allow(canonical_ip):
            raise PairingRejectedError(429, "rate_limited")
        # Validate device_label BEFORE consuming the single-use pairing code (Fix 2a).
        try:
            cleaned_label = validate_device_label(device_label)
        except ValueError:
            raise PairingRejectedError(400, "invalid_device_label") from None
        if not isinstance(pairing_code, str) or not pairing_code.strip():
            raise PairingRejectedError(401, "invalid_pairing_code")

        candidate_code = pairing_code.strip()
        now_mono = self._clock()

        matched = False
        with self._pair_lock:
            active: list[_PendingPairingCode] = []
            for entry in self._pending_codes:
                if entry.expires_at_mono <= now_mono:
                    continue
                if not matched:
                    candidate_hash = hashlib.sha256(
                        entry.salt + candidate_code.encode("utf-8")
                    ).hexdigest()
                    if hmac.compare_digest(entry.code_hash, candidate_hash):
                        matched = True
                        continue  # Consume atomically (single-use).
                active.append(entry)
            self._pending_codes = active

        if not matched:
            raise PairingRejectedError(401, "invalid_or_expired_pairing_code")

        device, bearer_token = self._token_store.issue_token(
            device_label=cleaned_label,
            now_epoch=self._wall_clock(),
        )
        return PairedTokenResult(device=device, bearer_token=bearer_token)

    def authorize_request(
        self,
        client_ip: str,
        path: str,
        authorization_header: str | None,
        content_length: int | None = None,
    ) -> AuthDecision:
        """Validate LAN origin, payload bounds, rate limits, and bearer token."""
        canonical_ip = self._cidr_policy.normalize_if_allowed(client_ip)
        if canonical_ip is None:
            return AuthDecision(allowed=False, status_code=403, error="forbidden_non_lan")

        if content_length is not None:
            if not _is_strict_int(content_length) or content_length < 0:
                return AuthDecision(allowed=False, status_code=400, error="invalid_content_length")
            if content_length > self._max_payload_bytes:
                return AuthDecision(allowed=False, status_code=413, error="payload_too_large")

        if (
            not isinstance(path, str)
            or not path.startswith("/")
            or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in path)
        ):
            return AuthDecision(allowed=False, status_code=400, error="invalid_path")

        parsed = urllib.parse.urlparse(path)
        unquoted_path = urllib.parse.unquote(parsed.path)
        if (
            parsed.scheme
            or parsed.netloc
            or "\\" in path
            or "\\" in unquoted_path
            or ".." in parsed.path.split("/")
            or ".." in unquoted_path.split("/")
        ):
            return AuthDecision(allowed=False, status_code=400, error="invalid_path")

        route_path = parsed.path
        if route_path == "/api/v1/pair":
            # Pairing endpoint has its own stricter rate limit enforced during redemption.
            return AuthDecision(allowed=True, status_code=200)

        if not self._api_limiter.allow(canonical_ip):
            return AuthDecision(allowed=False, status_code=429, error="rate_limited")

        if route_path == "/api/v1/health":
            return AuthDecision(allowed=True, status_code=200)

        raw_token = self._extract_bearer_token(authorization_header)
        if raw_token is None:
            return AuthDecision(allowed=False, status_code=401, error="missing_or_malformed_bearer")

        device = self._token_store.verify_token(raw_token, now_epoch=self._wall_clock())
        if device is None:
            return AuthDecision(allowed=False, status_code=401, error="invalid_or_revoked_token")

        return AuthDecision(allowed=True, status_code=200, device=device)

    @staticmethod
    def _extract_bearer_token(authorization_header: str | None) -> str | None:
        if not isinstance(authorization_header, str):
            return None
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in authorization_header):
            return None
        parts = authorization_header.strip().split(" ")
        if len(parts) != 2 or parts[0] != "Bearer" or not parts[1]:
            return None
        return parts[1]
