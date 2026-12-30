"""Local LAN HTTPS REST server exposing versioned /api/v1/* endpoints.

Why this seam exists (ARCHITECTURE.md §3, DEC-007, DEC-009):
- Runs on Python stdlib `ThreadingHTTPServer` + TLS 1.2+ with zero external
  framework overhead, keeping Pi Zero 2 W RAM usage well under budget.
- Delegates all CIDR, payload-bound, rate-limit, pairing, and bearer-token
  checks to `LanSecurityMiddleware` (Seam 3) and reads strictly from
  `RollupStore` (Seam 2) and `PiHoleApiAdapter.health_check()` (Seam 1).
"""

from __future__ import annotations

import json
import logging
import ssl
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from pihole_lens.adapters.pihole_api import PiHoleApiAdapter
from pihole_lens.contracts import RollupStoreError, is_finite_number
from pihole_lens.pipeline import WINDOW_SECONDS
from pihole_lens.security.lan_security import (
    LanSecurityMiddleware,
    PairingRejectedError,
)
from pihole_lens.security.token_store import SecurityStoreError
from pihole_lens.storage.rollup_store import RollupStore

logger = logging.getLogger(__name__)

_ROUTE_METHODS: dict[str, tuple[str, ...]] = {
    "/api/v1/health": ("GET",),
    "/api/v1/pair": ("POST",),
    "/api/v1/summary": ("GET",),
}


class _HardenedThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class PiHoleLensApiServer:
    """Thread-safe local HTTPS server for the Pi-hole Lens companion service."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        security: LanSecurityMiddleware,
        rollup_store: RollupStore,
        pihole_adapter: PiHoleApiAdapter,
        tls_context: ssl.SSLContext | None = None,
        max_body_bytes: int = 64 * 1024,
        request_timeout_seconds: float = 10.0,
    ) -> None:
        if not isinstance(host, str) or not host.strip():
            raise ValueError("host must be non-empty")
        if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port <= 65535):
            raise ValueError("port must be an integer between 0 and 65535")
        if isinstance(max_body_bytes, bool) or not isinstance(max_body_bytes, int) or max_body_bytes <= 0:
            raise ValueError("max_body_bytes must be a positive integer")
        if not is_finite_number(request_timeout_seconds) or request_timeout_seconds <= 0:
            raise ValueError("request_timeout_seconds must be finite and positive")

        self._security = security
        self._rollup_store = rollup_store
        self._pihole_adapter = pihole_adapter
        self._max_body_bytes = max_body_bytes
        self._request_timeout_seconds = float(request_timeout_seconds)
        self._tls_enabled = tls_context is not None

        handler_cls = self._build_handler_class()
        self._httpd = _HardenedThreadingHTTPServer((host.strip(), port), handler_cls)
        if tls_context is not None:
            self._httpd.socket = tls_context.wrap_socket(
                self._httpd.socket,
                server_side=True,
            )
        self._thread: threading.Thread | None = None

    @property
    def server_address(self) -> tuple[str, int]:
        addr = self._httpd.server_address
        return (str(addr[0]), int(addr[1]))

    @property
    def base_url(self) -> str:
        host, port = self.server_address
        scheme = "https" if self._tls_enabled else "http"
        return f"{scheme}://{host}:{port}"

    def start_in_thread(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            name="pihole-lens-api",
            daemon=True,
        )
        self._thread.start()

    def shutdown(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def __enter__(self) -> PiHoleLensApiServer:
        self.start_in_thread()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.shutdown()

    def _build_handler_class(self) -> type[BaseHTTPRequestHandler]:
        security = self._security
        rollup_store = self._rollup_store
        pihole_adapter = self._pihole_adapter
        max_body_bytes = self._max_body_bytes
        req_timeout = self._request_timeout_seconds

        class ApiRequestHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def version_string(self) -> str:
                return "pihole-lens"

            def setup(self) -> None:
                super().setup()
                # Bound socket I/O so slow/stalled LAN clients cannot pin worker threads.
                self.connection.settimeout(req_timeout)

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                logger.debug("api %s %s", self.address_string(), format % args)

            def _send_json(
                self,
                status: int,
                payload: dict[str, Any],
                *,
                extra_headers: dict[str, str] | None = None,
            ) -> None:
                body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                if extra_headers:
                    for key, value in extra_headers.items():
                        self.send_header(key, value)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _parse_content_length(self, *, required: bool) -> tuple[int | None, int | None, str | None]:
                if self.headers.get("Transfer-Encoding") is not None:
                    return None, 411, "chunked_encoding_not_supported"
                raw_values = self.headers.get_all("Content-Length")
                if not raw_values:
                    if required:
                        return None, 411, "content_length_required"
                    return 0, None, None
                if len(raw_values) > 1:
                    return None, 400, "duplicate_content_length"
                raw_len = raw_values[0].strip()
                if not raw_len.isdigit():
                    return None, 400, "invalid_content_length"
                length = int(raw_len)
                if length > max_body_bytes:
                    return None, 413, "payload_too_large"
                return length, None, None

            def _dispatch(self, method: str) -> None:
                peer_ip = str(self.client_address[0])
                auth_header = self.headers.get("Authorization")
                content_length, err_status, err_code = self._parse_content_length(
                    required=(method == "POST")
                )
                if err_status is not None:
                    # Enforce LAN CIDR check without burning rate-limit tokens on malformed headers.
                    if not security.is_lan_peer(peer_ip):
                        self._send_json(403, {"error": "forbidden_non_lan"})
                        return
                    self._send_json(err_status, {"error": err_code or "bad_request"})
                    return

                decision = security.authorize_request(
                    client_ip=peer_ip,
                    path=self.path,
                    authorization_header=auth_header,
                    content_length=content_length,
                )
                if not decision.allowed:
                    extra = {"WWW-Authenticate": "Bearer"} if decision.status_code == 401 else None
                    self._send_json(
                        decision.status_code,
                        {"error": decision.error or "unauthorized"},
                        extra_headers=extra,
                    )
                    return

                parsed = urllib.parse.urlparse(self.path)
                route = parsed.path
                allowed_methods = _ROUTE_METHODS.get(route)
                if allowed_methods is None:
                    self._send_json(404, {"error": "not_found"})
                    return
                if method not in allowed_methods:
                    self._send_json(
                        405,
                        {"error": "method_not_allowed"},
                        extra_headers={"Allow": ", ".join(allowed_methods)},
                    )
                    return

                try:
                    if route == "/api/v1/health":
                        self._handle_health()
                    elif route == "/api/v1/pair":
                        assert content_length is not None
                        self._handle_pair(peer_ip, content_length)
                    elif route == "/api/v1/summary":
                        self._handle_summary(urllib.parse.parse_qs(parsed.query))
                except (RollupStoreError, SecurityStoreError):
                    logger.exception("Storage failure handling %s %s", method, route)
                    self._send_json(500, {"error": "internal_error"})
                except Exception:  # noqa: BLE001
                    logger.exception("Unhandled error handling %s %s", method, route)
                    self._send_json(500, {"error": "internal_error"})

            def _handle_health(self) -> None:
                reachable = bool(pihole_adapter.health_check())
                last_poll = rollup_store.get_cursor("last_poll_epoch")
                self._send_json(
                    200,
                    {
                        "status": "ok" if reachable else "degraded",
                        "pihole_reachable": reachable,
                        "last_poll_epoch": last_poll,
                    },
                )

            def _handle_pair(self, peer_ip: str, content_length: int) -> None:
                raw_body = self.rfile.read(content_length) if content_length > 0 else b""
                try:
                    body = json.loads(raw_body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._send_json(400, {"error": "invalid_json"})
                    return
                if not isinstance(body, dict):
                    self._send_json(400, {"error": "json_object_required"})
                    return

                code = body.get("code")
                device_label = body.get("device_label")
                if not isinstance(code, str) or not isinstance(device_label, str):
                    self._send_json(400, {"error": "code_and_device_label_required"})
                    return

                try:
                    paired = security.redeem_pairing_code(
                        client_ip=peer_ip,
                        pairing_code=code,
                        device_label=device_label,
                    )
                except PairingRejectedError as exc:
                    self._send_json(exc.status_code, {"error": exc.reason})
                    return

                self._send_json(
                    201,
                    {
                        "token_id": paired.device.token_id,
                        "device_label": paired.device.device_label,
                        "bearer_token": paired.bearer_token,
                    },
                )

            def _handle_summary(self, query_params: dict[str, list[str]]) -> None:
                window = query_params.get("window", ["24h"])[0]
                if window not in WINDOW_SECONDS:
                    self._send_json(400, {"error": "invalid_window"})
                    return

                client_ip_list = query_params.get("client_ip")
                client_ip: str | None = None
                if client_ip_list is not None:
                    candidate_ip = client_ip_list[0].strip()
                    if not candidate_ip:
                        self._send_json(400, {"error": "invalid_client_ip"})
                        return
                    client_ip = candidate_ip

                raw_limit = query_params.get("top_clients_limit", ["10"])[0].strip()
                if not raw_limit.isdigit():
                    self._send_json(400, {"error": "invalid_top_clients_limit"})
                    return
                top_limit = int(raw_limit)
                if top_limit < 1 or top_limit > 100:
                    self._send_json(400, {"error": "invalid_top_clients_limit"})
                    return

                snapshot = rollup_store.query_summary(window=window, client_ip=client_ip)
                top_clients = rollup_store.query_top_clients(window=window, limit=top_limit)
                blocked_pct = (
                    round((snapshot.blocked_queries / snapshot.total_queries) * 100.0, 2)
                    if snapshot.total_queries > 0
                    else 0.0
                )

                self._send_json(
                    200,
                    {
                        "window": snapshot.window,
                        "total_queries": snapshot.total_queries,
                        "blocked_queries": snapshot.blocked_queries,
                        "blocked_percent": blocked_pct,
                        "categories": [
                            {
                                "category": c.category.value,
                                "total_queries": c.total_queries,
                                "blocked_queries": c.blocked_queries,
                            }
                            for c in snapshot.categories
                        ],
                        "top_clients": [
                            {
                                "client_ip": cli_item.client_ip,
                                "client_name": cli_item.client_name,
                                "total_queries": cli_item.total_queries,
                                "blocked_queries": cli_item.blocked_queries,
                            }
                            for cli_item in top_clients
                        ],
                    },
                )

            def do_GET(self) -> None:
                self._dispatch("GET")

            def do_POST(self) -> None:
                self._dispatch("POST")

            def do_PUT(self) -> None:
                self._dispatch("PUT")

            def do_PATCH(self) -> None:
                self._dispatch("PATCH")

            def do_DELETE(self) -> None:
                self._dispatch("DELETE")

            def do_HEAD(self) -> None:
                self._dispatch("HEAD")

            def do_OPTIONS(self) -> None:
                self._dispatch("OPTIONS")

        return ApiRequestHandler
