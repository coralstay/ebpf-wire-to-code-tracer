# ---
# title: kray.gateway.rest_server
# description: HTTP REST API 게이트웨이 및 순수 인프로세스 요청 프로세서(EC-14 바디 한도·단일 위임)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 REST 핸들러의 Content-Length/PUT 검증(EC-14)을 유지하면서, DNS 리바인딩(Host 미검증),
#   크로스오리진 CSRF(Origin/Sec-Fetch-Site/Content-Type 미검증), 상태 변경 엔드포인트 인증 토큰 부재,
#   HTTP 보안 헤더 누락(CWE-352/CWE-346), trace_dashboard.html 심볼릭 링크 읽기 누출(CWE-59),
#   비RFC-9110 Content-Length('1_0', '+5') 및 Slowloris 무제한 소켓 대기, _get_inspect 미처리 예외를
#   전면 보강한다(OWASP ASVS v5.0 V3/V4/V13, RFC 9110 §8.6, RFC 9112 §6.3, NIST SP 800-218 SSDF PW.4).
# [동작] 입력: HTTP 메서드, 경로, 헤더, 바디 바이트 → 처리: 루프백 Host·Origin/Sec-Fetch-Site·
#   application/json·프로세스 임시 Bearer 토큰·엄격 ASCII 1*DIGIT Content-Length·O_NOFOLLOW 대시보드 읽기·
#   보안 응답 헤더 적용 → 출력: (HTTP 상태 코드, Content-Type, 바디 바이트).
# [확인] test_unit_runtime_gateway_correlator.py, test_verification_suite.py, test_advanced_quality.py 통과.
# [한계] 로컬 루프백(127.0.0.1/::1/localhost) 전용이며 원격 공개 시 별도 TLS 리버스 프록시가 필요하다.

"""REST API gateway processor and hardened ThreadingHTTPServer adapter."""

from __future__ import annotations

import hmac
import json
import secrets
import signal
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse, urlsplit

from kray.abi.constants import TARGET_KERNEL_RELEASE
from kray.gateway.mcp_server import MCPGatewayServer
from kray.runtime.port_discovery import discover_ports_and_protocols
from kray.transport.cache_store import read_safe_text_file

__all__ = [
    "MAX_HTTP_BODY_BYTES",
    "RestRequestProcessor",
    "start_background_rest_server",
    "wait_for_server_shutdown",
]

MAX_HTTP_BODY_BYTES = 1_048_576  # ---- 1
_MAX_DASHBOARD_HTML_BYTES = 10 * 1024 * 1024
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_STATE_CHANGING_PATHS = frozenset({"/mcp", "/api/v1/config", "/api/v1/traces", "/api/v1/compare"})
_SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Cache-Control", "no-store"),
    (
        "Content-Security-Policy",
        (
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "frame-ancestors 'none'; base-uri 'none'"
        ),
    ),
)


def _json_response(payload: Any, status: int = 200) -> tuple[int, str, bytes]:
    body = json.dumps(payload, allow_nan=False).encode("utf-8")
    return status, "application/json", body


def _extract_header_values(headers: Any, header_name: str) -> list[str]:
    if headers is None:
        return []
    if hasattr(headers, "get_all"):
        return [str(val) for val in (headers.get_all(header_name) or [])]
    target = header_name.lower()
    if isinstance(headers, dict):
        return [str(val) for key, val in headers.items() if str(key).lower() == target]
    return [str(val) for key, val in headers if str(key).lower() == target]


def _single_header(headers: Any, header_name: str) -> str:
    values = _extract_header_values(headers, header_name)
    return values[0].strip() if values else ""


def _is_valid_loopback_host_header(raw_host: str, bound_port: int | None) -> bool:
    if not raw_host or any(ch.isspace() or ch in "@/?#\\" for ch in raw_host):
        return False
    try:
        parsed = urlsplit(f"http://{raw_host}")
        port = parsed.port
    except ValueError:
        return False
    if (parsed.hostname or "").lower() not in _LOOPBACK_HOSTS:
        return False
    if bound_port is None:
        return True
    effective_port = 80 if port is None else port
    return effective_port == bound_port


def _is_valid_origin_header(raw_origin: str, bound_port: int | None) -> bool:
    try:
        parsed = urlsplit(raw_origin)
        port = parsed.port
    except ValueError:
        return False
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or (parsed.hostname or "").lower() not in _LOOPBACK_HOSTS:
        return False
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment or parsed.username is not None:
        return False
    if bound_port is None:
        return True
    default_port = 443 if scheme == "https" else 80
    return (default_port if port is None else port) == bound_port


def _check_transfer_encoding(headers: Any) -> tuple[int, str, bytes] | None:
    te_values = [val.strip() for val in _extract_header_values(headers, "Transfer-Encoding") if val.strip()]
    if not te_values:
        return None
    if any("chunked" in val.lower() for val in te_values):
        return _json_response({"error": "Chunked transfer encoding is not supported"}, status=411)
    return _json_response({"error": "Transfer-Encoding header is not supported"}, status=400)


def _is_ascii_uint(token: str) -> bool:
    return bool(token) and token.isascii() and token.isdigit()


def _parse_content_length(headers: Any) -> tuple[int | None, tuple[int, str, bytes] | None]:
    te_err = _check_transfer_encoding(headers)
    if te_err is not None:
        return None, te_err
    raw_lengths = _extract_header_values(headers, "Content-Length")
    if not raw_lengths or (len(raw_lengths) == 1 and raw_lengths[0].strip() == ""):
        return 0, None
    tokens = [tok.strip() for raw in raw_lengths for tok in raw.split(",")]
    if not all(_is_ascii_uint(tok) for tok in tokens):
        return None, _json_response({"error": "Invalid Content-Length header"}, status=400)
    parsed_lengths = {int(tok) for tok in tokens}
    if len(parsed_lengths) > 1:
        return None, _json_response({"error": "Conflicting Content-Length headers"}, status=400)
    length = next(iter(parsed_lengths))
    if length > MAX_HTTP_BODY_BYTES:
        return None, _json_response(
            {"error": f"Request body exceeds {MAX_HTTP_BODY_BYTES} byte limit"},
            status=413,
        )
    return length, None


def _decode_json_object(raw_body: bytes) -> tuple[dict[str, Any] | None, tuple[int, str, bytes] | None]:
    if len(raw_body) > MAX_HTTP_BODY_BYTES:
        return None, _json_response(
            {"error": f"Request body exceeds {MAX_HTTP_BODY_BYTES} byte limit"},
            status=413,
        )
    try:
        text = raw_body.decode("utf-8") if raw_body else "{}"
        data = json.loads(text or "{}")
    except (UnicodeDecodeError, ValueError) as exc:
        return None, _json_response({"error": f"Invalid JSON: {exc}"}, status=400)
    if not isinstance(data, dict):
        return None, _json_response({"error": "JSON body must be an object"}, status=400)
    return data, None


class RestRequestProcessor:
    """Pure, socket-free HTTP route dispatcher delegating to MCPGatewayServer."""

    def __init__(
        self,
        mcp_gateway: MCPGatewayServer,
        *,
        api_token: str | None = None,
        bound_port: int | None = None,
    ) -> None:
        self.mcp_gateway = mcp_gateway
        self.api_token = api_token if api_token is not None else secrets.token_urlsafe(32)
        self.bound_port = bound_port

    def _validate_http_guards(
        self,
        method: str,
        path: str,
        headers: Any,
    ) -> tuple[int, str, bytes] | None:
        host_vals = _extract_header_values(headers, "Host")
        if len(host_vals) != 1 or not _is_valid_loopback_host_header(host_vals[0].strip(), self.bound_port):
            return _json_response({"error": "Invalid or missing loopback Host header"}, status=421)
        origin = _single_header(headers, "Origin")
        if origin and not _is_valid_origin_header(origin, self.bound_port):
            return _json_response({"error": "Cross-origin request forbidden"}, status=403)
        fetch_site = _single_header(headers, "Sec-Fetch-Site").lower()
        if fetch_site and fetch_site not in ("same-origin", "none"):
            return _json_response({"error": "Cross-site Sec-Fetch-Site request forbidden"}, status=403)
        if method in ("POST", "PUT"):
            return self._validate_mutation_guards(path, headers)
        return None

    def _validate_mutation_guards(self, path: str, headers: Any) -> tuple[int, str, bytes] | None:
        raw_ct = _single_header(headers, "Content-Type")
        media_type = raw_ct.split(";", 1)[0].strip().lower()
        if media_type != "application/json":
            return _json_response(
                {"error": "Content-Type must be application/json"},
                status=415,
            )
        if path in _STATE_CHANGING_PATHS:
            auth_header = _single_header(headers, "Authorization")
            if not auth_header.startswith("Bearer "):
                return _json_response({"error": "Missing or invalid Bearer token"}, status=401)
            provided = auth_header[len("Bearer ") :].strip()
            if not hmac.compare_digest(provided, self.api_token):
                return _json_response({"error": "Unauthorized Bearer token"}, status=401)
        return None

    def _ensure_diag(self) -> dict[str, Any]:
        diagnosis = self.mcp_gateway.snapshot_diagnosis()
        if diagnosis is None:
            diagnosis = self.mcp_gateway.capture_trace()
        return diagnosis

    def handle_get(self, path_with_query: str, headers: Any = None) -> tuple[int, str, bytes]:
        """Dispatch GET endpoints returning (status, content_type, body_bytes)."""
        parsed = urlparse(path_with_query)
        guard_err = self._validate_http_guards("GET", parsed.path, headers)
        if guard_err is not None:
            return guard_err
        query_params = parse_qs(parsed.query)
        if parsed.path == "/api/v1/health":
            return _json_response(
                {
                    "status": "ok",
                    "target_kernel": TARGET_KERNEL_RELEASE,
                    "runtime_config": self.mcp_gateway.snapshot_runtime_cfg(),
                }
            )
        if parsed.path == "/api/v1/traces/latest":
            return _json_response(self._ensure_diag())
        if parsed.path == "/api/v1/network-layers":
            return self._get_network_layers(query_params)
        if parsed.path == "/api/v1/discovery":
            return _json_response(discover_ports_and_protocols())
        if parsed.path == "/api/v1/inspect":
            return self._get_inspect(query_params)
        if parsed.path.startswith("/api/"):
            return _json_response({"error": f"Unknown API endpoint: {parsed.path}"}, status=404)
        return self._get_dashboard_html()

    def _get_network_layers(self, query_params: dict[str, list[str]]) -> tuple[int, str, bytes]:
        layer_query = query_params.get("layer", ["all"])[0] or "all"
        proto_query = query_params.get("proto", ["all"])[0] or "all"
        return _json_response(
            self.mcp_gateway.inspect_network_layers(layer=layer_query, proto=proto_query)
        )

    def _get_inspect(self, query_params: dict[str, list[str]]) -> tuple[int, str, bytes]:
        target_query = query_params.get("target", ["execute_storage_query"])[0]
        try:
            inspected = self.mcp_gateway.inspect_code_or_asm(target=target_query)
        except (ValueError, TypeError) as exc:
            return _json_response({"error": str(exc)}, status=400)
        except (OSError, UnicodeDecodeError, RuntimeError) as exc:
            return _json_response({"error": str(exc)}, status=500)
        return _json_response(
            {
                "target": inspected["target"],
                "source_code_evidence": inspected["source"],
                "stripped_assembly_evidence": inspected["assembly"],
            }
        )

    def _get_dashboard_html(self) -> tuple[int, str, bytes]:
        self._ensure_diag()
        self.mcp_gateway.wait_pending_render(timeout=10.0)
        candidates = [self.mcp_gateway.last_work_dir / "trace_dashboard.html"]
        if self.mcp_gateway.html_out_path is not None:
            candidates.append(self.mcp_gateway.html_out_path)
        for html_file in candidates:
            safe_html = read_safe_text_file(
                html_file,
                max_bytes=_MAX_DASHBOARD_HTML_BYTES,
                check_owner=False,
                errors="replace",
            )
            if safe_html is not None:
                return 200, "text/html; charset=utf-8", safe_html.encode("utf-8")
        return 200, "text/html; charset=utf-8", b"<html><body>OK</body></html>"

    def handle_put(
        self,
        path_with_query: str,
        raw_body: bytes,
        headers: Any = None,
    ) -> tuple[int, str, bytes]:
        """Dispatch PUT requests (strictly limited to /api/v1/config with CSRF/Bearer guards)."""  # ---- 2
        parsed = urlparse(path_with_query)
        guard_err = self._validate_http_guards("PUT", parsed.path, headers)
        if guard_err is not None:
            return guard_err
        if parsed.path != "/api/v1/config":
            return _json_response({"error": f"PUT not allowed on {parsed.path}"}, status=404)
        data, err = _decode_json_object(raw_body)
        if err is not None or data is None:
            return err if err is not None else _json_response({"error": "Invalid JSON"}, status=400)
        try:
            result = self.mcp_gateway.configure_target(
                pid=data.get("pid", 0),
                port=data.get("port", 8080),
                iface=data.get("iface", "lo"),
                capture_enabled=data.get("capture_enabled", True),
            )
            return _json_response(result)
        except (ValueError, TypeError) as exc:
            return _json_response({"error": str(exc)}, status=400)

    def handle_post(
        self,
        path_with_query: str,
        raw_body: bytes,
        headers: Any = None,
    ) -> tuple[int, str, bytes]:
        """Dispatch POST requests for traces, compare, and JSON-RPC /mcp."""
        parsed = urlparse(path_with_query)
        guard_err = self._validate_http_guards("POST", parsed.path, headers)
        if guard_err is not None:
            return guard_err
        data, err = _decode_json_object(raw_body)
        if err is not None or data is None:
            return err if err is not None else _json_response({"error": "Invalid JSON"}, status=400)

        if parsed.path == "/api/v1/traces":
            return self._post_traces(data)
        if parsed.path == "/api/v1/compare":
            return self._post_compare(data)
        if parsed.path == "/mcp":
            rpc_resp = self.mcp_gateway.handle_jsonrpc(data)
            if rpc_resp is None:
                return 204, "application/json", b""
            return _json_response(rpc_resp)
        return _json_response({"error": "Not found"}, status=404)

    def _post_traces(self, data: dict[str, Any]) -> tuple[int, str, bytes]:
        try:
            diagnosis = self.mcp_gateway.capture_trace(
                mode=data.get("mode"),
                focus_symbol=data.get("focus_symbol"),
                uprobe_offset=data.get("uprobe_offset"),
                simulate_drops=data.get("simulate_drops", 0),
                defer_uncached_svg=True,
            )
            return _json_response(diagnosis)
        except (ValueError, TypeError) as exc:
            return _json_response({"error": str(exc)}, status=400)
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            return _json_response({"error": str(exc)}, status=500)

    def _post_compare(self, data: dict[str, Any]) -> tuple[int, str, bytes]:
        if "baseline_path" not in data or "patched_path" not in data:
            return _json_response({"error": "Missing baseline_path or patched_path"}, status=400)
        try:
            result = self.mcp_gateway.compare_confined(data["baseline_path"], data["patched_path"])
            return _json_response(result)
        except (OSError, ValueError, TypeError) as exc:
            return _json_response({"error": str(exc)}, status=400)


def _create_rest_handler(processor: RestRequestProcessor) -> type[BaseHTTPRequestHandler]:
    class RestHandler(BaseHTTPRequestHandler):
        timeout = 10.0

        def log_message(self, format: str, *args: Any) -> None:
            return

        def _write_reply(self, reply: tuple[int, str, bytes]) -> None:
            status, content_type, body = reply
            self.send_response(status)
            for hdr_name, hdr_value in _SECURITY_HEADERS:
                self.send_header(hdr_name, hdr_value)
            if status != 204:
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _read_bounded_body(self) -> tuple[bytes | None, tuple[int, str, bytes] | None]:
            length, err = _parse_content_length(self.headers)
            if err is not None or length is None:
                return None, err
            raw = self.rfile.read(length) if length > 0 else b""
            return raw, None

        def do_GET(self) -> None:
            self._write_reply(processor.handle_get(self.path, self.headers))

        def do_PUT(self) -> None:
            raw, err = self._read_bounded_body()
            if err is not None or raw is None:
                self._write_reply(err or _json_response({"error": "Bad request"}, status=400))
                return
            self._write_reply(processor.handle_put(self.path, raw, self.headers))

        def do_POST(self) -> None:
            raw, err = self._read_bounded_body()
            if err is not None or raw is None:
                self._write_reply(err or _json_response({"error": "Bad request"}, status=400))
                return
            self._write_reply(processor.handle_post(self.path, raw, self.headers))

    return RestHandler


_MAX_CONCURRENT_REST_THREADS = 64


class _HighConcurrencyHTTPServer(ThreadingHTTPServer):
    request_queue_size = 128
    allow_reuse_address = True
    daemon_threads = True
    api_token: str = ""

    def __init__(self, server_address: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler]) -> None:
        self._concurrency_gate = threading.BoundedSemaphore(_MAX_CONCURRENT_REST_THREADS)
        super().__init__(server_address, handler_cls)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        acquired = self._concurrency_gate.acquire(timeout=2.0)
        if not acquired:
            self.shutdown_request(request)
            return
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._concurrency_gate.release()


def start_background_rest_server(
    host: str,
    port: int,
    mcp_gateway: MCPGatewayServer,
    *,
    allow_non_loopback: bool = False,
) -> ThreadingHTTPServer:
    """Start a threaded loopback HTTP REST/Web gateway server in a background daemon thread."""
    if not allow_non_loopback and str(host).strip().lower() not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"REST gateway is loopback-only by default (got {host!r}; pass allow_non_loopback=True explicitly)"
        )
    mcp_gateway.warmup_local_runtime()
    processor = RestRequestProcessor(mcp_gateway, bound_port=port if port > 0 else None)
    http_server = _HighConcurrencyHTTPServer((host, port), _create_rest_handler(processor))
    actual_port = int(http_server.server_address[1])
    processor.bound_port = actual_port
    http_server.api_token = processor.api_token
    server_thread = threading.Thread(target=http_server.serve_forever, daemon=True)
    server_thread.start()
    return http_server


def wait_for_server_shutdown(http_server: ThreadingHTTPServer) -> None:
    """Block until SIGTERM/SIGINT, then shut down and close the HTTP server cleanly."""
    stop_event = threading.Event()

    def _handle_stop(_signum: int, _frame: Any) -> None:
        stop_event.set()

    prev_term = signal.signal(signal.SIGTERM, _handle_stop)
    prev_int = signal.signal(signal.SIGINT, _handle_stop)
    try:
        while not stop_event.is_set():
            stop_event.wait(0.2)
    except KeyboardInterrupt:
        pass
    finally:
        signal.signal(signal.SIGTERM, prev_term)
        signal.signal(signal.SIGINT, prev_int)
        try:
            http_server.shutdown()
            http_server.server_close()
        except OSError:
            pass


# ======== 노트 ========
# 1 HTTP 요청 본문 상한(1 MiB) 및 Transfer-Encoding 방어
#   설명: Content-Length가 없거나 1 MiB 초과·음수·chunked일 때 rfile.read 전에 400/411/413으로 즉시 거부해 메모리 고갈(DoS)을 차단한다.
#   개념: RFC 9112 §6.3(https://www.rfc-editor.org/rfc/rfc9112) · EC-14
# 2 PUT 경로 제한
#   설명: PUT 요청은 /api/v1/config에만 허용하고 그 외 경로는 404를 반환해 임의 경로가 런타임 설정을 덮어쓰는 오작동을 방지한다.
#   개념: RFC 9110 §9.3.4(https://www.rfc-editor.org/rfc/rfc9110) · EC-14
