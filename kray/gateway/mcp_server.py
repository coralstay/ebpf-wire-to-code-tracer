# ---
# title: kray.gateway.mcp_server
# description: JSON-RPC 2.0 MCP 게이트웨이 서버(6개 도구·스냅샷 캡슐화·엄격 파라미터 계약)
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] MCPGatewayServer의 거대 handle_jsonrpc를 분해하고, config+**options 충돌 인자 침묵
#   무시, 무락 가변 runtime_cfg/latest_diagnosis 노출, REST 어댑터와의 inspect 중복,
#   하드코딩 버전("2.0.0")을 단일 SSOT(VERSION) 및 공개 유스케이스 메서드로 통합한다.
#   참고: JSON-RPC 2.0 Spec, 오브젝트(캡슐화·방어적 계약), 리팩터링 2판(Introduce Parameter Object,
#   Decompose Conditional), 만들면서 배우는 클린아키텍처(Inbound Port), OWASP ASVS v5.0 V2/V5,
#   NIST SP 800-218 SSDF PW.6/PW.7, CWE-22/CWE-78/CWE-1333.
# [동작] 입력: JSON-RPC 2.0 요청 또는 REST 위임 호출 → 처리: 스냅샷 기반 상태 보호 및
#   6개 도구 실행 → 출력: JSON-RPC 2.0 응답 딕셔너리(Notification 시 None) 또는 도메인 결과.
# [확인] test_verification_suite.py(TEST-11, ADV-TEST-08/09) 및 test_advanced_quality.py(ST-02/Round2)로 검증.
# [한계] stdio 전송 루프는 호출자(CLI)가 담당하며, 본 모듈은 순수 메시지·유스케이스 처리기이다.

"""Thread-safe JSON-RPC 2.0 MCP Gateway Server exposing 6 eBPF tracing tools."""

from __future__ import annotations

import json
import re
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from kray.abi.constants import ROOT_DIR, VERSION
from kray.gateway.state_store import (
    RuntimeStateStore,
    parse_strict_int,
    validate_capture_mode,
)
from kray.runtime.bpf_map_ops import validate_uprobe_offset
from kray.runtime.c_harness_bridge import get_c_harness_lib
from kray.runtime.comparison import compare_diagnoses
from kray.runtime.pipeline import PipelineConfig, execute_tracer_pipeline
from kray.symbolicator.symbolicator import BinarySymbolicator
from kray.transport.safe_regex import compile_safe_symbol_regex

__all__ = [
    "MCP_TOOL_DEFINITIONS",
    "GatewayConfig",
    "MCPGatewayServer",
]

_INSPECT_SYMBOL_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_:~<>]{0,127}$")
_INSPECT_STRIPPED_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}\+0[xX][0-9a-fA-F]{1,16}$")

_ALLOWED_GATEWAY_OPTIONS = frozenset(
    {
        "default_mode",
        "default_port",
        "default_pid",
        "default_iface",
        "default_net_layer",
        "default_proto",
        "default_focus_symbol",
        "html_out_path",
    }
)

MCP_TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "ebpf_configure_target",
        "description": "0ms hot-reload runtime_config_map[0]",
        "inputSchema": {
            "type": "object",
            "properties": {
                "pid": {"type": "integer"},
                "port": {"type": "integer"},
                "iface": {"type": "string"},
                "capture_enabled": {"type": "boolean"},
            },
        },
    },
    {
        "name": "ebpf_capture_trace",
        "description": "Capture full 7-layer Wire-to-PreCompute-to-ALU trace",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string"},
                "focus_symbol": {"type": "string"},
                "uprobe_offset": {"type": "string"},
                "simulate_drops": {"type": "integer"},
            },
        },
    },
    {
        "name": "ebpf_inspect_network_layers",
        "description": "Inspect L2/L3/L4/Socket/Syscall/Sched/L7 telemetry",
        "inputSchema": {
            "type": "object",
            "properties": {"layer": {"type": "string"}, "proto": {"type": "string"}},
        },
    },
    {
        "name": "ebpf_inspect_code_or_asm",
        "description": "Extract DWARF C++ source or stripped ELF disassembly",
        "inputSchema": {"type": "object", "properties": {"target": {"type": "string"}}},
    },
    {
        "name": "ebpf_compare_patches",
        "description": "Compare baseline vs patched ai_diagnosis.json",
        "inputSchema": {
            "type": "object",
            "properties": {"baseline_path": {"type": "string"}, "patched_path": {"type": "string"}},
            "required": ["baseline_path", "patched_path"],
        },
    },
    {
        "name": "ebpf_render_topology",
        "description": "Render 4-Tier Graphviz .dot/.svg/HTML topology",
        "inputSchema": {"type": "object", "properties": {"format": {"type": "string"}}},
    },
]


@dataclass(frozen=True)
class GatewayConfig:
    """Default execution parameters for MCPGatewayServer."""

    default_mode: str = "simulate"
    default_port: int = 8080
    default_pid: int = 0
    default_iface: str = "lo"
    default_net_layer: str = "all"
    default_proto: str = "all"
    default_focus_symbol: str | None = None
    html_out_path: str | None = None


def _rpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _rpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _decode_jsonrpc_payload(raw_request: Any) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    payload = raw_request
    if isinstance(raw_request, (str, bytes, bytearray)):
        try:
            raw_text = raw_request.decode("utf-8") if isinstance(raw_request, (bytes, bytearray)) else raw_request
            payload = json.loads(raw_text)
        except (UnicodeDecodeError, ValueError) as exc:
            return None, _rpc_error(None, -32700, f"Parse error: {exc}")

    if not isinstance(payload, dict) or not isinstance(payload.get("method"), str) or not payload.get("method"):
        req_id = payload.get("id") if isinstance(payload, dict) else None
        return None, _rpc_error(req_id, -32600, "Invalid Request")
    if "jsonrpc" in payload and payload["jsonrpc"] != "2.0":
        return None, _rpc_error(payload.get("id"), -32600, "Invalid Request: jsonrpc must be '2.0'")
    return payload, None


class MCPGatewayServer:
    """Thread-safe MCP JSON-RPC 2.0 & Runtime State Manager."""

    def __init__(
        self,
        binary_path: str,
        lib_path: str,
        work_dir: str | None = None,
        *,
        config: GatewayConfig | None = None,
        **options: Any,
    ) -> None:
        unknown = set(options) - _ALLOWED_GATEWAY_OPTIONS
        if unknown:
            raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(unknown))}")
        if config is not None and options:
            conflicting = ", ".join(sorted(options))
            raise TypeError(f"Cannot combine 'config' with keyword option(s): {conflicting}")
        gateway_config = config if config is not None else GatewayConfig(**options)
        self.binary_path = binary_path
        self.lib_path = lib_path
        self.work_dir = Path(work_dir) if work_dir else ROOT_DIR
        self.html_out_path: Path | None = (
            Path(gateway_config.html_out_path) if gateway_config.html_out_path else None
        )
        self.default_mode = (
            gateway_config.default_mode if gateway_config.default_mode in ("live", "simulate") else "simulate"
        )
        self.default_net_layer = gateway_config.default_net_layer or "all"
        self.default_proto = gateway_config.default_proto or "all"
        self.default_focus_symbol = gateway_config.default_focus_symbol
        self._store = RuntimeStateStore(
            work_dir=self.work_dir,
            default_pid=gateway_config.default_pid,
            default_port=gateway_config.default_port,
            default_iface=gateway_config.default_iface,
        )
        self._lock = self._store.lock

    @property
    def runtime_cfg(self) -> dict[str, Any]:
        """Return a lock-protected snapshot of runtime configuration (no unlocked mutation)."""  # ---- 1
        return self._store.snapshot_runtime_cfg()

    @runtime_cfg.setter
    def runtime_cfg(self, value: dict[str, Any]) -> None:
        with self._store.lock:
            self._store.runtime_cfg = dict(value)

    @property
    def latest_diagnosis(self) -> dict[str, Any] | None:
        """Return a lock-protected snapshot of the latest diagnosis."""
        return self._store.snapshot_diagnosis()

    @latest_diagnosis.setter
    def latest_diagnosis(self, value: dict[str, Any] | None) -> None:
        self._store.set_latest_diagnosis(value)

    @property
    def latest_svg(self) -> str:
        return self._store.snapshot_svg()

    @latest_svg.setter
    def latest_svg(self, value: str) -> None:
        with self._store.lock:
            self._store.latest_svg = value

    @property
    def last_work_dir(self) -> Path:
        with self._store.lock:
            return self._store.last_work_dir

    @last_work_dir.setter
    def last_work_dir(self, value: Path) -> None:
        with self._store.lock:
            self._store.last_work_dir = value

    def snapshot_runtime_cfg(self) -> dict[str, Any]:
        return self._store.snapshot_runtime_cfg()

    def snapshot_diagnosis(self) -> dict[str, Any] | None:
        return self._store.snapshot_diagnosis()

    def wait_pending_render(self, timeout: float = 10.0) -> None:
        """Wait for any in-flight background SVG render to settle."""
        self._store.wait_pending_render(timeout=timeout)

    def _wait_pending_render(self, timeout: float = 10.0) -> None:
        self.wait_pending_render(timeout=timeout)

    def warmup_local_runtime(self) -> None:
        """Pre-load local C simulation harness and symbol caches before serving HTTP."""
        try:
            get_c_harness_lib()
        except OSError:
            return
        try:
            symbolicator = BinarySymbolicator(binary_path=self.binary_path, lib_path=self.lib_path)
            if self.default_mode != "live":
                symbolicator.load_elf_symbol_table(mode="simulate")
                symbolicator.extract_stripped_disassembly()
                if not self.binary_path or Path(self.binary_path).name == "mock_server":
                    symbolicator.extract_cpp_source_evidence("execute_storage_query")
        except (OSError, subprocess.SubprocessError, ValueError):
            return

    def configure_target(
        self,
        pid: int = 0,
        port: int = 8080,
        iface: str = "lo",
        capture_enabled: bool = True,
    ) -> dict[str, Any]:
        """Update runtime target configuration with 0ms hot-reload."""
        return self._store.update_runtime_cfg(
            pid=pid,
            port=port,
            iface=iface,
            capture_enabled=capture_enabled,
        )

    def capture_trace(
        self,
        mode: str | None = None,
        focus_symbol: str | None = None,
        uprobe_offset: str | None = None,
        simulate_drops: int = 0,
        defer_uncached_svg: bool = False,
    ) -> dict[str, Any]:
        """Execute a validated capture and update diagnosis/SVG state with fencing tokens."""
        requested_mode = validate_capture_mode(mode, self.default_mode)
        validated_drops = parse_strict_int(simulate_drops, "simulate_drops", min_value=0)
        effective_focus_symbol = focus_symbol if focus_symbol is not None else self.default_focus_symbol
        if effective_focus_symbol is not None:
            compile_safe_symbol_regex(effective_focus_symbol)
        if uprobe_offset is not None:
            validate_uprobe_offset(uprobe_offset)

        fast = requested_mode == "fast"
        exec_mode = "live" if requested_mode == "live" else "simulate"
        drops = 128 if requested_mode == "overflow" and validated_drops == 0 else validated_drops
        effective_work_dir = self._store.resolve_writable_work_dir(requested_mode)
        artifact_prefix = str(effective_work_dir / f"mcp_trace_{requested_mode}")
        ai_path = str(effective_work_dir / f"mcp_ai_{requested_mode}.json")
        html_path = str(effective_work_dir / "trace_dashboard.html")

        with self._store.lock:
            self._store.last_work_dir = effective_work_dir
            cfg_snap = dict(self._store.runtime_cfg)
            generation = self._store.begin_render_generation()

        def _on_render_start(render_event: threading.Event) -> None:
            self._store.register_pending_render(generation, render_event)

        def _on_svg_ready(svg_txt: str) -> None:
            self._store.commit_svg_if_current(generation, svg_txt)

        diagnosis = execute_tracer_pipeline(
            PipelineConfig(
                binary_path=self.binary_path,
                lib_path=self.lib_path,
                port=int(cfg_snap["target_port"]),
                out_prefix=artifact_prefix,
                ai_report_path=ai_path,
                html_out_path=html_path,
                focus_symbol=effective_focus_symbol,
                uprobe_offset=uprobe_offset,
                simulate_drops=drops,
                fast_mode=fast,
                net_layer=self.default_net_layer,
                proto=self.default_proto,
                mode=exec_mode,
                pid=int(cfg_snap.get("target_pid", 0)),
                iface=str(cfg_snap.get("iface", "lo")),
                defer_uncached_svg=defer_uncached_svg,
                on_async_render_start=_on_render_start,
                on_svg_ready=_on_svg_ready,
            )
        )
        self._store.record_artifact_paths(artifact_prefix, html_path)
        self._store.set_latest_diagnosis(diagnosis)
        return diagnosis

    def compare_confined(self, baseline_path: str, patched_path: str) -> dict[str, Any]:
        """Compare two diagnosis JSON reports confined within this gateway's work directories."""
        try:
            return compare_diagnoses(baseline_path, patched_path, allowed_root=self.work_dir)
        except ValueError:
            last_dir = self.last_work_dir
            if last_dir != self.work_dir:
                return compare_diagnoses(baseline_path, patched_path, allowed_root=last_dir)
            raise

    def _compare_confined(self, baseline_path: str, patched_path: str) -> dict[str, Any]:
        return self.compare_confined(baseline_path, patched_path)

    def inspect_network_layers(self, layer: str = "all", proto: str = "all") -> dict[str, Any]:
        """Single use-case implementation for network layer inspection (shared by MCP & REST)."""
        diagnosis = self._ensure_diagnosis_snapshot()
        net_layer_diagnostics = dict(diagnosis["network_layer_diagnostics"])
        req_layer = str(layer or "all").upper()
        req_proto = str(proto or "all").lower()
        net_layer_diagnostics["requested_layer_filter"] = req_layer.lower()
        net_layer_diagnostics["requested_proto_filter"] = req_proto
        if req_layer != "ALL" and req_layer in net_layer_diagnostics["layers"]:
            net_layer_diagnostics["selected_layer"] = net_layer_diagnostics["layers"][req_layer]
        return net_layer_diagnostics

    def inspect_code_or_asm(self, target: str = "execute_storage_query") -> dict[str, Any]:
        """Single use-case implementation for DWARF source / stripped ASM lookup (MCP & REST)."""
        target_name = str(target or "execute_storage_query")
        if not (_INSPECT_SYMBOL_RE.match(target_name) or _INSPECT_STRIPPED_RE.match(target_name)):
            raise ValueError(f"Invalid inspect target symbol: {target_name!r}")
        diagnosis = self._ensure_diagnosis_snapshot()
        src_map = dict(diagnosis["source_code_evidence"])
        if target_name not in src_map and "+" not in target_name:
            sym_helper = BinarySymbolicator(binary_path=self.binary_path, lib_path=self.lib_path)
            src_map[target_name] = sym_helper.extract_cpp_source_evidence(target_name)
        return {
            "target": target_name,
            "source": src_map,
            "assembly": diagnosis["stripped_assembly_evidence"],
        }

    def _dispatch_tool(self, tool_name: str, args: dict[str, Any]) -> dict[str, Any] | None:
        if tool_name == "ebpf_configure_target":
            return self.configure_target(
                pid=args.get("pid", 0),
                port=args.get("port", 8080),
                iface=args.get("iface", "lo"),
                capture_enabled=args.get("capture_enabled", True),
            )
        if tool_name == "ebpf_capture_trace":
            return self.capture_trace(
                mode=args.get("mode", "baseline"),
                focus_symbol=args.get("focus_symbol"),
                uprobe_offset=args.get("uprobe_offset"),
                simulate_drops=args.get("simulate_drops", 0),
            )
        if tool_name == "ebpf_inspect_network_layers":
            return self._tool_inspect_network_layers(args)
        if tool_name == "ebpf_inspect_code_or_asm":
            return self._tool_inspect_code_or_asm(args)
        if tool_name == "ebpf_compare_patches":
            if "baseline_path" not in args or "patched_path" not in args:
                raise ValueError("Missing required baseline_path or patched_path")
            return self.compare_confined(args["baseline_path"], args["patched_path"])
        if tool_name == "ebpf_render_topology":
            return self._tool_render_topology(args)
        return None

    def _ensure_diagnosis_snapshot(self) -> dict[str, Any]:
        snap = self.snapshot_diagnosis()
        if snap is None:
            snap = self.capture_trace()
        return snap

    def _tool_inspect_network_layers(self, args: dict[str, Any]) -> dict[str, Any]:
        return self.inspect_network_layers(
            layer=str(args.get("layer", "all")),
            proto=str(args.get("proto", "all")),
        )

    def _tool_inspect_code_or_asm(self, args: dict[str, Any]) -> dict[str, Any]:
        return self.inspect_code_or_asm(target=str(args.get("target", "execute_storage_query")))

    def _tool_render_topology(self, args: dict[str, Any]) -> dict[str, Any]:
        diagnosis = self._ensure_diagnosis_snapshot()
        self.wait_pending_render(timeout=10.0)
        artifact_format = str(args.get("format", "svg")).lower()
        return {
            "req_id": diagnosis["req_id"],
            "format": artifact_format,
            "svg_length": len(self.latest_svg),
            "path": str(self._store.resolve_artifact_path(artifact_format)),
        }

    def handle_jsonrpc(self, req: Any) -> dict[str, Any] | None:
        """Process a JSON-RPC 2.0 message; return None for Notifications (no 'id')."""  # ---- 2
        payload, decode_error = _decode_jsonrpc_payload(req)
        if decode_error is not None or payload is None:
            return decode_error

        is_notification = "id" not in payload
        req_id = payload.get("id")
        params = payload.get("params", {})
        if not isinstance(params, dict):
            return None if is_notification else _rpc_error(req_id, -32602, "Invalid params")

        response = self._route_rpc_method(req_id, payload["method"], params)
        return None if is_notification else response

    def _route_rpc_method(self, req_id: Any, method: str, params: dict[str, Any]) -> dict[str, Any]:
        if method == "initialize":
            return _rpc_result(
                req_id,
                {
                    "protocolVersion": "2024-11-05",
                    "serverInfo": {"name": "eBPF-WireToCode-Tracer", "version": VERSION},
                    "capabilities": {"tools": {}},
                },
            )
        if method in ("notifications/initialized", "initialized", "ping"):
            return _rpc_result(req_id, {})
        if method == "tools/list":
            return _rpc_result(req_id, {"tools": MCP_TOOL_DEFINITIONS})
        if method == "tools/call":
            return self._handle_tool_call(req_id, params)
        return _rpc_error(req_id, -32601, f"Unknown method {method}")

    def _handle_tool_call(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        tool_name = str(params.get("name", ""))
        args = params.get("arguments", {})
        if not isinstance(args, dict):
            return _rpc_error(req_id, -32602, "Invalid tool arguments")
        try:
            result = self._dispatch_tool(tool_name, args)
        except (ValueError, TypeError) as exc:
            return _rpc_error(req_id, -32602, f"Invalid params: {exc}")
        except (OSError, RuntimeError, subprocess.SubprocessError) as exc:
            return _rpc_error(req_id, -32603, f"Internal error: {exc}")  # ---- 3
        if result is None:
            return _rpc_error(req_id, -32601, f"Unknown tool {tool_name}")
        return _rpc_result(
            req_id,
            {"content": [{"type": "text", "text": json.dumps(result, allow_nan=False)}]},
        )


# ======== 노트 ========
# 1 스냅샷 기반 상태 캡슐화
#   설명: runtime_cfg와 latest_diagnosis 프로퍼티가 내부 mutable dict 원본 대신 락 보호 복사본을 반환해 외부 무락 변이 및 config_epoch 우회를 차단한다.
#   개념: 오브젝트(캡슐화) · 데이터 중심 어플리케이션 설계
# 2 JSON-RPC 2.0 Notification 규격 준수
#   설명: JSON-RPC 2.0 §4.1에 따라 id 멤버가 없는 요청은 Notification이며 서버가 응답 객체를 반환해서는 안 된다. None을 반환해 stdio/HTTP 계층이 응답을 생략하도록 한다.
#   개념: JSON-RPC 2.0 Specification §4.1(https://www.jsonrpc.org/specification) · EC-16
# 3 -32602(Invalid params)와 -32603(Internal error) 분리
#   설명: 입력 검증 실패(ValueError/TypeError)는 -32602로, 런타임 I/O·프로세스 실패는 -32603으로 명확히 구분해 클라이언트가 재시도 가능 여부를 판단할 수 있게 한다.
#   개념: JSON-RPC 2.0 Specification §5.1 · EC-16
