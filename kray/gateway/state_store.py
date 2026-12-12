# ---
# title: kray.gateway.state_store
# description: MCP/REST 공유 런타임 상태 저장소(펜싱 토큰·락 순서 보장·엄격 입력 검증)
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] MCP와 REST 스레드가 상태를 락 없이 읽거나 비동기 SVG 렌더가 이전 세대 결과를
#   덮어쓰는 레이스(EC-15), bool/임의 mode 문자열 수용(EC-12/EC-16), L3 상태 저장소의
#   OS/bpftool 직접 호출 누출, 사설 디렉터리 검증 중복 및 저응집(LCOM4=2)을 해소한다.
#   참고: 만들면서 배우는 클린아키텍처(계층 경계), Freedesktop XDG BaseDir Spec,
#   데이터 중심 어플리케이션 설계 8장, 오브젝트(응집도·LCOM), 리팩터링 2판(Decompose Conditional),
#   OWASP ASVS v5.0 V2/V5.3, NIST SP 800-218 SSDF PW.6, CWE-59/CWE-78/CWE-367/CWE-732.
# [동작] 입력: 설정/진단/SVG/산출물 경로 갱신 요청 → 처리: 엄격 정수·모드 검증, RLock·
#   펜싱 토큰 보호, L2 bpf_map_ops 위임 및 L0 ensure_private_dir 재사용 → 출력: 불변 스냅샷.
# [확인] test_verification_suite.py(TEST-11, ADV-TEST-09) 및 test_advanced_quality.py(CT-01/XDG/Round2) 검증.
# [한계] 프로세스 내 스레드 안전성만 보장하며 다중 프로세스 간 상태는 공유하지 않는다.

"""Thread-safe runtime state store with fencing-token SVG updates and strict validation."""

from __future__ import annotations

import os
import stat
import tempfile
import threading
from pathlib import Path
from typing import Any

from kray.runtime.bpf_map_ops import (
    has_live_pinned_kray_map,
    sync_linux_pinned_bpf_map,
    validate_iface,
)
from kray.runtime.c_harness_bridge import C_HARNESS_LOCK, get_c_harness_lib
from kray.transport.cache_store import ensure_private_dir, has_symlink_in_path
from kray.transport.cli_policy import XdgResolver

__all__ = [
    "ALLOWED_CAPTURE_MODES",
    "RuntimeStateStore",
    "has_live_pinned_kray_map",
    "parse_strict_int",
    "validate_capture_mode",
]

ALLOWED_CAPTURE_MODES: frozenset[str] = frozenset(
    {"baseline", "fast", "overflow", "live", "simulate"}
)  # ---- 1


def _parse_int_string(raw_value: str, field_name: str) -> int:
    stripped = raw_value.strip()
    is_signed_digits = stripped.startswith("-") and stripped[1:].isdigit()
    if not stripped or not (stripped.isdigit() or is_signed_digits):
        raise ValueError(f"Invalid integer value for '{field_name}': {raw_value!r}")
    return int(stripped)


def parse_strict_int(
    value: Any,
    field_name: str,
    min_value: int | None = None,
    max_value: int | None = None,
) -> int:
    """Parse an integer while rejecting booleans, floats, and out-of-range values."""  # ---- 2
    if isinstance(value, (bool, float)):
        kind = "Boolean" if isinstance(value, bool) else "Float"
        raise TypeError(f"{kind} is not valid for integer field '{field_name}'")
    if isinstance(value, str):
        parsed = _parse_int_string(value, field_name)
    elif isinstance(value, int):
        parsed = value
    else:
        raise TypeError(f"Invalid type for integer field '{field_name}'")
    if min_value is not None and parsed < min_value:
        raise ValueError(f"Field '{field_name}' must be >= {min_value}, got {parsed}")
    if max_value is not None and parsed > max_value:
        raise ValueError(f"Field '{field_name}' must be <= {max_value}, got {parsed}")
    return parsed


def validate_capture_mode(mode: Any, default_mode: str) -> str:
    """Validate capture mode against strict allowlist to prevent path traversal."""
    if mode is None:
        return default_mode
    if not isinstance(mode, str):
        raise TypeError(f"Invalid capture mode type: {type(mode).__name__}")
    normalized = mode.strip()
    if normalized not in ALLOWED_CAPTURE_MODES:
        allowed_csv = ", ".join(sorted(ALLOWED_CAPTURE_MODES))
        raise ValueError(f"Unsupported capture mode '{normalized}'; allowed: {allowed_csv}")
    return normalized


class RuntimeStateStore:
    """Encapsulated state store enforcing lock ordering and async SVG fencing tokens."""

    def __init__(
        self,
        work_dir: Path,
        default_pid: int = 0,
        default_port: int = 8080,
        default_iface: str = "lo",
    ) -> None:
        self.lock = threading.RLock()
        self.bpf_hotreload_lock = threading.Lock()
        self.work_dir = work_dir
        self.last_work_dir = work_dir
        raw_iface = str(default_iface or "lo").strip() or "lo"
        self.runtime_cfg: dict[str, Any] = {
            "target_pid": int(default_pid),
            "target_port": int(default_port),
            "iface": validate_iface(raw_iface),
            "capture_enabled": True,
            "filter_flags": 0,
            "config_epoch": 0,
        }
        self.latest_diagnosis: dict[str, Any] | None = None
        self.latest_svg: str = ""
        self.latest_artifact_paths: dict[str, Path] = {}
        self.render_generation: int = 0
        self.pending_render_event: threading.Event | None = None

    def snapshot_runtime_cfg(self) -> dict[str, Any]:
        with self.lock:
            return dict(self.runtime_cfg)

    def snapshot_diagnosis(self) -> dict[str, Any] | None:
        with self.lock:
            return dict(self.latest_diagnosis) if self.latest_diagnosis is not None else None

    def snapshot_svg(self) -> str:
        with self.lock:
            return self.latest_svg

    def set_latest_diagnosis(self, diagnosis: dict[str, Any] | None) -> None:
        with self.lock:
            self.latest_diagnosis = diagnosis

    def record_artifact_paths(self, artifact_prefix: str, html_path: str) -> None:
        """Record actual emitted .dot, .svg, and .html paths from the latest capture."""
        with self.lock:
            self.latest_artifact_paths = {
                "dot": Path(f"{artifact_prefix}.dot"),
                "svg": Path(f"{artifact_prefix}.svg"),
                "html": Path(html_path),
            }

    def resolve_artifact_path(self, artifact_format: str) -> Path:
        """Return the true emitted artifact path for dot/svg/html formats."""
        key = artifact_format if artifact_format in ("svg", "dot") else "html"
        with self.lock:
            recorded = self.latest_artifact_paths.get(key)
            if recorded is not None:
                return recorded
            if key == "html":
                return self.last_work_dir / "trace_dashboard.html"
            return self.last_work_dir / f"mcp_trace_baseline.{key}"

    def begin_render_generation(self) -> int:
        with self.lock:
            self.render_generation += 1
            self.pending_render_event = None
            return self.render_generation

    def register_pending_render(self, generation: int, event: threading.Event) -> None:
        with self.lock:
            if generation == self.render_generation:
                self.pending_render_event = event

    def commit_svg_if_current(self, generation: int, svg_text: str) -> bool:
        """Accept an async SVG render only if its fencing generation is still current."""  # ---- 3
        with self.lock:
            if generation != self.render_generation:
                return False
            self.latest_svg = svg_text
            return True

    def wait_pending_render(self, timeout: float = 10.0) -> None:
        with self.lock:
            event = self.pending_render_event
        if event is not None and not event.is_set():
            event.wait(timeout=timeout)

    def update_runtime_cfg(
        self,
        pid: int = 0,
        port: int = 8080,
        iface: str = "lo",
        capture_enabled: bool = True,
    ) -> dict[str, Any]:
        """Update config atomically, then sync C/BPF maps outside self.lock."""
        valid_pid = parse_strict_int(pid, "pid", min_value=0)
        valid_port = parse_strict_int(port, "port", min_value=0, max_value=65535)
        if not isinstance(capture_enabled, bool):
            raise TypeError("Field 'capture_enabled' must be a boolean")
        raw_iface = str(iface or "lo").strip()
        if not raw_iface or "\x00" in raw_iface:
            raise ValueError("Invalid interface name")
        valid_iface = validate_iface(raw_iface)

        with self.lock:
            self.runtime_cfg["target_pid"] = valid_pid
            self.runtime_cfg["target_port"] = valid_port
            self.runtime_cfg["iface"] = valid_iface
            self.runtime_cfg["capture_enabled"] = capture_enabled
            self.runtime_cfg["config_epoch"] += 1
            cfg_snapshot = dict(self.runtime_cfg)

        _sync_c_harness_runtime_cfg(cfg_snapshot)
        sync_linux_pinned_bpf_map(self.snapshot_runtime_cfg, self.bpf_hotreload_lock)
        return cfg_snapshot

    def resolve_writable_work_dir(self, requested_mode: str) -> Path:
        """Select work_dir when safe & user-owned, else XDG runtime/state or private temp dir."""
        with self.lock:
            candidate_dir = self.work_dir
        euid = os.geteuid()
        artifact_paths = (
            candidate_dir / f"mcp_trace_{requested_mode}.dot",
            candidate_dir / f"mcp_trace_{requested_mode}.svg",
            candidate_dir / f"mcp_ai_{requested_mode}.json",
            candidate_dir / "trace_dashboard.html",
        )
        if _is_private_writable_dir(candidate_dir, artifact_paths, euid):
            return candidate_dir
        return _resolve_xdg_fallback_work_dir(euid)


def _resolve_xdg_fallback_work_dir(euid: int) -> Path:
    candidates: list[Path] = []
    xdg_runtime = XdgResolver.resolve_runtime_dir()
    if xdg_runtime is not None:
        candidates.append(xdg_runtime / "kray")
    candidates.append(XdgResolver.resolve("XDG_STATE_HOME", ".local/state") / "kray")
    candidates.append(Path(tempfile.gettempdir()) / f"kray_mcp_uid{euid}")
    for candidate in candidates:
        if ensure_private_dir(candidate) and os.access(str(candidate), os.W_OK | os.X_OK):
            return candidate
    return Path(tempfile.mkdtemp(prefix=f"kray_mcp_uid{euid}_"))


def _artifact_owned_and_writable(artifact: Path, euid: int) -> bool:
    try:
        artifact_stat = os.lstat(str(artifact))
    except FileNotFoundError:
        return True
    except (OSError, ValueError):
        return False
    if stat.S_ISLNK(artifact_stat.st_mode) or not stat.S_ISREG(artifact_stat.st_mode):
        return False
    return artifact_stat.st_uid == euid and os.access(str(artifact), os.W_OK)


def _is_private_writable_dir(
    candidate_dir: Path,
    artifact_paths: tuple[Path, ...],
    euid: int,
) -> bool:
    if has_symlink_in_path(candidate_dir):
        return False
    try:
        dir_stat = os.lstat(str(candidate_dir))
    except (OSError, ValueError):
        return False
    if stat.S_ISLNK(dir_stat.st_mode) or not stat.S_ISDIR(dir_stat.st_mode):
        return False
    if (dir_stat.st_mode & 0o022) != 0 or dir_stat.st_uid != euid:
        return False
    if not os.access(str(candidate_dir), os.W_OK | os.X_OK):
        return False
    return all(_artifact_owned_and_writable(artifact, euid) for artifact in artifact_paths)


def _sync_c_harness_runtime_cfg(cfg_snapshot: dict[str, Any]) -> None:
    lib = get_c_harness_lib()
    if lib is None or not hasattr(lib, "sim_configure_runtime"):
        return
    with C_HARNESS_LOCK:
        try:
            lib.sim_configure_runtime(
                int(cfg_snapshot["target_pid"]),
                int(cfg_snapshot["target_port"]),
                1 if cfg_snapshot["capture_enabled"] else 0,
                int(cfg_snapshot["config_epoch"]),
            )
        except (OSError, ValueError, TypeError):
            pass


# ======== 노트 ========
# 1 캡처 모드 화이트리스트
#   설명: mode 인자가 파일 경로(mcp_trace_{mode}.dot)에 조합되므로 허용된 5개 값만 통과시켜 경로 탐색(../../) 주입을 차단한다.
#   개념: OWASP Input Validation · EC-12
# 2 bool-is-subclass-of-int 함정 차단
#   설명: Python에서 isinstance(True, int)가 True이므로 JSON-RPC/REST 숫자 인자에서 bool을 명시적으로 거부한다.
#   개념: Effective Python · JSON-RPC 2.0 · EC-16
# 3 비동기 SVG 렌더 펜싱 토큰
#   설명: 이전 요청의 지연된 Graphviz 백그라운드 스레드가 최신 요청의 latest_svg를 덮어쓰지 못하도록 단조 증가 render_generation으로 검증한다.
#   개념: 데이터 중심 어플리케이션 설계 8장(Fencing Token) · EC-15
