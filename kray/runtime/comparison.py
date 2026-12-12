# ---
# title: kray.runtime.comparison
# description: 패치 전/후 ai_diagnosis.json 비교기(EC-13 허용 루트 경로 탈출 차단)
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] MCP/REST compare 엔드포인트가 임의 경로(/etc/passwd 등)를 읽어 존재 여부나 오류
#   내용을 노출하는 경로 탐색 취약점(EC-13), 미존재 vs 스키마 오류 메시지 분리에 의한 파일 존재
#   오라클(CWE-209), 심볼릭 링크·대용량 무제한 읽기(CWE-59/CWE-400)를 O_NOFOLLOW+S_ISREG+크기 상한·
#   단일 일반 오류 메시지로 차단한다(OWASP ASVS v5.0 V5, 굳코드 배드코드 방어적 검증).
# [동작] 입력: baseline_path, patched_path, 선택적 allowed_root → 처리: 경로·심볼릭 링크·확장자
#   검사 및 O_NOFOLLOW+1MiB 상한 읽기 후 두 JSON의 total_rtt_ms 차분·감소율 계산 → 출력: 비교 결과 딕셔너리.
# [확인] test_verification_suite.py(TEST-09/11), test_unit_runtime_gateway_correlator.py, test_advanced_quality.py.
# [한계] allowed_root가 None인 로컬 CLI 직접 호출에서는 호출자가 지정한 JSON 경로를 신뢰한다.

"""Baseline vs patched diagnosis comparison with optional workspace confinement."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

from kray.transport.cache_store import has_symlink_in_path, read_safe_text_file

__all__ = [
    "compare_diagnoses",
    "validate_comparison_path",
]

_MAX_DIAGNOSIS_JSON_BYTES = 1_048_576
_CONFINED_LOAD_ERROR = "Unable to load diagnosis JSON from allowed workspace"


def validate_comparison_path(raw_path: str, allowed_root: Path | None = None) -> Path:
    """Validate and optionally confine a diagnosis JSON path to allowed_root."""  # ---- 1
    if not isinstance(raw_path, str) or not raw_path.strip() or "\x00" in raw_path:
        raise ValueError("Invalid diagnosis file path")
    candidate = Path(raw_path)
    if allowed_root is None:
        return candidate
    if has_symlink_in_path(candidate):
        raise ValueError("Path outside allowed workspace")
    root_resolved = allowed_root.resolve()
    try:
        resolved = candidate.resolve()
    except OSError as exc:
        raise ValueError("Path outside allowed workspace") from exc
    try:
        resolved.relative_to(root_resolved)
    except ValueError as exc:
        raise ValueError("Path outside allowed workspace") from exc
    if resolved.suffix.lower() != ".json":
        raise ValueError("Comparison files must have a .json suffix")
    return resolved


def _load_diagnosis_json(file_path: Path, confined: bool) -> dict[str, Any]:
    if confined:
        raw_text = read_safe_text_file(file_path, max_bytes=_MAX_DIAGNOSIS_JSON_BYTES)
        if raw_text is None:
            raise ValueError(_CONFINED_LOAD_ERROR)
        try:
            payload = json.loads(raw_text)
        except ValueError as exc:
            raise ValueError(_CONFINED_LOAD_ERROR) from exc
        if not isinstance(payload, dict) or "total_rtt_ms" not in payload or "req_id" not in payload:
            raise ValueError(_CONFINED_LOAD_ERROR)
        return payload
    payload = json.loads(file_path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or "total_rtt_ms" not in payload or "req_id" not in payload:
        raise ValueError("Diagnosis JSON missing required total_rtt_ms or req_id field")
    return payload


def compare_diagnoses(
    baseline_path: str,
    patched_path: str,
    allowed_root: Path | None = None,
) -> dict[str, Any]:
    """Compare baseline and patched ai_diagnosis.json artifacts."""
    confined = allowed_root is not None
    base_file = validate_comparison_path(baseline_path, allowed_root=allowed_root)
    patch_file = validate_comparison_path(patched_path, allowed_root=allowed_root)
    base_diag = _load_diagnosis_json(base_file, confined=confined)
    patch_diag = _load_diagnosis_json(patch_file, confined=confined)

    base_rtt = float(base_diag["total_rtt_ms"])
    patch_rtt = float(patch_diag["total_rtt_ms"])
    if not (math.isfinite(base_rtt) and math.isfinite(patch_rtt)):
        raise ValueError("Diagnosis RTT values must be finite numbers")

    reduction_ms = round(base_rtt - patch_rtt, 3)
    reduction_pct = round((reduction_ms / base_rtt) * 100.0, 2) if base_rtt > 0 else 0.0

    return {
        "baseline_req_id": base_diag["req_id"],
        "patched_req_id": patch_diag["req_id"],
        "baseline_rtt_ms": base_rtt,
        "patched_rtt_ms": patch_rtt,
        "rtt_delta_ms": reduction_ms,
        "rtt_reduction_pct": reduction_pct,
        "bottleneck_resolved": reduction_pct > 50.0,
    }


# ======== 노트 ========
# 1 MCP/REST 워크스페이스 경로 격리
#   설명: 원격 JSON-RPC나 HTTP 요청에서 "../../../etc/passwd" 같은 경로를 넘기면 allowed_root.resolve() 밖의 경로를 즉시 거부하고, 존재 여부나 파일 내용을 드러내지 않는 일반 오류 메시지만 반환한다.
#   개념: OWASP Path Traversal(CWE-22) · EC-13
