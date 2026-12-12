# ---
# title: kray.proto.sample_builder
# description: ProtocolRegistry 단일 진실 원천에 위임하는 30종 프로토콜 샘플 와이어 프레임 생성 파사드
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 sample_builder.py는 _SAMPLE_BUILDERS 딕셔너리에 30개 프로토콜 ID와 24개 별칭을
#   catalog.py와 중복 복제해 Shotgun Surgery 드리프트를 유발했다. 단일 ProtocolRegistry의
#   ProtocolSpec.sample_builder에 직접 위임해 중복 테이블을 제거한다(리팩터링 2판, 클린 소프트웨어 OCP/DRY).
# [동작] 입력: 프로토콜 이름/별칭 문자열 → 처리: REGISTRY.build_sample 위임 → 출력: 샘플 bytes.
# [확인] kray_proto_dissector.py test(22/22) 및 test_all_command_scenarios.py(proto inspect) 통과.
# [한계] 미등록 프로토콜 이름은 결정론적 b"UNKNOWN_RAW_FRAME_PAYLOAD"를 반환한다.

"""Thin facade delegating synthetic wire-frame generation to REGISTRY SSOT."""

from __future__ import annotations

from kray.proto.catalog import REGISTRY

__all__ = ["build_sample_frame"]


def build_sample_frame(proto_name: str) -> bytes:
    """Generate authentic wire frame bytes for any registered protocol via REGISTRY SSOT."""
    return REGISTRY.build_sample(proto_name)
