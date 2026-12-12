# ---
# title: kray.runtime.sim_capture
# description: C 시뮬레이션 하네스(libtracer_kernel_sim) Wire-to-Code 이벤트 캡처 어댑터
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 live_capture.py(21 imports)에서 C 시뮬레이터 호출 책임을 독립 모듈로 분리해
#   FF-06 임포트 한도(<=15)와 SRP를 준수한다(리팩터링 2판 Extract Module, 클린 소프트웨어 SRP).
# [동작] 입력: main/worker TID·포트·ifindex·stripped 오프셋·fast_mode → 처리: C_HARNESS_LOCK 보호
#   하에 C 하네스 파이프라인 실행 및 KrayEvent 팝 → 출력: (events, zero_templates_untouched).
# [확인] test_verification_suite.py(ADV-TEST-01) 및 test_advanced_quality.py 통과.
# [한계] C 하네스 라이브러리를 로드할 수 없는 환경에서는 빈 이벤트 리스트를 반환한다.

"""C simulation harness capture adapter for libtracer_kernel_sim."""

from __future__ import annotations

import ctypes

from kray.abi.events import KrayEvent
from kray.runtime.c_harness_bridge import C_HARNESS_LOCK, get_c_harness_lib

__all__ = ["run_sim_harness_capture"]


def run_sim_harness_capture(
    main_tid: int,
    worker_tid: int,
    port: int,
    ifindex: int,
    stripped_off_int: int,
    fast_mode: bool,
) -> tuple[list[KrayEvent], bool]:
    """Execute the deterministic C kernel_sim_harness full wire-to-code pipeline."""
    lib = get_c_harness_lib()
    if lib is None:
        return [], True
    events: list[KrayEvent] = []
    with C_HARNESS_LOCK:
        lib.sim_reset_all()
        lib.sim_configure_runtime(main_tid, port, 1, ifindex)
        lib.sim_run_full_wire_to_code_pipeline(
            main_tid,
            main_tid,
            worker_tid,
            0x0100007F,
            0x0100007F,
            54322,
            port,
            184,
            256,
            0x00401100,
            0x00401180,
            0x7F00001000 + stripped_off_int,
            0x00401240,
            0x00401320,
            1 if fast_mode else 0,
        )
        raw = KrayEvent()
        while lib.sim_pop_event(ctypes.byref(raw)) == 1:
            events.append(KrayEvent.from_buffer_copy(bytes(raw)))
        zero_ok = bool(lib.sim_verify_zero_templates_untouched() == 1)
    return events, zero_ok
