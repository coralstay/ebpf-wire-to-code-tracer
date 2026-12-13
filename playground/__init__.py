# ---
# title: playground
# description: eBPF Wire-to-Code 1,000시나리오 인터랙티브 장난감놀이 패키지 초기화
# authors: [antigravity]
# license: AGPL-3.0-only
# status: active
# created_date: '2026-12-13'
# updated_date: '2026-12-13'
# ---
# [왜] playground 디렉터리를 Python 패키지로 구성해 CLI(play.py), 웹 UI(web_ui.py),
#   카탈로그(catalog_1000.py), 실행기(runner.py)와 단위 테스트가 일관된 import 경로를 공유하게 한다.
# [동작] 입력: 패키지 import → 처리: 핵심 심볼 re-export → 출력: PLAYGROUND_TRACKS, get_catalog.
# [확인] test_cli_installable.py 및 python3 playground/play.py stats로 검증.
# [한계] 실행 로직은 하위 모듈(catalog_1000.py, runner.py, web_ui.py)에 위임한다.

"""Interactive 1,000-scenario eBPF Wire-to-Code Playground package."""

from __future__ import annotations

from playground.catalog_1000 import PLAYGROUND_TRACKS, get_catalog, get_scenario

__all__ = ["PLAYGROUND_TRACKS", "get_catalog", "get_scenario"]
