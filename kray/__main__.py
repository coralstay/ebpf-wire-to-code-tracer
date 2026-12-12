# ---
# title: kray.__main__
# description: `python3 -m kray` 모듈 실행 진입점
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 표준 Python 패키지 규약(PEP 338)에 따라 `python3 -m kray ...`로도 `kray` CLI와
#   동일한 인터페이스를 실행할 수 있게 한다.
# [동작] 입력: sys.argv → 처리: kray.cli.kray_main.cli_main 호출 → 출력: BSD sysexits 종료 코드.
# [확인] test_cli_installable.py에서 `python3 -m kray --version`·`doctor` 실행 검증.
# [한계] 없음(얇은 모듈 실행 래퍼).

"""Module execution entrypoint enabling `python3 -m kray ...`."""

from __future__ import annotations

import sys

from kray.cli.kray_main import cli_main

if __name__ == "__main__":
    sys.exit(cli_main())
