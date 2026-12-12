# ---
# title: kray.cli.krayctl_main
# description: krayctl 최상위 명령 디스패처(POSIX '--'·stderr 독립 ANSI 색상·help 토픽 검증)
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 확장자 없는 진입점 krayctl은 source-header·arch-fitness의 .py 정적 검사를 우회해
#   FF-05 축약 변수명(cmd)·불명확한 식별자(err_pal)가 숨겨지는 사각지대가 생겼다.
#   핵심 디스패치 로직을 kray/cli/krayctl_main.py로 분리해 모든 정적 게이트가 자동 감시하도록 한다.
#   참고: POSIX.1-2024 XBD §12.2 Guideline 10, clig.dev, https://no-color.org/,
#   Building Evolutionary Architectures(Neal Ford FF-05), 읽기 쉬운 코드 Ch.2, Code Complete 2 Ch.11.
# [동작] 입력: CLI 인자 리스트(argv) → 처리: '--' 옵션 종료 구분자 해석, help/version/서브커맨드
#   디스패치 및 미등록 명령·도움말 토픽에 대한 stderr 독립 색상 오류 출력 → 출력: BSD sysexits 종료 코드.
# [확인] test_all_command_scenarios.py(59건), test_property_and_regression.py(REG-04),
#   test_advanced_quality.py(PW-04/FI-04), arch-fitness.py --strict, source-header lint --strict 통과.
# [한계] 원격 VM 전용 커맨드(status/build/selftest/trace)는 대상 Linux 호스트 연결이 필요하다.

"""Top-level CLI command dispatcher backing the extensionless krayctl shim."""

from __future__ import annotations

import sys
from collections.abc import Callable

from kray import EX_CLI_USAGE_ERROR, EX_OK
from kray.help_docs import (
    cmd_inspect,
    cmd_version,
    help_install,
    help_proto,
    help_selftest,
    help_status,
    help_test,
    help_trace,
    help_verify,
    usage,
)
from kray.host_ops import (
    cmd_build,
    cmd_chaos,
    cmd_claims,
    cmd_dashboard,
    cmd_install,
    cmd_proto,
    cmd_run_all,
    cmd_selftest,
    cmd_status,
    cmd_sync,
    cmd_test,
    cmd_trace,
    cmd_uninstall,
)
from kray.transport.cli_policy import ColorPolicy, run_with_clean_sigpipe
from kray.verify_scenarios import run_verify

__all__ = ["cli_main", "main"]


def _dispatch_help(rest: list[str]) -> int:
    help_dispatch: dict[str, Callable[[], int]] = {
        "help": lambda: usage(EX_OK),
        "version": cmd_version,
        "verify": help_verify,
        "test": help_test,
        "trace": help_trace,
        "proto": help_proto,
        "frame": help_proto,
        "selftest": help_selftest,
        "status": help_status,
        "install": help_install,
        "uninstall": lambda: cmd_uninstall(["-h"]),
        "sync": lambda: cmd_sync(["-h"]),
        "build": lambda: cmd_build(["-h"]),
        "chaos": lambda: cmd_chaos(["-h"]),
        "dashboard": lambda: cmd_dashboard(["-h"]),
        "inspect": lambda: cmd_inspect(["-h"]),
        "claims": lambda: cmd_claims(["-h"]),
        "run-all": lambda: cmd_run_all(["-h"]),
    }
    if not rest:
        return usage(EX_OK)
    topic = rest[0]
    if topic in help_dispatch:
        return help_dispatch[topic]()
    error_palette = ColorPolicy.palette_for(sys.stderr)
    sys.stderr.write(
        f"{error_palette.red}Error: Unknown help topic '{topic}'{error_palette.reset}\n"
    )
    sys.stderr.write("Try 'krayctl --help' for available commands.\n")
    return EX_CLI_USAGE_ERROR


def main(argv: list[str]) -> int:
    """Dispatch top-level krayctl commands with POSIX '--' and stream-aware colors."""  # ---- 1
    if not argv:
        return usage(EX_OK)

    command, rest = argv[0], argv[1:]
    if command == "--":
        if not rest:
            return usage(EX_OK)
        command, rest = rest[0], rest[1:]
    elif command in ("help", "-h", "--help"):
        return _dispatch_help(rest)
    elif command in ("-V", "--version", "version", "-v"):  # -v kept as legacy alias (test_scen_05)
        return cmd_version()

    dispatch: dict[str, Callable[[list[str]], int]] = {
        "help": _dispatch_help,
        "version": lambda _args: cmd_version(),
        "status": cmd_status,
        "verify": lambda verify_args: run_verify(verify_args, cmd_trace),
        "test": cmd_test,
        "sync": cmd_sync,
        "build": cmd_build,
        "selftest": cmd_selftest,
        "trace": cmd_trace,
        "proto": cmd_proto,
        "frame": cmd_proto,
        "chaos": cmd_chaos,
        "dashboard": cmd_dashboard,
        "inspect": cmd_inspect,
        "claims": cmd_claims,
        "run-all": cmd_run_all,
        "install": cmd_install,
        "uninstall": cmd_uninstall,
    }
    if command in dispatch:
        return dispatch[command](rest)

    error_palette = ColorPolicy.palette_for(sys.stderr)
    sys.stderr.write(
        f"{error_palette.red}Error: Unknown command or option '{command}'{error_palette.reset}\n"
    )
    sys.stderr.write("Try 'krayctl --help' for available commands.\n")
    return EX_CLI_USAGE_ERROR


def cli_main() -> int:
    """Console script entrypoint registered in pyproject.toml [project.scripts]."""
    return run_with_clean_sigpipe(lambda: main(sys.argv[1:]))


# ======== 노트 ========
# 1 횡단 CLI 계약(--·stderr 독립 색상·SIGPIPE)
#   설명: 최상위 '--' 이후 인자는 서브커맨드로만 해석하고, 오류 메시지는 stderr 전용 ColorPolicy 팔레트로 출력한다.
#   관련: krayctl, kray/transport/cli_policy.py, test_all_command_scenarios.py, test_advanced_quality.py
#   개념: POSIX.1-2024 XBD §12.2 · no-color.org · cross-repo EC-04/12/15
