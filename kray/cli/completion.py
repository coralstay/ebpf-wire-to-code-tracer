# ---
# title: kray.cli.completion
# description: kray CLI용 zsh·bash·fish 셸 자동완성 스크립트 생성기
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 설치 가능한 CLI 도구로서 사용자가 탭 자동완성(eval "$(kray completion zsh)" 등)을
#   즉시 활성화할 수 있어야 하며, stdout에는 순수 셸 스크립트만(stderr 0B) 출력해야 한다
#   (clig.dev, POSIX.1-2024).
# [동작] 입력: 대상 셸 이름(zsh|bash|fish) → 처리: 지원 서브커맨드·옵션·프로토콜 목록을
#   해당 셸 문법 스크립트로 조합 → 출력: stdout 셸 자동완성 스크립트 및 EX_OK(0)/EX_CLI_USAGE_ERROR(2).
# [확인] test_cli_installable.py(zsh/bash/fish 생성·잘못된 셸 거부·stderr 0B 검증) 통과.
# [한계] 동적 원격 호스트명 자동완성은 사용자의 ~/.ssh/config 기본 완성에 위임한다.

"""Shell completion script generator (zsh, bash, fish) for the kray CLI."""

from __future__ import annotations

import sys

from kray import EX_CLI_USAGE_ERROR, EX_OK
from kray.cli.trace_args import has_help_flag

__all__ = ["SUPPORTED_SHELLS", "render_completion_script", "run_completion"]

SUPPORTED_SHELLS: tuple[str, ...] = ("zsh", "bash", "fish")

_TOP_COMMANDS = (
    "trace",
    "doctor",
    "status",
    "proto",
    "agent",
    "bench",
    "dashboard",
    "inspect",
    "verify",
    "selftest",
    "completion",
    "install",
    "uninstall",
    "help",
    "version",
)
_TRACE_FLAGS = (
    "--always-on",
    "--profile",
    "--ringbuf-mb",
    "--demo",
    "--host",
    "--daemon",
    "-p",
    "--port",
    "-t",
    "--pid",
    "-L",
    "--layer",
    "-i",
    "--iface",
    "-b",
    "--binary",
    "-s",
    "--symbol",
    "-o",
    "--offset",
    "-m",
    "--min-latency-us",
    "-d",
    "--duration",
    "-c",
    "--max-events",
    "-j",
    "--json",
    "-v",
    "--verbose",
    "-h",
    "--help",
)
_PROTO_SUBCMDS = ("list", "ports", "ieee", "test", "inspect")


def _render_bash() -> str:
    cmds = " ".join(_TOP_COMMANDS)
    tflags = " ".join(_TRACE_FLAGS)
    psubs = " ".join(_PROTO_SUBCMDS)
    return (
        "# bash completion for kray\n"
        "_kray_completions() {\n"
        "  local cur prev cmd\n"
        '  cur="${COMP_WORDS[COMP_CWORD]}"\n'
        '  prev="${COMP_WORDS[COMP_CWORD-1]}"\n'
        '  cmd="${COMP_WORDS[1]}"\n'
        "  if [[ ${COMP_CWORD} -eq 1 ]]; then\n"
        f'    COMPREPLY=( $(compgen -W "{cmds} --host --daemon -h --help -V --version" -- "$cur") )\n'
        "    return 0\n"
        "  fi\n"
        '  case "$cmd" in\n'
        f'    trace) COMPREPLY=( $(compgen -W "{tflags}" -- "$cur") ) ;;\n'
        f'    proto) COMPREPLY=( $(compgen -W "{psubs}" -- "$cur") ) ;;\n'
        '    completion) COMPREPLY=( $(compgen -W "zsh bash fish" -- "$cur") ) ;;\n'
        '    doctor) COMPREPLY=( $(compgen -W "--host --daemon --json -j -h --help" -- "$cur") ) ;;\n'
        '    install|uninstall) COMPREPLY=( $(compgen -W "--user --system --prefix -h --help" -- "$cur") ) ;;\n'
        "  esac\n"
        "}\n"
        "complete -F _kray_completions kray krayctl\n"
    )


def _render_zsh() -> str:
    cmd_entries = "\n".join(f"    '{name}:{name} subcommand'" for name in _TOP_COMMANDS)
    tflags = " ".join(_TRACE_FLAGS)
    return (
        "#compdef kray krayctl\n"
        "_kray() {\n"
        "  local -a commands\n"
        "  commands=(\n"
        f"{cmd_entries}\n"
        "  )\n"
        "  if (( CURRENT == 2 )); then\n"
        "    _describe 'command' commands\n"
        "    return\n"
        "  fi\n"
        '  case "$words[2]" in\n'
        f"    trace) compadd -- {tflags} ;;\n"
        "    proto) compadd -- list ports ieee test inspect ;;\n"
        "    completion) compadd -- zsh bash fish ;;\n"
        "    doctor) compadd -- --host --daemon --json -j -h --help ;;\n"
        "    install|uninstall) compadd -- --user --system --prefix -h --help ;;\n"
        "  esac\n"
        "}\n"
        'compdef _kray kray krayctl 2>/dev/null || true\n'
    )


def _render_fish() -> str:
    lines = ["# fish completion for kray"]
    for name in _TOP_COMMANDS:
        lines.append(f"complete -c kray -n '__fish_use_subcommand' -a '{name}'")
    for flag in _TRACE_FLAGS:
        clean = flag.lstrip("-")
        prefix = "-l" if flag.startswith("--") else "-s"
        lines.append(f"complete -c kray -n '__fish_seen_subcommand_from trace' {prefix} '{clean}'")
    for sub in _PROTO_SUBCMDS:
        lines.append(f"complete -c kray -n '__fish_seen_subcommand_from proto' -a '{sub}'")
    for shell in SUPPORTED_SHELLS:
        lines.append(f"complete -c kray -n '__fish_seen_subcommand_from completion' -a '{shell}'")
    return "\n".join(lines) + "\n"


def render_completion_script(shell_name: str) -> str:
    """Return the shell completion script text for zsh, bash, or fish."""
    renderers = {"bash": _render_bash, "zsh": _render_zsh, "fish": _render_fish}
    if shell_name not in renderers:
        raise ValueError(f"Unsupported shell '{shell_name}'. Choose one of: {', '.join(SUPPORTED_SHELLS)}")
    return renderers[shell_name]()


def run_completion(args: list[str]) -> int:
    """Execute `kray completion <zsh|bash|fish>` printing pure script to stdout."""
    if not args or has_help_flag(args):
        print("Usage: kray completion <zsh|bash|fish>")
        print("Example (zsh):  eval \"$(kray completion zsh)\"")
        print("Example (bash): eval \"$(kray completion bash)\"")
        return EX_OK
    shell_name = args[0].lower()
    try:
        script = render_completion_script(shell_name)
    except ValueError as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return EX_CLI_USAGE_ERROR
    sys.stdout.write(script)
    sys.stdout.flush()
    return EX_OK
