# ---
# title: kray.host_ops_install
# description: kray PATH 심볼릭 링크 설치·제거(R1 ~/githubs/bin 허브 우선 규칙) 전담 모듈
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-23'
# updated_date: '2026-12-23'
# ---
# [왜] host_ops.py(636줄)에서 로컬 PATH 심링크 설치·제거 로직을 분리해 원격 SSH 실행기와
#   설치·제거 책임을 명확히 나누고 각 모듈을 400줄 미만으로 유지한다.
# [동작] 입력: CLI 인자 리스트, local_dir, subprocess 모듈 → 처리: --user/--system/--prefix
#   해석 후 ~/githubs/bin/kray 허브 링크 우선 연결 또는 제거 → 출력: BSD sysexits 종료 코드.
# [확인] test_cli_installable.py, test_all_command_scenarios.py, test_round5_security_regressions.py 통과.
# [한계] 쓰기 권한 없는 /usr/local/bin 대상은 sudo ln/rm 호출에 의존한다.

"""Host-side kray PATH symlink installer and uninstaller helpers."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from kray import EX_CLI_USAGE_ERROR, EX_NOPERM, EX_OK
from kray.cli.trace_args import has_help_flag
from kray.help_docs import help_install
from kray.transport.cli_policy import ColorPolicy


def _parse_install_target_dir(args: list[str]) -> tuple[Path | None, str | None]:
    target_dir = Path.home() / ".local" / "bin"
    idx = 0
    while idx < len(args):
        arg = args[idx]
        if arg in ("--system", "-s", "/usr/local/bin"):
            target_dir = Path("/usr/local/bin")
        elif arg == "--user":
            target_dir = Path.home() / ".local" / "bin"
        elif arg == "--prefix":
            if idx + 1 >= len(args):
                return None, arg
            target_dir = Path(args[idx + 1]).expanduser() / "bin"
            idx += 1
        elif arg.startswith("--prefix="):
            raw_prefix = arg.split("=", 1)[1]
            if not raw_prefix:
                return None, arg
            target_dir = Path(raw_prefix).expanduser() / "bin"
        else:
            return None, arg
        idx += 1
    return target_dir, None


def _install_symlink_entry(src: Path, dest: Path, subprocess_mod: Any = subprocess) -> None:
    if os.access(dest.parent, os.W_OK):
        if dest.exists() or dest.is_symlink():
            dest.unlink()
        dest.symlink_to(src)
    else:
        subprocess_mod.run(["sudo", "ln", "-sf", "--", str(src), str(dest)], check=True)


def _remove_symlink_entry(dest: Path, subprocess_mod: Any = subprocess) -> bool:
    if not (dest.exists() or dest.is_symlink()):
        return False
    if os.access(dest.parent, os.W_OK):
        dest.unlink()
    else:
        subprocess_mod.run(["sudo", "rm", "-f", "--", str(dest)], check=True)
    return True


def _resolve_install_symlink_source(local_dir: Path) -> Path:
    """Prefer ~/githubs/bin/kray hub when it resolves to this repo's bin/kray (R1 invariant)."""  # ---- 1
    repo_kray = (local_dir / "bin" / "kray").resolve()
    hub_candidate = Path.home() / "githubs" / "bin" / "kray"
    try:
        if hub_candidate.exists() and hub_candidate.resolve() == repo_kray:
            return hub_candidate
    except OSError:
        pass
    return local_dir / "bin" / "kray"


def run_cmd_install(args: list[str], *, local_dir: Path, subprocess_mod: Any = subprocess) -> int:
    if has_help_flag(args):
        return help_install()
    target_dir, bad_arg = _parse_install_target_dir(args)
    if bad_arg is not None or target_dir is None:
        err_palette = ColorPolicy.palette_for(sys.stderr)
        sys.stderr.write(f"{err_palette.red}Error: Unknown install option '{bad_arg}'{err_palette.reset}\n")
        return EX_CLI_USAGE_ERROR

    kray_dest = target_dir / "kray"
    kray_src = _resolve_install_symlink_source(local_dir)
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        _install_symlink_entry(kray_src, kray_dest, subprocess_mod)
    except (OSError, subprocess.SubprocessError) as exc:
        err_palette = ColorPolicy.palette_for(sys.stderr)
        sys.stderr.write(f"{err_palette.red}Error: Failed to install kray to {kray_dest}: {exc}{err_palette.reset}\n")
        return EX_NOPERM
    palette = ColorPolicy.palette_for(sys.stdout)
    print(f"{palette.green}[+] Successfully installed 'kray' to {kray_dest}{palette.reset}")
    return EX_OK


def run_cmd_uninstall(args: list[str], *, subprocess_mod: Any = subprocess) -> int:
    if has_help_flag(args):
        print("Usage: kray uninstall [--user|--system|--prefix <DIR>]")
        print("Remove kray symlink from PATH (~/.local/bin, /usr/local/bin, or <DIR>/bin).")
        return EX_OK
    target_dir, bad_arg = _parse_install_target_dir(args)
    if bad_arg is not None or target_dir is None:
        err_palette = ColorPolicy.palette_for(sys.stderr)
        sys.stderr.write(f"{err_palette.red}Error: Unknown uninstall option '{bad_arg}'{err_palette.reset}\n")
        return EX_CLI_USAGE_ERROR

    kray_dest = target_dir / "kray"
    legacy_dest = target_dir / "krayctl"
    palette = ColorPolicy.palette_for(sys.stdout)
    try:
        removed_kray = _remove_symlink_entry(kray_dest, subprocess_mod)
        removed_legacy = _remove_symlink_entry(legacy_dest, subprocess_mod)
    except (OSError, subprocess.SubprocessError) as exc:
        err_palette = ColorPolicy.palette_for(sys.stderr)
        sys.stderr.write(f"{err_palette.red}Error: Failed to uninstall kray from {kray_dest}: {exc}{err_palette.reset}\n")
        return EX_NOPERM
    if not removed_kray and not removed_legacy:
        print(f"{palette.yellow}[-] 'kray' not found in {target_dir}{palette.reset}")
        return EX_OK
    if removed_kray:
        print(f"{palette.green}[+] Successfully uninstalled 'kray' from {kray_dest}{palette.reset}")
    if removed_legacy:
        print(f"{palette.green}[+] Cleaned legacy 'krayctl' symlink from {legacy_dest}{palette.reset}")
    return EX_OK


# ======== 노트 ========
# 1 ~/githubs/bin 허브 심링크 우선 규칙(R1)
#   설명: ~/githubs/bin/kray 허브 링크가 존재하고 현재 저장소 bin/kray를 가리키면 허브를 경유해 연결한다.
#   관련: kray/host_ops.py, test_cli_installable.py
#   개념: cross-repo audit-bin-and-cross-repo-cli.md EC-07
