#!/usr/bin/env python3
# ---
# title: test_cli_installable
# description: 독립 설치형 kray CLI·PEP 517 오프라인 휠 설치·install.sh PREFIX 설치 및 저장소 외부 실행 검증
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-13'
# ---
# [왜] kray를 실제 설치 가능한 CLI 도구로 승격한 뒤, 저장소 외부 작업 디렉터리(/tmp)에서
#   `pip install --no-build-isolation .`, `./install.sh --prefix`, `python3 -m kray`,
#   `kray doctor/completion/proto/agent/trace`가 무오류 동작하고 `krayctl` 하위 호환을
#   보존하는지 자동 검증한다(PEP 517/621/660, POSIX.1-2024, clig.dev).
# [동작] 입력: 격리 임시 디렉터리·venv·PREFIX → 처리: 오프라인 휠 설치, install.sh 설치/제거,
#   서브커맨드·옵션·자동완성·데몬 탐색기 단위 및 통합 실행 → 출력: unittest 결과.
# [확인] macOS 호스트 및 Rocky Linux 9.8 ebpf-wire-to-code-tracer 양쪽에서 unittest 전량 통과 검증.
# [한계] 실제 커널 BPF 부착 통합은 Linux 실커널(ebpf-wire-to-code-tracer) 환경에서 수행된다.

"""Verification suite for the standalone installable `kray` CLI and PEP 517 / install.sh packaging."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))
KRAY_BIN = ROOT_DIR / "bin" / "kray"
INSTALL_SH = ROOT_DIR / "install.sh"

from kray import EX_CLI_USAGE_ERROR, EX_OK, EX_UNAVAILABLE, EX_USAGE, VERSION
from kray.cli import agent_cli, daemon_locator, doctor, kray_trace
from kray.cli.completion import SUPPORTED_SHELLS, render_completion_script
from kray.cli.daemon_locator import (
    build_remote_daemon_exec_script,
    resolve_daemon_binary,
    resolve_remote_daemon_shell_expr,
)
from kray.cli.kray_main import main as kray_main
from kray.cli.kray_main import parse_global_options
from kray.cli.kray_trace import split_kray_trace_wrapper_args
from kray.runtime.capture_parser import (
    filter_live_proto,
    parse_live_jsonl_events,
    parse_live_jsonl_stream,
)


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    env["NO_COLOR"] = "1"
    if extra:
        env.update(extra)
    return env


class TestInstallableKrayCliUnit(unittest.TestCase):
    """Unit & contract tests for kray CLI options, locator, doctor, and completions."""

    def test_01_help_and_version_stream_separation(self) -> None:
        """kray --help, help topics, and --version write to stdout with 0 stderr bytes."""
        for argv in (
            ["--help"],
            ["-h"],
            ["help"],
            ["help", "trace"],
            ["help", "install"],
            ["help", "doctor"],
            ["help", "completion"],
            ["--version"],
            ["-V"],
            ["version"],
        ):
            with self.subTest(argv=argv):
                res = subprocess.run(
                    [sys.executable, str(KRAY_BIN), *argv],
                    capture_output=True,
                    text=True,
                    env=_clean_env(),
                    check=False,
                )
                self.assertEqual(res.returncode, EX_OK)
                self.assertGreater(len(res.stdout.strip()), 0)
                self.assertEqual(res.stderr.strip(), "")
                self.assertNotIn("\033[", res.stdout)

    def test_02_module_entrypoint_and_error_exit_codes(self) -> None:
        """python3 -m kray matches ./bin/kray and returns POSIX exit codes on bad input."""
        mod_res = subprocess.run(
            [sys.executable, "-m", "kray", "--version"],
            capture_output=True,
            text=True,
            cwd=str(ROOT_DIR),
            env=_clean_env(),
            check=False,
        )
        self.assertEqual(mod_res.returncode, EX_OK)
        self.assertIn(f"kray {VERSION}", mod_res.stdout)

        # Single Source of Truth version parity across Python, pyproject.toml, and C daemon
        self.assertIn(f'version = "{VERSION}"', (ROOT_DIR / "pyproject.toml").read_text(encoding="utf-8"))
        daemon_hdr = (ROOT_DIR / "daemon" / "daemon_types.h").read_text(encoding="utf-8")
        self.assertIn(f'#define KRAY_DAEMON_VERSION "{VERSION}"', daemon_hdr)
        daemon_usage_src = (ROOT_DIR / "daemon" / "daemon_cli_usage.c").read_text(encoding="utf-8")
        self.assertIn("KRAY_DAEMON_VERSION", daemon_usage_src)
        self.assertIn("KRAY_BUILD_ARCH", daemon_usage_src)

        bad_cmd = subprocess.run(
            [sys.executable, str(KRAY_BIN), "nonexistent_subcmd"],
            capture_output=True,
            text=True,
            env=_clean_env(),
            check=False,
        )
        self.assertEqual(bad_cmd.returncode, EX_CLI_USAGE_ERROR)
        self.assertEqual(bad_cmd.stdout.strip(), "")
        self.assertIn("Unknown command", bad_cmd.stderr)

        self.assertEqual(kray_main(["--host"]), EX_USAGE)
        self.assertEqual(kray_main(["--daemon"]), EX_USAGE)

    def test_03_global_and_trace_wrapper_option_parsing(self) -> None:
        """Global --host/--daemon and trace --demo/--host/--daemon/-- parsing are exact."""
        opts, rem = parse_global_options(["--host", "prod-01", "--daemon=/opt/kray-daemon", "trace", "-p", "443"])
        self.assertEqual(opts.host, "prod-01")
        self.assertEqual(opts.daemon, "/opt/kray-daemon")
        self.assertEqual(rem, ["trace", "-p", "443"])

        opts2, rem2 = parse_global_options(["--", "version"])
        self.assertIsNone(opts2.host)
        self.assertEqual(rem2, ["version"])

        passthrough, host, daemon, demo, json_mode = split_kray_trace_wrapper_args(
            ["--always-on", "--profile", "low-overhead", "--host", "node2", "--daemon=/bin/kd", "--demo", "-jv", "--", "--demo"]
        )
        self.assertEqual(host, "node2")
        self.assertEqual(daemon, "/bin/kd")
        self.assertTrue(demo)
        self.assertTrue(json_mode)
        self.assertEqual(passthrough, ["--always-on", "--profile", "low-overhead", "-jv", "--", "--demo"])

        from kray.cli.trace_args import parse_trace_cli_options

        prof_opts = parse_trace_cli_options(["--profile=low-overhead", "-p", "8080"])
        self.assertEqual(prof_opts.daemon_args, ("--profile", "low-overhead", "-p", "8080"))
        with self.assertRaises(ValueError):
            parse_trace_cli_options(["--profile"])
        with self.assertRaises(ValueError):
            parse_trace_cli_options(["--profile="])

        with self.assertRaises(ValueError):
            split_kray_trace_wrapper_args(["--host"])
        with self.assertRaises(ValueError):
            split_kray_trace_wrapper_args(["--daemon"])

    def test_04_daemon_locator_priority_and_non_exec_rejection(self) -> None:
        """resolve_daemon_binary honors explicit > KRAY_DAEMON > PATH and rejects non-executable files."""
        with tempfile.TemporaryDirectory(prefix="kray_loc_") as td:
            td_path = Path(td)
            non_exec = td_path / "not_exec"
            non_exec.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(non_exec, 0o644)
            self.assertIsNone(resolve_daemon_binary(str(non_exec)))

            exec_bin = td_path / "kray-daemon"
            exec_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(exec_bin, stat.S_IRWXU)
            self.assertEqual(resolve_daemon_binary(str(exec_bin)), exec_bin.resolve())

            with mock.patch.dict(os.environ, {"KRAY_DAEMON": str(exec_bin)}):
                self.assertEqual(resolve_daemon_binary(), exec_bin.resolve())

            with mock.patch.dict(os.environ, {"KRAY_DAEMON": "", "PATH": str(td_path)}):
                self.assertEqual(resolve_daemon_binary(), exec_bin)

            # Simulate sudo secure_path stripping PATH/HOME while invoking <PREFIX>/bin/kray
            prefix_dir = td_path / "sudo_prefix"
            prefix_bin = prefix_dir / "bin"
            prefix_lib = prefix_dir / "lib" / "kray"
            prefix_bin.mkdir(parents=True)
            prefix_lib.mkdir(parents=True)
            sibling_daemon = prefix_bin / "kray-daemon"
            sibling_daemon.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(sibling_daemon, stat.S_IRWXU)
            fake_kray_cli = prefix_bin / "kray"
            fake_kray_cli.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(fake_kray_cli, stat.S_IRWXU)

            with (
                mock.patch.dict(os.environ, {"KRAY_DAEMON": "", "PATH": "/usr/bin:/bin", "HOME": "/nonexistent"}),
                mock.patch.object(sys, "argv", [str(fake_kray_cli), "trace"]),
            ):
                self.assertEqual(resolve_daemon_binary(), sibling_daemon)

            with (
                mock.patch.dict(os.environ, {"KRAY_DAEMON": "", "PATH": "/usr/bin:/bin", "HOME": "/nonexistent"}),
                mock.patch.object(sys, "argv", ["-c"]),
                mock.patch.object(daemon_locator, "LOCAL_DIR", prefix_lib),
            ):
                self.assertEqual(resolve_daemon_binary(), sibling_daemon)

            # Explicit override still takes precedence over co-located sibling bin/
            with (
                mock.patch.dict(os.environ, {"KRAY_DAEMON": str(exec_bin), "PATH": "/usr/bin:/bin"}),
                mock.patch.object(sys, "argv", [str(fake_kray_cli), "trace"]),
            ):
                self.assertEqual(resolve_daemon_binary(), exec_bin.resolve())

        expr = resolve_remote_daemon_shell_expr("/opt/bin/kray-daemon")
        self.assertEqual(expr, "/opt/bin/kray-daemon")
        auto_expr = resolve_remote_daemon_shell_expr()
        self.assertIn("command -v kray-daemon", auto_expr)

    def test_05_shell_completions_and_doctor_json(self) -> None:
        """Completions emit clean zsh/bash/fish scripts; doctor --json emits valid JSON."""
        expected_tokens = {"zsh": "#compdef kray", "bash": "_kray_completions", "fish": "complete -c kray"}
        for shell in SUPPORTED_SHELLS:
            script = render_completion_script(shell)
            self.assertIn(expected_tokens[shell], script)
            res = subprocess.run(
                [sys.executable, str(KRAY_BIN), "completion", shell],
                capture_output=True,
                text=True,
                env=_clean_env(),
                check=False,
            )
            self.assertEqual(res.returncode, EX_OK)
            self.assertEqual(res.stderr.strip(), "")
            self.assertIn(expected_tokens[shell], res.stdout)

        bad_shell = subprocess.run(
            [sys.executable, str(KRAY_BIN), "completion", "powershell"],
            capture_output=True,
            text=True,
            env=_clean_env(),
            check=False,
        )
        self.assertEqual(bad_shell.returncode, EX_CLI_USAGE_ERROR)

        doc = subprocess.run(
            [sys.executable, str(KRAY_BIN), "doctor", "--json"],
            capture_output=True,
            text=True,
            env=_clean_env(),
            check=False,
        )
        self.assertIn(doc.returncode, (EX_OK, EX_UNAVAILABLE))
        payload = json.loads(doc.stdout)
        self.assertEqual(payload["kray_version"], VERSION)
        self.assertIn("checks", payload)
        self.assertGreaterEqual(len(payload["checks"]), 3)


class TestInstallableKrayPackaging(unittest.TestCase):
    """End-to-end offline installation tests outside the repository checkout."""

    def test_06_install_sh_prefix_install_standalone_and_uninstall(self) -> None:
        """install.sh --prefix installs standalone kray/krayctl + completions runnable from /tmp."""
        with tempfile.TemporaryDirectory(prefix="kray_prefix_") as td:
            prefix = Path(td) / "inst"
            work_cwd = Path(td) / "outside"
            work_cwd.mkdir()

            dry = subprocess.run(
                ["sh", str(INSTALL_SH), "--dry-run", "--prefix", str(prefix)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(dry.returncode, EX_OK, dry.stderr)
            self.assertFalse((prefix / "bin" / "kray").exists())

            # Run twice to verify 100% idempotency
            for _ in range(2):
                inst = subprocess.run(
                    ["sh", str(INSTALL_SH), "--prefix", str(prefix), "--no-daemon"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(inst.returncode, EX_OK, inst.stderr)

            kray_exe = prefix / "bin" / "kray"
            self.assertTrue(kray_exe.is_file())
            self.assertTrue((prefix / "lib" / "kray" / "kray" / "__init__.py").is_file())
            self.assertTrue((prefix / "share" / "zsh" / "site-functions" / "_kray").is_file())
            self.assertTrue((prefix / "share" / "bash-completion" / "completions" / "kray").is_file())

            # Execute from completely outside the repository with PYTHONPATH cleared
            ver = subprocess.run(
                [str(kray_exe), "--version"],
                cwd=str(work_cwd),
                env=_clean_env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ver.returncode, EX_OK, ver.stderr)
            self.assertIn(f"kray {VERSION}", ver.stdout)
            # Installed shims set sys.dont_write_bytecode=True so `sudo kray` never leaves root-owned .pyc files
            self.assertEqual(list((prefix / "lib" / "kray").rglob("__pycache__")), [])

            proto = subprocess.run(
                [str(kray_exe), "proto", "test"],
                cwd=str(work_cwd),
                env=_clean_env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proto.returncode, EX_OK, proto.stderr)
            self.assertIn("22/22 PASSED", proto.stdout)

            ctl_proto = subprocess.run(
                [str(kray_exe), "proto", "list"],
                cwd=str(work_cwd),
                env=_clean_env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(ctl_proto.returncode, EX_OK, ctl_proto.stderr)
            self.assertIn("22 Communication Protocols", ctl_proto.stdout)

            agent_disc = subprocess.run(
                [str(kray_exe), "agent", "--discover-ports"],
                cwd=str(work_cwd),
                env=_clean_env(),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(agent_disc.returncode, EX_OK, agent_disc.stderr)
            disc_payload = json.loads(agent_disc.stdout)
            self.assertIn("port_protocol_inventory", disc_payload)
            self.assertIn("protocols", disc_payload["port_protocol_inventory"])

            # Clean uninstall
            uninst = subprocess.run(
                ["sh", str(INSTALL_SH), "--uninstall", "--prefix", str(prefix)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(uninst.returncode, EX_OK, uninst.stderr)
            self.assertFalse(kray_exe.exists())
            self.assertFalse((prefix / "lib" / "kray").exists())

    def test_07_pep517_offline_wheel_build_and_venv_install(self) -> None:
        """Zero-dependency PEP 517 backend builds wheel & sdist and installs offline into a venv."""
        from kray import _pep517

        with tempfile.TemporaryDirectory(prefix="kray_pep517_") as td:
            td_path = Path(td)
            wheel_name = _pep517.build_wheel(str(td_path))
            self.assertTrue((td_path / wheel_name).is_file())
            sdist_name = _pep517.build_sdist(str(td_path))
            self.assertTrue((td_path / sdist_name).is_file())
            ed_dir = td_path / "ed"
            ed_dir.mkdir()
            ed_name = _pep517.build_editable(str(ed_dir))
            self.assertTrue((ed_dir / ed_name).is_file())

            # Test real offline pip install into an isolated venv when pip is available
            pip_check = subprocess.run(
                [sys.executable, "-m", "pip", "--version"],
                capture_output=True,
                text=True,
                check=False,
            )
            if pip_check.returncode == 0:
                venv_dir = td_path / "venv"
                outside_cwd = td_path / "outside"
                outside_cwd.mkdir()
                subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv_dir)], check=True)
                venv_py = venv_dir / "bin" / "python"
                install_res = subprocess.run(
                    [
                        sys.executable,
                        "-m",
                        "pip",
                        "--python",
                        str(venv_py),
                        "install",
                        "--no-build-isolation",
                        "--no-deps",
                        str(ROOT_DIR),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(install_res.returncode, EX_OK, install_res.stderr)
                kray_v = venv_dir / "bin" / "kray"
                self.assertTrue(kray_v.is_file())
                out_ver = subprocess.run(
                    [str(kray_v), "--version"],
                    cwd=str(outside_cwd),
                    env=_clean_env(),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(out_ver.returncode, EX_OK, out_ver.stderr)
                self.assertIn(f"kray {VERSION}", out_ver.stdout)
                out_proto = subprocess.run(
                    [str(kray_v), "proto", "inspect", "http2"],
                    cwd=str(outside_cwd),
                    env=_clean_env(),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(out_proto.returncode, EX_OK, out_proto.stderr)
                self.assertIn("HTTP/2", out_proto.stdout)

    def test_08_kray_cli_prefix_install_and_uninstall_symlinks(self) -> None:
        """`kray install --prefix <DIR>` creates both kray and krayctl symlinks cleanly."""
        with tempfile.TemporaryDirectory(prefix="kray_sym_") as td:
            prefix = Path(td) / "sym_prefix"
            res_in = subprocess.run(
                [sys.executable, str(KRAY_BIN), "install", "--prefix", str(prefix)],
                capture_output=True,
                text=True,
                env=_clean_env(),
                check=False,
            )
            self.assertEqual(res_in.returncode, EX_OK, res_in.stderr)
            self.assertTrue((prefix / "bin" / "kray").is_symlink())

            res_un = subprocess.run(
                [sys.executable, str(KRAY_BIN), "uninstall", "--prefix", str(prefix)],
                capture_output=True,
                text=True,
                env=_clean_env(),
                check=False,
            )
            self.assertEqual(res_un.returncode, EX_OK, res_un.stderr)
            self.assertFalse((prefix / "bin" / "kray").exists())


class TestCliHardeningAndRegressions(unittest.TestCase):
    """P0/P1 regression tests for remote sh locator, doctor, capture_parser, kray_trace, kray_main & agent_cli."""

    def test_09_remote_daemon_shell_expr_real_sh_precedence_and_quoting(self) -> None:
        """Real /bin/sh evaluation proves single-line exact output across PATH, ~/.local/bin, repo & spaced paths."""
        with tempfile.TemporaryDirectory(prefix="kray_sh_") as td:
            root = Path(td)
            home_dir = root / "my home"
            local_bin = home_dir / ".local" / "bin"
            path_bin = root / "path bin"
            spaced_dir = root / "dir with space"
            repo_dir = home_dir / "custom repo"
            for folder in (local_bin, path_bin, spaced_dir, repo_dir):
                folder.mkdir(parents=True)

            local_kd = local_bin / "kray-daemon"
            path_kd = path_bin / "kray-daemon"
            spaced_kd = spaced_dir / "kray-daemon"
            repo_td = repo_dir / "tracer_daemon"
            for exe in (local_kd, path_kd, spaced_kd, repo_td):
                exe.write_text("#!/bin/sh\nprintf 'ARGS:%s\\n' \"$*\"\n", encoding="utf-8")
                os.chmod(exe, stat.S_IRWXU)

            auto_expr = resolve_remote_daemon_shell_expr(None, "custom repo")
            eval_cmd = f'KRAY_BIN={auto_expr}; printf "%s\\n" "$KRAY_BIN"'

            # 1) PATH hit while ~/.local/bin also exists -> MUST print ONLY 1 line (PATH hit)
            env_path = {"PATH": f"{path_bin}:/bin:/usr/bin", "HOME": str(home_dir)}
            res_path = subprocess.run(["/bin/sh", "-c", eval_cmd], env=env_path, capture_output=True, text=True, check=True)
            self.assertEqual(res_path.stdout.splitlines(), [str(path_kd)])

            # 2) ~/.local/bin fallback with space in $HOME (no daemon on PATH) -> single exact line
            env_local = {"PATH": "/bin:/usr/bin", "HOME": str(home_dir)}
            res_local = subprocess.run(["/bin/sh", "-c", eval_cmd], env=env_local, capture_output=True, text=True, check=True)
            self.assertEqual(res_local.stdout.splitlines(), [str(local_kd)])

            # 3) Repo fallback when neither PATH nor ~/.local/bin has daemon (if /usr/local/bin/kray-daemon absent)
            local_kd.unlink()
            res_repo = subprocess.run(["/bin/sh", "-c", eval_cmd], env=env_local, capture_output=True, text=True, check=True)
            self.assertEqual(len(res_repo.stdout.splitlines()), 1)
            if not (Path("/usr/local/bin/kray-daemon").is_file() or Path("/usr/local/bin/tracer_daemon").is_file()):
                self.assertEqual(res_repo.stdout.splitlines(), [str(repo_td)])

            # 4) Explicit daemon path containing spaces -> NO double-quoting corruption, exec works under /bin/sh
            explicit_expr = resolve_remote_daemon_shell_expr(str(spaced_kd))
            res_exp = subprocess.run(
                ["/bin/sh", "-c", f'KRAY_BIN={explicit_expr}; printf "%s\\n" "$KRAY_BIN"'],
                env=env_local,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(res_exp.stdout.splitlines(), [str(spaced_kd)])

            # Fake `id` returning 0 lets us execute the generated exec script directly in /bin/sh without sudo
            fake_id_dir = root / "fake_root_bin"
            fake_id_dir.mkdir()
            fake_id = fake_id_dir / "id"
            fake_id.write_text("#!/bin/sh\necho 0\n", encoding="utf-8")
            os.chmod(fake_id, stat.S_IRWXU)
            exec_script = build_remote_daemon_exec_script(str(spaced_kd), "custom repo", ["-p", "8080", "-s", "my sym"])
            res_exec = subprocess.run(
                ["/bin/sh", "-c", exec_script],
                env={"PATH": f"{fake_id_dir}:/bin:/usr/bin", "HOME": str(home_dir)},
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(res_exec.stdout.strip(), "ARGS:-p 8080 -s my sym")

            # Missing explicit daemon exits 69 (EX_UNAVAILABLE)
            missing_script = build_remote_daemon_exec_script(str(root / "missing daemon"), "custom repo", [])
            res_miss = subprocess.run(["/bin/sh", "-c", missing_script], env=env_local, capture_output=True, text=True, check=False)
            self.assertEqual(res_miss.returncode, EX_UNAVAILABLE)
            self.assertIn("kray-daemon not found", res_miss.stderr)

    def test_10_doctor_linux_single_sudo_remote_errors_and_flag_parsing(self) -> None:
        """doctor.py calls _check_sudo_ready once on Linux, survives bad remote JSON/timeout, and parses --host=/--daemon=."""
        # 1) Mocked Linux checks: _check_sudo_ready called exactly once
        with (
            mock.patch.object(doctor.sys, "platform", "linux"),
            mock.patch.object(doctor, "resolve_daemon_binary", return_value=Path("/usr/local/bin/kray-daemon")),
            mock.patch.object(doctor, "_read_text_quiet", return_value="1"),
            mock.patch.object(doctor, "_check_sudo_ready", return_value=True) as mock_sudo,
            mock.patch.object(doctor.Path, "exists", return_value=True),
            mock.patch.object(doctor.Path, "is_dir", return_value=True),
        ):
            local_report = doctor.collect_local_doctor_report()
        self.assertEqual(local_report["mode"], "local-linux")
        self.assertTrue(local_report["ready"])
        mock_sudo.assert_called_once()

        # 2) Mocked remote SSH: valid JSON + KRAY_DIR propagation
        valid_payload = json.dumps(
            {
                "platform": "linux",
                "arch": "aarch64",
                "kernel": "5.14.0",
                "btf": True,
                "bpf_jit": "1",
                "tracefs": "/sys/kernel/tracing",
                "daemon": "/usr/local/bin/kray-daemon",
                "privileged": True,
            }
        )
        with (
            mock.patch.dict(os.environ, {"KRAY_DIR": "/srv/custom-kray"}),
            mock.patch.object(
                doctor.subprocess,
                "run",
                return_value=subprocess.CompletedProcess(["ssh"], 0, stdout=f"banner\n{valid_payload}\n", stderr=""),
            ) as mock_ssh,
        ):
            ok_report = doctor.collect_remote_doctor_report("prod-01")
        self.assertTrue(ok_report["ready"])
        self.assertEqual(ok_report["host"], "prod-01")
        self.assertIn("/srv/custom-kray", mock_ssh.call_args.args[0][-1])

        # Verify _REMOTE_PROBE_PY executes cleanly through real /bin/sh quoting and discovers custom repo daemon
        with tempfile.TemporaryDirectory(prefix="kray_probe_") as td:
            repo_d = Path(td) / "alt repo"
            repo_d.mkdir()
            td_bin = repo_d / "tracer_daemon"
            td_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(td_bin, stat.S_IRWXU)
            from kray.transport.ssh_transport import quote_remote_arg

            sh_probe = f"{quote_remote_arg(sys.executable)} -c {quote_remote_arg(doctor._REMOTE_PROBE_PY)} {quote_remote_arg(str(repo_d))}"
            probe_res = subprocess.run(
                ["/bin/sh", "-c", sh_probe],
                env={"PATH": "/bin:/usr/bin", "HOME": td},
                capture_output=True,
                text=True,
                check=True,
            )
            probe_json = json.loads(probe_res.stdout)
            if not (Path("/usr/local/bin/kray-daemon").is_file() or Path("/usr/local/bin/tracer_daemon").is_file()):
                self.assertEqual(probe_json["daemon"], str(td_bin))

        # 3) Invalid JSON, non-dict JSON, TimeoutExpired, non-zero exit -> clean ready=False reports
        for mock_cfg in (
            {"return_value": subprocess.CompletedProcess(["ssh"], 0, stdout="not valid json\n", stderr="")},
            {"return_value": subprocess.CompletedProcess(["ssh"], 0, stdout="[1, 2, 3]\n", stderr="")},
            {"side_effect": subprocess.TimeoutExpired(["ssh"], 15.0)},
            {"return_value": subprocess.CompletedProcess(["ssh"], 255, stdout="", stderr="Connection refused")},
        ):
            with mock.patch.object(doctor.subprocess, "run", **mock_cfg):
                bad_rep = doctor.collect_remote_doctor_report("dead-host")
            self.assertFalse(bad_rep["ready"])
            self.assertEqual(bad_rep["checks"][0]["name"], "ssh_connect")
            self.assertFalse(bad_rep["checks"][0]["ok"])

        # 4) run_doctor flag parsing: --host=, --daemon=, missing values -> EX_USAGE, unknown -> EX_CLI_USAGE_ERROR
        out_buf = io.StringIO()
        with (
            mock.patch.object(
                doctor,
                "collect_remote_doctor_report",
                return_value={"kray_version": "2.0.0", "mode": "remote-linux", "host": "h1", "ready": True, "checks": []},
            ) as mock_rem,
            contextlib.redirect_stdout(out_buf),
        ):
            rc_eq = doctor.run_doctor(["--host=h1", "--daemon=/opt/kd", "--json"])
        self.assertEqual(rc_eq, EX_OK)
        mock_rem.assert_called_once_with("h1", "/opt/kd")
        self.assertTrue(json.loads(out_buf.getvalue())["ready"])

        for missing_argv in (["--host"], ["--daemon"], ["--host="], ["--daemon="]):
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc_bad = doctor.run_doctor(missing_argv)
            self.assertEqual(rc_bad, EX_USAGE, f"argv={missing_argv}")
            self.assertIn("Error:", err_buf.getvalue())

        err_unk = io.StringIO()
        with contextlib.redirect_stderr(err_unk):
            self.assertEqual(doctor.run_doctor(["--bogus-flag"]), EX_CLI_USAGE_ERROR)
        self.assertIn("Unknown doctor option", err_unk.getvalue())

    def test_11_capture_parser_skips_kernel_histogram_and_extracts_stream(self) -> None:
        """kernel_histogram JSONL summaries never inject phantom KrayEvents and are returned by parse_live_jsonl_stream."""
        real_ev = {
            "req_id": "0x2a",
            "layer_type": 2,
            "osi": 4,
            "pid": 420,
            "tid": 421,
            "src_ip": "127.0.0.1",
            "dst_ip": "127.0.0.1",
            "proto": "TCP",
            "duration_ns": 5500,
        }
        hist_rec = {
            "type": "kernel_histogram",
            "always_on": True,
            "min_latency_us": 10000,
            "layers": {"l2": {"count": 12, "p99_us": 45}},
        }
        stream = f"startup banner\n{json.dumps(real_ev)}\n{{broken json}}\n{json.dumps(hist_rec)}\n"

        recs, evs, malformed = parse_live_jsonl_events(stream)
        self.assertEqual(len(recs), 1)
        self.assertEqual(len(evs), 1)
        self.assertEqual(malformed, 1)
        self.assertEqual(int(evs[0].req_id), 0x2A)
        self.assertEqual(int(evs[0].duration_ns), 5500)
        # 1:1 alignment preserved -> filter_live_proto works normally
        kept_r, kept_e = filter_live_proto(recs, evs, "tcp", 8080)
        self.assertEqual((len(kept_r), len(kept_e)), (1, 1))

        s_recs, s_evs, s_bad, s_hist = parse_live_jsonl_stream(stream)
        self.assertEqual((len(s_recs), len(s_evs), s_bad), (1, 1, 1))
        self.assertEqual(s_hist, hist_rec)

        _, _, _, no_hist = parse_live_jsonl_stream(f"{json.dumps(real_ev)}\n")
        self.assertIsNone(no_hist)

    def test_12_kray_trace_json_flag_missing_daemon_and_demo_host_propagation(self) -> None:
        """kray_trace rejects compact value flags like -sjson_handler, handles missing local daemon, and propagates --demo --host."""
        for positive in ("-j", "--json", "-jv", "-vj", "-vjp8080"):
            self.assertTrue(kray_trace._is_json_flag_token(positive), positive)
        for negative in ("-sjson_handler", "-b/tmp/job", "-vsjson", "-o0x10j", "-L4j", "-p80j", "-xj", "-", "--json-extra"):
            self.assertFalse(kray_trace._is_json_flag_token(negative), negative)

        _, _, _, _, json_mode = split_kray_trace_wrapper_args(["-sjson_handler", "-b/tmp/job"])
        self.assertFalse(json_mode)

        err_buf = io.StringIO()
        with (
            mock.patch.object(kray_trace.sys, "platform", "linux"),
            mock.patch.object(kray_trace, "resolve_daemon_binary", return_value=None),
            contextlib.redirect_stderr(err_buf),
        ):
            rc_missing = kray_trace.run_kray_trace(["-p", "8080"])
        self.assertEqual(rc_missing, EX_UNAVAILABLE)
        self.assertIn("kray-daemon", err_buf.getvalue())

        # --demo + --host must dynamically propagate to host_ops._active_target_host() and restore KRAY_HOST
        from kray import host_ops

        observed_hosts: list[str] = []

        def _fake_cmd_trace(_args: list[str]) -> int:
            observed_hosts.append(host_ops._active_target_host())
            return EX_OK

        with (
            mock.patch.dict(os.environ, {"KRAY_HOST": "orig-host"}),
            mock.patch.object(host_ops, "cmd_trace", side_effect=_fake_cmd_trace),
        ):
            rc_demo = kray_trace.run_kray_trace(["--demo", "--host", "prod-lab-99", "-j"])
            self.assertEqual(os.environ.get("KRAY_HOST"), "orig-host")
        self.assertEqual(rc_demo, EX_OK)
        self.assertEqual(observed_hosts, ["prod-lab-99"])

    def test_13_kray_main_dashboard_help_proto_wheel_fallbacks_and_agent_parity(self) -> None:
        """Cover kray_main dashboard --html-out=, bench/status --help, host_ops/remote_vm_capture wheel fallbacks & agent_cli parity."""
        from kray import host_ops
        from kray.runtime import remote_vm_capture

        # 1) dashboard --html-out=<val> --no-open
        with tempfile.TemporaryDirectory(prefix="kray_dash_") as td:
            custom_html = Path(td) / "custom_dash.html"

            def _fake_agent(argv: list[str], prog_name: str = "kray agent") -> int:
                self.assertIn(f"--html-out={custom_html}", argv)
                self.assertEqual(prog_name, "kray dashboard")
                custom_html.write_text("<html>ok</html>", encoding="utf-8")
                return 0

            out_buf = io.StringIO()
            with (
                mock.patch.object(agent_cli, "run_agent_cli", side_effect=_fake_agent),
                mock.patch("kray.cli.kray_main.subprocess.run") as mock_open,
                contextlib.redirect_stdout(out_buf),
            ):
                rc_dash = kray_main(["dashboard", f"--html-out={custom_html}", "--no-open"])
            self.assertEqual(rc_dash, EX_OK)
            self.assertIn(str(custom_html.resolve()), out_buf.getvalue())
            mock_open.assert_not_called()

        # 2) bench --help and status --help return EX_OK cleanly
        for argv in (["bench", "--help"], ["status", "--help"], ["proto", "--help"]):
            res = subprocess.run(
                [sys.executable, str(KRAY_BIN), *argv],
                capture_output=True,
                text=True,
                env=_clean_env(),
                check=False,
            )
            self.assertEqual(res.returncode, EX_OK, f"{argv}: {res.stderr}")
            self.assertGreater(len(res.stdout.strip()), 0)
            self.assertEqual(res.stderr.strip(), "")

        # 3) host_ops.cmd_dashboard falls back to in-process run_agent_cli([]) when tracer_agent.py is absent
        with tempfile.TemporaryDirectory(prefix="kray_wheel_ops_") as td:
            with (
                mock.patch.object(host_ops, "LOCAL_DIR", Path(td)),
                mock.patch.object(agent_cli, "run_agent_cli", return_value=0) as mock_inproc,
                mock.patch.object(host_ops.shutil, "which", return_value=None),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                rc_w = host_ops.cmd_dashboard([])
            self.assertEqual(rc_w, EX_OK)
            mock_inproc.assert_called_once_with([], prog_name="kray dashboard")

        # 4) remote_vm_capture wheel-installed fallback when ROOT_DIR/bin/kray is absent
        with tempfile.TemporaryDirectory(prefix="kray_wheel_rvc_") as td:
            with (
                mock.patch.object(remote_vm_capture, "ROOT_DIR", Path(td)),
                mock.patch.object(remote_vm_capture.shutil, "which", return_value="/usr/local/bin/kray"),
            ):
                self.assertEqual(remote_vm_capture._resolve_krayctl_trace_prefix(), ["/usr/local/bin/kray", "trace"])
            with (
                mock.patch.object(remote_vm_capture, "ROOT_DIR", Path(td)),
                mock.patch.object(remote_vm_capture.shutil, "which", return_value=None),
            ):
                self.assertEqual(
                    remote_vm_capture._resolve_krayctl_trace_prefix(),
                    [sys.executable, "-m", "kray", "trace"],
                )

        # 5) agent_cli validation checks
        for bad_argv in (
            ["--ui-port", "99999"],
            ["--ui-port", "0"],
            ["--pid", "-1"],
            ["--simulate-drops", "-5"],
            ["--port", "not_a_port"],
            ["--focus-symbol", "(a+)+$"],
        ):
            err_a = io.StringIO()
            with contextlib.redirect_stderr(err_a):
                rc_a = agent_cli.run_agent_cli(bad_argv)
            self.assertEqual(rc_a, 2, f"argv={bad_argv}")
            self.assertIn("[-] Error:", err_a.getvalue())

    def test_14_clean_clone_portability_makefile_btf_and_arch_guards(self) -> None:
        """Clean clone without ref/ has auto-ARCH, auto-BPFTOOL, auto-vmlinux.h, and working install.sh."""
        header_blob = "".join(
            p.read_text(encoding="utf-8")
            for p in sorted((ROOT_DIR / "progs").glob("kray_*.h"))
        )
        self.assertIn("!defined(__TARGET_ARCH_arm64) && !defined(__TARGET_ARCH_x86)", header_blob)

        for mk in (ROOT_DIR / "Makefile", ROOT_DIR / "progs" / "Makefile"):
            text = mk.read_text(encoding="utf-8")
            self.assertIn("DETECTED_ARCH", text, f"Missing auto ARCH detection in {mk}")
            self.assertIn("btf dump file /sys/kernel/btf/vmlinux format c", text, f"Missing auto vmlinux.h in {mk}")
            self.assertIn("command -v bpftool", text, f"Missing portable bpftool detection in {mk}")

        install_sh = ROOT_DIR / "install.sh"
        sh_chk = subprocess.run(["/bin/sh", "-n", str(install_sh)], capture_output=True, text=True, check=False)
        self.assertEqual(sh_chk.returncode, 0, sh_chk.stderr)

        # Simulate a clean git clone (NO ref/, NO prebuilt binaries) and install CLI cleanly
        with tempfile.TemporaryDirectory(prefix="kray_clean_clone_") as td:
            clone_dir = Path(td) / "repo"
            prefix_dir = Path(td) / "prefix"
            clone_dir.mkdir()
            for fname in ("Makefile", "install.sh", "pyproject.toml"):
                shutil.copy2(ROOT_DIR / fname, clone_dir / fname)
            shutil.copytree(ROOT_DIR / "bin", clone_dir / "bin")
            shutil.copytree(ROOT_DIR / "kray", clone_dir / "kray")

            res_inst = subprocess.run(
                ["/bin/sh", str(clone_dir / "install.sh"), "--prefix", str(prefix_dir), "--no-daemon"],
                cwd=str(clone_dir),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_inst.returncode, 0, f"stdout={res_inst.stdout}\nstderr={res_inst.stderr}")

            installed_kray = prefix_dir / "bin" / "kray"
            self.assertTrue(installed_kray.is_file())
            clean_env = {"PATH": f"{prefix_dir / 'bin'}:/usr/bin:/bin", "HOME": td}
            res_ver = subprocess.run([str(installed_kray), "--version"], cwd="/tmp", env=clean_env, capture_output=True, text=True, check=False)
            self.assertEqual(res_ver.returncode, 0, res_ver.stderr)
            self.assertIn(f"kray {VERSION}", res_ver.stdout)

            res_un = subprocess.run(
                ["/bin/sh", str(clone_dir / "install.sh"), "--uninstall", "--prefix", str(prefix_dir)],
                cwd=str(clone_dir),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_un.returncode, 0, res_un.stderr)
            self.assertFalse(installed_kray.exists())

    def test_15_release_archive_packaging_and_piped_install_sh_e2e(self) -> None:
        """package_release.py + piped install.sh verifies SHA256SUMS, blocks tampering/tar-slip, and uninstalls without repo."""
        import tarfile

        from scripts.package_release import (
            build_release_archive,
            detect_default_target,
            write_checksums_file,
        )

        wf_path = ROOT_DIR / ".github" / "workflows" / "release.yml"
        self.assertTrue(wf_path.is_file())
        wf_text = wf_path.read_text(encoding="utf-8")
        for needle in (
            "tags:",
            "rockylinux:9",
            "debian:12-slim",
            "ubuntu:24.04",
            "glibc",
            "-Wl,-z,noexecstack",
            "-Wl,-z,relro,-z,now",
            "--max-glibc",
            "strip --strip-debug",
            "verify_release_gate.py",
            "verify-linux-kernel",
            "verify-linux-distros",
            "verify-macos",
            "actions/attest-build-provenance",
            "package_release.py",
            "SHA256SUMS",
            "KRAY_RELEASE_BASE_URL",
        ):
            self.assertIn(needle, wf_text)
        self.assertNotIn("alpine:3.21", wf_text)
        self.assertNotIn("musl", wf_text.lower())

        dockerfile_text = (ROOT_DIR / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("FROM rockylinux:9", dockerfile_text)
        self.assertIn("crb", dockerfile_text)
        self.assertNotIn("musl", dockerfile_text.lower())

        release_badge_text = (ROOT_DIR / "badges" / "release.svg").read_text(encoding="utf-8")
        self.assertIn("glibc", release_badge_text.lower())
        self.assertIn(f"v{VERSION}", release_badge_text)
        self.assertNotIn("musl", release_badge_text.lower())

        target_os, target_arch = detect_default_target()
        install_script_text = INSTALL_SH.read_text(encoding="utf-8")

        with tempfile.TemporaryDirectory(prefix="kray_release_e2e_") as td:
            dist_dir = Path(td) / "dist"
            prefix_dir = Path(td) / "prefix"
            fake_daemon: Path | None = None
            if target_os == "linux":
                fake_daemon = Path(td) / "stub-daemon"
                fake_daemon.write_text(f"#!/bin/sh\necho 'tracer_daemon v{VERSION} (stub)'\n", encoding="utf-8")
                os.chmod(fake_daemon, stat.S_IRWXU)

            archive_path, digest = build_release_archive(
                version=f"v{VERSION}",
                target_os=target_os,
                target_arch=target_arch,
                out_dir=dist_dir,
                daemon_bin=fake_daemon,
            )
            self.assertTrue(archive_path.is_file())
            self.assertEqual(len(digest), 64)
            sums_text = (dist_dir / "SHA256SUMS").read_text(encoding="utf-8")
            self.assertIn(f"{digest}  {archive_path.name}", sums_text)

            # 1) Piped remote install (simulating `curl ... | sh`) from /tmp with ZERO local checkout
            pipe_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": td,
                "KRAY_RELEASE_BASE_URL": f"file://{dist_dir}",
            }
            res_inst = subprocess.run(
                ["/bin/sh", "-s", "--", "--prefix", str(prefix_dir)],
                input=install_script_text,
                cwd="/tmp",
                env=pipe_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_inst.returncode, 0, f"stdout={res_inst.stdout}\nstderr={res_inst.stderr}")
            self.assertIn("Verified SHA-256 checksum", res_inst.stdout)

            installed_kray = prefix_dir / "bin" / "kray"
            self.assertTrue(installed_kray.is_file())
            self.assertTrue((prefix_dir / "share" / "zsh" / "site-functions" / "_kray").is_file())
            self.assertTrue((prefix_dir / "share" / "bash-completion" / "completions" / "kray").is_file())
            self.assertTrue((prefix_dir / "share" / "fish" / "vendor_completions.d" / "kray.fish").is_file())
            if target_os == "linux":
                self.assertTrue((prefix_dir / "bin" / "kray-daemon").is_file())
                self.assertTrue((prefix_dir / "bin" / "tracer_daemon").is_symlink())

            run_env = {"PATH": f"{prefix_dir / 'bin'}:/usr/bin:/bin", "HOME": td}
            res_ver = subprocess.run([str(installed_kray), "--version"], cwd="/tmp", env=run_env, capture_output=True, text=True, check=False)
            self.assertEqual(res_ver.returncode, 0, res_ver.stderr)
            self.assertIn(f"kray {VERSION}", res_ver.stdout)

            # 2) Piped remote uninstall from /tmp (ZERO Makefile required)
            res_un = subprocess.run(
                ["/bin/sh", "-s", "--", "--uninstall", "--prefix", str(prefix_dir)],
                input=install_script_text,
                cwd="/tmp",
                env=pipe_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res_un.returncode, 0, res_un.stderr)
            self.assertFalse(installed_kray.exists())
            self.assertFalse((prefix_dir / "lib" / "kray").exists())

            # 3) Tampered archive fails closed on SHA-256 mismatch
            orig_bytes = archive_path.read_bytes()
            archive_path.write_bytes(orig_bytes[:-1] + bytes([orig_bytes[-1] ^ 0xFF]))
            res_tamper = subprocess.run(
                ["/bin/sh", "-s", "--", "--prefix", str(prefix_dir)],
                input=install_script_text,
                cwd="/tmp",
                env=pipe_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_tamper.returncode, 0)
            self.assertIn("SHA-256 checksum mismatch", res_tamper.stderr)
            self.assertFalse(installed_kray.exists())

            # 4) Malicious tar path traversal rejected even with matching SHA-256
            evil_dir = Path(td) / "evil_dist"
            evil_dir.mkdir()
            evil_tar = evil_dir / archive_path.name
            payload = Path(td) / "evil.txt"
            payload.write_text("pwned", encoding="utf-8")
            with tarfile.open(evil_tar, "w:gz") as tf:
                tf.add(payload, arcname="../escaped.txt")
            write_checksums_file(evil_dir)
            evil_env = {**pipe_env, "KRAY_RELEASE_BASE_URL": f"file://{evil_dir}"}
            res_slip = subprocess.run(
                ["/bin/sh", "-s", "--", "--prefix", str(prefix_dir)],
                input=install_script_text,
                cwd="/tmp",
                env=evil_env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(res_slip.returncode, 0)
            self.assertIn("unsafe path traversal", res_slip.stderr)

    def test_16_verify_release_gate_elf_hardening_and_install_e2e(self) -> None:
        """verify_release_gate.py enforces glibc ELF linkage, zero musl refs, NX/strip guards, and install-e2e gate."""
        from scripts import verify_release_gate
        from scripts.package_release import build_release_archive, detect_default_target

        with tempfile.TemporaryDirectory(prefix="kray_gate_unit_") as td:
            td_path = Path(td)
            fake_elf = td_path / "kray-daemon"
            fake_elf.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56)
            os.chmod(fake_elf, stat.S_IRWXU)

            def _make_run_stub(
                *,
                dyn: str = (
                    " 0x0000000000000001 (NEEDED) Shared library: [libc.so.6]\n"
                    " 0x0000000000000018 (BIND_NOW)\n"
                ),
                ver_info: str = "  0x0010:   Name: GLIBC_2.34  Flags: none  Version: 2\n",
                phdr: str = (
                    "  INTERP         0x000318 0x0000000000400318 [Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]\n"
                    "  GNU_STACK      0x000000 0x000000 0x000000 0x000000 0x000000 RW  0x10\n"
                    "  GNU_RELRO      0x000000 0x000000 0x000000 0x000000 0x000000 R   0x1\n"
                ),
                sec: str = "  [ 1] .text PROGBITS\n",
                ver: str = f"tracer_daemon v{VERSION} (Linux CO-RE amd64)\n",
            ):
                def _stub(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                    if argv[:2] == ["readelf", "-h"]:
                        out = "  Class: ELF64\n  Machine: Advanced Micro Devices X86-64\n"
                    elif argv[:2] == ["readelf", "-d"]:
                        out = dyn
                    elif argv[:2] == ["readelf", "-V"]:
                        out = ver_info
                    elif argv[:2] == ["readelf", "-lW"]:
                        out = phdr
                    elif argv[:2] == ["readelf", "-SW"]:
                        out = sec
                    else:
                        out = ver
                    return subprocess.CompletedProcess(argv, 0, out, "")

                return _stub

            with mock.patch.object(verify_release_gate, "_run", side_effect=_make_run_stub()):
                rep = verify_release_gate._check_elf_binary(
                    fake_elf, expected_version=f"v{VERSION}", expected_arch="amd64", require_stripped=True
                )
                self.assertTrue(rep["glibc_linked"])
                self.assertFalse(rep["musl_detected"])
                self.assertTrue(rep["full_relro"])
                self.assertEqual(rep["needed_libraries"], ["libc.so.6"])
                self.assertEqual(rep["max_glibc_version"], "2.34")
                self.assertFalse(rep["has_debug_info"])

            with (
                mock.patch.object(
                    verify_release_gate,
                    "_run",
                    side_effect=_make_run_stub(dyn="There is no dynamic section in this file.\n"),
                ),
                self.assertRaises(RuntimeError),
            ):
                verify_release_gate._check_elf_binary(fake_elf, f"v{VERSION}", "amd64", True)

            with (
                mock.patch.object(
                    verify_release_gate,
                    "_run",
                    side_effect=_make_run_stub(
                        dyn=" 0x0000000000000001 (NEEDED) Shared library: [libc.musl-x86_64.so.1]\n"
                    ),
                ),
                self.assertRaises(RuntimeError),
            ):
                verify_release_gate._check_elf_binary(fake_elf, f"v{VERSION}", "amd64", True)

            with (
                mock.patch.object(
                    verify_release_gate,
                    "_run",
                    side_effect=_make_run_stub(ver_info="  0x0010:   Name: GLIBC_2.39  Flags: none  Version: 3\n"),
                ),
                self.assertRaises(RuntimeError),
            ):
                verify_release_gate._check_elf_binary(fake_elf, f"v{VERSION}", "amd64", True, max_glibc="2.34")

            with (
                mock.patch.object(
                    verify_release_gate,
                    "_run",
                    side_effect=_make_run_stub(
                        dyn=(
                            " 0x0000000000000001 (NEEDED) Shared library: [libc.so.6]\n"
                            " 0x0000000000000001 (NEEDED) Shared library: [libunexpected.so.1]\n"
                        )
                    ),
                ),
                self.assertRaises(RuntimeError),
            ):
                verify_release_gate._check_elf_binary(fake_elf, f"v{VERSION}", "amd64", True)

            with (
                mock.patch.object(
                    verify_release_gate,
                    "_run",
                    side_effect=_make_run_stub(phdr="  GNU_STACK 0x0 0x0 0x0 0x0 0x0 RWE 0x10\n"),
                ),
                self.assertRaises(RuntimeError),
            ):
                verify_release_gate._check_elf_binary(fake_elf, f"v{VERSION}", "amd64", True)

            with (
                mock.patch.object(
                    verify_release_gate,
                    "_run",
                    side_effect=_make_run_stub(sec="  [28] .debug_info PROGBITS\n"),
                ),
                self.assertRaises(RuntimeError),
            ):
                verify_release_gate._check_elf_binary(fake_elf, f"v{VERSION}", "amd64", True)

            # Fail-closed checks: musl PT_INTERP, missing libc.so.6, missing GLIBC_* version entries, allow_system_libs
            with (
                mock.patch.object(
                    verify_release_gate,
                    "_run",
                    side_effect=_make_run_stub(
                        phdr=(
                            "  INTERP [Requesting program interpreter: /lib/ld-musl-x86_64.so.1]\n"
                            "  GNU_STACK 0x0 0x0 0x0 0x0 0x0 RW 0x10\n"
                        )
                    ),
                ),
                self.assertRaises(RuntimeError),
            ):
                verify_release_gate._check_elf_binary(fake_elf, f"v{VERSION}", "amd64", True)

            with (
                mock.patch.object(
                    verify_release_gate,
                    "_run",
                    side_effect=_make_run_stub(dyn=" 0x0000000000000001 (NEEDED) Shared library: [libm.so.6]\n"),
                ),
                self.assertRaises(RuntimeError),
            ):
                verify_release_gate._check_elf_binary(fake_elf, f"v{VERSION}", "amd64", True)

            with (
                mock.patch.object(verify_release_gate, "_run", side_effect=_make_run_stub(ver_info="No version info\n")),
                self.assertRaises(RuntimeError),
            ):
                verify_release_gate._check_elf_binary(fake_elf, f"v{VERSION}", "amd64", True, max_glibc="2.34")

            # Fail-closed Full RELRO (missing BIND_NOW / GNU_RELRO) and empty --max-glibc
            with (
                mock.patch.object(
                    verify_release_gate,
                    "_run",
                    side_effect=_make_run_stub(dyn=" 0x0000000000000001 (NEEDED) Shared library: [libc.so.6]\n"),
                ),
                self.assertRaises(RuntimeError),
            ):
                verify_release_gate._check_elf_binary(fake_elf, f"v{VERSION}", "amd64", True)

            with (
                mock.patch.object(
                    verify_release_gate,
                    "_run",
                    side_effect=_make_run_stub(
                        phdr=(
                            "  INTERP [Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]\n"
                            "  GNU_STACK 0x0 0x0 0x0 0x0 0x0 RW 0x10\n"
                        )
                    ),
                ),
                self.assertRaises(RuntimeError),
            ):
                verify_release_gate._check_elf_binary(fake_elf, f"v{VERSION}", "amd64", True)

            with (
                mock.patch.object(verify_release_gate, "_run", side_effect=_make_run_stub()),
                self.assertRaises(RuntimeError),
            ):
                verify_release_gate._check_elf_binary(fake_elf, f"v{VERSION}", "amd64", True, max_glibc="")

            with mock.patch.object(
                verify_release_gate,
                "_run",
                side_effect=_make_run_stub(
                    dyn=(
                        " 0x0000000000000001 (NEEDED) Shared library: [libc.so.6]\n"
                        " 0x0000000000000001 (NEEDED) Shared library: [libbpf.so.1]\n"
                        " 0x0000000000000018 (BIND_NOW)\n"
                    )
                ),
            ):
                rep_sys = verify_release_gate._check_elf_binary(
                    fake_elf, f"v{VERSION}", "amd64", True, allow_system_libs=True
                )
                self.assertIn("libbpf.so.1", rep_sys["needed_libraries"])

            # Run the real install-e2e gate over local HTTP server on current host OS
            target_os, target_arch = detect_default_target()
            dist_dir = td_path / "dist"
            stub_daemon: Path | None = None
            if target_os == "linux":
                stub_daemon = td_path / "stub_daemon"
                stub_daemon.write_text(f"#!/bin/sh\necho 'tracer_daemon v{VERSION} (Linux CO-RE {target_arch})'\n", encoding="utf-8")
                os.chmod(stub_daemon, stat.S_IRWXU)
            build_release_archive(
                version=f"v{VERSION}",
                target_os=target_os,
                target_arch=target_arch,
                out_dir=dist_dir,
                daemon_bin=stub_daemon,
            )
            gate_cmd = [
                sys.executable,
                str(ROOT_DIR / "scripts" / "verify_release_gate.py"),
                "install-e2e",
                "--dist-dir",
                str(dist_dir),
                "--install-script",
                str(INSTALL_SH),
                "--version",
                f"v{VERSION}",
                "--transport",
                "file",
            ]
            res_gate = subprocess.run(gate_cmd, capture_output=True, text=True, check=False)
            self.assertEqual(res_gate.returncode, 0, f"stdout={res_gate.stdout}\nstderr={res_gate.stderr}")
            self.assertIn("5/5 Tampered archive rejected over FILE", res_gate.stdout)

    def test_17_ref_manifest_and_offline_sync_cli(self) -> None:
        """ref/sources.tsv validates cleanly and ref/sync_ref.py status/list/search work completely offline."""
        import importlib.util

        sync_path = ROOT_DIR / "ref" / "sync_ref.py"
        self.assertTrue(sync_path.is_file())
        spec = importlib.util.spec_from_file_location("kray_ref_sync_test", sync_path)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        sys.modules["kray_ref_sync_test"] = mod
        spec.loader.exec_module(mod)

        entries = mod.load_manifest()
        self.assertGreaterEqual(len(entries), 80)
        groups = {e.group for e in entries}
        for req_group in ("readme-kernel-bpf", "readme-man", "readme-standards", "faster-ebpf-docs", "oss-faster-ebpf"):
            self.assertIn(req_group, groups)

        extractor = mod.ReadableHTMLTextExtractor()
        extractor.feed("<html><head><title>Test Doc</title><style>.x{}</style></head><body><script>bad()</script><p>Hello BPF</p></body></html>")
        extractor.close()
        title, text = extractor.render()
        self.assertEqual(title, "Test Doc")
        self.assertIn("Hello BPF", text)
        self.assertNotIn("bad()", text)

        for doc_name in ("README.md", "EXCERPTS.md", "FASTER_AND_BETTER_EBPF.md"):
            doc_path = ROOT_DIR / "ref" / doc_name
            self.assertTrue(doc_path.is_file(), f"Missing {doc_path}")
            self.assertNotIn("file:///", doc_path.read_text(encoding="utf-8"))

        for argv, expected in (
            (["status"], "ref/sources.tsv"),
            (["list", "--group", "faster-ebpf-docs"], "rfc9669_bpf_isa"),
            (["search", "MAX_BPF_STACK"], "MAX_BPF_STACK"),
        ):
            res = subprocess.run(
                [sys.executable, str(sync_path), *argv],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, f"{argv}: {res.stderr}")
            self.assertIn(expected, res.stdout)

    def test_18_prompts_archive_export_and_privacy_gate(self) -> None:
        """export_prompts_archive.py verifies exported sessions offline, sanitizes local paths, and blocks secrets."""
        from scripts import export_prompts_archive as exp

        specs = exp.load_sessions()
        self.assertGreaterEqual(len(specs), 5)

        sample_raw = (
            "Check [doc](file:///Users/alice/githubs/dev-tools/ebpf-wire-to-code-tracer/README.md) "
            "and /Users/alice/secret_dir and [s](conversation://1234)."
        )
        sanitized = exp.sanitize_public_markdown(sample_raw)
        self.assertNotIn("/Users/alice", sanitized)
        self.assertNotIn("file:///", sanitized)
        self.assertNotIn("conversation://", sanitized)
        self.assertIn("`doc`", sanitized)

        self.assertEqual(exp.scan_for_secrets("clean prompt text"), [])
        self.assertIn("github_token", exp.scan_for_secrets("token=ghp_1234567890abcdef"))
        self.assertIn("private_key", exp.scan_for_secrets("-----BEGIN OPENSSH PRIVATE KEY-----"))

        with tempfile.TemporaryDirectory(prefix="kray_prompt_unit_") as td:
            sample_jsonl = Path(td) / "sample.jsonl"
            sample_jsonl.write_text(
                json.dumps({"type": "USER_INPUT", "step_index": 0, "created_at": "2026-12-13T00:00:00Z", "content": "<USER_REQUEST>\nhello ```code```\n</USER_REQUEST>"})
                + "\n"
                + json.dumps({"type": "PLANNER_RESPONSE", "step_index": 1, "created_at": "2026-12-13T00:00:01Z", "content": "world reply"})
                + "\n",
                encoding="utf-8",
            )
            turns = exp.parse_transcript_turns(sample_jsonl)
            self.assertEqual(len(turns), 1)
            self.assertEqual(turns[0].user_text, "hello ```code```")
            self.assertEqual(turns[0].assistant_outputs[0][3], "world reply")
            self.assertTrue(exp.fenced_text_block(turns[0].user_text).startswith("````text\n"))

        script = ROOT_DIR / "scripts" / "export_prompts_archive.py"
        res_ver = subprocess.run([sys.executable, str(script), "verify"], capture_output=True, text=True, check=False)
        self.assertEqual(res_ver.returncode, 0, f"stdout={res_ver.stdout}\nstderr={res_ver.stderr}")
        self.assertIn("0 secrets, 0 personal paths", res_ver.stdout)

        res_sea = subprocess.run([sys.executable, str(script), "search", "DRAFT-3"], capture_output=True, text=True, check=False)
        self.assertEqual(res_sea.returncode, 0, res_sea.stderr)
        self.assertIn("05_cli_release_ref_c98dc3dd.md", res_sea.stdout)

    def test_19_playground_1000_scenarios_and_web_ui(self) -> None:
        """playground/ provides 1,000 unique verifiable scenarios and a CSRF-protected interactive local web UI."""
        from playground.catalog_1000 import (
            PLAYGROUND_TRACKS,
            get_catalog,
            get_track_counts,
        )
        from playground.runner import (
            kray_log2_bucket,
            run_scenario,
            validate_host_token,
        )
        from playground.web_ui import (
            create_playground_server,
            handle_playground_request,
            render_playground_html,
        )

        catalog = get_catalog()
        self.assertEqual(len(catalog), 1000)
        self.assertEqual(len({sc.scenario_id for sc in catalog}), 1000)
        self.assertEqual(len({(sc.track, sc.title) for sc in catalog}), 1000)
        counts = get_track_counts()
        self.assertEqual(len(counts), len(PLAYGROUND_TRACKS))
        for track_key, _label, _desc in PLAYGROUND_TRACKS:
            self.assertEqual(counts[track_key], 100, f"Track {track_key} must have 100 scenarios")

        # Verify exact log2(us) bucket helper matches progs/kray_common.h
        self.assertEqual(kray_log2_bucket(0), 0)
        self.assertEqual(kray_log2_bucket(1), 1)
        self.assertEqual(kray_log2_bucket(50), 6)
        self.assertEqual(kray_log2_bucket(12000), 14)

        # Host validation rejects shell metacharacters and non-loopback bind
        self.assertEqual(validate_host_token("ebpf-wire-to-code-tracer"), "ebpf-wire-to-code-tracer")
        with self.assertRaises(ValueError):
            validate_host_token("ebpf-wire-to-code-tracer; rm -rf /")
        with self.assertRaises(ValueError):
            create_playground_server("0.0.0.0", 0)

        # Execute representative live proto, live CLI, and offline sim scenarios
        for sid, expected_badge in (
            ("PLAY-0001", "OFFLINE_SIM"),
            ("PLAY-0705", "OFFLINE_SIM"),
            ("PLAY-0801", "LIVE_PROTO"),
            ("PLAY-0901", "LIVE_CLI"),
        ):
            res = run_scenario(sid)
            self.assertTrue(res.passed, f"{sid} failed: {res.checks} {res.stderr}")
            self.assertEqual(res.execution_badge, expected_badge)

        # Exercise Functional Core HTTP handler deterministically (works in strict sandboxes too)
        tok = "test-csrf-token-123"
        html_bytes = render_playground_html(tok, "ebpf-wire-to-code-tracer").encode("utf-8")

        st, ctype, body = handle_playground_request("GET", "/", {}, b"", csrf_token=tok, index_html_bytes=html_bytes)
        self.assertEqual(st, 200)
        self.assertIn("text/html", ctype)
        self.assertIn("kray Playground", body.decode("utf-8"))
        self.assertIn(tok, body.decode("utf-8"))

        st, _ct, body = handle_playground_request("GET", "/api/meta", {}, b"", csrf_token=tok, index_html_bytes=html_bytes)
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body)["total"], 1000)

        st, _ct, body = handle_playground_request(
            "GET", "/api/scenarios?track=Proto&limit=10", {}, b"", csrf_token=tok, index_html_bytes=html_bytes
        )
        self.assertEqual(st, 200)
        page = json.loads(body)
        self.assertEqual(page["total"], 100)
        self.assertEqual(len(page["items"]), 10)

        # Missing CSRF token -> 403 Forbidden
        st, _ct, _body = handle_playground_request(
            "POST",
            "/api/run",
            {"Content-Type": "application/json"},
            json.dumps({"scenario_id": "PLAY-0801"}).encode("utf-8"),
            csrf_token=tok,
            index_html_bytes=html_bytes,
        )
        self.assertEqual(st, 403)

        # Valid CSRF token -> 200 PASS on live proto scenario + batch run
        st, _ct, body = handle_playground_request(
            "POST",
            "/api/run",
            {"Content-Type": "application/json", "X-Kray-Play-Token": tok},
            json.dumps({"scenario_ids": ["PLAY-0801", "PLAY-0900"]}).encode("utf-8"),
            csrf_token=tok,
            index_html_bytes=html_bytes,
        )
        self.assertEqual(st, 200)
        batch = json.loads(body)["results"]
        self.assertEqual(len(batch), 2)
        self.assertTrue(all(r["passed"] for r in batch))

    def test_20_production_cli_contract_remote_capture_and_playground_zero_event_fail(self) -> None:
        """Production kray trace rejects demo-only flags, remote capture uses valid daemon flags, and playground fails on 0 events."""
        from kray.runtime import remote_vm_capture
        from playground import runner as pg_runner

        # 1) Production kray trace rejects demo-only flags cleanly with EX_USAGE (64)
        for bad_args, needle in (
            (["--no-autostart", "-p", "8080"], "--no-autostart"),
            (["--proto", "tcp", "-p", "8080"], "--proto"),
            (["-u", "/health", "-p", "8080"], "-u/--url"),
        ):
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf):
                rc = kray_trace.run_kray_trace(bad_args)
            self.assertEqual(rc, EX_USAGE, bad_args)
            self.assertIn(needle, err_buf.getvalue())
            self.assertIn("--demo", err_buf.getvalue())

        # 2) License metadata and proto error remediation align with GPL-2.0-only & `kray proto`
        ver_res = subprocess.run(
            [sys.executable, str(KRAY_BIN), "--version"],
            capture_output=True,
            text=True,
            env=_clean_env(),
            check=False,
        )
        self.assertEqual(ver_res.returncode, EX_OK)
        self.assertIn("License: GPL-2.0-only", ver_res.stdout)
        self.assertNotIn("AGPL-3.0", ver_res.stdout)

        bad_proto = subprocess.run(
            [sys.executable, str(KRAY_BIN), "proto", "inspect", "nonexistent_proto_xyz"],
            capture_output=True,
            text=True,
            env=_clean_env(),
            check=False,
        )
        self.assertEqual(bad_proto.returncode, 2)
        self.assertIn("kray proto list", bad_proto.stderr)
        self.assertNotIn("kray_proto_dissector.py", bad_proto.stderr)

        # 3) remote_vm_capture passes only valid daemon flags (no --no-autostart/--proto) and fetches /proc/<pid>/maps
        captured_cmds: list[list[str]] = []
        ssh_map_cmds: list[list[str]] = []
        sample_ev = json.dumps(
            {
                "req_id": "0xabc",
                "ts": 1000,
                "duration_ns": 5000,
                "layer_type": 5,
                "osi": 5,
                "call_depth": 5,
                "is_ret": 0,
                "pid": 4321,
                "tid": 4321,
                "parent_tid": 0,
                "src_ip": "127.0.0.1",
                "dst_ip": "127.0.0.1",
                "src_port": 18089,
                "dst_port": 54321,
                "ip": "0x40",
                "flags": 0,
                "drops": 0,
            }
        )

        def _fake_run(argv: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
            captured_cmds.append(list(argv))
            return subprocess.CompletedProcess(argv, 0, f"{sample_ev}\n", "")

        def _fake_check_output(argv: list[str], **_kw: object) -> str:
            ssh_map_cmds.append(list(argv))
            return "550000000000-550000010000 r-xp 00000000 00:00 1 /usr/local/bin/node\n"

        with (
            mock.patch.object(remote_vm_capture.subprocess, "run", side_effect=_fake_run),
            mock.patch.object(remote_vm_capture.subprocess, "check_output", side_effect=_fake_check_output),
        ):
            recs, evs, maps_txt = remote_vm_capture.run_remote_macos_trace(
                mock.MagicMock(
                    binary_path="",
                    focus_symbol=None,
                    port=18089,
                    iface="lo",
                    proto="tcp",
                    pid=0,
                ),
                mock.MagicMock(),
                None,
                None,
            )
        self.assertEqual(len(recs), 1)
        self.assertEqual(len(evs), 1)
        self.assertIn("/usr/local/bin/node", maps_txt)
        trace_cmd = captured_cmds[0]
        self.assertNotIn("--no-autostart", trace_cmd)
        self.assertNotIn("--proto", trace_cmd)
        self.assertIn("-d", trace_cmd)
        self.assertNotIn("-b", trace_cmd)
        self.assertTrue(any("/proc/4321/maps" in " ".join(c) for c in ssh_map_cmds))

        # 4) Playground remote live kernel runner MUST fail when 0 eBPF telemetry events are observed
        with mock.patch.object(
            pg_runner.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["kray"], 0, "", "Always-On Mode: ENABLED\n"),
        ):
            res_zero = pg_runner.run_scenario("PLAY-0001", live_host="ebpf-wire-to-code-tracer")
        self.assertFalse(res_zero.passed)
        self.assertEqual(res_zero.execution_badge, "LIVE_REMOTE_KERNEL")
        self.assertEqual(res_zero.structured_output["events_observed"], 0)
        self.assertIn("0 eBPF telemetry events", res_zero.stderr)

        with mock.patch.object(
            pg_runner.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["kray"], 0, f"{sample_ev}\n", ""),
        ):
            res_ok = pg_runner.run_scenario("PLAY-0001", live_host="ebpf-wire-to-code-tracer")
        self.assertTrue(res_ok.passed)
        self.assertEqual(res_ok.structured_output["events_observed"], 1)


if __name__ == "__main__":
    suite = unittest.TestLoader().loadTestsFromModule(sys.modules[__name__])
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
