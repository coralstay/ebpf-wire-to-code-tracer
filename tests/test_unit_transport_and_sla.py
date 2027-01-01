# ---
# title: test_unit_transport_and_sla
# description: transport 5개 모듈 및 SLA 4개 모듈의 변이 테스트 적정성(>=85%) 보강 단위 테스트
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 독립 변이 검증에서 transport(cache_store, cli_policy, safe_regex ReDoS 우회, ssh_transport,
#   process_runner)와 SLA(runner, scorecard_renderer, openloop_stats, kernel_introspect,
#   harness_runner, pillars)의 보안·경계 가드 변이가 대거 생존했다.
#   참고: Papadakis et al. Mutation Testing Survey(arXiv:1808.05969), ISO/IEC/IEEE 29119-4(BVA),
#   ISTQB CTFL v4.0.1(Test Oracle), 유닛 테스팅 단위 테스트(Ch.4-5), 테스트 주도 개발(Triangulation),
#   OWASP ReDoS/CWE-1333, CWE-367, Freedesktop XDG BaseDir Spec, POSIX Signals, RFC 5481/8239.
# [동작] 입력: kray.transport.* 및 kray.sla.* 공개·내부 함수에 대한 경계·오류·보안 벡터 →
#   처리: 인프로세스 단위 검증 및 독립 오라클 대조 → 출력: unittest 통과 결과.
# [확인] python3 -B -m unittest test_unit_transport_and_sla.py 및 mut-audit.py --sandbox metapath --min-score 85
#   실측 통과(safe_regex+cli_policy 91.82%, harness_runner+pillars 92.05%, openloop_stats 91.45%, runner+openloop_stats+scorecard_renderer 86.59%).
# [한계] 실제 Linux bpftool/sysctl/tracefs/sudo 실행은 모킹된 경계 인터페이스로 검증한다.

"""Mutation-adequate unit tests for kray.transport.* and kray.sla.* modules."""

from __future__ import annotations

import argparse
import contextlib
import copy
import io
import os
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from kray.sla import harness_runner as hr
from kray.sla import kernel_introspect as ki
from kray.sla import openloop_stats as ols
from kray.sla import pillars as sla_pillars
from kray.sla import runner as sla_runner
from kray.sla import scorecard_renderer as sr
from kray.transport import cache_store as cs
from kray.transport import cli_policy as cp
from kray.transport import process_runner as pr
from kray.transport import safe_regex as srx
from kray.transport import ssh_transport as stx


class TestTransportCacheStore(unittest.TestCase):
    """Mutation-hardened unit tests for kray/transport/cache_store.py."""

    def test_bounded_lru_cache_boundaries_and_eviction(self) -> None:
        """BVA: max_entries=0/-1 raises ValueError; capacity=1 and LRU promotion work accurately."""
        for invalid in (0, -1):
            with self.assertRaises(ValueError):
                cs.BoundedLruCache(max_entries=invalid)

        c1: cs.BoundedLruCache[str, int] = cs.BoundedLruCache(max_entries=1)
        self.assertEqual(c1.max_entries, 1)
        c1.put("a", 10)
        self.assertEqual(len(c1), 1)
        self.assertIn("a", c1)
        self.assertEqual(c1["a"], 10)
        c1["b"] = 20
        self.assertEqual(len(c1), 1)
        self.assertNotIn("a", c1)
        self.assertEqual(c1.get("b"), 20)
        self.assertEqual(c1.get("missing", -99), -99)
        with self.assertRaises(KeyError):
            _ = c1["missing"]

        c2: cs.BoundedLruCache[str, int] = cs.BoundedLruCache(max_entries=2)
        c2.put("k1", 1)
        c2.put("k2", 2)
        self.assertEqual(c2.get("k1"), 1)  # promote k1
        c2.put("k3", 3)  # evicts k2
        self.assertIn("k1", c2)
        self.assertNotIn("k2", c2)
        self.assertIn("k3", c2)
        _ = c2["k1"]  # promote k1 via __getitem__
        c2.put("k4", 4)  # evicts k3
        self.assertIn("k1", c2)
        self.assertNotIn("k3", c2)
        c2.clear()
        self.assertEqual(len(c2), 0)

    def test_private_dir_and_disk_cache_security_guards(self) -> None:
        """CWE-367 guards: exact 0o700 mode, symlink/file/foreign-UID rejection, get_disk_cache_dir."""  # ---- 1
        uid = os.geteuid()
        with tempfile.TemporaryDirectory(prefix="kray_cs_") as td:
            base = Path(td)
            created = base / "nested" / "priv"
            self.assertTrue(cs.ensure_private_dir(created))
            self.assertEqual(stat.S_IMODE(os.lstat(str(created)).st_mode), 0o700)
            self.assertTrue(cs.is_verified_private_dir(created))
            self.assertFalse(cs.is_verified_private_dir(created, expected_uid=uid + 1))
            self.assertFalse(cs.is_verified_private_dir(base / "does_not_exist"))

            # Tighten overly permissive existing dir to exact 0o700
            loose = base / "loose"
            loose.mkdir(mode=0o755)
            os.chmod(str(loose), 0o755)
            self.assertFalse(cs.is_verified_private_dir(loose))
            self.assertTrue(cs.ensure_private_dir(loose))
            self.assertEqual(stat.S_IMODE(os.lstat(str(loose)).st_mode), 0o700)
            with mock.patch("kray.transport.cache_store.os.fchmod") as mock_fchmod:
                self.assertFalse(cs.ensure_private_dir(loose, expected_uid=uid + 1))
                mock_fchmod.assert_not_called()

            # Reject symlinks (valid target & dangling) and regular files without calling fchmod
            link_ok = base / "link_to_dir"
            link_ok.symlink_to(created)
            self.assertFalse(cs.is_verified_private_dir(link_ok))
            with mock.patch("kray.transport.cache_store.os.fchmod") as mock_fchmod:
                self.assertFalse(cs.ensure_private_dir(link_ok))
                mock_fchmod.assert_not_called()

            dangling = base / "dangling_link"
            dangling.symlink_to(base / "nonexistent_target")
            self.assertFalse(cs.ensure_private_dir(dangling))

            reg = base / "regular_file"
            reg.write_text("hi", encoding="utf-8")
            os.chmod(str(reg), 0o700)
            self.assertFalse(cs.is_verified_private_dir(reg))
            with mock.patch("kray.transport.cache_store.os.fchmod") as mock_fchmod:
                self.assertFalse(cs.ensure_private_dir(reg))
                mock_fchmod.assert_not_called()

            # fchmod failure returns False
            with mock.patch("kray.transport.cache_store.os.fchmod", side_effect=OSError("perm")):
                self.assertFalse(cs.ensure_private_dir(created))

            # Ancestor symlink escape & NUL-byte / '..' path safety (CWE-59 / CWE-367)
            outside = base / "outside_root"
            outside.mkdir(mode=0o700)
            os.chmod(str(outside), 0o700)
            jail = base / "jail"
            jail.mkdir(mode=0o700)
            os.chmod(str(jail), 0o700)
            escape_parent = jail / "escape_parent"
            escape_parent.symlink_to(outside)
            escaped_sub = escape_parent / "sub"
            self.assertTrue(cs.has_symlink_in_path(escaped_sub))
            self.assertFalse(cs.is_verified_private_dir(escaped_sub))
            self.assertFalse(cs.ensure_private_dir(escaped_sub))
            self.assertFalse(escaped_sub.exists())
            self.assertEqual(cs.BoundedLruCache().max_entries, 256)
            self.assertIsNone(cs._normalized_abs_path(Path("/tmp/a\x00b")))
            self.assertIsNone(cs._normalized_abs_path(base / ".." / "x"))
            self.assertFalse(cs.has_symlink_in_path(reg))
            self.assertFalse(cs._ensure_dir_segment(base / "seg_foreign_uid", uid + 1))
            self.assertIsNone(cs._open_dir_nofollow(base / "odn_foreign_uid", create_missing=True, owner_uid=uid + 1))
            self.assertTrue(cs.has_symlink_in_path(Path("/tmp/a\x00b")))
            self.assertTrue(cs.has_symlink_in_path(base / ".." / "x"))
            self.assertTrue(cs.has_symlink_in_path(reg / "under_file"))
            self.assertFalse(cs.has_symlink_in_path(base / "missing_parent" / "missing_child"))
            self.assertFalse(cs.is_verified_private_dir(base / "missing_parent" / "missing_child"))
            self.assertFalse(cs.ensure_private_dir(base / "new_foreign" / "leaf", expected_uid=uid + 1))
            self.assertFalse(cs.is_verified_private_dir(Path("/tmp/a\x00b")))
            self.assertFalse(cs.ensure_private_dir(Path("/tmp/a\x00b")))
            self.assertEqual(stat.S_IMODE(os.lstat(str(base / "nested")).st_mode), 0o700)

            # get_disk_cache_dir positive + default temp + failure
            disk_dir = cs.get_disk_cache_dir(base_dir=base)
            self.assertEqual(disk_dir, base / f"kray_cache_uid{uid}")
            assert disk_dir is not None
            self.assertEqual(stat.S_IMODE(os.lstat(str(disk_dir)).st_mode), 0o700)
            with mock.patch("kray.transport.cache_store.tempfile.gettempdir", return_value=str(base)):
                self.assertEqual(cs.get_disk_cache_dir(), base / f"kray_cache_uid{uid}")
            self.assertIsNone(cs.get_disk_cache_dir(base_dir=reg))

    def test_atomic_write_read_safe_fingerprint_and_digest(self) -> None:
        """Verify atomic_write_text success/error/cleanup, read_safe_cache_text guards, and digest."""
        with tempfile.TemporaryDirectory(prefix="kray_cs2_") as td:
            base = Path(td)
            target = base / "entry.txt"
            self.assertTrue(cs.atomic_write_text(target, "hello world"))
            self.assertEqual(stat.S_IMODE(os.lstat(str(target)).st_mode), 0o600)
            self.assertEqual(cs.read_safe_cache_text(target), "hello world")
            self.assertEqual(cs.read_safe_text_file(target, max_bytes=len("hello world")), "hello world")
            self.assertIsNone(cs.read_safe_text_file(target, max_bytes=len("hello world") - 1))
            self.assertEqual(cs.read_safe_text_file(target, max_bytes=64, check_owner=False), "hello world")
            self.assertEqual([p.name for p in base.iterdir()], ["entry.txt"])

            # Predictable sibling temp symlink cannot overwrite victim & ancestor symlink rejected
            victim = base / "victim_secret.txt"
            victim.write_text("KEEP_VICTIM", encoding="utf-8")
            pred_tmp = base / f".entry.txt.{os.getpid()}.{threading.get_ident()}.tmp"
            pred_tmp.symlink_to(victim)
            self.assertTrue(cs.atomic_write_text(target, "fresh"))
            self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP_VICTIM")
            self.assertFalse(target.is_symlink())
            pred_tmp.unlink()
            self.assertTrue(cs.atomic_write_text(target, "hello world"))
            esc_dir = base / "esc_dir"
            esc_dir.symlink_to(base)
            self.assertIsNone(cs.read_safe_cache_text(esc_dir / "entry.txt"))
            self.assertFalse(cs.atomic_write_text(esc_dir / "new.txt", "evil"))
            self.assertIsNone(cs.read_safe_cache_text(Path("/tmp/a\x00b")))
            self.assertFalse(cs.atomic_write_text(Path("/tmp/a\x00b"), "evil"))
            self.assertIsNone(cs.compute_file_fingerprint(Path("/tmp/a\x00b")))

            # Symlink & directory rejected by read_safe_cache_text
            link = base / "sym.txt"
            link.symlink_to(target)
            self.assertIsNone(cs.read_safe_cache_text(link))
            self.assertFalse(cs.atomic_write_text(link, "overwrite"))
            self.assertEqual(target.read_text(encoding="utf-8"), "hello world")
            self.assertIsNone(cs.read_safe_cache_text(base))
            self.assertIsNone(cs.read_safe_cache_text(base / "missing.txt"))

            # Foreign UID & non-regular mode rejected by read_safe_text_file (via fstat on opened O_NOFOLLOW fd)
            real_stat = os.lstat(str(target))
            fake_stat = mock.MagicMock(st_mode=real_stat.st_mode, st_uid=os.geteuid() + 1, st_size=real_stat.st_size)
            with mock.patch("kray.transport.cache_store.os.fstat", return_value=fake_stat):
                self.assertIsNone(cs.read_safe_cache_text(target))
                self.assertEqual(cs.read_safe_text_file(target, check_owner=False), "hello world")
            fifo_stat = mock.MagicMock(st_mode=stat.S_IFIFO | 0o600, st_uid=os.geteuid(), st_size=0)
            with mock.patch("kray.transport.cache_store.os.fstat", return_value=fifo_stat):
                self.assertIsNone(cs.read_safe_text_file(target, max_bytes=1024))

            # OSError during replace cleans up temp file and returns False
            target2 = base / "fail.txt"
            with mock.patch("kray.transport.cache_store.os.replace", side_effect=OSError("disk full")):
                self.assertFalse(cs.atomic_write_text(target2, "data"))
            leftovers = [p.name for p in base.iterdir() if p.name.endswith(".tmp")]
            self.assertEqual(leftovers, [])
            # _unlink_quietly deletes real files and suppresses OSError safely
            del_me = base / "del_me.txt"
            del_me.write_text("x", encoding="utf-8")
            cs._unlink_quietly(del_me)
            self.assertFalse(del_me.exists())
            cs._unlink_quietly(del_me)
            with mock.patch.object(Path, "unlink", side_effect=OSError("busy")):
                cs._unlink_quietly(target)

            fp = cs.compute_file_fingerprint(target)
            self.assertIsNotNone(fp)
            assert fp is not None
            self.assertEqual(fp[0], str(target.resolve()))
            self.assertEqual(fp[2], len("hello world"))
            self.assertIsNone(cs.compute_file_fingerprint(base / "missing.txt"))

            # Disk cache pruning bounds file count and byte budget inside kray_cache_uid*
            prune_dir = base / "kray_cache_uid999"
            self.assertTrue(cs.ensure_private_dir(prune_dir))
            old_f = prune_dir / "old.json"
            new_f = prune_dir / "new.json"
            hidden_f = prune_dir / ".hidden"
            old_f.write_text("123456", encoding="utf-8")
            os.utime(old_f, (1000, 1000))
            new_f.write_text("abcdef", encoding="utf-8")
            os.utime(new_f, (2000, 2000))
            hidden_f.write_text("keep", encoding="utf-8")
            with mock.patch.object(cs, "_MAX_DISK_CACHE_FILES", 1), mock.patch.object(
                cs, "_MAX_DISK_CACHE_TOTAL_BYTES", 1024
            ):
                cs._prune_disk_cache_dir(prune_dir)
            self.assertFalse(old_f.exists())
            self.assertTrue(new_f.exists())
            self.assertTrue(hidden_f.exists())
            with mock.patch.object(cs, "_MAX_DISK_CACHE_FILES", 10), mock.patch.object(
                cs, "_MAX_DISK_CACHE_TOTAL_BYTES", 2
            ):
                cs._prune_disk_cache_dir(prune_dir)
            self.assertFalse(new_f.exists())

            d1 = cs.cache_digest(("a", 1))
            d2 = cs.cache_digest(("a", 2))
            self.assertEqual(len(d1), 32)
            self.assertEqual(d1, cs.cache_digest(("a", 1)))
            self.assertNotEqual(d1, d2)

    def test_normalize_darwin_root_alias_cross_platform(self) -> None:
        """Exercise _normalize_darwin_root_alias across darwin/linux, root/non-root, and OSError paths."""
        var_parts = ("/", "var", "folders", "x")
        tmp_parts = ("/", "tmp", "kray")
        etc_parts = ("/", "etc", "hosts")
        with mock.patch.object(cs.sys, "platform", "linux"):
            self.assertEqual(cs._normalize_darwin_root_alias(var_parts), var_parts)

        root_link_stat = mock.MagicMock(st_mode=stat.S_IFLNK | 0o777, st_uid=0)
        non_root_stat = mock.MagicMock(st_mode=stat.S_IFLNK | 0o777, st_uid=1000)
        dir_stat = mock.MagicMock(st_mode=stat.S_IFDIR | 0o755, st_uid=0)
        with mock.patch.object(cs.sys, "platform", "darwin"):
            self.assertEqual(cs._normalize_darwin_root_alias(("/",)), ("/",))
            self.assertEqual(cs._normalize_darwin_root_alias(("rel", "var")), ("rel", "var"))
            self.assertEqual(cs._normalize_darwin_root_alias(etc_parts), etc_parts)
            with (
                mock.patch.object(cs.os, "lstat", return_value=root_link_stat),
                mock.patch.object(cs.os, "readlink", return_value="private/var"),
            ):
                self.assertEqual(cs._normalize_darwin_root_alias(var_parts), ("/", "private", "var", "folders", "x"))
            with (
                mock.patch.object(cs.os, "lstat", return_value=root_link_stat),
                mock.patch.object(cs.os, "readlink", return_value="private/tmp"),
            ):
                self.assertEqual(cs._normalize_darwin_root_alias(tmp_parts), ("/", "private", "tmp", "kray"))
            with (
                mock.patch.object(cs.os, "lstat", return_value=non_root_stat),
                mock.patch.object(cs.os, "readlink", return_value="private/var"),
            ):
                self.assertEqual(cs._normalize_darwin_root_alias(var_parts), var_parts)
            with mock.patch.object(cs.os, "lstat", return_value=dir_stat):
                self.assertEqual(cs._normalize_darwin_root_alias(var_parts), var_parts)
            with (
                mock.patch.object(cs.os, "lstat", return_value=root_link_stat),
                mock.patch.object(cs.os, "readlink", return_value="other/var"),
            ):
                self.assertEqual(cs._normalize_darwin_root_alias(var_parts), var_parts)
            with mock.patch.object(cs.os, "lstat", side_effect=OSError("no alias")):
                self.assertEqual(cs._normalize_darwin_root_alias(var_parts), var_parts)


class TestTransportCliPolicySafeRegexAndSsh(unittest.TestCase):
    """Mutation-hardened unit tests for cli_policy.py, safe_regex.py, and ssh_transport.py."""

    def test_color_policy_and_parse_args_posix(self) -> None:
        """Cover NO_COLOR, TERM=dumb, FORCE_COLOR, stream=None, broken isatty, Py3.14 kwargs, POSIX '--'."""
        class _Tty:
            def __init__(self, tty: bool, fail: bool = False) -> None:
                self._tty = tty
                self._fail = fail

            def isatty(self) -> bool:
                if self._fail:
                    raise ValueError("closed")
                return self._tty

        with mock.patch.dict(os.environ, {"TERM": "xterm-256color"}, clear=True):
            self.assertFalse(cp.ColorPolicy.should_color(None))
            self.assertTrue(cp.ColorPolicy.should_color(_Tty(True)))
            self.assertFalse(cp.ColorPolicy.should_color(_Tty(False)))
            self.assertFalse(cp.ColorPolicy.should_color(_Tty(True, fail=True)))
            self.assertEqual(cp.ColorPolicy.palette_for(_Tty(True)).red, "\033[0;31m")
            self.assertEqual(cp.ColorPolicy.palette_for(None).red, "")

        with mock.patch.dict(os.environ, {"TERM": "xterm", "FORCE_COLOR": "1"}, clear=True):
            self.assertTrue(cp.ColorPolicy.should_color(None))
        with mock.patch.dict(os.environ, {"TERM": "dumb", "FORCE_COLOR": "1"}, clear=True):
            self.assertFalse(cp.ColorPolicy.should_color(_Tty(True)))
        with mock.patch.dict(os.environ, {"TERM": "xterm", "FORCE_COLOR": "1", "NO_COLOR": "1"}, clear=True):
            self.assertFalse(cp.ColorPolicy.should_color(_Tty(True)))

        with mock.patch.object(cp.sys, "version_info", (3, 9, 6)):
            self.assertEqual(cp.ColorPolicy.argparse_color_kwargs(_Tty(True)), {})
        with mock.patch.object(cp.sys, "version_info", (3, 13, 9)):
            self.assertEqual(cp.ColorPolicy.argparse_color_kwargs(_Tty(True)), {})
        with mock.patch.object(cp.sys, "version_info", (3, 14, 0)), mock.patch.dict(
            os.environ, {"TERM": "xterm"}, clear=True
        ):
            self.assertEqual(cp.ColorPolicy.argparse_color_kwargs(_Tty(True)), {"color": True})
            self.assertEqual(cp.ColorPolicy.argparse_color_kwargs(_Tty(False)), {"color": False})
            with mock.patch.object(cp.sys, "stdout", _Tty(True)):
                self.assertEqual(cp.ColorPolicy.argparse_color_kwargs(None), {"color": True})

        parser = argparse.ArgumentParser(prog="t")
        parser.add_argument("--flag", action="store_true")
        ns = cp.parse_args_posix(parser, ["--flag", "--"])
        self.assertTrue(ns.flag)
        self.assertFalse(cp.parse_args_posix(parser, []).flag)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as ctx:
            cp.parse_args_posix(parser, ["--unknown"])
        self.assertEqual(ctx.exception.code, 2)

    def test_xdg_resolver_rejects_existing_relative_dirs(self) -> None:
        """XDG relative paths must be rejected even when an existing 0o700 dir exists in cwd."""
        with tempfile.TemporaryDirectory(prefix="kray_xdg_") as td:
            base = Path(td)
            rel_rt = base / "rel_rt"
            rel_rt.mkdir(mode=0o700)
            os.chmod(str(rel_rt), 0o700)
            abs_rt = base / "abs_rt"
            abs_rt.mkdir(mode=0o700)
            os.chmod(str(abs_rt), 0o700)

            with mock.patch.dict(os.environ, {"XDG_STATE_HOME": "relative/state"}, clear=True):
                self.assertEqual(
                    cp.XdgResolver.resolve("XDG_STATE_HOME", ".local/state"),
                    Path.home() / ".local/state",
                )
            with mock.patch.dict(os.environ, {"XDG_STATE_HOME": str(abs_rt)}, clear=True):
                self.assertEqual(cp.XdgResolver.resolve("XDG_STATE_HOME", ".local/state"), abs_rt)
            with mock.patch.dict(os.environ, {}, clear=True):
                self.assertEqual(
                    cp.XdgResolver.resolve("XDG_STATE_HOME", ".local/state"),
                    Path.home() / ".local/state",
                )
                self.assertIsNone(cp.XdgResolver.resolve_runtime_dir())

            prev_cwd = os.getcwd()
            try:
                os.chdir(str(base))
                with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": "rel_rt"}, clear=True):
                    self.assertIsNone(cp.XdgResolver.resolve_runtime_dir())
                with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(abs_rt)}, clear=True):
                    self.assertEqual(cp.XdgResolver.resolve_runtime_dir(), abs_rt)
            finally:
                os.chdir(prev_cwd)

    def test_run_with_clean_sigpipe_exit_codes_and_signals(self) -> None:
        """Preserve non-zero SystemExit codes under BrokenPipeError; handle KeyboardInterrupt & worker threads."""
        self.assertEqual(cp.run_with_clean_sigpipe(lambda: 0), 0)
        self.assertEqual(cp.run_with_clean_sigpipe(lambda: 7), 7)

        def _raise(exc: BaseException) -> Any:
            raise exc

        self.assertEqual(cp.run_with_clean_sigpipe(lambda: _raise(SystemExit(None))), 0)
        self.assertEqual(cp.run_with_clean_sigpipe(lambda: _raise(SystemExit(0))), 0)
        self.assertEqual(cp.run_with_clean_sigpipe(lambda: _raise(SystemExit(2))), 2)
        err_buf = io.StringIO()
        with contextlib.redirect_stderr(err_buf):
            self.assertEqual(cp.run_with_clean_sigpipe(lambda: _raise(SystemExit("fatal msg"))), 1)
        self.assertEqual(err_buf.getvalue(), "fatal msg\n")

        with mock.patch.object(cp, "_silence_stdout_fd") as mock_bp_sil:
            self.assertEqual(cp.run_with_clean_sigpipe(lambda: _raise(BrokenPipeError())), 141)
        mock_bp_sil.assert_called_once()
        self.assertEqual(cp.run_with_clean_sigpipe(lambda: _raise(KeyboardInterrupt())), 130)

        # _silence_stdout_fd redirects fd cleanly without touching real stdout in unit tests
        with mock.patch.object(cp.os, "open", return_value=99), mock.patch.object(
            cp.os, "dup2"
        ) as mock_dup2, mock.patch.object(cp.os, "close") as mock_close:
            cp._silence_stdout_fd()
        mock_dup2.assert_called_once()
        mock_close.assert_called_once_with(99)

        # BrokenPipeError on stdout flush: preserve non-zero exit codes (normal & SystemExit), POSIX 141 for exit 0
        with mock.patch.object(cp, "_flush_stdout_safely", return_value=False) as mock_fl:
            self.assertEqual(cp.run_with_clean_sigpipe(lambda: 0), 141)
            self.assertEqual(cp.run_with_clean_sigpipe(lambda: 7), 7)
            self.assertEqual(cp.run_with_clean_sigpipe(lambda: _raise(SystemExit(0))), 141)
            self.assertEqual(cp.run_with_clean_sigpipe(lambda: _raise(SystemExit(1))), 1)
            self.assertEqual(cp.run_with_clean_sigpipe(lambda: _raise(SystemExit(2))), 2)
            self.assertEqual(cp.run_with_clean_sigpipe(lambda: _raise(SystemExit(143))), 143)
        self.assertEqual(mock_fl.call_count, 6)

        # _flush_stdout_safely directly on BrokenPipeError & SystemExit(1) preserves exit code 1 under real BrokenPipeError
        fake_stdout = mock.MagicMock()
        fake_stdout.flush.side_effect = BrokenPipeError()
        with mock.patch.object(cp.sys, "stdout", fake_stdout), mock.patch.object(cp, "_silence_stdout_fd") as mock_sil:
            self.assertFalse(cp._flush_stdout_safely())
            self.assertEqual(cp.run_with_clean_sigpipe(lambda: _raise(SystemExit(1))), 1)
            self.assertEqual(cp.run_with_clean_sigpipe(lambda: _raise(SystemExit(0))), 141)
        self.assertEqual(mock_sil.call_count, 3)

        # Worker thread skips SIGTERM registration safely
        results: list[int] = []

        def _worker() -> None:
            results.append(cp.run_with_clean_sigpipe(lambda: 5))

        t = threading.Thread(target=_worker)
        t.start()
        t.join(timeout=5.0)
        self.assertEqual(results, [5])

    def test_safe_regex_exact_128_boundary_and_types(self) -> None:
        """Exact BVA for ReDoS length cap (128 accepted vs 129 rejected), non-str TypeError, nested quantifiers."""
        with self.assertRaises(TypeError) as ctx_t:
            srx.compile_safe_regex(123, field_name="my_rx")  # type: ignore[arg-type]
        self.assertIn("my_rx", str(ctx_t.exception))

        pat_128 = "a" * 128
        compiled = srx.compile_safe_regex(pat_128)
        self.assertIsNotNone(compiled.fullmatch(pat_128))
        self.assertIsNotNone(srx.compile_safe_symbol_regex(pat_128).fullmatch(pat_128))

        with self.assertRaises(ValueError) as ctx_len:
            srx.compile_safe_regex("a" * 129)
        self.assertIn("128", str(ctx_len.exception))

        self.assertIsNotNone(srx.compile_safe_regex("abcd", max_length=4).fullmatch("abcd"))
        with self.assertRaises(ValueError):
            srx.compile_safe_regex("abcde", max_length=4)

        # Adversarial ReDoS vectors (nested parens, bounded {m,n}, ?, overlapping alternation, backrefs, atomic/lookaround, unrolled ?)
        redos_vectors = (
            "(a+)+b",
            "((a)+)+b",
            "(a{1,2})+b",
            "(a|aa)+b",
            "(a?){25}a{25}",
            "(a?){2}b",
            "(a{2}){2}",
            r"(a+)\1",
            "(a)(?(1)a|b)",
            "(?>a+)+b",
            "((?=a)a)+b",
            "(?=(a+)+b)",
            "a?" * 9 + "a",
            "(a|a|)" * 21 + "b",
            "a*a*a*a*a*a*a*a*b",
            ".*.*.*.*.*.*.*.*!",
            "a*b*",
            "(aa|bb)(cc|dd)(ee|ff)",
            "(aa|bb|cc|dd|ee|ff|gg|hh|ii)",
        )
        for bad_rx in redos_vectors:
            t0 = time.process_time()
            with self.assertRaises(ValueError, msg=bad_rx) as ctx_redos:
                srx.compile_safe_symbol_regex(bad_rx)
            elapsed_ms = (time.process_time() - t0) * 1000.0
            self.assertLess(elapsed_ms, 50.0, f"{bad_rx} took {elapsed_ms:.1f}ms")
            self.assertIn("focus_symbol", str(ctx_redos.exception))

        # Safe patterns including top-level alternation, optional group wrapping +, single-char (a|b)+, lookahead, and bounded quantifiers
        for ok_rx, sample in (
            ("^execute_storage_query$", "execute_storage_query"),
            ("^(execute|handle)_query$", "handle_query"),
            ("(?:[a-z]+_)?handle", "fast_handle"),
            ("(a|b)+", "abba"),
            ("(?=handle_)handle_req", "handle_req"),
            ("a{2}", "aa"),
            ("a?" * 8 + "b", "aaaaaaaab"),
            ("(aa|bb)(cc|dd)", "aacc"),
            ("(aa|bb|cc|dd|ee|ff|gg|hh)", "hh"),
        ):
            t0 = time.process_time()
            compiled_ok = srx.compile_safe_symbol_regex(ok_rx)
            self.assertIsNotNone(srx.safe_regex_search(compiled_ok, sample), ok_rx)
            self.assertLess((time.process_time() - t0) * 1000.0, 50.0, ok_rx)

        self.assertIsNone(srx.safe_regex_search(srx.compile_safe_symbol_regex("needle"), ("x" * 300) + "needle"))
        self.assertIsNotNone(srx.safe_regex_search(srx.compile_safe_symbol_regex("needle"), ("x" * 200) + "needle"))
        self.assertIsNone(srx.safe_regex_search(srx.compile_safe_symbol_regex("needle"), "x" * 10, max_input_len=0))

        with self.assertRaises(ValueError):
            srx.compile_safe_regex("[unclosed")

    def test_ssh_transport_lazy_attrs_paths_and_fallback_cache(self) -> None:
        """Cover PEP 562 __getattr__/__dir__, remote paths, command builders, and _FallbackDirCache."""
        rsync_str = stx.RSYNC_SSH_TRANSPORT
        self.assertTrue(rsync_str.startswith("ssh -q -o LogLevel=QUIET "))
        self.assertIn("ControlMaster=auto", rsync_str)
        self.assertIs(stx.build_remote_ssh_cmd, stx.build_remote_ssh_command)
        with self.assertRaises(AttributeError):
            _ = stx.NONEXISTENT_SSH_ATTR
        exported = dir(stx)
        for name in ("SSH_CONTROL_OPTS", "RSYNC_SSH_TRANSPORT", "build_remote_ssh_cmd"):
            self.assertIn(name, exported)

        self.assertEqual(stx.quote_remote_arg("hello world"), "'hello world'")
        self.assertEqual(stx.remote_cd_prefix(""), "cd -- ~/ebpf-wire-to-code-tracer")
        self.assertEqual(stx.remote_cd_prefix("/opt/kray"), "cd -- /opt/kray")
        self.assertEqual(stx.remote_cd_prefix("~/work/dir"), "cd -- ~/work/dir")
        self.assertEqual(stx.remote_cd_prefix("sub/dir"), "cd -- ~/sub/dir")

        cmd = stx.build_remote_ssh_command("uname -a", host="target-vm")
        self.assertEqual(cmd[0], "ssh")
        self.assertEqual(cmd[-2:], ["target-vm", "uname -a"])
        with mock.patch.object(stx, "resolve_target_host", return_value="default-host"):
            self.assertEqual(stx.build_ssh_prefix()[-1], "default-host")

        self.assertEqual(stx.to_remote_linux_path(None, "mock_server"), "./mock_server")
        self.assertEqual(stx.to_remote_linux_path("", "mock_server"), "./mock_server")
        self.assertEqual(
            stx.to_remote_linux_path(str(ROOT_DIR / "kray" / "abi" / "events.py"), "x"),
            "./kray/abi/events.py",
        )
        self.assertEqual(stx.to_remote_linux_path("/private/tmp/foo.bin", "x"), "/tmp/foo.bin")
        self.assertEqual(stx.to_remote_linux_path("/usr/bin/env", "x"), "/usr/bin/env")
        self.assertEqual(stx.to_remote_linux_path("rel/lib.so", "x"), "./rel/lib.so")

        # _FallbackDirCache reuse, invalidation, cleanup, and PermissionError guard
        cache = stx._FallbackDirCache()
        with tempfile.TemporaryDirectory(prefix="kray_fb_") as td:
            root_a = Path(td) / "a"
            root_b = Path(td) / "b"
            root_a.mkdir()
            root_b.mkdir()
            prev_tmp = tempfile.tempdir
            tempfile.tempdir = str(root_a)
            try:
                d1 = cache.get_or_create(root_a)
                d2 = cache.get_or_create(root_a)
                self.assertEqual(d1, d2)
                self.assertTrue(d1.is_dir())
                d3 = cache.get_or_create(root_b)
                self.assertNotEqual(d1, d3)
                cache.cleanup()
                self.assertFalse(d1.exists())
                self.assertFalse(d3.exists())
                with mock.patch.object(stx, "is_verified_private_dir", return_value=False), self.assertRaises(
                    PermissionError
                ):
                    cache.get_or_create(root_a)
            finally:
                cache.cleanup()
                tempfile.tempdir = prev_tmp


class TestTransportProcessRunner(unittest.TestCase):
    """Mutation-hardened unit tests for kray/transport/process_runner.py."""

    def test_sudo_prefix_and_pid_alive_exact_signals(self) -> None:
        """pid_alive sends exact signal 0 (never SIGHUP=1/-1), handles PermissionError & ProcessLookupError."""
        with mock.patch.object(pr.os, "geteuid", return_value=0):
            self.assertEqual(pr.sudo_prefix(), [])
        with mock.patch.object(pr.os, "geteuid", return_value=1000):
            self.assertEqual(pr.sudo_prefix(), ["sudo", "-n"])

        with mock.patch.object(pr.os, "kill") as mock_kill:
            self.assertTrue(pr.pid_alive(4321, use_sudo=False))
            mock_kill.assert_called_once_with(4321, 0)

        with mock.patch.object(pr.os, "kill", side_effect=PermissionError()):
            self.assertTrue(pr.pid_alive(4321, use_sudo=False))
        with mock.patch.object(pr.os, "kill", side_effect=ProcessLookupError()):
            self.assertFalse(pr.pid_alive(4321, use_sudo=False))

        with mock.patch.object(pr.os, "geteuid", return_value=1000), mock.patch.object(
            pr.subprocess, "run", return_value=mock.MagicMock(returncode=0)
        ) as mock_run:
            self.assertTrue(pr.pid_alive(777, use_sudo=True))
            mock_run.assert_called_once_with(
                ["sudo", "-n", "kill", "-0", "--", "777"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5.0,
                check=False,
            )
        with mock.patch.object(pr.subprocess, "run", return_value=mock.MagicMock(returncode=1)):
            self.assertFalse(pr.pid_alive_priv(777))

    def test_stop_process_safely_inner_pid_sudo_and_timeout_escalation(self) -> None:
        """Verify exact signal sequence for distinct inner_pid, use_sudo=True vs False, and TimeoutExpired."""
        pr.stop_process_safely(None)

        # Distinct inner_pid, non-sudo, surviving inner_pid -> SIGINT(inner), SIGTERM(outer), kill(inner, 0), SIGKILL(inner)
        proc = mock.MagicMock()
        proc.pid = 100
        proc.poll.return_value = None
        proc.wait.return_value = 0
        proc.stdin, proc.stdout, proc.stderr = mock.MagicMock(), mock.MagicMock(), mock.MagicMock()
        with (
            mock.patch.object(pr.os, "kill") as mock_kill,
            mock.patch.object(pr.time, "monotonic", side_effect=[0.0, 2.0]),
            mock.patch.object(pr.time, "sleep"),
        ):
            pr.stop_process_safely(proc, use_sudo=False, inner_pid=200, timeout_sec=2.0)
        self.assertEqual(
            mock_kill.call_args_list,
            [
                mock.call(200, signal.SIGINT),
                mock.call(100, signal.SIGTERM),
                mock.call(200, 0),
                mock.call(200, 0),
                mock.call(200, signal.SIGKILL),
            ],
        )
        proc.wait.assert_called_once_with(timeout=2.0)
        proc.stdin.close.assert_called_once()
        proc.stdout.close.assert_called_once()
        proc.stderr.close.assert_called_once()

        # Same inner_pid == proc.pid -> only SIGTERM to outer
        proc_same = mock.MagicMock(pid=100, stdin=None, stdout=None, stderr=None)
        proc_same.poll.return_value = None
        proc_same.wait.return_value = 0
        with mock.patch.object(pr.os, "kill") as mock_kill:
            pr.stop_process_safely(proc_same, use_sudo=False, inner_pid=100)
        self.assertEqual(mock_kill.call_args_list, [mock.call(100, signal.SIGTERM)])

        # TimeoutExpired escalates to _force_kill_process (SIGKILL inner + outer + wait 3.0)
        proc_hang = mock.MagicMock(pid=300, stdin=None, stdout=None, stderr=None)
        proc_hang.poll.return_value = None
        proc_hang.wait.side_effect = [
            subprocess.TimeoutExpired(cmd="x", timeout=1.0),
            subprocess.TimeoutExpired(cmd="x", timeout=3.0),
        ]
        with mock.patch.object(pr.os, "kill") as mock_kill, mock.patch.object(
            pr, "pid_alive", return_value=False
        ):
            pr.stop_process_safely(proc_hang, use_sudo=False, inner_pid=301, timeout_sec=1.0)
        self.assertEqual(
            mock_kill.call_args_list,
            [
                mock.call(301, signal.SIGINT),
                mock.call(300, signal.SIGTERM),
                mock.call(301, signal.SIGKILL),
                mock.call(300, signal.SIGKILL),
            ],
        )
        self.assertEqual(proc_hang.wait.call_args_list, [mock.call(timeout=1.0), mock.call(timeout=3.0)])

        # use_sudo=True sends INT (not TERM) to outer, INT to inner, checks pid_alive_priv, sends KILL
        proc_sudo = mock.MagicMock(pid=500, stdin=None, stdout=None, stderr=None)
        proc_sudo.poll.return_value = None
        proc_sudo.wait.return_value = 0
        with (
            mock.patch.object(pr.os, "geteuid", return_value=1000),
            mock.patch.object(pr.subprocess, "run", return_value=mock.MagicMock(returncode=0)) as mock_run,
            mock.patch.object(pr.time, "monotonic", side_effect=[0.0, 2.0]),
            mock.patch.object(pr.time, "sleep"),
        ):
            pr.stop_process_safely(proc_sudo, use_sudo=True, inner_pid=501)
        cmds = [call.args[0] for call in mock_run.call_args_list]
        self.assertEqual(
            cmds,
            [
                ["sudo", "-n", "kill", "-INT", "--", "501"],
                ["sudo", "-n", "kill", "-INT", "--", "500"],
                ["sudo", "-n", "kill", "-0", "--", "501"],
                ["sudo", "-n", "kill", "-0", "--", "501"],
                ["sudo", "-n", "kill", "-KILL", "--", "501"],
            ],
        )

        # Already-exited process skips outer signal/wait
        proc_done = mock.MagicMock(pid=600, stdin=mock.MagicMock(), stdout=None, stderr=None)
        proc_done.stdin.close.side_effect = OSError("closed")
        proc_done.poll.return_value = 0
        with mock.patch.object(pr.os, "kill") as mock_kill:
            pr.stop_process_safely(proc_done, use_sudo=False)
        mock_kill.assert_not_called()
        proc_done.wait.assert_not_called()


class TestSlaRunnerOpenloopScorecardAndIntrospect(unittest.TestCase):
    """Mutation-hardened unit tests for runner, openloop_stats, scorecard_renderer, and kernel_introspect."""

    @staticmethod
    def _build_base_sla_report() -> dict[str, Any]:
        metric_row = {
            "mode": "OFF",
            "total_ok": 1000,
            "errors": 0,
            "dropped_samples": 0,
            "ringbuf_drops": 0,
            "bpf_cpu_pct_all_cores": 0.5,
            "bpf_cpu_pct_single_core": 2.0,
            "intended_p50_ms": 0.2,
            "intended_p95_ms": 0.3,
            "intended_p99_ms": 0.4,
            "intended_p999_ms": 0.5,
            "service_p50_ms": 0.15,
            "service_p99_ms": 0.35,
            "service_p999_ms": 0.45,
            "rfc5481_pdv_p50_ms": 0.05,
            "rfc5481_pdv_p99_ms": 0.1,
            "rfc5481_pdv_p999_ms": 0.2,
            "rfc8239_ipdv_mean_ms": 0.01,
            "rfc8239_ipdv_p99_ms": 0.05,
            "achieved_rps": 1000.0,
        }
        rounds = [
            {**metric_row, "round": idx + 1, "mode": "ON" if idx % 2 else "OFF"}
            for idx in range(6)
        ]
        summary = ols.summarize_ababab_rounds(rounds)
        return {
            "environment": {
                "timestamp_utc": "2026-12-12T00:00:00Z",
                "hostname": "bench-node",
                "kernel_release": "6.8.0-generic",
                "arch": "aarch64",
                "ncpus": 4,
                "mem_total_gib": 16.0,
                "bpf_jit_enable": 1,
                "bpftool_version": "bpftool v7.4",
                "libbpf_version": "libbpf v1.4",
                "clang_version": "clang 18",
                "python_version": "3.12.0",
                "veristat_available": True,
            },
            "sysctl_guard": {"pre_run_bpf_stats_enabled": 0, "post_run_bpf_stats_enabled": 0},
            "pillar1_bpf_profiling": {
                "target": "mock_server",
                "load_summary": {"achieved_rps": 100.0, "total_ok": 100},
                "ringbuf_drops": 0,
                "ringbuf": {"max_entries_bytes": 4 * 1048576, "bytes_memlock": 4 * 1048576},
                "map_count": 2,
                "total_map_bytes_memlock": 4 * 1048576,
                "total_bpf_memlock_mib": 12.5,
                "maps": [
                    {
                        "name": "rb_events",
                        "type": "ringbuf",
                        "max_entries": 4194304,
                        "bytes_memlock": 4194304,
                    }
                ],
                "daemon_mem": {"vm_rss_kb": 4096, "vm_size_kb": 8192},
                "prog_stats": {
                    "total_progs": 2,
                    "active_progs": 1,
                    "wall_sec": 2.0,
                    "total_bpf_cpu_pct_all_cores": 1.2,
                    "total_bpf_cpu_pct_single_core": 4.8,
                    "total_xlated_insns": 200,
                    "total_bytes_xlated": 1600,
                    "total_bytes_jited": 800,
                    "total_prog_bytes_memlock": 4096,
                    "programs": [
                        {
                            "name": "active_hook",
                            "type": "kprobe",
                            "delta_run_cnt": 50,
                            "delta_run_time_ns": 25000,
                            "avg_run_ns": 500.0,
                            "cpu_pct_all_cores": 0.1,
                            "cpu_pct_single_core": 0.4,
                            "xlated_insns": 100,
                            "bytes_jited": 400,
                        },
                        {
                            "name": "idle_hook",
                            "type": "kprobe",
                            "delta_run_cnt": 0,
                            "delta_run_time_ns": 0,
                            "avg_run_ns": 0.0,
                            "cpu_pct_all_cores": 0.0,
                            "cpu_pct_single_core": 0.0,
                            "xlated_insns": 100,
                            "bytes_jited": 400,
                        },
                    ],
                },
            },
            "pillar2_kretprobe_nmissed": {
                "pre_fix_observed_baseline": {
                    "concurrent_blocking_sockets": 64,
                    "default_maxactive": 10,
                    "silent_missed_returns": 54,
                },
                "post_fix_runs": [
                    {
                        "concurrent_blocking_sockets": 64,
                        "handled": 64,
                        "configured_maxactive": 2048,
                        "total_delta_nmissed": 0,
                        "bpftool_crosscheck": {
                            "kprobe__tcp_recvmsg_delta": 64,
                            "kretprobe__tcp_recvmsg_delta": 64,
                            "tcp_recvmsg_entry_ret_diff": 0,
                            "kprobe__tcp_sendmsg_delta": 64,
                            "kretprobe__tcp_sendmsg_delta": 64,
                            "tcp_sendmsg_entry_ret_diff": 0,
                        },
                        "leftover_kprobe_events_after_exit": 0,
                    }
                ],
                "all_zero_nmissed": True,
            },
            "pillar3_openloop_sla": {
                "max_zero_drop_rps": 2000,
                "rated_sla_rps": 1000,
                "rated_on_prog_snapshot": {
                    "total_progs": 2,
                    "wall_sec": 2.0,
                    "programs": [
                        {
                            "name": "rated_active",
                            "type": "xdp",
                            "delta_run_cnt": 100,
                            "delta_run_time_ns": 50000,
                            "avg_run_ns": 500.0,
                            "cpu_pct_all_cores": 0.2,
                            "cpu_pct_single_core": 0.8,
                        },
                        {
                            "name": "rated_idle",
                            "type": "xdp",
                            "delta_run_cnt": 0,
                            "delta_run_time_ns": 0,
                            "avg_run_ns": 0.0,
                            "cpu_pct_all_cores": 0.0,
                            "cpu_pct_single_core": 0.0,
                        },
                    ],
                },
                "sweep_tiers": [
                    {
                        "target_rps": 1000,
                        "achieved_rps": 1000.0,
                        "intended_p50_ms": 0.2,
                        "intended_p99_ms": 0.4,
                        "intended_p999_ms": 0.5,
                        "rfc5481_pdv_p99_ms": 0.1,
                        "bpf_cpu_pct_all_cores": 0.5,
                        "bpf_cpu_pct_single_core": 2.0,
                        "ringbuf_drops": 0,
                        "daemon_vm_rss_kb": 4096,
                    }
                ],
                "ababab_rounds": rounds,
                "ababab_summary": summary,
            },
        }

    def test_sla_runner_parse_args_and_execution_paths(self) -> None:
        """Direct parse_args BVA (--conns 0/1/256/257, sweep/ababab <=0/NaN/Inf), local & remote error paths."""
        # Valid defaults & boundaries
        ns_def = sla_runner.parse_args([])
        self.assertEqual(ns_def.conns, 8)
        self.assertEqual(ns_def.sweep_sec, 4.0)
        self.assertEqual(ns_def.ababab_sec, 5.0)
        ns_min = sla_runner.parse_args(["--conns", "1", "--sweep-sec", "0.1", "--ababab-sec", "0.1", "--"])
        self.assertEqual((ns_min.conns, ns_min.sweep_sec, ns_min.ababab_sec), (1, 0.1, 0.1))
        ns_max = sla_runner.parse_args(["--conns", "256", "--tiers", "100,200", "--blocking-conns", "16,32"])
        self.assertEqual(ns_max.conns, 256)
        self.assertEqual(ns_max.parsed_tiers, [100, 200])
        self.assertEqual(ns_max.parsed_blocking_conns, [16, 32])

        # Invalid boundaries assert exact flag name in stderr
        invalid_cases = [
            (["--conns", "0"], "--conns"),
            (["--conns", "257"], "--conns"),
            (["--sweep-sec", "0"], "--sweep-sec"),
            (["--sweep-sec", "-1.5"], "--sweep-sec"),
            (["--sweep-sec", "nan"], "--sweep-sec"),
            (["--sweep-sec", "inf"], "--sweep-sec"),
            (["--ababab-sec", "0"], "--ababab-sec"),
            (["--ababab-sec", "-1"], "--ababab-sec"),
            (["--ababab-sec", "nan"], "--ababab-sec"),
            (["--ababab-sec", "inf"], "--ababab-sec"),
            (["--tiers", "0"], "--tiers"),
            (["--blocking-conns", ""], "--blocking-conns"),
        ]
        for argv, flag_name in invalid_cases:
            err_buf = io.StringIO()
            with contextlib.redirect_stderr(err_buf), self.assertRaises(SystemExit) as ctx:
                sla_runner.parse_args(argv)
            self.assertEqual(ctx.exception.code, 2, argv)
            self.assertIn(flag_name, err_buf.getvalue(), argv)

        # Remote failure returns non-zero early without calling _write_sla_outputs, while cleaning up mktemp
        seen_cmds: list[list[str]] = []
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sla_runner, "run_status", side_effect=[7]))
            mock_write = stack.enter_context(mock.patch.object(sla_runner, "_write_sla_outputs"))
            self.assertEqual(sla_runner.run_benchmark_remote(sla_runner.parse_args(["--no-md"])), 7)
            mock_write.assert_not_called()

        for fail_rc in (1, -1, 4):
            seen_cmds.clear()

            def _status_fail_remote(argv: list[str], rc_val: int = fail_rc) -> int:
                seen_cmds.append(argv)
                return rc_val if len(seen_cmds) == 2 else 0

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(sla_runner, "run_status", side_effect=_status_fail_remote))
                stack.enter_context(mock.patch.object(sla_runner, "run_cmd", return_value="/tmp/kray_sla_report.Ab12Cd.json\n"))
                mock_write = stack.enter_context(mock.patch.object(sla_runner, "_write_sla_outputs"))
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(sla_runner.run_benchmark_remote(sla_runner.parse_args(["--no-md"])), fail_rc)
                mock_write.assert_not_called()
            self.assertEqual(len(seen_cmds), 3)
            self.assertIn("rm", seen_cmds[2])

        # Remote happy path writes parsed report and returns 0
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sla_runner, "run_status", return_value=0))
            stack.enter_context(mock.patch.object(sla_runner, "run_cmd", side_effect=["/tmp/kray_sla_report.Xy89Zw.json\n", '{"ok": 1}']))
            mock_write = stack.enter_context(mock.patch.object(sla_runner, "_write_sla_outputs"))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(sla_runner.run_benchmark_remote(sla_runner.parse_args(["--no-md"])), 0)
            mock_write.assert_called_once_with({"ok": 1}, mock.ANY)

        # Local execution on non-Linux returns 2
        err_darwin = io.StringIO()
        with mock.patch.object(sla_runner.sys, "platform", "darwin"), contextlib.redirect_stderr(err_darwin):
            self.assertEqual(sla_runner.run_benchmark_local(sla_runner.parse_args([])), 2)
        self.assertIn("Linux", err_darwin.getvalue())

        # Local execution on mocked Linux: happy path + sysctl leak + nmissed failure
        class _FakeGuard:
            def __init__(self, pre: str, post: str) -> None:
                self.pre_value = pre
                self.post_value = post

            def __enter__(self) -> Any:
                return self

            def __exit__(self, *_a: object) -> None:
                return None

        def _run_local_case(pre: str, post: str, zero_nmissed: bool, *, raw_ns: bool = False) -> tuple[int, dict[str, Any]]:
            written: list[dict[str, Any]] = []
            ns_arg = (
                argparse.Namespace(
                    tiers="100",
                    blocking_conns="16",
                    sweep_sec=1.0,
                    ababab_sec=1.0,
                    conns=2,
                    json_out="/tmp/a.json",
                    md_out="",
                    no_md=True,
                )
                if raw_ns
                else sla_runner.parse_args(["--no-md"])
            )
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(sla_runner.sys, "platform", "linux"))
                stack.enter_context(mock.patch.object(sla_runner, "collect_environment_meta", return_value={"ncpus": 4}))
                stack.enter_context(mock.patch.object(sla_runner, "SysctlGuard", return_value=_FakeGuard(pre, post)))
                stack.enter_context(
                    mock.patch.object(sla_runner, "compile_c_harnesses", return_value=(Path("/s"), Path("/g")))
                )
                stack.enter_context(mock.patch.object(sla_runner, "run_pillar1_bpf_profiling", return_value={}))
                mock_p2 = stack.enter_context(
                    mock.patch.object(
                        sla_runner, "run_pillar2_kretprobe_nmissed_audit", return_value={"all_zero_nmissed": zero_nmissed}
                    )
                )
                mock_p3 = stack.enter_context(mock.patch.object(sla_runner, "run_pillar3_openloop_sla", return_value={}))
                stack.enter_context(
                    mock.patch.object(sla_runner, "_write_sla_outputs", side_effect=lambda rep, _a: written.append(rep))
                )
                with contextlib.redirect_stderr(io.StringIO()):
                    rc = sla_runner.run_benchmark_local(ns_arg)
            return rc, written[0], mock_p2.call_args.args[0], mock_p3.call_args.args[0]

        rc_ok, rep_ok, p2_conns_raw, p3_cfg_raw = _run_local_case("0", "0", True, raw_ns=True)
        self.assertEqual(rc_ok, 0)
        self.assertEqual(p2_conns_raw, [16])
        self.assertEqual(p3_cfg_raw.tiers, (100,))
        self.assertIs(type(rep_ok["sysctl_guard"]["pre_run_bpf_stats_enabled"]), int)
        self.assertEqual(rep_ok["sysctl_guard"]["pre_run_bpf_stats_enabled"], 0)
        self.assertIs(type(rep_ok["sysctl_guard"]["post_run_bpf_stats_enabled"]), int)
        self.assertEqual(rep_ok["sysctl_guard"]["post_run_bpf_stats_enabled"], 0)
        self.assertTrue(rep_ok["sysctl_guard"]["restored_to_zero"])

        rc_same, rep_same, p2_conns_parsed, p3_cfg_parsed = _run_local_case("1", "1", True)
        self.assertEqual(rc_same, 0)
        self.assertEqual(p2_conns_parsed, [64, 128])
        self.assertEqual(p3_cfg_parsed.tiers, (500, 1000, 1500, 2000, 3000, 4000, 6000, 8000))
        self.assertEqual(rep_same["sysctl_guard"]["pre_run_bpf_stats_enabled"], 1)
        self.assertFalse(rep_same["sysctl_guard"]["restored_to_zero"])

        rc_str, rep_str, _, _ = _run_local_case("unknown", "0", True)
        self.assertEqual(rc_str, 0)
        self.assertEqual(rep_str["sysctl_guard"]["pre_run_bpf_stats_enabled"], "unknown")
        self.assertEqual(rep_str["sysctl_guard"]["post_run_bpf_stats_enabled"], 0)
        self.assertEqual(_run_local_case("0", "1", True)[0], 1)
        self.assertEqual(_run_local_case("0", "0", False)[0], 1)

        # main() --render-only (with and without --no-md, and corrupt JSON), --remote, and _write_sla_outputs
        with tempfile.TemporaryDirectory(prefix="kray_slar_") as td:
            json_p = Path(td) / "rep.json"
            md_p = Path(td) / "rep.md"
            rep = self._build_base_sla_report()
            with contextlib.redirect_stdout(io.StringIO()):
                sla_runner._write_sla_outputs(rep, sla_runner.parse_args(["--json-out", str(json_p), "--md-out", str(md_p)]))
            self.assertTrue(json_p.is_file() and md_p.is_file())
            self.assertIn('\n  "environment":', json_p.read_text(encoding="utf-8"))
            md_p.unlink()
            with contextlib.redirect_stdout(io.StringIO()):
                sla_runner._write_sla_outputs(rep, sla_runner.parse_args(["--json-out", str(json_p), "--md-out", ""]))
            self.assertFalse(md_p.exists())
            with mock.patch.object(sla_runner, "run_benchmark_remote", return_value=99), mock.patch.object(
                sla_runner, "run_benchmark_local", return_value=98
            ):
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(
                        sla_runner.main(["--render-only", "--json-out", str(json_p), "--md-out", str(md_p), "--no-md"]),
                        0,
                    )
                self.assertFalse(md_p.exists())
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(
                        sla_runner.main(["--render-only", "--json-out", str(json_p), "--md-out", str(md_p)]),
                        0,
                    )
                self.assertTrue(md_p.is_file())
                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(sla_runner.main(["--render-only", "--json-out", str(Path(td) / "missing.json")]), 2)
            with mock.patch.object(sla_runner, "run_benchmark_remote", return_value=0) as mock_rem, mock.patch.object(
                sla_runner, "run_benchmark_local", return_value=98
            ):
                self.assertEqual(sla_runner.main(["--remote", "--no-md"]), 0)
            mock_rem.assert_called_once()
            with mock.patch.object(sla_runner, "run_benchmark_local", return_value=0) as mock_loc, mock.patch.object(
                sla_runner, "run_benchmark_remote", return_value=99
            ):
                self.assertEqual(sla_runner.main(["--no-md"]), 0)
            mock_loc.assert_called_once()

    def test_scorecard_renderer_all_8_verdicts_thresholds_and_helpers(self) -> None:
        """Exercise both PASS and FAIL/WARN branches & exact thresholds for all 8 executive verdicts."""  # ---- 2
        self.assertEqual(sr.build_default_anchors()["daemon_rb"], "daemon/tracer_daemon.c")
        self.assertEqual(
            sr.build_default_anchors("https://example.org/repo/")["daemon_rb"],
            "https://example.org/repo/daemon/tracer_daemon.c",
        )
        self.assertEqual(sr._format_pct_delta(None), "N/A")
        self.assertEqual(sr._format_pct_delta(12.345), "+12.35%")
        self.assertEqual(sr._format_ringbuf_label({}), "0 MiB")
        self.assertEqual(sr._format_ringbuf_label({"max_entries_bytes": -1}), "0 MiB")
        self.assertEqual(sr._format_ringbuf_label({"max_entries_bytes": 0}), "0 MiB")
        self.assertEqual(sr._format_ringbuf_label({"max_entries_bytes": 2}), "0.00 MiB")
        self.assertEqual(sr._format_ringbuf_label({"max_entries_bytes": 4 * 1048576}), "4 MiB")
        self.assertEqual(sr._format_ringbuf_label({"max_entries_bytes": int(1.5 * 1048576)}), "1.50 MiB")
        self.assertEqual(sr._format_arch_label("aarch64"), "ARM64")
        self.assertEqual(sr._format_arch_label("x86_64"), "x86_64")

        def _row_status(md_text: str, marker: str) -> str:
            line = next(ln for ln in md_text.splitlines() if marker in ln)
            return line.rstrip().split("|")[-2].strip()

        base = self._build_base_sla_report()
        # Use delta_run_cnt=1 on active hooks and large byte values to verify exact >0 and /1048576 scaling
        base["pillar1_bpf_profiling"]["prog_stats"]["programs"][0]["delta_run_cnt"] = 1
        base["pillar3_openloop_sla"]["rated_on_prog_snapshot"]["programs"][0]["delta_run_cnt"] = 1
        base["pillar1_bpf_profiling"]["total_map_bytes_memlock"] = 8000 * 1048576
        base["pillar1_bpf_profiling"]["prog_stats"]["total_prog_bytes_memlock"] = 8000 * 1048576
        base["pillar1_bpf_profiling"]["ringbuf"]["bytes_memlock"] = 8000 * 1048576
        base["pillar1_bpf_profiling"]["maps"][0]["bytes_memlock"] = 8000 * 1048576
        md_pass = sr.render_markdown_scorecard(base, anchors={"harness": "custom.py"})
        self.assertIn("`8000.00 MiB`", md_pass)
        self.assertIn("`8000.000`", md_pass)
        self.assertIn("[runner.py](custom.py)", md_pass)
        self.assertIn("`active_hook`", md_pass)
        self.assertNotIn("`idle_hook`", md_pass)
        self.assertIn("### 2.2 Per-Hook Runtime Cost", md_pass)
        self.assertIn("`rated_active`", md_pass)
        self.assertNotIn("`rated_idle`", md_pass)

        # Verify default fallbacks when optional nested dicts/keys are omitted
        r_defaults = copy.deepcopy(base)
        r_defaults["environment"].pop("ncpus")
        r_defaults["pillar1_bpf_profiling"]["prog_stats"].pop("ncpus", None)
        r_defaults["pillar1_bpf_profiling"]["ringbuf"] = None
        r_defaults["pillar3_openloop_sla"]["rated_on_prog_snapshot"] = None
        r_defaults["pillar2_kretprobe_nmissed"]["pre_fix_observed_baseline"] = None
        ctx_def = sr._derive_report_context(r_defaults)
        self.assertEqual((ctx_def["ncpus"], ctx_def["ringbuf_label"], ctx_def["pillar3_total_programs"]), (1, "0 MiB", 2))
        _, pre_m, pre_ma = sr._extract_pillar2_verdict_fields(r_defaults["pillar2_kretprobe_nmissed"])
        self.assertEqual((pre_m, pre_ma), (0, 0))
        r_min_ab = copy.deepcopy(base)
        r_min_ab["pillar3_openloop_sla"]["ababab_summary"] = {
            **base["pillar3_openloop_sla"]["ababab_summary"],
            "total_on_requests": 1,
        }
        r_min_ab["pillar3_openloop_sla"]["ababab_summary"].pop("on_total_errors")
        r_min_ab["pillar3_openloop_sla"]["ababab_summary"].pop("on_total_dropped_samples")
        self.assertEqual(sr._compute_executive_verdicts(r_min_ab)["ababab_status"], "PASS")
        r_no_req = copy.deepcopy(r_min_ab)
        r_no_req["pillar3_openloop_sla"]["ababab_summary"].pop("total_on_requests")
        self.assertEqual(sr._compute_executive_verdicts(r_no_req)["ababab_status"], "FAIL")
        for marker in (
            "BPF Runtime CPU (Rated SLA)",
            "BPF Runtime CPU (Full 7L",
            "Kernel Locked Memory",
            "Daemon Userspace Memory",
            "Pool Exhaustion",
            "Open-Loop Zero-Drop RPS Ceiling",
            "ABABAB Tail Latency",
            "IETF RFC 5481 PDV",
            "Post-Run Kernel Hygiene",
        ):
            self.assertEqual(_row_status(md_pass, marker), "PASS", marker)

        # Boundary & failure inversions for EVERY verdict
        # 1) memlock == 256.0 -> FAIL; daemon RSS == 256 MiB -> WARN; pillar1 cpu == 3.0 -> WARN
        r_thresh = copy.deepcopy(base)
        r_thresh["pillar1_bpf_profiling"]["total_bpf_memlock_mib"] = 256.0
        r_thresh["pillar1_bpf_profiling"]["daemon_mem"]["vm_rss_kb"] = 256 * 1024
        r_thresh["pillar1_bpf_profiling"]["prog_stats"]["total_bpf_cpu_pct_all_cores"] = 3.0
        r_thresh["pillar2_kretprobe_nmissed"]["all_zero_nmissed"] = False
        r_thresh["pillar3_openloop_sla"]["ababab_summary"]["sla_bpf_cpu_under_3pct"] = False
        r_thresh["pillar3_openloop_sla"]["ababab_summary"]["sla_zero_drop"] = False
        r_thresh["pillar3_openloop_sla"]["rated_on_prog_snapshot"]["programs"] = [
            {"name": "idle_only", "type": "xdp", "delta_run_cnt": 0}
        ]
        md_fail = sr.render_markdown_scorecard(r_thresh)
        self.assertEqual(_row_status(md_fail, "Kernel Locked Memory"), "FAIL")
        self.assertEqual(_row_status(md_fail, "Daemon Userspace Memory"), "WARN")
        self.assertEqual(_row_status(md_fail, "BPF Runtime CPU (Full 7L"), "WARN")
        self.assertEqual(_row_status(md_fail, "BPF Runtime CPU (Rated SLA)"), "WARN")
        self.assertEqual(_row_status(md_fail, "Pool Exhaustion"), "FAIL")
        self.assertEqual(_row_status(md_fail, "Open-Loop Zero-Drop RPS Ceiling"), "FAIL")
        self.assertNotIn("### 2.2 Per-Hook Runtime Cost", md_fail)

        # 2) has_valid_ababab individual failure modes: total_on_requests==0, errors>0, dropped_samples>0
        for field, bad_val in (("total_on_requests", 0), ("on_total_errors", 1), ("on_total_dropped_samples", 1)):
            r_ab = copy.deepcopy(base)
            r_ab["pillar3_openloop_sla"]["ababab_summary"][field] = bad_val
            md_ab = sr.render_markdown_scorecard(r_ab)
            self.assertEqual(_row_status(md_ab, "ABABAB Tail Latency"), "FAIL", field)
            self.assertEqual(_row_status(md_ab, "IETF RFC 5481 PDV"), "FAIL", field)

        # 3) hygiene_ok individual failure modes: post_run_bpf_stats_enabled!=0, leftover_kprobe_events!=0
        r_hyg1 = copy.deepcopy(base)
        r_hyg1["sysctl_guard"]["post_run_bpf_stats_enabled"] = 1
        self.assertEqual(_row_status(sr.render_markdown_scorecard(r_hyg1), "Post-Run Kernel Hygiene"), "FAIL")

        r_hyg2 = copy.deepcopy(base)
        r_hyg2["pillar2_kretprobe_nmissed"]["post_fix_runs"][0]["leftover_kprobe_events_after_exit"] = 1
        self.assertEqual(_row_status(sr.render_markdown_scorecard(r_hyg2), "Post-Run Kernel Hygiene"), "FAIL")

        # Multi-run pillar2_runs[-1] selection, Top-15 rated hooks, Top-20 pillar1 hooks, RSS/1024 scaling
        r_multi = copy.deepcopy(base)
        first_run = copy.deepcopy(r_multi["pillar2_kretprobe_nmissed"]["post_fix_runs"][0])
        first_run["concurrent_blocking_sockets"] = 64
        second_run = copy.deepcopy(first_run)
        second_run["concurrent_blocking_sockets"] = 128
        r_multi["pillar2_kretprobe_nmissed"]["post_fix_runs"] = [first_run, second_run]
        r_multi["pillar1_bpf_profiling"]["prog_stats"]["programs"] = [
            {
                "name": f"p1_hook_{i:02d}",
                "type": "kprobe",
                "delta_run_cnt": 200 - i,
                "delta_run_time_ns": 2000,
                "avg_run_ns": 10.0,
                "cpu_pct_all_cores": 0.01,
                "cpu_pct_single_core": 0.04,
                "xlated_insns": 32,
                "bytes_jited": 64,
                "bytes_memlock": 4096,
            }
            for i in range(22)
        ]
        r_multi["pillar3_openloop_sla"]["sweep_tiers"][0]["daemon_vm_rss_kb"] = 15000
        r_multi["pillar3_openloop_sla"]["rated_on_prog_snapshot"]["programs"] = [
            {
                "name": f"rated_hook_{i:02d}",
                "type": "kprobe",
                "delta_run_cnt": 100 - i,
                "delta_run_time_ns": 1000,
                "avg_run_ns": 10.0,
                "cpu_pct_all_cores": 0.01,
                "cpu_pct_single_core": 0.04,
            }
            for i in range(17)
        ]
        md_multi = sr.render_markdown_scorecard(r_multi)
        pool_row = next(ln for ln in md_multi.splitlines() if "Pool Exhaustion" in ln)
        self.assertIn("`128` concurrent blocking", pool_row)
        self.assertNotIn("`64` concurrent blocking", pool_row)
        self.assertIn("`p1_hook_19`", md_multi)
        self.assertNotIn("`p1_hook_20`", md_multi)
        self.assertIn("`rated_hook_14`", md_multi)
        self.assertNotIn("`rated_hook_15`", md_multi)
        self.assertIn("`14.65`", md_multi)

        # Empty post_fix_runs fallback (verifies every default 0 field in fallback dict)
        r_empty_p2 = copy.deepcopy(base)
        r_empty_p2["pillar2_kretprobe_nmissed"]["post_fix_runs"] = []
        p2_max, _, _ = sr._extract_pillar2_verdict_fields(r_empty_p2["pillar2_kretprobe_nmissed"])
        self.assertEqual(
            p2_max,
            {
                "concurrent_blocking_sockets": 0,
                "configured_maxactive": 0,
                "total_delta_nmissed": 0,
                "bpftool_crosscheck": {"kretprobe__tcp_recvmsg_delta": 0},
                "leftover_kprobe_events_after_exit": 0,
            },
        )
        self.assertIn("Post-Run Kernel Hygiene", sr.render_markdown_scorecard(r_empty_p2))

    def test_openloop_stats_boundaries_ec23_ec24_ec25_ec26(self) -> None:
        """Direct imported unit tests for all openloop_stats boundaries (EC-23..EC-26)."""
        self.assertEqual(ols.compute_percentile_ms([], 50.0), 0.0)
        self.assertEqual(ols.compute_percentile_ms([5_000_000], 99.0), 5.0)
        self.assertAlmostEqual(ols.compute_percentile_ms([10_000_000, 20_000_000, 30_000_000, 40_000_000], 50.0), 25.0)
        self.assertEqual(ols.compute_percentile_ms([1_000_000, 2_000_000], -5.0), 1.0)
        self.assertEqual(ols.compute_percentile_ms([1_000_000, 2_000_000], 150.0), 2.0)
        self.assertEqual(ols.compute_percentile_ms([-5_000_000, 2_000_000], 0.0), 0.0)
        with self.assertRaises(ValueError):
            ols.compute_percentile_ms([1_000_000], float("nan"))

        m_empty = ols.summarize_openloop_latencies_ns([])
        self.assertEqual((m_empty["intended_min_ms"], m_empty["intended_mean_ms"], m_empty["intended_max_ms"], m_empty["rfc8239_ipdv_mean_ms"]), (0.0, 0.0, 0.0, 0.0))
        m_one = ols.summarize_openloop_latencies_ns([10_000_000], [8_000_000], [500_000])
        self.assertEqual((m_one["service_p50_ms"], m_one["schedule_lag_p99_ms"], m_one["rfc8239_ipdv_mean_ms"]), (8.0, 0.5, 0.0))
        m_three = ols.summarize_openloop_latencies_ns([10_000_000, 20_000_000, 15_000_000])
        self.assertAlmostEqual(m_three["intended_min_ms"], 10.0, places=4)
        self.assertAlmostEqual(m_three["intended_p50_ms"], 15.0, places=4)
        self.assertAlmostEqual(m_three["intended_p95_ms"], 19.5, places=4)
        self.assertAlmostEqual(m_three["intended_p99_ms"], 19.9, places=4)
        self.assertAlmostEqual(m_three["intended_p999_ms"], 19.99, places=4)
        self.assertAlmostEqual(m_three["intended_max_ms"], 20.0, places=4)
        self.assertAlmostEqual(m_three["service_mean_ms"], 15.0, places=4)
        self.assertAlmostEqual(m_three["service_p95_ms"], 19.5, places=4)
        self.assertAlmostEqual(m_three["service_p99_ms"], 19.9, places=4)
        self.assertAlmostEqual(m_three["service_p999_ms"], 19.99, places=4)
        self.assertAlmostEqual(m_three["rfc5481_pdv_p50_ms"], 5.0, places=4)
        self.assertAlmostEqual(m_three["rfc5481_pdv_p99_ms"], 9.9, places=4)
        self.assertAlmostEqual(m_three["rfc5481_pdv_p999_ms"], 9.99, places=4)
        self.assertAlmostEqual(m_three["rfc5481_pdv_max_ms"], 10.0, places=4)
        self.assertAlmostEqual(m_three["rfc8239_ipdv_mean_ms"], 7.5, places=4)
        self.assertAlmostEqual(m_three["rfc8239_ipdv_p99_ms"], 9.95, places=4)
        # Non-terminating decimal rounding (4 places), exact zero retention, and negative clamping
        m_frac = ols.summarize_openloop_latencies_ns([-500, 0, 123_456], [-100, 0, 123_456], [-50, 0, 333_333])
        self.assertEqual(m_frac["intended_min_ms"], 0.0)
        self.assertEqual(m_frac["intended_max_ms"], 0.1235)
        self.assertEqual(m_frac["intended_p999_ms"], 0.1232)
        self.assertEqual(m_frac["service_p999_ms"], 0.1232)
        self.assertEqual(m_frac["schedule_lag_p99_ms"], 0.3267)
        m_zero_lag = ols.summarize_openloop_latencies_ns([0, 123_456])
        self.assertEqual(m_zero_lag["intended_min_ms"], 0.0)
        self.assertEqual(m_zero_lag["service_p50_ms"], 0.0617)
        self.assertEqual(m_zero_lag["schedule_lag_p99_ms"], 0.0)
        m_nonint_min = ols.summarize_openloop_latencies_ns([123_456, 444_444, 987_777])
        self.assertEqual(m_nonint_min["intended_min_ms"], 0.1235)
        self.assertEqual(m_nonint_min["intended_mean_ms"], 0.5186)
        self.assertEqual(m_nonint_min["intended_p50_ms"], 0.4444)
        self.assertEqual(m_nonint_min["intended_p95_ms"], 0.9334)
        self.assertEqual(m_nonint_min["intended_p99_ms"], 0.9769)
        self.assertEqual(m_nonint_min["intended_p999_ms"], 0.9867)
        self.assertEqual(m_nonint_min["intended_max_ms"], 0.9878)
        self.assertEqual(m_nonint_min["service_p50_ms"], 0.4444)
        self.assertEqual(m_nonint_min["service_p95_ms"], 0.9334)
        self.assertEqual(m_nonint_min["service_p99_ms"], 0.9769)
        self.assertEqual(m_nonint_min["service_p999_ms"], 0.9867)
        self.assertEqual(m_nonint_min["rfc5481_pdv_p50_ms"], 0.321)
        self.assertEqual(m_nonint_min["rfc5481_pdv_p99_ms"], 0.8535)
        self.assertEqual(m_nonint_min["rfc5481_pdv_p999_ms"], 0.8632)
        self.assertEqual(m_nonint_min["rfc5481_pdv_max_ms"], 0.8643)
        self.assertEqual(m_nonint_min["rfc8239_ipdv_mean_ms"], 0.4322)
        self.assertEqual(m_nonint_min["rfc8239_ipdv_p99_ms"], 0.5411)
        self.assertEqual(
            ols.select_sla_tiers([{"target_rps": 1, "achieved_rps": 1.0, "zero_drop": True, "bpf_cpu_pct_all_cores": 1.0}]),
            (1, 1),
        )
        with self.assertRaises(ValueError):
            ols.summarize_openloop_latencies_ns([1_000_000, 2_000_000], service_ns=[1_000_000])
        with self.assertRaises(ValueError):
            ols.summarize_openloop_latencies_ns([1_000_000, 2_000_000], lag_ns=[1_000_000])

        # select_sla_tiers EC-24 / EC-26 (including default fallback_rps=0 & omitted default keys)
        self.assertEqual(ols.select_sla_tiers([]), (0, 0))
        self.assertEqual(ols.select_sla_tiers([], fallback_rps=321), (321, 321))
        self.assertEqual(ols.select_sla_tiers([{}]), (0, 0))
        self.assertEqual(
            ols.select_sla_tiers([{"target_rps": 100, "achieved_rps": 100.0, "zero_drop": True}]),
            (100, 100),
        )
        for bad_tier in (
            {"target_rps": 0, "achieved_rps": 100.0, "zero_drop": True, "bpf_cpu_pct_all_cores": 1.0},
            {"target_rps": 100, "achieved_rps": float("nan"), "zero_drop": True, "bpf_cpu_pct_all_cores": 1.0},
            {"target_rps": 100, "achieved_rps": 100.0, "zero_drop": True, "bpf_cpu_pct_all_cores": float("nan")},
            {"target_rps": 100, "achieved_rps": 100.0, "zero_drop": False, "bpf_cpu_pct_all_cores": 1.0},
            {"target_rps": 100, "achieved_rps": 100.0, "zero_drop": True, "dropped_samples": 1, "bpf_cpu_pct_all_cores": 1.0},
            {"target_rps": 100, "achieved_rps": 94.9, "zero_drop": True, "bpf_cpu_pct_all_cores": 1.0},
        ):
            self.assertEqual(ols.select_sla_tiers([bad_tier]), (0, 0), bad_tier)
        self.assertEqual(
            ols.select_sla_tiers([{"target_rps": 100, "achieved_rps": 95.0, "zero_drop": True, "bpf_cpu_pct_all_cores": 1.0}]),
            (100, 100),
        )
        self.assertEqual(
            ols.select_sla_tiers(
                [
                    {"target_rps": 100, "achieved_rps": 100.0, "zero_drop": True, "bpf_cpu_pct_all_cores": 2.49},
                    {"target_rps": 200, "achieved_rps": 200.0, "zero_drop": True, "bpf_cpu_pct_all_cores": 2.5},
                ]
            ),
            (200, 100),
        )
        self.assertEqual(
            ols.select_sla_tiers(
                [
                    {"target_rps": 150, "achieved_rps": 150.0, "zero_drop": True, "bpf_cpu_pct_all_cores": 2.99},
                    {"target_rps": 300, "achieved_rps": 300.0, "zero_drop": True, "bpf_cpu_pct_all_cores": 3.0},
                ]
            ),
            (300, 150),
        )
        self.assertEqual(
            ols.select_sla_tiers([{"target_rps": 50, "achieved_rps": 50.0, "zero_drop": True, "bpf_cpu_pct_all_cores": 5.0}]),
            (50, 50),
        )

        # summarize_ababab_rounds EC-23 / EC-26 & exact cpu==3.0 boundary
        s_no_on = ols.summarize_ababab_rounds([{"mode": "OFF", "total_ok": 10}])
        self.assertFalse(s_no_on["sla_zero_drop"])
        self.assertFalse(s_no_on["sla_bpf_cpu_under_3pct"])
        self.assertEqual(s_no_on["on_bpf_cpu_pct_all_cores_mean"], 0.0)

        s_zero_ok = ols.summarize_ababab_rounds(
            [{"mode": "OFF", "total_ok": 10}, {"mode": "ON", "total_ok": 0, "errors": 0, "ringbuf_drops": 0, "bpf_cpu_pct_all_cores": 0.5}]
        )
        self.assertFalse(s_zero_ok["sla_zero_drop"])
        self.assertFalse(s_zero_ok["sla_bpf_cpu_under_3pct"])

        # Exact single-request ON round boundary (total_on_requests == 1 kills > 0 -> > 1)
        s_one_ok = ols.summarize_ababab_rounds(
            [{"mode": "OFF", "total_ok": 1}, {"mode": "ON", "total_ok": 1, "errors": 0, "ringbuf_drops": 0, "dropped_samples": 0, "bpf_cpu_pct_all_cores": 0.5}]
        )
        self.assertTrue(s_one_ok["sla_zero_drop"])
        self.assertTrue(s_one_ok["sla_bpf_cpu_under_3pct"])

        off_r = {"mode": "OFF", "total_ok": 100, "intended_p99_ms": 1.0, "bpf_cpu_pct_all_cores": 0.0, "bpf_cpu_pct_single_core": 0.0}
        on_r = {"mode": "ON", "total_ok": 100, "errors": 0, "ringbuf_drops": 0, "dropped_samples": 0, "intended_p99_ms": 1.25, "bpf_cpu_pct_all_cores": 2.99, "bpf_cpu_pct_single_core": 5.5}
        s_ok = ols.summarize_ababab_rounds(
            [
                {"mode": "OFF", "total_ok": 100, "intended_p99_ms": 1.0},
                {"mode": "OFF", "total_ok": 100, "intended_p99_ms": 2.0},
                {"mode": "OFF", "total_ok": 100, "intended_p99_ms": 3.0},
                {"mode": "ON", "total_ok": 100, "intended_p99_ms": 1.33334, "bpf_cpu_pct_all_cores": 1.0, "bpf_cpu_pct_single_core": 4.0},
                {"mode": "ON", "total_ok": 100, "intended_p99_ms": 2.33334, "bpf_cpu_pct_all_cores": 2.0, "bpf_cpu_pct_single_core": 8.0},
                {"mode": "ON", "total_ok": 100, "intended_p99_ms": 3.33334, "bpf_cpu_pct_all_cores": 2.0, "bpf_cpu_pct_single_core": 8.0},
            ]
        )
        self.assertTrue(s_ok["sla_zero_drop"])
        self.assertTrue(s_ok["sla_bpf_cpu_under_3pct"])
        self.assertEqual(s_ok["on_bpf_cpu_pct_all_cores_mean"], 1.6667)
        self.assertEqual(s_ok["on_bpf_cpu_pct_single_core_mean"], 6.6667)
        self.assertEqual(s_ok["on"]["intended_p99_ms"]["mean"], 2.3333)
        self.assertEqual(s_ok["on"]["intended_p99_ms"]["median"], 2.3333)
        self.assertEqual(s_ok["on"]["intended_p99_ms"]["min"], 1.3333)
        self.assertEqual(s_ok["on"]["intended_p99_ms"]["max"], 3.3333)
        self.assertEqual(s_ok["deltas"]["intended_p99_ms"]["delta_median_ms"], 0.3333)
        self.assertEqual(s_ok["deltas"]["intended_p99_ms"]["delta_median_pct"], 16.66)
        self.assertEqual(s_ok["deltas"]["intended_p99_ms"]["delta_mean_ms"], 0.3333)
        self.assertEqual(s_ok["deltas"]["intended_p99_ms"]["delta_mean_pct"], 16.66)
        self.assertEqual(s_ok["total_off_requests"], 300)
        self.assertEqual(s_ok["total_on_requests"], 300)
        self.assertEqual(s_ok["on_total_errors"], 0)
        self.assertEqual(s_ok["on_total_dropped_samples"], 0)
        self.assertEqual(s_ok["on_total_ringbuf_drops"], 0)

        s_cpu3 = ols.summarize_ababab_rounds([off_r, {**on_r, "bpf_cpu_pct_all_cores": 3.0}])
        self.assertFalse(s_cpu3["sla_bpf_cpu_under_3pct"])
        self.assertTrue(s_cpu3["sla_zero_drop"])

        s_err = ols.summarize_ababab_rounds([off_r, {**on_r, "errors": 1}])
        self.assertFalse(s_err["sla_zero_drop"])
        self.assertFalse(s_err["sla_bpf_cpu_under_3pct"])

        s_drop = ols.summarize_ababab_rounds([off_r, {**on_r, "ringbuf_drops": 1}])
        self.assertFalse(s_drop["sla_zero_drop"])
        self.assertTrue(s_drop["sla_bpf_cpu_under_3pct"])

        s_dsamp = ols.summarize_ababab_rounds([off_r, {**on_r, "dropped_samples": 2}])
        self.assertFalse(s_dsamp["sla_zero_drop"])

        s_zero_base = ols.summarize_ababab_rounds([{"mode": "OFF", "total_ok": 10, "intended_p99_ms": 0.0}, {"mode": "ON", "total_ok": 10, "intended_p99_ms": 1.5}])
        self.assertIsNone(s_zero_base["deltas"]["intended_p99_ms"]["delta_median_pct"])
        s_both_zero = ols.summarize_ababab_rounds([{"mode": "OFF", "total_ok": 10, "intended_p99_ms": 0.0}, {"mode": "ON", "total_ok": 10, "intended_p99_ms": 0.0}])
        self.assertEqual(s_both_zero["deltas"]["intended_p99_ms"]["delta_median_pct"], 0.0)
        with self.assertRaises(ValueError):
            ols.summarize_ababab_rounds([{"mode": "OFF", "total_ok": 10, "intended_p99_ms": float("nan")}])

        # compute_prog_deltas & parse_positive_int_list (omitted keys, delta==1, wall_ns==0/1, ncpus==1, 2/4-dec rounding)
        before = {1: {"run_cnt": 10, "run_time_ns": 1000}, 2: {"run_cnt": 50, "run_time_ns": 5000}}
        after = {
            1: {"name": "a", "run_cnt": 13, "run_time_ns": 11000, "bytes_xlated": 160, "bytes_jited": 80, "bytes_memlock": 4096},
            2: {"name": "b", "run_cnt": 40, "run_time_ns": 4000, "bytes_xlated": 80},
            3: {},
        }
        d_ok = ols.compute_prog_deltas(before, after, 3_000_000, 3)
        self.assertEqual((d_ok["active_progs"], d_ok["sum_delta_run_cnt"], d_ok["sum_delta_run_time_ns"]), (1, 3, 10000))
        self.assertEqual(d_ok["wall_ns"], 3_000_000)
        self.assertEqual(d_ok["wall_sec"], 0.003)
        self.assertEqual(d_ok["total_xlated_insns"], 30)
        self.assertEqual(d_ok["total_bytes_jited"], 80)
        self.assertEqual(d_ok["total_prog_bytes_memlock"], 4096)
        self.assertEqual(d_ok["total_bpf_cpu_pct_all_cores"], 0.1111)
        self.assertEqual(d_ok["total_bpf_cpu_pct_single_core"], 0.3333)
        self.assertEqual(d_ok["programs"][0]["avg_run_ns"], 3333.33)
        self.assertEqual(d_ok["programs"][0]["cpu_pct_all_cores"], 0.1111)
        self.assertEqual(d_ok["programs"][0]["cpu_pct_single_core"], 0.3333)
        self.assertEqual(d_ok["programs"][0]["xlated_insns"], 20)
        self.assertEqual(d_ok["programs"][1]["delta_run_cnt"], 0)
        self.assertEqual(d_ok["programs"][1]["delta_run_time_ns"], 0)
        self.assertEqual(d_ok["programs"][1]["avg_run_ns"], 0.0)
        self.assertEqual(d_ok["programs"][2]["delta_run_cnt"], 0)
        self.assertEqual(d_ok["programs"][2]["delta_run_time_ns"], 0)
        self.assertEqual(d_ok["programs"][2]["bytes_xlated"], 0)
        self.assertEqual(d_ok["programs"][2]["bytes_jited"], 0)
        self.assertEqual(d_ok["programs"][2]["bytes_memlock"], 0)
        self.assertEqual(ols.compute_prog_deltas({}, {}, 3_333_333, 1)["wall_sec"], 0.0033)
        d_one = ols.compute_prog_deltas({1: {}}, {1: {"run_cnt": 1, "run_time_ns": 1}}, 1, 1)
        self.assertEqual((d_one["active_progs"], d_one["sum_delta_run_cnt"], d_one["sum_delta_run_time_ns"]), (1, 1, 1))
        self.assertEqual((d_one["total_bpf_cpu_pct_all_cores"], d_one["total_bpf_cpu_pct_single_core"]), (100.0, 100.0))
        self.assertEqual((d_one["programs"][0]["avg_run_ns"], d_one["programs"][0]["cpu_pct_all_cores"], d_one["programs"][0]["cpu_pct_single_core"]), (1.0, 100.0, 100.0))
        d_zero_wall = ols.compute_prog_deltas({1: {}}, {1: {"run_cnt": 1, "run_time_ns": 5}}, 0, 1)
        self.assertEqual((d_zero_wall["wall_ns"], d_zero_wall["total_bpf_cpu_pct_all_cores"], d_zero_wall["total_bpf_cpu_pct_single_core"]), (0, 0.0, 0.0))
        self.assertEqual((d_zero_wall["programs"][0]["cpu_pct_all_cores"], d_zero_wall["programs"][0]["cpu_pct_single_core"]), (0.0, 0.0))
        d_zw = ols.compute_prog_deltas(before, after, -10, 4)
        self.assertEqual((d_zw["wall_ns"], d_zw["total_bpf_cpu_pct_all_cores"], d_zw["total_bpf_cpu_pct_single_core"]), (0, 0.0, 0.0))
        d_zc = ols.compute_prog_deltas(before, after, 3_000_000, 0)
        self.assertEqual((d_zc["total_bpf_cpu_pct_all_cores"], d_zc["total_bpf_cpu_pct_single_core"]), (0.0, 0.3333))

        self.assertEqual(ols.parse_positive_int_list("1", "--tiers"), [1])
        self.assertEqual(ols.parse_positive_int_list("10, 20, 30", "--tiers"), [10, 20, 30])
        for bad_csv in ("", "0", "-5", "abc"):
            with self.assertRaises(ValueError):
                ols.parse_positive_int_list(bad_csv, "--tiers")

    def test_kernel_introspect_sysctl_sigterm_restore_aliases_and_parsers(self) -> None:
        """SysctlGuard main-thread SIGTERM restore, PEP 562 aliases, and bpftool/tracefs/proc parsers."""
        # 1) Main-thread SysctlGuard restores SIGTERM on normal exit, body exception, and restore error
        orig_handler = signal.getsignal(signal.SIGTERM)
        val_box = ["0"]

        def _r(_k: str) -> str:
            return val_box[0]

        def _w(_k: str, v: str) -> None:
            val_box[0] = v

        with ki.SysctlGuard("kernel.bpf_stats_enabled", "1", reader=_r, writer=_w, install_sigterm=True) as guard:
            self.assertNotEqual(signal.getsignal(signal.SIGTERM), orig_handler)
            self.assertEqual(guard.pre_value, "0")
            self.assertEqual(val_box[0], "1")
        self.assertEqual(signal.getsignal(signal.SIGTERM), orig_handler)
        self.assertEqual(val_box[0], "0")
        self.assertEqual(guard.post_value, "0")

        with self.assertRaises(ValueError), ki.SysctlGuard("k", "1", reader=_r, writer=_w, install_sigterm=True):
            self.assertNotEqual(signal.getsignal(signal.SIGTERM), orig_handler)
            raise ValueError("boom")
        self.assertEqual(signal.getsignal(signal.SIGTERM), orig_handler)

        # Writer failure on __enter__ restores SIGTERM immediately; SIGTERM inside block raises SystemExit(143)
        with (
            self.assertRaises(RuntimeError),
            ki.SysctlGuard("k", "1", reader=_r, writer=lambda _k, _v: (_ for _ in ()).throw(RuntimeError("denied"))),
        ):
            pass
        self.assertEqual(signal.getsignal(signal.SIGTERM), orig_handler)

        with (
            self.assertRaises(SystemExit) as sig_ctx,
            ki.SysctlGuard("k", "1", reader=_r, writer=_w, install_sigterm=True),
        ):
            os.kill(os.getpid(), signal.SIGTERM)
        self.assertEqual(sig_ctx.exception.code, 143)
        self.assertEqual(signal.getsignal(signal.SIGTERM), orig_handler)
        self.assertEqual(val_box[0], "0")

        # Restore failure logs stderr and still restores SIGTERM
        calls = [0]

        def _fail_on_restore(_k: str, v: str) -> None:
            calls[0] += 1
            if calls[0] == 2:
                raise RuntimeError("restore denied")
            val_box[0] = v

        err_buf = io.StringIO()
        with (
            contextlib.redirect_stderr(err_buf),
            ki.SysctlGuard("k", "1", reader=_r, writer=_fail_on_restore, install_sigterm=True),
        ):
            pass
        self.assertEqual(signal.getsignal(signal.SIGTERM), orig_handler)
        self.assertIn("Failed to restore", err_buf.getvalue())

        # 2) PEP 562 legacy aliases
        self.assertEqual(ki.PINNED_CFG_PATH, ki.PINNED_CONFIG_PATH)
        self.assertIs(ki.clear_pinned_cfg, ki.clear_pinned_config)
        self.assertIs(ki.path_exists_priv, ki.path_exists_privileged)
        self.assertIs(ki.read_drop_cnt_map, ki.read_drop_counter_map)
        self.assertIs(ki.read_proc_mem, ki.read_process_memory)
        self.assertIs(ki.run_cmd, ki.run_command)
        self.assertIn("run_cmd", dir(ki))
        with self.assertRaises(AttributeError):
            _ = ki.NO_SUCH_KI_ATTR

        # 3) run_command, run_status, read/write_sysctl, bpftool_json, path_exists_privileged, clear_pinned_config
        with mock.patch.object(
            ki.subprocess, "run", return_value=mock.MagicMock(returncode=0, stdout="hello\n", stderr="")
        ):
            self.assertEqual(ki.run_command(["echo", "hello"]), "hello\n")
            self.assertEqual(ki.run_status(["true"]), 0)
            self.assertEqual(ki.read_sysctl("net.core.bpf_jit_enable"), "hello")
        with mock.patch.object(
            ki.subprocess, "run", return_value=mock.MagicMock(returncode=1, stdout="out", stderr="err")
        ):
            with self.assertRaises(RuntimeError):
                ki.run_command(["false"], check=True)
            self.assertEqual(ki.run_command(["false"], check=False), "out")
        with mock.patch.object(ki, "run_command") as mock_rc, mock.patch.object(ki, "sudo_prefix", return_value=["sudo", "-n"]):
            ki.write_sysctl("kernel.bpf_stats_enabled", "1")
            mock_rc.assert_called_once_with(["sudo", "-n", "sysctl", "-w", "--", "kernel.bpf_stats_enabled=1"])

        with mock.patch.object(ki, "run_command", return_value='[{"id": 7}]'):
            self.assertEqual(ki.bpftool_json("prog", "show"), [{"id": 7}])
        with mock.patch.object(ki, "run_command", return_value="   "):
            self.assertEqual(ki.bpftool_json("prog", "show"), [])
        with mock.patch.object(ki, "run_command", return_value="{bad json"), self.assertRaises(RuntimeError):
            ki.bpftool_json("prog", "show")

        with mock.patch.object(ki.os, "geteuid", return_value=0), mock.patch.object(ki.os.path, "exists", return_value=True):
            self.assertTrue(ki.path_exists_privileged("/sys/kernel/tracing"))
        with mock.patch.object(ki.os, "geteuid", return_value=1000), mock.patch.object(
            ki.subprocess, "run", return_value=mock.MagicMock(returncode=0)
        ) as mock_sub:
            self.assertTrue(ki.path_exists_privileged("/sys/kernel/tracing"))
            ki.clear_pinned_config()
            self.assertEqual(mock_sub.call_count, 2)

        # 4) find_daemon_pid & read_process_memory
        self.assertEqual(
            ki.find_daemon_pid([{"pids": [{"comm": "other", "pid": 11}]}, {"pids": [{"comm": "tracer_daemon", "pid": 42}]}]),
            42,
        )
        self.assertEqual(ki.find_daemon_pid([{"pids": [{"comm": "other", "pid": 11}]}]), 11)
        self.assertIsNone(ki.find_daemon_pid([]))

        self.assertEqual(ki.read_process_memory(None), {"vm_rss_kb": 0, "vm_size_kb": 0, "vm_hwm_kb": 0})
        status_sample = "Name:\ttracer\nVmSize:\t  12345 kB\nVmHWM:\t  4096 kB\nVmRSS:\t  2048 kB\n"
        with mock.patch.object(Path, "read_text", return_value=status_sample):
            self.assertEqual(
                ki.read_process_memory(42),
                {"vm_rss_kb": 2048, "vm_size_kb": 12345, "vm_hwm_kb": 4096},
            )
        with mock.patch.object(Path, "read_text", side_effect=OSError("no proc")):
            self.assertEqual(ki.read_process_memory(42), {"vm_rss_kb": 0, "vm_size_kb": 0, "vm_hwm_kb": 0})

        # 5) snapshot_kray_progs, snapshot_kray_maps, read_drop_counter_map
        fake_progs = [
            {"id": None},
            {"id": 1, "pids": [{"pid": 100}]},
            {"id": 2, "pids": [{"pid": 999}], "map_ids": [10]},
            {"id": 3, "pids": [{"pid": 100}], "map_ids": [20, 21]},
            {"id": 4, "pids": [], "map_ids": [22]},
        ]
        with mock.patch.object(ki, "bpftool_json", return_value=fake_progs):
            snap = ki.snapshot_kray_progs({1}, daemon_pid=100)
        self.assertEqual(set(snap.keys()), {3, 4})

        fake_maps = [{"id": 20, "name": "rb_events"}, {"id": 99, "name": "unrelated"}, {"id": 21, "name": "drop_cnt_map"}]
        with mock.patch.object(ki, "bpftool_json", return_value=fake_maps):
            owned = ki.snapshot_kray_maps(snap)
        self.assertEqual([m["id"] for m in owned], [20, 21])

        with mock.patch.object(ki, "bpftool_json", return_value=[{"formatted": {"value": 17}}]):
            self.assertEqual(ki.read_drop_counter_map([{"id": 1, "name": "rb"}, {"id": 2, "name": "drop_cnt_map"}]), 17)
        raw_42 = [f"0x{b:02x}" for b in (42).to_bytes(8, byteorder=sys.byteorder, signed=False)]
        with mock.patch.object(ki, "bpftool_json", return_value=[{"value": raw_42}]):
            self.assertEqual(ki.read_drop_counter_map([{"id": 2, "name": "drop_cnt_map"}]), 42)
        with mock.patch.object(ki, "bpftool_json", return_value=[{"value": []}]):
            self.assertEqual(ki.read_drop_counter_map([{"id": 2, "name": "drop_cnt_map"}]), 0)
        with mock.patch.object(ki, "bpftool_json", return_value=[]):
            self.assertEqual(ki.read_drop_counter_map([{"id": 2, "name": "drop_cnt_map"}]), 0)

        # 6) detect_tracefs_root, parse_kprobe_profile, parse_kprobe_events, collect_environment_meta
        with mock.patch.object(ki, "path_exists_privileged", side_effect=[False, True]):
            self.assertEqual(ki.detect_tracefs_root(), "/sys/kernel/debug/tracing")
        with mock.patch.object(ki, "path_exists_privileged", return_value=False):
            self.assertIsNone(ki.detect_tracefs_root())

        profile_raw = "p_tcp_recvmsg 120 0\nr_tcp_recvmsg 120 3\nonly_two 10\nnot_int x y\n"
        with mock.patch.object(ki, "run_command", return_value=profile_raw):
            self.assertEqual(
                ki.parse_kprobe_profile("/sys/kernel/tracing"),
                {"p_tcp_recvmsg": (120, 0), "r_tcp_recvmsg": (120, 3)},
            )
        with mock.patch.object(ki, "run_command", return_value="\n p:kprobes/a func \n\n r:kprobes/b func\n"):
            self.assertEqual(
                ki.parse_kprobe_events("/sys/kernel/tracing"),
                ["p:kprobes/a func", "r:kprobes/b func"],
            )

        with mock.patch.object(Path, "read_text", return_value="MemTotal:       8388608 kB\n"):
            self.assertEqual(ki._read_mem_total_kb(), 8388608)
        with mock.patch.object(Path, "read_text", return_value="Other: 1\n"):
            self.assertEqual(ki._read_mem_total_kb(), 0)
        with mock.patch.object(Path, "read_text", side_effect=OSError()):
            self.assertEqual(ki._read_mem_total_kb(), 0)

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(ki, "_read_mem_total_kb", return_value=5_000_000))
            stack.enter_context(mock.patch.object(ki.os, "cpu_count", return_value=None))
            stack.enter_context(
                mock.patch.object(ki, "run_command", side_effect=["bpftool v7.4\nusing libbpf 1.4\n", "clang 18\n", ""])
            )
            stack.enter_context(mock.patch.object(ki.shutil, "which", return_value="/usr/bin/veristat"))
            stack.enter_context(mock.patch.object(ki, "read_sysctl", return_value="1"))
            meta = ki.collect_environment_meta()
        self.assertEqual(meta["ncpus"], 1)
        self.assertEqual(meta["mem_total_gib"], 4.77)
        self.assertEqual(meta["bpftool_version"], "bpftool v7.4")
        self.assertEqual(meta["libbpf_version"], "using libbpf 1.4")
        self.assertTrue(meta["veristat_available"])
        self.assertEqual(meta["gcc_version"], "unknown")
        self.assertEqual(meta["bpf_jit_enable"], 1)

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(ki, "_read_mem_total_kb", return_value=0))
            stack.enter_context(mock.patch.object(ki, "run_command", side_effect=["bpftool v7.4\n", "", ""]))
            stack.enter_context(mock.patch.object(ki.shutil, "which", return_value=None))
            stack.enter_context(mock.patch.object(ki, "read_sysctl", return_value="custom"))
            meta2 = ki.collect_environment_meta()
        self.assertEqual(meta2["libbpf_version"], "unknown")
        self.assertEqual(meta2["bpf_jit_enable"], "custom")

    def _assert_harness_runner_basics(self) -> None:
        fake_conn = mock.MagicMock()
        fake_conn.__enter__.return_value = fake_conn
        with (
            mock.patch.object(hr.socket, "create_connection", side_effect=[OSError("refused"), fake_conn]) as mock_cc,
            mock.patch.object(hr.time, "sleep") as mock_slp,
        ):
            hr.wait_for_port(18081, timeout_sec=5.0)
        self.assertEqual(mock_cc.call_count, 2)
        self.assertEqual(mock_cc.call_args.args[0], ("127.0.0.1", 18081))
        mock_slp.assert_called_once()
        with (
            mock.patch.object(hr.time, "monotonic", side_effect=[0.0, 1.0, 6.0]),
            mock.patch.object(hr.socket, "create_connection", side_effect=OSError("down")),
            mock.patch.object(hr.time, "sleep"),
            self.assertRaises(RuntimeError) as ctx_wp,
        ):
            hr.wait_for_port(18081, timeout_sec=5.0)
        self.assertIn("18081", str(ctx_wp.exception))
        with (
            mock.patch.object(hr.time, "monotonic", side_effect=[10.0, 10.0]),
            mock.patch.object(hr.socket, "create_connection") as mock_cc_eq,
            self.assertRaises(RuntimeError),
        ):
            hr.wait_for_port(18081, timeout_sec=0.0)
        mock_cc_eq.assert_not_called()

        exited = mock.MagicMock(returncode=1)
        exited.poll.return_value = 1
        exited.stderr = io.StringIO("btf missing")
        with self.assertRaises(RuntimeError) as ctx_ex:
            hr.wait_for_daemon_ready(exited, set(), timeout_sec=1.0)
        self.assertIn("btf missing", str(ctx_ex.exception))

        running = mock.MagicMock()
        running.poll.return_value = None
        with (
            mock.patch.object(hr, "path_exists_privileged", side_effect=[False, True, True]),
            mock.patch.object(hr, "bpftool_json", side_effect=[[{"id": 1}], [{"id": 1}, {"id": 9, "name": "xdp"}]]),
            mock.patch.object(hr.time, "sleep"),
        ):
            ready_progs = hr.wait_for_daemon_ready(running, {1}, timeout_sec=5.0)
        self.assertEqual(ready_progs, [{"id": 9, "name": "xdp"}])
        with (
            mock.patch.object(hr.time, "monotonic", side_effect=[10.0, 10.0]),
            self.assertRaises(RuntimeError),
        ):
            hr.wait_for_daemon_ready(running, set(), timeout_sec=0.0)
        running.poll.assert_called()

    def _assert_compile_harnesses_and_openloop_bva(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kray_hr_") as td:
            bdir = Path(td)
            with mock.patch.object(hr, "run_command") as mock_rc:
                srv_b, gen_b = hr.compile_c_harnesses(bdir)
            self.assertEqual((srv_b, gen_b), (bdir / "kray_fast_http_srv", bdir / "kray_openloop_gen"))
            self.assertTrue((bdir / "kray_fast_http_srv.c").is_file())
            self.assertTrue((bdir / "kray_openloop_gen.c").is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(str(bdir / "kray_fast_http_srv.c")).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(str(bdir / "kray_openloop_gen.c")).st_mode), 0o600)
            self.assertEqual(mock_rc.call_count, 2)
            self.assertIn("-fno-omit-frame-pointer", mock_rc.call_args_list[0].args[0])
            self.assertIn("-lm", mock_rc.call_args_list[1].args[0])

            loose_bdir = bdir / "loose_bdir"
            loose_bdir.mkdir(mode=0o755)
            os.chmod(str(loose_bdir), 0o755)
            with self.assertRaises(PermissionError):
                hr.compile_c_harnesses(loose_bdir)
            sym_bdir = bdir / "sym_bdir"
            sym_bdir.mkdir(mode=0o700)
            os.chmod(str(sym_bdir), 0o700)
            victim_c = bdir / "victim.txt"
            victim_c.write_text("KEEP", encoding="utf-8")
            (sym_bdir / "kray_fast_http_srv.c").symlink_to(victim_c)
            with self.assertRaises(OSError):
                hr.compile_c_harnesses(sym_bdir)
            self.assertEqual(victim_c.read_text(encoding="utf-8"), "KEEP")

            with mock.patch.object(hr, "run_command", return_value='{"achieved_rps": 123.4}\n') as mock_ol:
                res_def = hr.run_openloop(gen_b, 18089, 100.0, 2.0)
                res_cl = hr.run_openloop(gen_b, 18089, 100.0, 2.0, conns=4, path="/p", close_per_req=True)
            self.assertEqual((res_def["achieved_rps"], res_cl["achieved_rps"]), (123.4, 123.4))
            def_argv = mock_ol.call_args_list[0].args[0]
            self.assertEqual(def_argv[def_argv.index("--conns") + 1], "32")
            self.assertNotIn("--close", mock_ol.call_args_list[0].args[0])
            self.assertIn("--close", mock_ol.call_args_list[1].args[0])
            self.assertEqual(mock_ol.call_args_list[0].kwargs["timeout"], 32.0)

            with mock.patch.object(hr, "run_command", return_value='{"achieved_rps": 1.0}\n'):
                self.assertEqual(hr.run_openloop(gen_b, 1, 1_000_000.0, 3600.0, conns=1)["achieved_rps"], 1.0)
                self.assertEqual(hr.run_openloop(gen_b, 65535, 0.5, 0.5, conns=256)["achieved_rps"], 1.0)
            for bad_kwargs in (
                {"port": 0}, {"port": 65536}, {"port": True},
                {"conns": 0}, {"conns": 257}, {"conns": True},
                {"rps": 0.0}, {"rps": -1.0}, {"rps": 1_000_001.0}, {"rps": float("nan")}, {"rps": float("inf")},
                {"duration_sec": 0.0}, {"duration_sec": -1.0}, {"duration_sec": 3601.0},
                {"duration_sec": float("nan")}, {"duration_sec": float("inf")},
            ):
                kw = {"port": 18089, "rps": 100.0, "duration_sec": 2.0, "conns": 8}
                kw.update(bad_kwargs)
                with self.assertRaises(ValueError, msg=repr(bad_kwargs)):
                    hr.run_openloop(gen_b, **kw)

            self.assertEqual(hr._validate_openloop_path("/" + ("a" * 384)), "/" + ("a" * 384))
            for bad_path in (
                "",
                "no_leading_slash",
                "/ok HTTP/1.1\r\nHost: evil\r\n\r\nPOST /admin HTTP/1.1",
                "/" + ("A" * 385),
                "/bad\x00path",
                "/has space",
            ):
                with self.assertRaises(ValueError, msg=bad_path):
                    hr.run_openloop(gen_b, 18089, 100.0, 2.0, path=bad_path)

    class _FakeBlockingConn:
        def __init__(self, recv_val: bytes = b"GET / HTTP/1.1\r\n\r\n") -> None:
            self.recv_val = recv_val
            self.sent: list[bytes] = []
            self.closed = False
            self.timeout: float | None = None

        def settimeout(self, t: float) -> None:
            self.timeout = t

        def recv(self, _n: int) -> bytes:
            return self.recv_val

        def sendall(self, data: bytes) -> None:
            self.sent.append(data)

        def close(self) -> None:
            self.closed = True

    class _FakeBlockingListen:
        def __init__(self, conns: list[Any]) -> None:
            self._conns = iter(conns)
            self.backlog: int | None = None

        def __enter__(self) -> Any:
            return self

        def __exit__(self, *_a: object) -> None:
            return None

        def setsockopt(self, *_a: Any) -> None:
            return None

        def settimeout(self, _t: float) -> None:
            return None

        def bind(self, _addr: Any) -> None:
            return None

        def listen(self, backlog: int) -> None:
            self.backlog = backlog

        def accept(self) -> tuple[Any, tuple[str, int]]:
            return next(self._conns), ("127.0.0.1", 50000)

    def _assert_pillar_helpers_and_blocking_sockets(self) -> None:
        self.assertEqual(
            sla_pillars.OpenLoopSlaConfig(
                srv_bin=Path("/s"), gen_bin=Path("/g"), ncpus=4, tiers=(100,), sweep_duration_sec=1.0, ababab_duration_sec=1.0
            ).conns,
            8,
        )
        fake_ms = mock.MagicMock(process=None)
        with self.assertRaises(RuntimeError):
            sla_pillars._require_daemon_process(fake_ms)
        fake_proc = mock.MagicMock()
        fake_ms.process = fake_proc
        self.assertIs(sla_pillars._require_daemon_process(fake_ms), fake_proc)

        rows_e, tot_e, rb_e = sla_pillars._summarize_bpf_maps([])
        self.assertEqual((rows_e, tot_e, rb_e), ([], 0, {"name": "__bpf_rb_events", "max_entries_bytes": 0, "bytes_memlock": 0}))
        rows_def, tot_def, _ = sla_pillars._summarize_bpf_maps([{"id": 9}, {"id": 10, "bytes_memlock": 1}])
        self.assertEqual((rows_def[0]["id"], rows_def[1]["id"], rows_def[1]["max_entries"], rows_def[1]["bytes_memlock"], tot_def), (10, 9, 0, 0, 1))
        rows, tot_mem, rb_info = sla_pillars._summarize_bpf_maps(
            [
                {"id": 1, "name": "cfg", "type": "array", "max_entries": 1, "bytes_memlock": 4096},
                {"id": 2, "name": "__bpf_rb_events", "type": "ringbuf", "max_entries": 4194304, "bytes_memlock": 4223256},
                {"id": 3, "name": "__bpf_rb_pkt_ev", "type": "ringbuf", "max_entries": 1048576, "bytes_memlock": 1065240},
            ]
        )
        self.assertEqual(
            (rows[0]["name"], tot_mem, rb_info["name"], rb_info["max_entries_bytes"]),
            ("__bpf_rb_events", 5292592, "__bpf_rb_events", 4194304),
        )

        with mock.patch.object(sla_pillars.shutil, "which", return_value=None):
            self.assertIsNone(sla_pillars._run_veristat_if_available())
        with (
            mock.patch.object(sla_pillars.shutil, "which", return_value="/usr/bin/veristat"),
            mock.patch.object(sla_pillars, "run_cmd", return_value="veristat ok") as mock_vcmd,
            tempfile.TemporaryDirectory(prefix="kray_vs_") as vtd,
        ):
            progs_d = Path(vtd) / "progs"
            progs_d.mkdir()
            with mock.patch.object(sla_pillars, "ROOT_DIR", Path(vtd)):
                self.assertIsNone(sla_pillars._run_veristat_if_available())
                (progs_d / "tracer_a.bpf.o").write_bytes(b"x")
                self.assertEqual(sla_pillars._run_veristat_if_available(), "veristat ok")
        mock_vcmd.assert_called_once()

        bad_sock = mock.MagicMock()
        bad_sock.close.side_effect = OSError("closed")
        sla_pillars._close_sockets_quietly([bad_sock])
        bad_sock.close.assert_called_once()

        srv_conns = [self._FakeBlockingConn(), self._FakeBlockingConn()]
        cli_conns = [
            self._FakeBlockingConn(b"HTTP/1.1 200 OK\r\n\r\nOK"),
            self._FakeBlockingConn(b"HTTP/1.1 200 OK\r\n\r\nOK"),
        ]
        fake_listen = self._FakeBlockingListen(srv_conns)
        with (
            mock.patch.object(sla_pillars.socket, "socket", return_value=fake_listen),
            mock.patch.object(sla_pillars.socket, "create_connection", side_effect=cli_conns),
            mock.patch.object(sla_pillars.time, "sleep"),
        ):
            self.assertEqual(sla_pillars._drive_blocking_sockets(18082, 2), 2)
        self.assertEqual(fake_listen.backlog, 256)
        self.assertTrue(all(c.closed for c in (*srv_conns, *cli_conns)))
        self.assertTrue(all(b"200 OK" in b"".join(c.sent) for c in srv_conns))
        with (
            mock.patch.object(sla_pillars.socket, "socket", return_value=self._FakeBlockingListen([])),
            mock.patch.object(sla_pillars.socket, "create_connection", side_effect=OSError("refused")),
            self.assertRaises(OSError),
        ):
            sla_pillars._drive_blocking_sockets(18082, 1)

    @staticmethod
    def _make_fake_managed_cls() -> type[Any]:
        class _FakeManaged:
            def __init__(self, argv: Any = None, *_a: Any, **_kw: Any) -> None:
                self.argv = argv
                self.process = mock.MagicMock()
                self.inner_pid: int | None = None
                self.stopped = False

            def __enter__(self) -> Any:
                return self

            def __exit__(self, *_a: object) -> None:
                return None

            def stop(self) -> None:
                self.stopped = True

        return _FakeManaged

    @staticmethod
    def _sample_pillar_metrics() -> tuple[dict[str, Any], dict[str, Any]]:
        fake_prog_deltas = {
            "total_progs": 2,
            "active_progs": 1,
            "sum_delta_run_cnt": 50,
            "total_bpf_cpu_pct_all_cores": 0.5,
            "total_bpf_cpu_pct_single_core": 2.0,
            "total_prog_bytes_memlock": 7_500_000,
            "programs": [{"name": f"h{i}", "delta_run_cnt": 1} for i in range(15)],
        }
        fake_gen: dict[str, Any] = {
            "achieved_rps": 150.0,
            "total_ok": 750,
            "errors": 0,
            "dropped_samples": 0,
            "intended_p50_ms": 0.2,
            "intended_p95_ms": 0.4,
            "intended_p99_ms": 0.5,
            "intended_p999_ms": 0.6,
            "service_p50_ms": 0.1,
            "service_p95_ms": 0.15,
            "service_p99_ms": 0.2,
            "service_p999_ms": 0.3,
            "schedule_lag_p99_ms": 0.05,
            "rfc5481_pdv_p99_ms": 0.3,
            "rfc5481_pdv_p999_ms": 0.4,
            "rfc8239_ipdv_p99_ms": 0.1,
        }
        return fake_prog_deltas, fake_gen

    def _assert_pillar1_and_pillar2(self, fake_managed_cls: type[Any], fake_prog_deltas: dict[str, Any], fake_gen: dict[str, Any]) -> None:
        with tempfile.TemporaryDirectory(prefix="kray_p1_") as p1td:
            p1_root = Path(p1td)
            (p1_root / "mock_server").write_bytes(b"x")
            with mock.patch.object(sla_pillars, "ROOT_DIR", p1_root), self.assertRaises(RuntimeError):
                sla_pillars.run_pillar1_bpf_profiling(p1_root / "gen", 4)
            (p1_root / "tracer_daemon").write_bytes(b"y")
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(sla_pillars, "ROOT_DIR", p1_root))
                stack.enter_context(mock.patch.object(sla_pillars, "ManagedSubprocess", fake_managed_cls))
                stack.enter_context(mock.patch.object(sla_pillars, "_daemon_managed", lambda argv: fake_managed_cls(argv)))
                stack.enter_context(mock.patch.object(sla_pillars, "wait_for_port"))
                stack.enter_context(mock.patch.object(sla_pillars, "clear_pinned_cfg"))
                stack.enter_context(mock.patch.object(sla_pillars, "bpftool_json", return_value=[{"id": 1}]))
                stack.enter_context(mock.patch.object(sla_pillars, "wait_for_daemon_ready", return_value=[{"id": 2}]))
                stack.enter_context(mock.patch.object(sla_pillars, "find_daemon_pid", return_value=4242))
                mock_p1_ol = stack.enter_context(mock.patch.object(sla_pillars, "run_openloop", return_value=fake_gen))
                stack.enter_context(mock.patch.object(sla_pillars, "snapshot_kray_progs", return_value={2: {"run_cnt": 10}}))
                stack.enter_context(
                    mock.patch.object(
                        sla_pillars,
                        "snapshot_kray_maps",
                        return_value=[{"id": 1, "name": "rb", "type": "ringbuf", "max_entries": 1048576, "bytes_memlock": 7_500_000}],
                    )
                )
                stack.enter_context(mock.patch.object(sla_pillars, "read_drop_cnt_map", side_effect=[2, 5]))
                stack.enter_context(mock.patch.object(sla_pillars, "read_proc_mem", return_value={"vm_rss_kb": 4096, "vm_size_kb": 8192}))
                stack.enter_context(mock.patch.object(sla_pillars, "compute_prog_deltas", return_value=fake_prog_deltas))
                stack.enter_context(mock.patch.object(sla_pillars, "_run_veristat_if_available", return_value=None))
                with contextlib.redirect_stdout(io.StringIO()):
                    p1_rep = sla_pillars.run_pillar1_bpf_profiling(p1_root / "gen", 4)
            self.assertEqual((mock_p1_ol.call_args_list[0].kwargs["conns"], mock_p1_ol.call_args_list[1].kwargs["conns"]), (4, 4))
            self.assertEqual((p1_rep["ringbuf_drops"], p1_rep["total_bpf_bytes_memlock"], p1_rep["total_bpf_memlock_mib"], p1_rep["daemon_pid"]), (3, 15_000_000, 14.31, 4242))

        maxactive, tot_m, prof_d, by_name = sla_pillars._collect_pillar2_deltas(
            ["not_a_kprobe_line", "r2048:kprobes/kray_rp_42_tcp_recvmsg tcp_recvmsg", "r10:kprobes/other_ev tcp_sendmsg"],
            {},
            {"kray_rp_42_tcp_recvmsg": (35, 3), "other": (5, 5)},
            {1: {"name": "kprobe__tcp_recvmsg"}},
            {1: {"name": "kprobe__tcp_recvmsg", "run_cnt": 25}, 2: {"name": "kretprobe__tcp_recvmsg"}},
            daemon_pid=42,
        )
        self.assertEqual((maxactive, tot_m, by_name["kprobe__tcp_recvmsg"], by_name["kretprobe__tcp_recvmsg"]), (2048, 3, 25, 0))
        self.assertEqual((prof_d[0]["func"], prof_d[0]["delta_nhit"], prof_d[0]["delta_nmissed"]), ("tcp_recvmsg", 35, 3))
        ma_zero, _, _, _ = sla_pillars._collect_pillar2_deltas(["not_matching"], {}, {}, {}, {}, daemon_pid=None)
        self.assertEqual(ma_zero, 0)
        ma_nopid, _, _, _ = sla_pillars._collect_pillar2_deltas(
            ["r512:kprobes/kray_rp_tcp_sendmsg tcp_sendmsg"], {}, {}, {}, {}, daemon_pid=None
        )
        self.assertEqual(ma_nopid, 512)

        with mock.patch.object(sla_pillars, "detect_tracefs_root", return_value=None), self.assertRaises(RuntimeError):
            sla_pillars.run_pillar2_kretprobe_nmissed_audit([16])
        with mock.patch.object(sla_pillars, "detect_tracefs_root", return_value="/sys/kernel/tracing"):
            p2_empty = sla_pillars.run_pillar2_kretprobe_nmissed_audit([])
        self.assertFalse(p2_empty["all_zero_nmissed"])
        self.assertEqual(
            p2_empty["pre_fix_observed_baseline"],
            {
                "concurrent_blocking_sockets": 64,
                "default_maxactive": 10,
                "kprobe__tcp_recvmsg_delta": 128,
                "kretprobe__tcp_recvmsg_delta": 74,
                "silent_missed_returns": 54,
            },
        )

        def _p2_run(nmissed: int, recv_diff: int, leftover: int) -> dict[str, Any]:
            return {
                "concurrent_blocking_sockets": 16,
                "handled": 16,
                "configured_maxactive": 2048,
                "kprobe_profile_deltas": [],
                "total_delta_nmissed": nmissed,
                "bpftool_crosscheck": {"tcp_recvmsg_entry_ret_diff": recv_diff},
                "leftover_kprobe_events_after_exit": leftover,
            }

        with mock.patch.object(sla_pillars, "detect_tracefs_root", return_value="/sys/kernel/tracing"):
            with mock.patch.object(sla_pillars, "_run_single_pillar2_level", return_value=_p2_run(0, 0, 0)):
                self.assertTrue(sla_pillars.run_pillar2_kretprobe_nmissed_audit([16])["all_zero_nmissed"])
            for bad_args in ((1, 0, 0), (0, 1, 0), (0, 0, 1)):
                with mock.patch.object(sla_pillars, "_run_single_pillar2_level", return_value=_p2_run(*bad_args)):
                    self.assertFalse(sla_pillars.run_pillar2_kretprobe_nmissed_audit([16])["all_zero_nmissed"], bad_args)

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sla_pillars, "clear_pinned_cfg"))
            stack.enter_context(mock.patch.object(sla_pillars, "bpftool_json", return_value=[]))
            stack.enter_context(mock.patch.object(sla_pillars, "_daemon_managed", lambda argv: fake_managed_cls(argv)))
            stack.enter_context(mock.patch.object(sla_pillars, "wait_for_daemon_ready", return_value=[{"id": 5}]))
            stack.enter_context(mock.patch.object(sla_pillars, "find_daemon_pid", return_value=77))
            stack.enter_context(
                mock.patch.object(
                    sla_pillars,
                    "parse_kprobe_events",
                    side_effect=[["r2048:kprobes/kray_rp_77_tcp_recvmsg tcp_recvmsg"], []],
                )
            )
            stack.enter_context(
                mock.patch.object(
                    sla_pillars,
                    "parse_kprobe_profile",
                    side_effect=[{"kray_rp_77_tcp_recvmsg": (0, 0)}, {"kray_rp_77_tcp_recvmsg": (16, 0)}],
                )
            )
            stack.enter_context(mock.patch.object(sla_pillars, "snapshot_kray_progs", side_effect=[{}, {}]))
            stack.enter_context(mock.patch.object(sla_pillars, "_drive_blocking_sockets", return_value=16))
            stack.enter_context(mock.patch.object(sla_pillars.time, "sleep"))
            p2_single = sla_pillars._run_single_pillar2_level("/sys/kernel/tracing", 16)
        self.assertEqual(p2_single["configured_maxactive"], 2048)
        self.assertEqual(
            p2_single["bpftool_crosscheck"],
            {
                "kprobe__tcp_recvmsg_delta": 0,
                "kretprobe__tcp_recvmsg_delta": 0,
                "tcp_recvmsg_entry_ret_diff": 0,
                "kprobe__tcp_sendmsg_delta": 0,
                "kretprobe__tcp_sendmsg_delta": 0,
                "tcp_sendmsg_entry_ret_diff": 0,
            },
        )
        self.assertEqual(p2_single["leftover_kprobe_events_after_exit"], 0)

    def _assert_pillar3_sweep_and_ababab(self, fake_managed_cls: type[Any], fake_prog_deltas: dict[str, Any], fake_gen: dict[str, Any]) -> None:
        cfg_p3 = sla_pillars.OpenLoopSlaConfig(
            srv_bin=Path("/srv"), gen_bin=Path("/gen"), ncpus=4, tiers=(100, 200, 300, 400),
            sweep_duration_sec=1.0, ababab_duration_sec=1.0, conns=4,
        )
        captured_argvs: list[list[str]] = []

        def _cap_daemon(argv: list[str]) -> Any:
            captured_argvs.append(list(argv))
            return fake_managed_cls(argv)

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sla_pillars, "clear_pinned_cfg"))
            stack.enter_context(mock.patch.object(sla_pillars, "bpftool_json", return_value=[]))
            stack.enter_context(mock.patch.object(sla_pillars, "_daemon_managed", _cap_daemon))
            stack.enter_context(mock.patch.object(sla_pillars, "wait_for_daemon_ready", return_value=[{"id": 5}]))
            stack.enter_context(mock.patch.object(sla_pillars, "find_daemon_pid", return_value=88))
            mock_ol_w = stack.enter_context(mock.patch.object(sla_pillars, "run_openloop", return_value=fake_gen))
            stack.enter_context(mock.patch.object(sla_pillars, "snapshot_kray_progs", return_value={}))
            stack.enter_context(mock.patch.object(sla_pillars, "snapshot_kray_maps", return_value=[]))
            stack.enter_context(mock.patch.object(sla_pillars, "read_drop_cnt_map", side_effect=[1, 4, 0, 0]))
            stack.enter_context(mock.patch.object(sla_pillars, "read_proc_mem", return_value={"vm_rss_kb": 100, "vm_size_kb": 200}))
            stack.enter_context(mock.patch.object(sla_pillars, "compute_prog_deltas", return_value=fake_prog_deltas))
            stack.enter_context(mock.patch.object(sla_pillars.time, "sleep"))
            g_res, p_res, w_drops, w_mem = sla_pillars._run_on_window(cfg_p3, 18089, 100.0, 1.0, warmup_sec=0.5)
            sla_pillars._run_on_window(cfg_p3, 18089, 100.0, 1.0, warmup_sec=0.0)
        self.assertEqual((mock_ol_w.call_count, w_drops, w_mem["vm_rss_kb"]), (3, 3, 100))
        self.assertEqual((captured_argvs[0][-1], p_res["total_progs"], g_res["total_ok"]), ("31", 2, 750))

        fake_gen_no_drop = {k: v for k, v in fake_gen.items() if k != "dropped_samples"}
        sweep_windows = [
            (dict(fake_gen_no_drop, errors=0), fake_prog_deltas, 0, {"vm_rss_kb": 100}),
            (dict(fake_gen, errors=0, dropped_samples=0), fake_prog_deltas, 1, {"vm_rss_kb": 100}),
            (dict(fake_gen, errors=1, dropped_samples=0), fake_prog_deltas, 0, {"vm_rss_kb": 100}),
            (dict(fake_gen, errors=0, dropped_samples=1), fake_prog_deltas, 0, {"vm_rss_kb": 100}),
        ]
        with mock.patch.object(sla_pillars, "_run_on_window", side_effect=sweep_windows):
            sw = sla_pillars._run_pillar3_sweep(cfg_p3, 18089)
        self.assertEqual([row["zero_drop"] for row in sw], [True, False, False, False])
        self.assertEqual((sw[0]["dropped_samples"], len(sw[0]["top_hooks"])), (0, 12))

        with (
            mock.patch.object(sla_pillars, "run_openloop", return_value=fake_gen_no_drop),
            mock.patch.object(sla_pillars, "_run_on_window", return_value=(fake_gen_no_drop, fake_prog_deltas, 0, {"vm_rss_kb": 512})) as mock_on,
        ):
            ab_rounds, ab_snap = sla_pillars._run_pillar3_ababab(cfg_p3, 18089, rated_sla_rps=0)
            ab_one, _ = sla_pillars._run_pillar3_ababab(cfg_p3, 18089, rated_sla_rps=1)
            cfg_empty_tiers = sla_pillars.OpenLoopSlaConfig(
                srv_bin=Path("/srv"), gen_bin=Path("/gen"), ncpus=4, tiers=(), sweep_duration_sec=1.0, ababab_duration_sec=1.0
            )
            sla_pillars._run_pillar3_ababab(cfg_empty_tiers, 18089, rated_sla_rps=0)
        self.assertEqual([r["mode"] for r in ab_rounds], ["OFF", "ON", "OFF", "ON", "OFF", "ON"])
        self.assertEqual([r["round"] for r in ab_rounds], [1, 2, 3, 4, 5, 6])
        self.assertEqual((ab_rounds[0]["dropped_samples"], ab_rounds[0]["ringbuf_drops"], ab_rounds[1]["dropped_samples"]), (0, 0, 0))
        self.assertEqual((mock_on.call_args_list[0].args[2], mock_on.call_args_list[4].args[2], mock_on.call_args_list[8].args[2]), (100.0, 1.0, 100.0))
        self.assertEqual(len(ab_one), 6)
        self.assertIs(ab_snap, fake_prog_deltas)

        with self.assertRaises(TypeError):
            sla_pillars.run_pillar3_openloop_sla({"not": "config"})  # type: ignore[arg-type]
        with (
            mock.patch.object(sla_pillars, "ManagedSubprocess", fake_managed_cls),
            mock.patch.object(sla_pillars, "wait_for_port"),
            mock.patch.object(sla_pillars, "_run_pillar3_sweep", return_value=sw[:1]),
            mock.patch.object(sla_pillars, "_run_pillar3_ababab", return_value=(ab_rounds, fake_prog_deltas)),
        ):
            p3_rep = sla_pillars.run_pillar3_openloop_sla(cfg_p3)
        self.assertEqual((p3_rep["max_zero_drop_rps"], p3_rep["rated_sla_rps"]), (100, 100))
        self.assertTrue(p3_rep["ababab_summary"]["sla_zero_drop"])
        cfg_fb = sla_pillars.OpenLoopSlaConfig(
            srv_bin=Path("/srv"), gen_bin=Path("/gen"), ncpus=4, tiers=(250, 500), sweep_duration_sec=1.0, ababab_duration_sec=1.0
        )
        with (
            mock.patch.object(sla_pillars, "ManagedSubprocess", fake_managed_cls),
            mock.patch.object(sla_pillars, "wait_for_port"),
            mock.patch.object(sla_pillars, "_run_pillar3_sweep", return_value=[]),
            mock.patch.object(sla_pillars, "_run_pillar3_ababab", return_value=(ab_rounds, fake_prog_deltas)),
        ):
            self.assertEqual(sla_pillars.run_pillar3_openloop_sla(cfg_fb)["max_zero_drop_rps"], 250)
            self.assertEqual(sla_pillars.run_pillar3_openloop_sla(cfg_empty_tiers)["max_zero_drop_rps"], 0)

    def test_harness_runner_and_all_three_pillars(self) -> None:
        """Hermetic mocked unit tests covering harness_runner.py and all 3 pillars in pillars.py."""
        self._assert_harness_runner_basics()
        self._assert_compile_harnesses_and_openloop_bva()
        self._assert_pillar_helpers_and_blocking_sockets()
        fake_managed_cls = self._make_fake_managed_cls()
        fake_prog_deltas, fake_gen = self._sample_pillar_metrics()
        self._assert_pillar1_and_pillar2(fake_managed_cls, fake_prog_deltas, fake_gen)
        self._assert_pillar3_sweep_and_ababab(fake_managed_cls, fake_prog_deltas, fake_gen)


if __name__ == "__main__":
    unittest.main(verbosity=2)

# ======== 노트 ========
# 1 CWE-367 사설 디렉터리·캐시 가드 변이 방어
#   설명: 0o700→0o701/0o677 권한 완화, 심볼릭 링크·일반 파일·타 UID 거부, atomic_write_text OSError 반환값 등 보안 변이를 직접 차단한다.
#   관련: kray/transport/cache_store.py, kray/transport/cli_policy.py, kray/transport/ssh_transport.py
#   개념: Papadakis et al. Mutation Testing Survey, CWE-367, ISO/IEC/IEEE 29119-4
# 2 SLA 8대 판정 행 양면·경계 검증
#   설명: memlock==256.0, cpu==3.0, total_on_requests==0, errors>0, dropped_samples>0, kernel hygiene 2조건, all_zero_nmissed, sla_zero_drop 전 분기를 검증한다.
#   관련: kray/sla/scorecard_renderer.py, kray/sla/openloop_stats.py, kray/sla/runner.py
#   개념: ISTQB CTFL v4.0.1, 유닛 테스팅 단위 테스트(Ch.4), RFC 5481/8239
