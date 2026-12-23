#!/usr/bin/env python3
# ---
# title: scripts.verify_release_gate
# description: B안 배포 전 다중 검증 게이트(ELF 하드닝·다중 배포판 설치·실커널 eBPF/Uprobe·macOS SSH 원격 추적)
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-13'
# updated_date: '2026-12-13'
# ---
# [왜] 기존 release.yml은 Ubuntu amd64에서 --version과 readelf -d만 확인하고 즉시 공개 릴리스를
#   발행해, amd64 실커널 BPF Verifier 결함, Rocky/Debian/Ubuntu glibc 설치 호환성,
#   Uprobe·SIGINT 정리·권한 오류(EX_NOPERM)·바이너리 하드닝(NX/RELRO/strip) 검증 공백이 존재했다.
#   CI와 로컬/타겟 VM에서 동일 로직을 재사용하는 Python 3.9+ 표준 라이브러리 검증 게이트를 구축한다
#   (dev-toolchain decision-26, POSIX.1-2024, ELF64/System V ABI, BSD <sysexits.h>, SLSA).
# [동작] 입력: 서브커맨드(elf | install-e2e | kernel-live | macos-remote-ssh)와 아티팩트/설치 경로 →
#   처리: GNU C Library (glibc) ELF 동적 링크·musl 차단·GLIBC 버전 상한·NX/RELRO·strip 검사,
#   로컬 HTTP 서버 기반 설치·재설치·변조 차단·제거 E2E, 실커널 Always-On·표준 RingBuf·L7 Uprobe·
#   SIGINT 누수 0건·비권한 EX_NOPERM 검증 → 출력: 단계별 검증 로그 및 종료 코드(0=전량 통과, 비0=차단).
# [확인] test_cli_installable.py 단위 테스트, GitHub Actions 드라이런(amd64/arm64 + 3종 배포판 + macOS),
#   Rocky Linux 9.8 실커널 및 macOS 원격 SSH 실전 실행으로 검증.
# [한계] kernel-live 서브커맨드는 Linux 커널과 passwordless sudo(또는 root)·BTF(/sys/kernel/btf/vmlinux)를
#   요구하며, 컨테이너 배포판 매트릭스는 호스트 커널을 공유해 유저스페이스·셸·설치 경로만 격리 검증한다.

"""Pre-publish release verification gates for kray (ELF hardening, multi-distro install, live eBPF kernel)."""

from __future__ import annotations

import argparse
import contextlib
import functools
import http.server
import json
import os
import platform
import re
import shlex
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from collections.abc import Iterator
from pathlib import Path
from typing import Any

EX_OK = 0
EX_NOPERM = 77
PINNED_CONFIG_MAP = "/sys/fs/bpf/kray_runtime_config_map"

_UPROBE_TARGET_C = r"""
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

__attribute__((noinline)) int kray_probe_target(int req_num) {
    usleep(2000);
    return req_num * 2 + 1;
}

int main(int argc, char **argv) {
    int port = (argc > 1) ? atoi(argv[1]) : 18096;
    int srv = socket(AF_INET, SOCK_STREAM, 0);
    if (srv < 0) return 1;
    int opt = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((uint16_t)port);
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 2;
    if (listen(srv, 16) != 0) return 3;
    const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\nkray-release-gate-ok";
    char buf[1024];
    for (int i = 0; i < 8; i++) {
        int cfd = accept(srv, NULL, NULL);
        if (cfd < 0) break;
        ssize_t n = recv(cfd, buf, sizeof(buf) - 1, 0);
        if (n > 0) {
            volatile int v = kray_probe_target(i + 1);
            (void)v;
            (void)send(cfd, resp, strlen(resp), 0);
        }
        close(cfd);
    }
    close(srv);
    return 0;
}
"""


class _QuietHTTPHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:
        return


class _OkHTTPHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        body = b"kray-release-gate-ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: Any) -> None:
        return


class _ReusableThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def _run(
    argv: list[str],
    *,
    cwd: str | Path = "/tmp",
    env: dict[str, str] | None = None,
    input_text: str | None = None,
    check: bool = True,
    timeout: float = 90.0,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        argv,
        cwd=str(cwd),
        env=env,
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"Command failed (rc={proc.returncode}): {argv}\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


_ALLOWED_GLIBC_RUNTIME_LIBS = frozenset(
    {
        "libc.so.6",
        "ld-linux-x86-64.so.2",
        "ld-linux-aarch64.so.1",
        "libpthread.so.0",
        "libdl.so.2",
        "libm.so.6",
        "librt.so.1",
        "libgcc_s.so.1",
    }
)
_OPTIONAL_SYSTEM_LIB_PREFIXES = ("libbpf.so.", "libelf.so.", "libz.so.", "libzstd.so.")
_DT_NEEDED_RE = re.compile(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]|NEEDED\s+(\S+)")
_GLIBC_VER_RE = re.compile(r"GLIBC_(\d+)\.(\d+)(?:\.(\d+))?")


def _parse_version_tuple(version_text: str) -> tuple[int, ...]:
    parts = [int(chunk) for chunk in version_text.strip().split(".") if chunk.isdigit()]
    if not parts:
        raise ValueError(f"Invalid glibc version specification: {version_text!r}")
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


def _extract_needed_libraries(readelf_dynamic_output: str) -> list[str]:
    needed: list[str] = []
    for line in readelf_dynamic_output.splitlines():
        match = _DT_NEEDED_RE.search(line)
        if not match:
            continue
        lib_name = (match.group(1) or match.group(2) or "").strip()
        if lib_name:
            needed.append(lib_name)
    return needed


def _extract_max_glibc_version(readelf_version_output: str) -> tuple[tuple[int, int, int] | None, str | None]:
    best_tuple: tuple[int, int, int] | None = None
    best_label: str | None = None
    for match in _GLIBC_VER_RE.finditer(readelf_version_output):
        major = int(match.group(1))
        minor = int(match.group(2))
        patch = int(match.group(3) or 0)
        candidate = (major, minor, patch)
        if best_tuple is None or candidate > best_tuple:
            best_tuple = candidate
            best_label = f"{major}.{minor}" if patch == 0 else f"{major}.{minor}.{patch}"
    return best_tuple, best_label


def _verify_elf_header_and_arch(
    daemon_path: Path, readelf_env: dict[str, str], expected_arch: str | None, require_pie: bool
) -> bool:
    if not daemon_path.is_file() or not os.access(str(daemon_path), os.X_OK):
        raise RuntimeError(f"Daemon binary missing or non-executable: {daemon_path}")
    magic = daemon_path.read_bytes()[:4]
    if magic != b"\x7fELF":
        raise RuntimeError(f"Not an ELF binary: {daemon_path} (magic={magic!r})")
    hdr_out = _run(["readelf", "-h", str(daemon_path)], env=readelf_env).stdout
    if "ELF64" not in hdr_out:
        raise RuntimeError(f"Expected ELF64 header:\n{hdr_out}")
    if expected_arch == "amd64" and "X86-64" not in hdr_out.upper():
        raise RuntimeError(f"Expected x86-64 ELF machine for amd64:\n{hdr_out}")
    if expected_arch == "arm64" and "AARCH64" not in hdr_out.upper():
        raise RuntimeError(f"Expected AArch64 ELF machine for arm64:\n{hdr_out}")
    is_pie = bool(re.search(r"Type:\s+DYN\b", hdr_out))
    if require_pie and not is_pie:
        raise RuntimeError(f"Expected PIE (ET_DYN) ELF header when --require-pie is set:\n{hdr_out}")
    return is_pie


def _verify_elf_needed_libraries(dyn_out: str, allow_system_libs: bool) -> list[str]:
    if "no dynamic section" in dyn_out.lower():
        raise RuntimeError(f"Expected glibc dynamically linked ELF binary (found static/no dynamic section):\n{dyn_out}")
    if "musl" in dyn_out.lower():
        raise RuntimeError(f"Disallowed musl dependency detected in ELF dynamic section:\n{dyn_out}")
    needed_libraries = _extract_needed_libraries(dyn_out)
    if "libc.so.6" not in needed_libraries:
        raise RuntimeError(f"Expected glibc runtime 'libc.so.6' in DT_NEEDED, found: {needed_libraries}")
    for lib_name in needed_libraries:
        if "musl" in lib_name.lower():
            raise RuntimeError(f"Disallowed musl shared library in DT_NEEDED: {lib_name}")
        is_core_glibc = lib_name in _ALLOWED_GLIBC_RUNTIME_LIBS
        is_allowed_system = allow_system_libs and lib_name.startswith(_OPTIONAL_SYSTEM_LIB_PREFIXES)
        if not (is_core_glibc or is_allowed_system):
            raise RuntimeError(
                f"Unexpected DT_NEEDED shared library '{lib_name}' (allowed core glibc: "
                f"{sorted(_ALLOWED_GLIBC_RUNTIME_LIBS)}, allow_system_libs={allow_system_libs})"
            )
    return needed_libraries


def _verify_elf_glibc_ceiling(
    daemon_path: Path, readelf_env: dict[str, str], max_glibc: str | None
) -> str | None:
    ver_info_out = _run(["readelf", "-V", str(daemon_path)], env=readelf_env).stdout
    max_glibc_tuple, max_glibc_label = _extract_max_glibc_version(ver_info_out)
    if max_glibc is None:
        return max_glibc_label
    cleaned_max_glibc = max_glibc.strip()
    if not cleaned_max_glibc:
        raise RuntimeError("Empty --max-glibc ceiling is disallowed (fail-closed)")
    if max_glibc_tuple is None:
        raise RuntimeError(
            f"Missing GLIBC_* symbol version entries in readelf -V (fail-closed ceiling GLIBC_{cleaned_max_glibc})"
        )
    ceiling_tuple = _parse_version_tuple(cleaned_max_glibc)
    if max_glibc_tuple > ceiling_tuple:
        raise RuntimeError(
            f"ELF requires GLIBC_{max_glibc_label}, exceeding allowed ceiling GLIBC_{cleaned_max_glibc}"
        )
    return max_glibc_label


def _verify_gnu_stack_nx(phdr_out: str) -> str:
    stack_lines = [line.strip() for line in phdr_out.splitlines() if "GNU_STACK" in line]
    if not stack_lines:
        raise RuntimeError(f"Missing GNU_STACK program header (cannot prove NX):\n{phdr_out}")
    for line in stack_lines:
        if "RWE" in line or " E " in f" {line} ":
            raise RuntimeError(f"Executable stack detected (NX violation): {line}")
        if "RW" not in line:
            raise RuntimeError(f"Unexpected GNU_STACK flags (expected RW): {line}")
    return stack_lines[0]


def _verify_elf_relro_nx_and_strip(
    daemon_path: Path, readelf_env: dict[str, str], dyn_out: str, require_stripped: bool
) -> tuple[str, bool]:
    has_bind_now = ("BIND_NOW" in dyn_out) or any(
        "FLAGS_1" in line and "NOW" in line for line in dyn_out.splitlines()
    )
    if not has_bind_now:
        raise RuntimeError(f"Missing BIND_NOW / FLAGS_1 NOW (Full RELRO required):\n{dyn_out}")
    phdr_out = _run(["readelf", "-lW", str(daemon_path)], env=readelf_env).stdout
    if "musl" in phdr_out.lower():
        raise RuntimeError(f"Disallowed musl ELF interpreter detected in program headers:\n{phdr_out}")
    if "GNU_RELRO" not in phdr_out:
        raise RuntimeError(f"Missing GNU_RELRO program header (Full RELRO required):\n{phdr_out}")
    nx_stack_line = _verify_gnu_stack_nx(phdr_out)
    sec_out = _run(["readelf", "-SW", str(daemon_path)], env=readelf_env).stdout
    has_debug_info = ".debug_info" in sec_out
    if require_stripped and has_debug_info:
        raise RuntimeError("Found .debug_info section despite --require-stripped")
    return nx_stack_line, has_debug_info


def _verify_elf_version_banner(
    daemon_path: Path, expected_version: str | None, expected_arch: str | None
) -> str:
    ver_out = _run([str(daemon_path), "--version"]).stdout.strip()
    if expected_version:
        clean_ver = expected_version.lstrip("v")
        if f"tracer_daemon v{clean_ver}" not in ver_out:
            raise RuntimeError(f"Expected 'tracer_daemon v{clean_ver}' in --version, got: {ver_out!r}")
    if expected_arch and f"({expected_arch})" not in ver_out and f" {expected_arch})" not in ver_out:
        raise RuntimeError(f"Expected arch '{expected_arch}' in --version, got: {ver_out!r}")
    return ver_out


def _check_elf_binary(
    daemon_path: Path,
    expected_version: str | None,
    expected_arch: str | None,
    require_stripped: bool,
    max_glibc: str | None = "2.34",
    allow_system_libs: bool = False,
    require_pie: bool = False,
) -> dict[str, Any]:
    """Verify GNU C Library (glibc) ELF linkage, zero musl refs, PIE/NX/RELRO, strip, and --version."""  # ---- 1
    readelf_env = {**os.environ, "LC_ALL": "C", "LANG": "C"}
    is_pie = _verify_elf_header_and_arch(daemon_path, readelf_env, expected_arch, require_pie)
    dyn_out = _run(["readelf", "-d", str(daemon_path)], env=readelf_env).stdout
    needed_libraries = _verify_elf_needed_libraries(dyn_out, allow_system_libs)
    max_glibc_label = _verify_elf_glibc_ceiling(daemon_path, readelf_env, max_glibc)
    nx_gnu_stack, has_debug_info = _verify_elf_relro_nx_and_strip(
        daemon_path, readelf_env, dyn_out, require_stripped
    )
    ver_out = _verify_elf_version_banner(daemon_path, expected_version, expected_arch)

    report = {
        "daemon": str(daemon_path),
        "size_bytes": daemon_path.stat().st_size,
        "glibc_linked": True,
        "musl_detected": False,
        "needed_libraries": needed_libraries,
        "max_glibc_version": max_glibc_label,
        "pie_et_dyn": is_pie,
        "full_relro": True,
        "nx_gnu_stack": nx_gnu_stack,
        "has_debug_info": has_debug_info,
        "version_output": ver_out,
    }
    print(f"[PASS] ELF hardening gate (glibc): {json.dumps(report, ensure_ascii=False)}")
    return report


def _start_static_http_server(directory: Path) -> tuple[_ReusableThreadingHTTPServer, int]:
    handler = functools.partial(_QuietHTTPHandler, directory=str(directory))
    server = _ReusableThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def _verify_installed_completions_and_doctor(
    kray_bin: Path,
    daemon_bin: Path,
    clean_ver: str,
    with_daemon: bool,
    no_path_env: dict[str, str],
) -> None:
    for shell, needle in (
        ("zsh", "#compdef kray"),
        ("bash", "_kray_completions"),
        ("fish", "complete -c kray"),
    ):
        comp_out = _run([str(kray_bin), "completion", shell], cwd="/tmp", env=no_path_env).stdout
        if needle not in comp_out:
            raise RuntimeError(f"Completion check failed for {shell}")

    doc_proc = _run([str(kray_bin), "doctor", "--json"], cwd="/tmp", env=no_path_env, check=False)
    doc = json.loads(doc_proc.stdout)
    if doc.get("repo_checkout") is not False:
        raise RuntimeError(f"Expected repo_checkout=False, got: {doc}")
    if doc.get("kray_version") != clean_ver:
        raise RuntimeError(f"Expected doctor kray_version={clean_ver}, got: {doc.get('kray_version')}")
    if with_daemon:
        checks = {item["name"]: item for item in doc.get("checks", [])}
        d_chk = checks.get("kray_daemon", {})
        if not d_chk.get("ok") or d_chk.get("detail") != str(daemon_bin):
            raise RuntimeError(f"Sibling kray-daemon not resolved without PATH: {d_chk}")


def _verify_installed_cli(prefix: Path, version: str, with_daemon: bool) -> None:
    clean_ver = version.lstrip("v")
    kray_bin = prefix / "bin" / "kray"
    daemon_bin = prefix / "bin" / "kray-daemon"
    alias_bin = prefix / "bin" / "tracer_daemon"

    if not kray_bin.is_file():
        raise RuntimeError(f"Missing installed CLI wrapper under {prefix / 'bin'}")
    if with_daemon and (not daemon_bin.is_file() or not alias_bin.is_symlink()):
        raise RuntimeError(f"Missing installed daemon or tracer_daemon symlink under {prefix / 'bin'}")

    # Run from /tmp WITHOUT prefix/bin in PATH to prove standalone + sibling bin/ resolution
    no_path_env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(prefix.parent),
        "NO_COLOR": "1",
    }
    ver_out = _run([str(kray_bin), "--version"], cwd="/tmp", env=no_path_env).stdout
    if f"kray {clean_ver}" not in ver_out:
        raise RuntimeError(f"Expected 'kray {clean_ver}', got: {ver_out!r}")

    proto_out = _run([str(kray_bin), "proto", "test"], cwd="/tmp", env=no_path_env).stdout
    if "22/22 PASSED" not in proto_out:
        raise RuntimeError(f"Expected 22/22 PASSED from kray proto test:\n{proto_out}")

    list_out = _run([str(kray_bin), "proto", "list"], cwd="/tmp", env=no_path_env).stdout
    if "22 Communication Protocols" not in list_out:
        raise RuntimeError(f"kray proto list check failed:\n{list_out}")

    _verify_installed_completions_and_doctor(kray_bin, daemon_bin, clean_ver, with_daemon, no_path_env)


@contextlib.contextmanager
def _release_transport_url(directory: Path, transport: str) -> Iterator[str]:
    server: _ReusableThreadingHTTPServer | None = None
    if transport == "http":
        server, port = _start_static_http_server(directory)
        base_url = f"http://127.0.0.1:{port}"
    else:
        base_url = f"file://{directory}"
    try:
        yield base_url
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()


def _run_piped_install(
    install_args: list[str],
    env: dict[str, str],
    install_text: str,
    *,
    check: bool = True,
) -> subprocess.CompletedProcess[str]:
    return _run(
        ["/bin/sh", "-s", "--", *install_args],
        cwd="/tmp",
        env=env,
        input_text=install_text,
        check=check,
    )


def _verify_fresh_and_upgrade_install(
    prefix: Path,
    version: str,
    base_env: dict[str, str],
    install_text: str,
    args: argparse.Namespace,
) -> None:
    install_args = ["--version", version, "--prefix", str(prefix)]
    res1 = _run_piped_install(install_args, base_env, install_text)
    if "Verified SHA-256 checksum" not in res1.stdout:
        raise RuntimeError(f"Missing SHA-256 verification log:\n{res1.stdout}")
    _verify_installed_cli(prefix, version, args.with_daemon)
    print(f"[PASS] 1/5 Fresh piped {args.transport.upper()} install & no-PATH standalone verification")

    res2 = _run_piped_install(install_args, base_env, install_text)
    if "Verified SHA-256 checksum" not in res2.stdout:
        raise RuntimeError(f"Reinstall missing SHA-256 log:\n{res2.stdout}")
    _verify_installed_cli(prefix, version, args.with_daemon)
    print("[PASS] 2/5 Idempotent in-place upgrade / reinstall")

    if args.with_daemon:
        if shutil.which("readelf"):
            _check_elf_binary(
                prefix / "bin" / "kray-daemon",
                expected_version=version,
                expected_arch=args.expected_arch,
                require_stripped=args.require_stripped,
            )
        elif sys.platform.startswith("linux"):
            raise RuntimeError(
                "Missing 'readelf' on Linux with --with-daemon (fail-closed: install binutils to verify glibc ELF gate)"
            )


def _verify_missing_version_rejected(
    td_path: Path,
    base_env: dict[str, str],
    install_text: str,
) -> None:
    bad_prefix = td_path / "bad_ver"
    bad_ver = _run_piped_install(
        ["--version", "v9.9.9", "--prefix", str(bad_prefix)],
        base_env,
        install_text,
        check=False,
    )
    if bad_ver.returncode == 0 or (bad_prefix / "bin" / "kray").exists():
        raise RuntimeError("Non-existent version v9.9.9 unexpectedly succeeded")
    print("[PASS] 3/5 Non-existent version rejected cleanly")


def _verify_clean_uninstall(
    prefix: Path,
    base_env: dict[str, str],
    install_text: str,
) -> None:
    _run_piped_install(["--uninstall", "--prefix", str(prefix)], base_env, install_text)
    for leftover in (
        prefix / "bin" / "kray",
        prefix / "bin" / "kray-daemon",
        prefix / "bin" / "tracer_daemon",
        prefix / "lib" / "kray",
    ):
        if leftover.exists() or leftover.is_symlink():
            raise RuntimeError(f"Leftover artifact after uninstall: {leftover}")
    print("[PASS] 4/5 Clean piped uninstall (0 leftover artifacts)")


def _verify_tampered_archive_rejected(
    tamper_dir: Path,
    td_path: Path,
    common_env: dict[str, str],
    install_text: str,
    version: str,
    transport: str,
) -> None:
    for tar_file in tamper_dir.glob("kray-*.tar.gz"):
        raw = tar_file.read_bytes()
        tar_file.write_bytes(raw[:-1] + bytes([raw[-1] ^ 0xFF]))
    tamper_prefix = td_path / "tamper_prefix"
    with _release_transport_url(tamper_dir, transport) as tamper_url:
        tamper_env = {**common_env, "KRAY_RELEASE_BASE_URL": tamper_url}
        res_t = _run_piped_install(
            ["--version", version, "--prefix", str(tamper_prefix)],
            tamper_env,
            install_text,
            check=False,
        )
        if res_t.returncode == 0 or "SHA-256 checksum mismatch" not in res_t.stderr:
            raise RuntimeError(
                f"Tampered archive was not rejected properly (rc={res_t.returncode}):\n{res_t.stderr}"
            )
        if (tamper_prefix / "bin" / "kray").exists():
            raise RuntimeError("Tampered install created kray binary before checksum gate")
        print(f"[PASS] 5/5 Tampered archive rejected over {transport.upper()} (SHA-256 fail-closed)")


def _cmd_install_e2e(args: argparse.Namespace) -> int:
    dist_dir = Path(args.dist_dir).resolve()
    install_script = Path(args.install_script).resolve()
    install_text = install_script.read_text(encoding="utf-8")
    version = args.version if args.version.startswith("v") else f"v{args.version}"

    if args.expect_downloader == "wget":
        if shutil.which("curl"):
            raise RuntimeError("--expect-downloader wget requested, but curl is installed in PATH")
        if not shutil.which("wget"):
            raise RuntimeError("--expect-downloader wget requested, but wget is missing")
    elif args.expect_downloader == "curl":
        if not shutil.which("curl"):
            raise RuntimeError("--expect-downloader curl requested, but curl is missing from PATH")

    with tempfile.TemporaryDirectory(prefix="kray_gate_inst_") as td:
        td_path = Path(td)
        prefix = td_path / "prefix"
        good_dir = td_path / "good_dist"
        tamper_dir = td_path / "tamper_dist"
        shutil.copytree(dist_dir, good_dir)
        shutil.copytree(dist_dir, tamper_dir)
        common_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(td_path),
        }

        with _release_transport_url(good_dir, args.transport) as base_url:
            base_env = {**common_env, "KRAY_RELEASE_BASE_URL": base_url}
            _verify_fresh_and_upgrade_install(prefix, version, base_env, install_text, args)
            _verify_missing_version_rejected(td_path, base_env, install_text)
            _verify_clean_uninstall(prefix, base_env, install_text)

        _verify_tampered_archive_rejected(
            tamper_dir, td_path, common_env, install_text, version, args.transport
        )
    return EX_OK


def _sudo_cmd(*argv: str) -> list[str]:
    if os.geteuid() == 0:
        return list(argv)
    return ["/usr/bin/sudo", "-n", *argv]


def _wait_bpf_ready(proc: subprocess.Popen[str], timeout_sec: float = 15.0) -> float:
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout_sec:
        if proc.poll() is not None:
            out_s, err_s = proc.communicate(timeout=5)
            raise RuntimeError(
                f"kray trace exited early (rc={proc.returncode}) before BPF ready.\n"
                f"STDOUT:\n{out_s}\nSTDERR:\n{err_s}"
            )
        chk = subprocess.run(_sudo_cmd("test", "-e", PINNED_CONFIG_MAP), capture_output=True, check=False)
        if chk.returncode == 0:
            return time.monotonic() - t0
        time.sleep(0.1)
    raise RuntimeError(f"Timed out waiting for {PINNED_CONFIG_MAP} after {timeout_sec}s")


def _parse_json_lines(stdout: str) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            records.append(obj)
    return records


def _count_matching_lines(path: str, needle: str) -> int:
    res = _run(_sudo_cmd("cat", path), check=False)
    if res.returncode != 0:
        return 0
    return sum(1 for line in res.stdout.splitlines() if needle in line)


def _assert_zero_kernel_leaks() -> None:
    procs_res = _run(["pgrep", "-x", "kray-daemon|tracer_daemon"], check=False)
    procs = len([ln for ln in procs_res.stdout.splitlines() if ln.strip()])
    pinned_res = _run(_sudo_cmd("sh", "-c", "ls -1 /sys/fs/bpf/kray_* 2>/dev/null || true"), check=False)
    pinned = len([ln for ln in pinned_res.stdout.splitlines() if ln.strip()])
    kprobes = _count_matching_lines("/sys/kernel/tracing/kprobe_events", "kray")
    uprobes = _count_matching_lines("/sys/kernel/tracing/uprobe_events", "kray")
    bpf_stats = _run(_sudo_cmd("cat", "/proc/sys/kernel/bpf_stats_enabled"), check=False).stdout.strip()
    summary = f"PROCS={procs} PINNED_MAPS={pinned} KPROBES={kprobes} UPROBES={uprobes} BPF_STATS={bpf_stats}"
    if procs != 0 or pinned != 0 or kprobes != 0 or uprobes != 0 or bpf_stats != "0":
        raise RuntimeError(f"Kernel resource leak detected: {summary}")
    print(f"[PASS] Zero kernel leaks verified: {summary}")


def _test_unprivileged_noperm(daemon_path: Path, port: int) -> None:
    if os.geteuid() == 0:
        if shutil.which("su"):
            res = _run(
                ["su", "-s", "/bin/sh", "nobody", "-c", f"{shlex.quote(str(daemon_path))} -p {int(port)} -d 1"],
                check=False,
                timeout=15.0,
            )
        else:
            print("[SKIP] Unprivileged EX_NOPERM check (running as root without su)")
            return
    else:
        res = _run([str(daemon_path), "-p", str(port), "-d", "1"], check=False, timeout=15.0)
    if res.returncode != EX_NOPERM:
        raise RuntimeError(
            f"Expected EX_NOPERM (77) for unprivileged daemon, got rc={res.returncode}\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    print(f"[PASS] 1/5 Unprivileged fail-closed exit code verified (rc={res.returncode} EX_NOPERM)")


def _send_http_burst(port: int, count: int = 5) -> None:
    for idx in range(count):
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/gate-{idx}", timeout=5) as resp:
            body = resp.read().decode("utf-8")
            if resp.status != 200 or body != "kray-release-gate-ok":
                raise RuntimeError(f"Unexpected HTTP response: status={resp.status} body={body!r}")
        time.sleep(0.05)


def _test_live_always_on_sudo(cli_path: Path, port: int, minimal_env: dict[str, str]) -> None:
    proc = subprocess.Popen(
        _sudo_cmd(str(cli_path), "trace", "--always-on", "-m", "10000", "-p", str(port), "-d", "3", "-j"),
        cwd="/tmp",
        env=minimal_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        attach_sec = _wait_bpf_ready(proc)
        _send_http_burst(port, count=5)
        stdout, stderr = proc.communicate(timeout=25)
    finally:
        if proc.poll() is None:
            subprocess.run(_sudo_cmd("pkill", "-TERM", "-x", "kray-daemon"), check=False)
            proc.wait(timeout=5)
    if proc.returncode != 0:
        raise RuntimeError(f"Always-on sudo trace failed (rc={proc.returncode}):\n{stderr}")
    hists = [ev for ev in _parse_json_lines(stdout) if ev.get("type") == "kernel_histogram"]
    if not hists:
        raise RuntimeError(f"No kernel_histogram emitted:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}")
    stats = hists[-1].get("stats", {})
    if not hists[-1].get("always_on") or int(stats.get("total_observed", 0)) <= 0:
        raise RuntimeError(f"Invalid always-on histogram stats: {hists[-1]}")
    print(
        f"[PASS] 2/5 Direct sudo Always-On trace (attach={attach_sec:.2f}s, "
        f"observed={stats['total_observed']}, suppression={stats.get('suppression_pct')}%)"
    )


def _test_live_standard_ringbuf(cli_path: Path, port: int, minimal_env: dict[str, str]) -> None:
    proc = subprocess.Popen(
        _sudo_cmd(str(cli_path), "trace", "-i", "lo", "-p", str(port), "-d", "3", "-j"),
        cwd="/tmp",
        env=minimal_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        attach_sec = _wait_bpf_ready(proc)
        _send_http_burst(port, count=5)
        stdout, stderr = proc.communicate(timeout=25)
    finally:
        if proc.poll() is None:
            subprocess.run(_sudo_cmd("pkill", "-TERM", "-x", "kray-daemon"), check=False)
            proc.wait(timeout=5)
    if proc.returncode != 0:
        raise RuntimeError(f"Standard ringbuf trace failed (rc={proc.returncode}):\n{stderr}")
    events = [ev for ev in _parse_json_lines(stdout) if ev.get("type") != "kernel_histogram" and "layer" in ev]
    layers = sorted({str(ev["layer"]) for ev in events})
    if len(events) < 5 or len(layers) < 2:
        raise RuntimeError(f"Expected >=5 multi-layer standard events, got {len(events)} across {layers}")
    print(f"[PASS] 3/5 Standard ringbuf L2-L6 stream (attach={attach_sec:.2f}s, events={len(events)}, layers={len(layers)})")


def _compile_and_start_uprobe_target(
    work_dir: Path,
    uprobe_port: int,
) -> tuple[Path, subprocess.Popen[str]]:
    compiler = shutil.which("gcc") or shutil.which("cc") or shutil.which("clang")
    if not compiler:
        raise RuntimeError("No C compiler (gcc/cc/clang) available to compile L7 Uprobe verification target")

    src_path = work_dir / "uprobe_target.c"
    bin_path = work_dir / "uprobe_target"
    src_path.write_text(_UPROBE_TARGET_C, encoding="utf-8")
    _run([compiler, "-O0", "-g", str(src_path), "-o", str(bin_path)])

    target_proc = subprocess.Popen(
        [str(bin_path), str(uprobe_port)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(0.2)
    if target_proc.poll() is not None:
        raise RuntimeError(f"Uprobe C target server exited early (rc={target_proc.returncode})")
    return bin_path, target_proc


def _assert_uprobe_l7_events(stdout: str, stderr: str, attach_sec: float) -> None:
    events = _parse_json_lines(stdout)
    entry_by_req = {
        str(ev["req_id"]): ev
        for ev in events
        if ev.get("osi") == 7 and ev.get("is_ret") == 0 and ev.get("req_id") not in (None, "", "0x0")
    }
    matched_req_ids: set[str] = set()
    for ev in events:
        if ev.get("osi") != 7 or ev.get("is_ret") != 1:
            continue
        rid = str(ev.get("req_id", ""))
        entry_ev = entry_by_req.get(rid)
        if entry_ev is None:
            continue
        wall_ns = int(ev.get("ts", 0)) - int(entry_ev.get("ts", 0))
        on_cpu_ns = int(ev.get("duration_ns", 0))
        if wall_ns >= 1_000_000 and 0 < on_cpu_ns < wall_ns:
            matched_req_ids.add(rid)
    if not matched_req_ids:
        raise RuntimeError(
            f"Expected correlated L7 Uprobe entry+exit with wall>=1ms and On-CPU/Off-CPU separation, "
            f"got entries={len(entry_by_req)} matched={len(matched_req_ids)}\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
        )
    print(
        f"[PASS] 4/5 Real Wire-to-Code L7 Uprobe capture "
        f"(attach={attach_sec:.2f}s, entries={len(entry_by_req)}, correlated_reqs={len(matched_req_ids)}, off_cpu_separated=true)"
    )


def _test_live_uprobe_l7(cli_path: Path, uprobe_port: int, minimal_env: dict[str, str]) -> None:
    with tempfile.TemporaryDirectory(prefix="kray_uprobe_gate_") as td:
        bin_path, target_proc = _compile_and_start_uprobe_target(Path(td), uprobe_port)
        trace_proc: subprocess.Popen[str] | None = None
        try:
            trace_proc = subprocess.Popen(
                _sudo_cmd(
                    str(cli_path), "trace", "-p", str(uprobe_port), "-b", str(bin_path),
                    "-s", "kray_probe_target", "-L", "7", "-d", "4", "-j",
                ),
                cwd="/tmp",
                env=minimal_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            attach_sec = _wait_bpf_ready(trace_proc)
            time.sleep(0.3)
            _send_http_burst(uprobe_port, count=5)
            stdout, stderr = trace_proc.communicate(timeout=25)
        finally:
            if target_proc.poll() is None:
                target_proc.terminate()
                target_proc.wait(timeout=5)
            if trace_proc is not None and trace_proc.poll() is None:
                subprocess.run(_sudo_cmd("pkill", "-TERM", "-x", "kray-daemon"), check=False)
                trace_proc.wait(timeout=5)

        if trace_proc.returncode != 0:
            raise RuntimeError(f"L7 Uprobe trace failed (rc={trace_proc.returncode}):\n{stderr}")
        _assert_uprobe_l7_events(stdout, stderr, attach_sec)


def _test_sigint_clean_shutdown(cli_path: Path, port: int, minimal_env: dict[str, str]) -> None:
    proc = subprocess.Popen(
        _sudo_cmd(str(cli_path), "trace", "--always-on", "-p", str(port), "-d", "30", "-j"),
        cwd="/tmp",
        env=minimal_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        attach_sec = _wait_bpf_ready(proc)
        time.sleep(0.2)
        _run(_sudo_cmd("pkill", "-INT", "-x", "kray-daemon"), check=False)
        t_sig = time.monotonic()
        stdout, stderr = proc.communicate(timeout=10)
        shutdown_sec = time.monotonic() - t_sig
    finally:
        if proc.poll() is None:
            subprocess.run(_sudo_cmd("pkill", "-KILL", "-x", "kray-daemon"), check=False)
            proc.wait(timeout=5)
    if proc.returncode not in (0, 130):
        raise RuntimeError(f"SIGINT shutdown returned unexpected rc={proc.returncode}:\n{stderr}")
    hists = [ev for ev in _parse_json_lines(stdout) if ev.get("type") == "kernel_histogram"]
    if not hists:
        raise RuntimeError(f"SIGINT graceful exit did not flush final kernel_histogram:\n{stderr}")
    print(f"[PASS] 5/5 SIGINT graceful shutdown & flush (attach={attach_sec:.2f}s, shutdown={shutdown_sec:.2f}s)")


def _cmd_kernel_live(args: argparse.Namespace) -> int:
    if not sys.platform.startswith("linux"):
        raise RuntimeError("kernel-live gate requires a Linux host")
    prefix = Path(args.prefix).resolve()
    cli_path = prefix / "bin" / "kray"
    daemon_path = prefix / "bin" / "kray-daemon"
    if not cli_path.is_file() or not daemon_path.is_file():
        raise RuntimeError(f"Missing installed kray or kray-daemon under {prefix / 'bin'}")

    print(f"[*] Kernel-live gate on {platform.platform()} ({platform.machine()})")
    _test_unprivileged_noperm(daemon_path, args.port)

    minimal_env = {"PATH": "/usr/bin:/bin", "HOME": "/tmp", "NO_COLOR": "1"}
    httpd = _ReusableThreadingHTTPServer(("127.0.0.1", args.port), _OkHTTPHandler)
    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()
    primary_ok = False
    try:
        _test_live_always_on_sudo(cli_path, args.port, minimal_env)
        _test_live_standard_ringbuf(cli_path, args.port, minimal_env)
        _test_live_uprobe_l7(cli_path, args.port + 1, minimal_env)
        _test_sigint_clean_shutdown(cli_path, args.port, minimal_env)
        primary_ok = True
    finally:
        httpd.shutdown()
        httpd.server_close()
        if primary_ok:
            _assert_zero_kernel_leaks()
        else:
            try:
                _assert_zero_kernel_leaks()
            except RuntimeError as leak_exc:
                sys.stderr.write(f"[WARN] Post-failure leak check: {leak_exc}\n")
    return EX_OK


def _cmd_macos_remote_ssh(args: argparse.Namespace) -> int:
    """Verify real published macOS darwin-universal archive + remote Linux SSH tracing."""
    version = args.version if args.version.startswith("v") else f"v{args.version}"
    clean_ver = version.lstrip("v")
    install_url = f"https://raw.githubusercontent.com/{args.repo}/{version}/install.sh"

    with tempfile.TemporaryDirectory(prefix="kray_macos_ssh_gate_") as td:
        prefix = Path(td) / "prefix"
        dl = _run(["curl", "--proto", "=https", "--tlsv1.2", "-fsSL", "--", install_url], cwd="/tmp", timeout=45.0)
        inst = _run(
            ["/bin/sh", "-s", "--", "--version", version, "--prefix", str(prefix)],
            input_text=dl.stdout,
            cwd="/tmp",
            timeout=90.0,
        )
        if "Verified SHA-256 checksum" not in inst.stdout:
            raise RuntimeError(f"Missing SHA-256 checksum confirmation:\n{inst.stdout}")

        kray_bin = prefix / "bin" / "kray"
        no_path_env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": os.environ.get("HOME", td), "NO_COLOR": "1"}
        ver_out = _run([str(kray_bin), "--version"], cwd="/tmp", env=no_path_env).stdout
        if f"kray {clean_ver}" not in ver_out:
            raise RuntimeError(f"Expected 'kray {clean_ver}', got: {ver_out!r}")

        doc_out = _run(
            [str(kray_bin), "doctor", "--host", args.host, "--json"],
            cwd="/tmp",
            env=no_path_env,
            timeout=30.0,
        ).stdout
        doc = json.loads(doc_out)
        if doc.get("mode") != "remote-linux" or not doc.get("ready"):
            raise RuntimeError(f"Remote doctor check not ready: {doc}")

        trace_res = _run(
            [str(kray_bin), "--host", args.host, "trace", "--always-on", "-d", "2", "-j"],
            cwd="/tmp",
            env=no_path_env,
            timeout=45.0,
        )
        hists = [ev for ev in _parse_json_lines(trace_res.stdout) if ev.get("type") == "kernel_histogram"]
        if not hists or not hists[-1].get("always_on"):
            raise RuntimeError(f"Remote SSH always-on trace missing histogram:\n{trace_res.stdout}\n{trace_res.stderr}")

        _run(
            ["/bin/sh", "-s", "--", "--uninstall", "--prefix", str(prefix)],
            input_text=dl.stdout,
            cwd="/tmp",
            timeout=60.0,
        )
        if kray_bin.exists():
            raise RuntimeError("macOS uninstall left kray binary behind")

        print(
            f"[PASS] macOS {version} darwin-universal -> SSH '{args.host}' live trace verified "
            f"(remote_ready={doc['ready']}, observed={hists[-1].get('stats', {}).get('total_observed')})"
        )
    return EX_OK


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Pre-publish release verification gates for kray.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_elf = sub.add_parser("elf", help="Verify glibc ELF linkage, zero musl refs, NX stack, debug strip, and --version.")
    p_elf.add_argument("daemon_path", help="Path to kray-daemon or tracer_daemon binary")
    p_elf.add_argument("--expected-version", default=None)
    p_elf.add_argument("--expected-arch", choices=("amd64", "arm64"), default=None)
    p_elf.add_argument("--max-glibc", default="2.34")
    p_elf.add_argument("--allow-system-libs", action="store_true")
    p_elf.add_argument("--require-stripped", action="store_true")
    p_elf.add_argument("--require-pie", action="store_true")

    p_inst = sub.add_parser("install-e2e", help="Verify piped install.sh E2E over local HTTP server.")
    p_inst.add_argument("--dist-dir", required=True)
    p_inst.add_argument("--install-script", required=True)
    p_inst.add_argument("--version", required=True)
    p_inst.add_argument("--with-daemon", action="store_true")
    p_inst.add_argument("--expected-arch", choices=("amd64", "arm64"), default=None)
    p_inst.add_argument("--require-stripped", action="store_true")
    p_inst.add_argument("--expect-downloader", choices=("curl", "wget"), default=None)
    p_inst.add_argument("--transport", choices=("http", "file"), default="http")

    p_kern = sub.add_parser("kernel-live", help="Verify real Linux kernel eBPF tracing, Uprobe, SIGINT, and EX_NOPERM.")
    p_kern.add_argument("--prefix", required=True)
    p_kern.add_argument("--port", type=int, default=18095)

    p_mac = sub.add_parser("macos-remote-ssh", help="Verify published macOS archive + remote Linux SSH tracing.")
    p_mac.add_argument("--version", required=True)
    p_mac.add_argument("--host", default="ebpf-wire-to-code-tracer")
    p_mac.add_argument("--repo", default="coralstay/ebpf-wire-to-code-tracer")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.cmd == "elf":
        _check_elf_binary(
            Path(args.daemon_path).resolve(),
            expected_version=args.expected_version,
            expected_arch=args.expected_arch,
            require_stripped=args.require_stripped,
            max_glibc=args.max_glibc,
            allow_system_libs=args.allow_system_libs,
            require_pie=args.require_pie,
        )
        return EX_OK
    if args.cmd == "install-e2e":
        return _cmd_install_e2e(args)
    if args.cmd == "kernel-live":
        return _cmd_kernel_live(args)
    if args.cmd == "macos-remote-ssh":
        return _cmd_macos_remote_ssh(args)
    raise RuntimeError(f"Unknown subcommand: {args.cmd}")


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (RuntimeError, OSError, ValueError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
        sys.stderr.write(f"[FAIL] Release verification gate failed: {exc}\n")
        sys.exit(1)


# ======== 노트 ========
# 1 ELF 하드닝 및 GNU C Library (glibc) 링크 검증 기준
#   설명: glibc 런타임(libc.so.6) 동적 링크, musl 의존성 0건, 허용 DT_NEEDED 및 GLIBC 심볼 버전 상한,
#   비실행 스택(GNU_STACK RW, RWE 금지), --strip-debug 적용 시 .debug_info 부재, 아키텍처·버전 일치를 강제한다.
#   관련: .github/workflows/release.yml, daemon/daemon_types.h, daemon/tracer_daemon.c
#   개념: ELF64/System V ABI, Non-Executable Stack(NX), GNU C Library (glibc) 호환성 게이트
