#!/usr/bin/env python3
# ---
# title: scripts.package_release
# description: GitHub Releases용 멀티 아키텍처 kray tar.gz 아카이브 및 SHA256SUMS 생성기
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-13'
# updated_date: '2026-12-13'
# ---
# [왜] 리눅스 운영 서버에 clang·bpftool·make 없이 kray CLI와 사전 빌드된 CO-RE kray-daemon을
#   한 줄(curl | sh)로 배포하려면, 재현 가능한 표준 PREFIX 레이아웃의 tar.gz 아카이브와
#   SHA256SUMS 무결성 목록을 단일 정본(SSOT)으로 생성해야 한다(dev-toolchain decision-26).
# [동작] 입력: 버전·타깃 OS/아키텍처·데몬 바이너리 경로·출력 디렉터리 → 처리: 임시 스테이징에
#   bin/lib/share/completions/LICENSE 조립, 정규화 tar.gz 패키징, SHA256SUMS 갱신 → 출력: 아카이브 경로·해시.
# [확인] test_cli_installable.py(패키징·해시 검증·원격 설치 E2E), ruff check, source-header lint.
# [한계] 리눅스 kray-daemon 바이너리 컴파일 자체는 Make/CI 단계에서 선행되어야 한다.

"""Build deterministic release tar.gz archives and SHA256SUMS for GitHub Releases."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import os
import platform
import re
import shutil
import stat
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from kray import VERSION
from kray.cli.completion import render_completion_script

_ARCH_MAP: dict[str, str] = {
    "x86_64": "amd64",
    "amd64": "amd64",
    "aarch64": "arm64",
    "arm64": "arm64",
    "universal": "universal",
}
_ALLOWED_TARGET_ARCHES = frozenset({"amd64", "arm64", "universal"})
_VERSION_TAG_RE = re.compile(r"^v?[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")


def normalize_version(raw: str) -> str:
    """Normalize a release version tag to leading 'v' format (e.g. v2.0.0)."""
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError("Version tag must not be empty")
    if ".." in cleaned or not _VERSION_TAG_RE.match(cleaned):
        raise ValueError(f"Unsafe version tag: {raw!r}")
    return cleaned if cleaned.startswith("v") else f"v{cleaned}"


def detect_default_target() -> tuple[str, str]:
    """Detect normalized (os, arch) for the current host."""
    sys_name = platform.system().lower()
    if sys_name == "darwin":
        return "darwin", "universal"
    if sys_name == "linux":
        raw_arch = platform.machine().lower()
        return "linux", _ARCH_MAP.get(raw_arch, raw_arch)
    raise ValueError(f"Unsupported build host OS: {sys_name!r}")


def _ignore_package_junk(_src: str, names: list[str]) -> set[str]:
    return {
        name
        for name in names
        if name in {"__pycache__", ".DS_Store", ".pytest_cache"}
        or name.endswith((".pyc", ".pyo", ".bak"))
    }


def _copy_executable(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    os.chmod(dst, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)


def _stage_release_tree(
    stage_root: Path,
    version: str,
    target_os: str,
    target_arch: str,
    daemon_bin: Path | None,
) -> None:
    bin_dir = stage_root / "bin"
    lib_pkg_dir = stage_root / "lib" / "kray" / "kray"
    zsh_dir = stage_root / "share" / "zsh" / "site-functions"
    bash_dir = stage_root / "share" / "bash-completion" / "completions"
    fish_dir = stage_root / "share" / "fish" / "vendor_completions.d"

    shutil.copytree(ROOT_DIR / "kray", lib_pkg_dir, ignore=_ignore_package_junk)
    _copy_executable(ROOT_DIR / "bin" / "kray", bin_dir / "kray")

    if daemon_bin is not None:
        _copy_executable(daemon_bin, bin_dir / "kray-daemon")

    for target_dir, filename, shell_name in (
        (zsh_dir, "_kray", "zsh"),
        (bash_dir, "kray", "bash"),
        (fish_dir, "kray.fish", "fish"),
    ):
        target_dir.mkdir(parents=True, exist_ok=True)
        (target_dir / filename).write_text(render_completion_script(shell_name), encoding="utf-8")

    license_file = ROOT_DIR / "LICENSE"
    if license_file.is_file():
        shutil.copy2(license_file, stage_root / "LICENSE")

    info_lines = [
        f"version={version}",
        f"target_os={target_os}",
        f"target_arch={target_arch}",
        f"daemon_included={'yes' if daemon_bin is not None else 'no'}",
    ]
    (stage_root / "RELEASE_INFO.txt").write_text("\n".join(info_lines) + "\n", encoding="utf-8")


def _resolve_source_date_epoch() -> int:
    raw = os.environ.get("SOURCE_DATE_EPOCH", "0").strip()
    if raw.isascii() and raw.isdigit():
        return int(raw)
    return 0


def _normalize_tarinfo(info: tarfile.TarInfo) -> tarfile.TarInfo:
    info.uid = 0
    info.gid = 0
    info.uname = "root"
    info.gname = "root"
    info.mtime = _resolve_source_date_epoch()
    return info


def _write_tarball(stage_root: Path, archive_path: Path, top_name: str) -> None:
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".kray_pkg_", suffix=".tar.gz.tmp", dir=str(archive_path.parent))
    os.close(fd)
    tmp_archive = Path(tmp_name)
    entries = sorted(stage_root.rglob("*"), key=lambda p: p.relative_to(stage_root).as_posix())
    mtime = _resolve_source_date_epoch()
    try:
        with (
            tmp_archive.open("wb") as raw_fh,
            gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=mtime) as gz_fh,
            tarfile.open(fileobj=gz_fh, mode="w", format=tarfile.PAX_FORMAT) as tf,
        ):
            for item in entries:
                arcname = f"{top_name}/{item.relative_to(stage_root).as_posix()}"
                tf.add(item, arcname=arcname, recursive=False, filter=_normalize_tarinfo)
        os.chmod(tmp_archive, 0o644)
        os.replace(tmp_archive, archive_path)
    finally:
        if tmp_archive.exists():
            tmp_archive.unlink()


def compute_sha256(file_path: Path) -> str:
    """Return lowercase hexadecimal SHA-256 digest of file_path."""
    hasher = hashlib.sha256()
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def write_checksums_file(out_dir: Path) -> Path:
    """Atomically write sorted SHA256SUMS for regular kray-*.tar.gz archives in out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    archives = sorted(
        (p for p in out_dir.glob("kray-*.tar.gz") if p.is_file() and not p.is_symlink()),
        key=lambda p: p.name,
    )
    lines = [f"{compute_sha256(arc)}  {arc.name}" for arc in archives]
    sums_path = out_dir / "SHA256SUMS"
    fd, tmp_name = tempfile.mkstemp(prefix=".SHA256SUMS.", dir=str(out_dir))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + ("\n" if lines else ""))
        os.chmod(tmp_path, 0o644)
        os.replace(tmp_path, sums_path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink()
    return sums_path


def build_release_archive(
    version: str,
    target_os: str,
    target_arch: str,
    out_dir: Path,
    daemon_bin: Path | None = None,
    *,
    write_checksums: bool = True,
) -> tuple[Path, str]:
    """Package a release tar.gz archive and optional SHA256SUMS, returning (path, sha256)."""
    norm_ver = normalize_version(version)
    norm_os = target_os.strip().lower()
    raw_arch = target_arch.strip().lower()
    norm_arch = _ARCH_MAP.get(raw_arch, "")
    if norm_os not in {"linux", "darwin"}:
        raise ValueError(f"Unsupported target OS: {target_os!r} (expected linux or darwin)")
    if norm_arch not in _ALLOWED_TARGET_ARCHES:
        raise ValueError(
            f"Unsupported target architecture: {target_arch!r} (expected one of {sorted(_ALLOWED_TARGET_ARCHES)})"
        )
    if daemon_bin is not None and not (daemon_bin.is_file() and os.access(daemon_bin, os.X_OK)):
        raise FileNotFoundError(f"Daemon binary is missing or not executable: {daemon_bin}")

    top_name = f"kray-{norm_ver}-{norm_os}-{norm_arch}"
    out_resolved = out_dir.resolve()
    archive_path = (out_resolved / f"{top_name}.tar.gz").resolve()
    if archive_path.parent != out_resolved:
        raise ValueError(f"Refusing archive path escaping output directory: {archive_path}")
    with tempfile.TemporaryDirectory(prefix="kray_release_stage_") as td:
        stage_root = Path(td) / top_name
        stage_root.mkdir(parents=True)
        _stage_release_tree(stage_root, norm_ver, norm_os, norm_arch, daemon_bin)
        _write_tarball(stage_root, archive_path, top_name)

    digest = compute_sha256(archive_path)
    if write_checksums:
        write_checksums_file(out_dir)
    return archive_path, digest


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    default_os, default_arch = detect_default_target()
    parser = argparse.ArgumentParser(description="Build kray GitHub Release tar.gz archive and SHA256SUMS.")
    parser.add_argument("--version", default=f"v{VERSION}", help=f"Release tag (default: v{VERSION})")
    parser.add_argument("--target-os", default=default_os, choices=["linux", "darwin"], help="Target OS")
    parser.add_argument("--target-arch", default=default_arch, help="Target architecture (amd64, arm64, universal)")
    parser.add_argument("--daemon-bin", default=None, help="Path to compiled Linux tracer_daemon binary")
    parser.add_argument("--no-daemon", action="store_true", help="Exclude Linux kray-daemon binary from archive")
    parser.add_argument("--out-dir", default="dist", help="Output directory (default: dist)")
    parser.add_argument("--no-checksums", action="store_true", help="Skip updating SHA256SUMS")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for building a release tarball and SHA256SUMS."""
    args = _parse_args(argv)
    daemon_path: Path | None = None
    if args.target_os == "linux" and not args.no_daemon:
        daemon_path = Path(args.daemon_bin) if args.daemon_bin else (ROOT_DIR / "tracer_daemon")
    archive_path, digest = build_release_archive(
        version=args.version,
        target_os=args.target_os,
        target_arch=args.target_arch,
        out_dir=Path(args.out_dir),
        daemon_bin=daemon_path,
        write_checksums=not args.no_checksums,
    )
    print(f"{digest}  {archive_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
