# ---
# title: kray._pep517
# description: 외부 의존성 0개 순수 stdlib PEP 517/660 휠·편집모드·sdist 빌드 백엔드
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 오프라인/폐쇄망 Linux 서버와 setuptools가 없는 macOS 환경에서도 `pip install .`,
#   `pip install -e .`, `pipx install .`, `uv tool install .`이 외부 빌드 패키지 다운로드
#   없이 동작하도록 PEP 517/660 순수 Python 3.9+ 표준 라이브러리 빌드 백엔드를 제공한다
#   (PEP 517, PEP 621, PEP 660, dev-toolchain decision-26).
# [동작] 입력: pip/uv/pipx의 PEP 517 훅 호출 → 처리: kray/**/*.py 및 dist-info(METADATA,
#   WHEEL, entry_points.txt, RECORD) 생성 후 표준 .whl/.tar.gz 패키징 → 출력: 아카이브 파일명.
# [확인] test_cli_installable.py에서 임시 venv 대상 `pip install --no-build-isolation .` 및
#   `-e .` 설치 후 저장소 외부 디렉터리에서 `kray`/`krayctl` 실행 검증.
# [한계] 순수 Python 제어/분석 CLI만 휠에 포함하며, Linux 커널 C 데몬(kray-daemon)은
#   `make install` 또는 `./install.sh`로 별도 컴파일·배치한다.

"""Zero-dependency pure-stdlib PEP 517 / PEP 660 build backend for kray-tracer."""

from __future__ import annotations

import base64
import hashlib
import tarfile
import zipfile
from pathlib import Path
from typing import Any

from kray.abi.constants import VERSION

__all__ = [
    "build_editable",
    "build_sdist",
    "build_wheel",
    "get_requires_for_build_editable",
    "get_requires_for_build_sdist",
    "get_requires_for_build_wheel",
    "prepare_metadata_for_build_editable",
    "prepare_metadata_for_build_wheel",
]

_DIST_NAME = "kray_tracer"
_PROJECT_NAME = "kray-tracer"
_DIST_INFO = f"{_DIST_NAME}-{VERSION}.dist-info"
_WHEEL_TAG = "py3-none-any"


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def _metadata_text() -> str:
    return (
        "Metadata-Version: 2.1\n"
        f"Name: {_PROJECT_NAME}\n"
        f"Version: {VERSION}\n"
        "Summary: eBPF-powered 7-layer Wire-to-Code latency tracer, Always-On log2 histogram engine, and 22-protocol dissector\n"
        "License: AGPL-3.0-only\n"
        "Requires-Python: >=3.9\n"
    )


def _wheel_text() -> str:
    return (
        "Wheel-Version: 1.0\n"
        "Generator: kray._pep517\n"
        "Root-Is-Purelib: true\n"
        f"Tag: {_WHEEL_TAG}\n"
    )


def _entry_points_text() -> str:
    return (
        "[console_scripts]\n"
        "kray = kray.cli.kray_main:cli_main\n"
        "krayctl = kray.cli.krayctl_main:cli_main\n"
    )


def _record_line(arcname: str, data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    encoded = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"{arcname},sha256={encoded},{len(data)}"


def _iter_package_files(root: Path) -> list[tuple[str, Path]]:
    kray_dir = root / "kray"
    items: list[tuple[str, Path]] = []
    for file_path in sorted(kray_dir.rglob("*.py")):
        if "__pycache__" in file_path.parts or file_path.name.endswith(".bak"):
            continue
        rel_posix = file_path.relative_to(root).as_posix()
        items.append((rel_posix, file_path))
    return items


def _write_dist_info_to_dir(target_dir: Path) -> str:
    dist_info_dir = target_dir / _DIST_INFO
    dist_info_dir.mkdir(parents=True, exist_ok=True)
    (dist_info_dir / "METADATA").write_text(_metadata_text(), encoding="utf-8")
    (dist_info_dir / "WHEEL").write_text(_wheel_text(), encoding="utf-8")
    (dist_info_dir / "entry_points.txt").write_text(_entry_points_text(), encoding="utf-8")
    return _DIST_INFO


def _write_dist_info_to_zip(zf: zipfile.ZipFile, records: list[str]) -> None:
    files = (
        (f"{_DIST_INFO}/METADATA", _metadata_text().encode("utf-8")),
        (f"{_DIST_INFO}/WHEEL", _wheel_text().encode("utf-8")),
        (f"{_DIST_INFO}/entry_points.txt", _entry_points_text().encode("utf-8")),
    )
    for arcname, payload in files:
        zf.writestr(arcname, payload)
        records.append(_record_line(arcname, payload))
    record_path = f"{_DIST_INFO}/RECORD"
    records.append(f"{record_path},,")
    zf.writestr(record_path, ("\n".join(records) + "\n").encode("utf-8"))


def get_requires_for_build_wheel(config_settings: dict[str, Any] | None = None) -> list[str]:
    """Declare zero external build-time dependencies for wheel builds."""
    _ = config_settings
    return []


def get_requires_for_build_editable(config_settings: dict[str, Any] | None = None) -> list[str]:
    """Declare zero external build-time dependencies for editable installs."""
    _ = config_settings
    return []


def get_requires_for_build_sdist(config_settings: dict[str, Any] | None = None) -> list[str]:
    """Declare zero external build-time dependencies for source distributions."""
    _ = config_settings
    return []


def prepare_metadata_for_build_wheel(
    metadata_directory: str,
    config_settings: dict[str, Any] | None = None,
) -> str:
    """Write PEP 517 dist-info metadata for standard wheel builds."""
    _ = config_settings
    return _write_dist_info_to_dir(Path(metadata_directory))


def prepare_metadata_for_build_editable(
    metadata_directory: str,
    config_settings: dict[str, Any] | None = None,
) -> str:
    """Write PEP 660 dist-info metadata for editable wheel builds."""
    _ = config_settings
    return _write_dist_info_to_dir(Path(metadata_directory))


def build_wheel(
    wheel_directory: str,
    config_settings: dict[str, Any] | None = None,
    metadata_directory: str | None = None,
) -> str:
    """Build a pure-Python universal wheel containing the kray package and console scripts."""
    _ = (config_settings, metadata_directory)
    root = _repo_root()
    wheel_name = f"{_DIST_NAME}-{VERSION}-{_WHEEL_TAG}.whl"
    wheel_path = Path(wheel_directory) / wheel_name
    records: list[str] = []
    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, src_path in _iter_package_files(root):
            payload = src_path.read_bytes()
            zf.writestr(arcname, payload)
            records.append(_record_line(arcname, payload))
        _write_dist_info_to_zip(zf, records)
    return wheel_name


def build_editable(
    wheel_directory: str,
    config_settings: dict[str, Any] | None = None,
    metadata_directory: str | None = None,
) -> str:
    """Build a PEP 660 editable wheel installing a .pth hook pointing to the source checkout."""
    _ = (config_settings, metadata_directory)
    root = _repo_root()
    wheel_name = f"{_DIST_NAME}-{VERSION}-{_WHEEL_TAG}.whl"
    wheel_path = Path(wheel_directory) / wheel_name
    pth_name = f"{_DIST_NAME}.pth"
    pth_bytes = (str(root) + "\n").encode("utf-8")
    records: list[str] = []
    with zipfile.ZipFile(wheel_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(pth_name, pth_bytes)
        records.append(_record_line(pth_name, pth_bytes))
        _write_dist_info_to_zip(zf, records)
    return wheel_name


def build_sdist(
    sdist_directory: str,
    config_settings: dict[str, Any] | None = None,
) -> str:
    """Build a PEP 517 source distribution tarball (.tar.gz)."""
    _ = config_settings
    root = _repo_root()
    base_dir = f"{_DIST_NAME}-{VERSION}"
    sdist_name = f"{base_dir}.tar.gz"
    sdist_path = Path(sdist_directory) / sdist_name
    extra_files = ("pyproject.toml", "README.md", "Makefile", "install.sh", "krayctl", "bin/kray")
    with tarfile.open(sdist_path, "w:gz") as tf:
        for rel in extra_files:
            src = root / rel
            if src.is_file():
                tf.add(src, arcname=f"{base_dir}/{rel}")
        for arcname, src in _iter_package_files(root):
            tf.add(src, arcname=f"{base_dir}/{arcname}")
    return sdist_name
