#!/bin/sh
# POSIX bootstrap installer for kray (eBPF Wire-to-Code Tracer)
# Supports both:
#   1) Remote prebuilt GitHub Releases install (curl -fsSL .../install.sh | sh)
#      with mandatory SHA256SUMS verification (zero compiler/make required on Linux)
#   2) Local repository checkout install (./install.sh --user / --system / --prefix)
# Permitted as a shell bootstrap entrypoint per dev-toolchain decision-26.
set -eu

OS_NAME="$(uname -s)"
ARCH_RAW="$(uname -m)"
PREFIX=""
METHOD="auto"
SOURCE_MODE="auto"
VERSION="${KRAY_VERSION:-latest}"
REPO="${KRAY_REPO:-coralstay/ebpf-wire-to-code-tracer}"
RELEASE_BASE_URL="${KRAY_RELEASE_BASE_URL:-}"
INSTALL_DAEMON="1"
UNINSTALL="0"
DRY_RUN="0"

SCRIPT_DIR=""
case "$0" in
    */*)
        if [ -f "$0" ]; then
            SCRIPT_DIR="$(if CDPATH='' cd -- "$(dirname -- "$0")" 2>/dev/null; then pwd; fi)"
        fi
        ;;
esac

IS_LOCAL_CHECKOUT="0"
if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/Makefile" ] && [ -f "$SCRIPT_DIR/bin/kray" ] && [ -d "$SCRIPT_DIR/kray" ]; then
    IS_LOCAL_CHECKOUT="1"
fi

usage() {
    cat <<'EOF'
Usage: install.sh [OPTIONS]

Install `kray` CLI (and `kray-daemon` CO-RE eBPF binary on Linux).
Works both from a local git checkout and remotely via `curl -fsSL .../install.sh | sh`.

Options:
  --user                  Install under $HOME/.local (default for non-root)
  --system                Install under /usr/local (default for root)
  --prefix <DIR>          Install under custom prefix (<DIR>/bin, <DIR>/lib/kray)
  --source <MODE>         Install source: auto (default), release, or local
  --version <TAG>         Release tag for remote install (default: latest, e.g. v2.0.4)
  --repo <OWNER/REPO>     GitHub repository (default: coralstay/ebpf-wire-to-code-tracer)
  --method <MODE>         Local install mode: auto (default), prefix, or pip
  --no-daemon             Skip installing Linux C binary kray-daemon
  --uninstall             Remove installed kray files from target prefix
  --dry-run               Show planned install actions without modifying disk
  -h, --help              Show this help message and exit

Examples:
  curl -fsSL https://raw.githubusercontent.com/coralstay/ebpf-wire-to-code-tracer/v2.0.4/install.sh | sh -s -- --version v2.0.4
  curl -fsSL https://raw.githubusercontent.com/coralstay/ebpf-wire-to-code-tracer/v2.0.4/install.sh | sudo sh -s -- --version v2.0.4 --system
  curl -fsSL https://raw.githubusercontent.com/coralstay/ebpf-wire-to-code-tracer/release/v2.0/install.sh | sh
  ./install.sh --user
  ./install.sh --uninstall --user
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --user)
            PREFIX="$HOME/.local"
            shift
            ;;
        --system)
            PREFIX="/usr/local"
            shift
            ;;
        --prefix)
            if [ "$#" -lt 2 ]; then
                echo "Error: --prefix requires a directory path" >&2
                exit 2
            fi
            PREFIX="$2"
            shift 2
            ;;
        --prefix=*)
            PREFIX="${1#--prefix=}"
            shift
            ;;
        --source)
            if [ "$#" -lt 2 ]; then
                echo "Error: --source requires auto, release, or local" >&2
                exit 2
            fi
            SOURCE_MODE="$2"
            shift 2
            ;;
        --source=*)
            SOURCE_MODE="${1#--source=}"
            shift
            ;;
        --version)
            if [ "$#" -lt 2 ]; then
                echo "Error: --version requires a release tag (e.g. v2.0.4 or latest)" >&2
                exit 2
            fi
            VERSION="$2"
            shift 2
            ;;
        --version=*)
            VERSION="${1#--version=}"
            shift
            ;;
        --repo)
            if [ "$#" -lt 2 ]; then
                echo "Error: --repo requires OWNER/REPO" >&2
                exit 2
            fi
            REPO="$2"
            shift 2
            ;;
        --repo=*)
            REPO="${1#--repo=}"
            shift
            ;;
        --method)
            if [ "$#" -lt 2 ]; then
                echo "Error: --method requires auto, prefix, or pip" >&2
                exit 2
            fi
            METHOD="$2"
            shift 2
            ;;
        --method=*)
            METHOD="${1#--method=}"
            shift
            ;;
        --no-daemon)
            INSTALL_DAEMON="0"
            shift
            ;;
        --uninstall)
            UNINSTALL="1"
            shift
            ;;
        --dry-run)
            DRY_RUN="1"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Error: Unknown option '$1'" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [ -z "$PREFIX" ]; then
    if [ "$(id -u)" -eq 0 ]; then
        PREFIX="/usr/local"
    else
        PREFIX="$HOME/.local"
    fi
fi

_LF='
'
_CR="$(printf '\r')"

validate_prefix_path() {
    case "$PREFIX" in
        ""|"/"|-*|*'$'*|*'`'*|*"$_LF"*|*"$_CR"*)
            echo "Error: Unsafe --prefix path '$PREFIX' (must be an absolute non-root path without shell metacharacters)." >&2
            exit 2
            ;;
        /*) ;;
        *)
            echo "Error: --prefix must be an absolute path (got '$PREFIX')." >&2
            exit 2
            ;;
    esac
    case "/$PREFIX/" in
        *"/../"*)
            echo "Error: --prefix must not contain '..' segments (got '$PREFIX')." >&2
            exit 2
            ;;
    esac
    while [ "$PREFIX" != "/" ] && [ "${PREFIX%/}" != "$PREFIX" ]; do
        PREFIX="${PREFIX%/}"
    done
    if [ "$PREFIX" = "/" ]; then
        echo "Error: Refusing root directory '/' as --prefix." >&2
        exit 2
    fi
}

validate_prefix_path

case "$METHOD" in
    auto|prefix|pip) ;;
    *)
        echo "Error: Invalid --method '$METHOD' (expected auto, prefix, or pip)" >&2
        exit 2
        ;;
esac

case "$SOURCE_MODE" in
    auto|release|local) ;;
    *)
        echo "Error: Invalid --source '$SOURCE_MODE' (expected auto, release, or local)" >&2
        exit 2
        ;;
esac

if [ "$SOURCE_MODE" = "auto" ]; then
    if [ "$IS_LOCAL_CHECKOUT" -eq 1 ]; then
        EFFECTIVE_SOURCE="local"
    else
        EFFECTIVE_SOURCE="release"
    fi
else
    EFFECTIVE_SOURCE="$SOURCE_MODE"
fi

if [ "$EFFECTIVE_SOURCE" = "local" ] && [ "$IS_LOCAL_CHECKOUT" -ne 1 ]; then
    echo "Error: --source local requires running install.sh inside a cloned kray repository." >&2
    exit 1
fi

uninstall_prefix_files() {
    rm -f -- "$PREFIX/bin/kray" "$PREFIX/bin/krayctl" "$PREFIX/bin/kray-daemon" "$PREFIX/bin/tracer_daemon"
    rm -rf -- "$PREFIX/lib/kray"
    rm -f -- "$PREFIX/share/zsh/site-functions/_kray" \
             "$PREFIX/share/bash-completion/completions/kray" \
             "$PREFIX/share/fish/vendor_completions.d/kray.fish"
}

if [ "$UNINSTALL" -eq 1 ]; then
    echo "[*] Uninstalling kray from $PREFIX..."
    if [ "$DRY_RUN" -eq 1 ]; then
        if [ "$IS_LOCAL_CHECKOUT" -eq 1 ]; then
            echo "[dry-run] make -C $SCRIPT_DIR uninstall PREFIX=$PREFIX"
        else
            echo "[dry-run] Remove kray, kray-daemon, lib/kray, and completions under $PREFIX"
        fi
        exit 0
    fi
    if [ "$IS_LOCAL_CHECKOUT" -eq 1 ] && command -v make >/dev/null 2>&1; then
        make -C "$SCRIPT_DIR" uninstall "PREFIX=$PREFIX"
    else
        uninstall_prefix_files
    fi
    echo "[+] Uninstalled kray from $PREFIX."
    exit 0
fi

resolve_release_target() {
    case "$OS_NAME" in
        Darwin)
            RELEASE_TARGET="darwin-universal"
            ;;
        Linux)
            case "$ARCH_RAW" in
                x86_64|amd64) RELEASE_TARGET="linux-amd64" ;;
                aarch64|arm64) RELEASE_TARGET="linux-arm64" ;;
                *)
                    echo "Error: Unsupported Linux architecture '$ARCH_RAW' for prebuilt release (supported: x86_64, aarch64)." >&2
                    echo "Hint: Clone the repository and build locally with './install.sh --source local'." >&2
                    exit 1
                    ;;
            esac
            ;;
        *)
            echo "Error: Unsupported OS '$OS_NAME' (supported: Linux, Darwin)." >&2
            exit 1
            ;;
    esac
}

validate_release_inputs() {
    case "$REPO" in
        *[!A-Za-z0-9._/-]*|*..*|/*|*/|-*|*/-*|.*|*/.*|*/*/*)
            echo "Error: Invalid --repo value '$REPO'" >&2
            exit 2
            ;;
        */*) ;;
        *)
            echo "Error: --repo must be in OWNER/REPO format (got '$REPO')" >&2
            exit 2
            ;;
    esac
    case "$VERSION" in
        latest) ;;
        *[!A-Za-z0-9._+-]*|*..*|-*)
            echo "Error: Invalid --version value '$VERSION'" >&2
            exit 2
            ;;
        v*) ;;
        *)
            VERSION="v$VERSION"
            ;;
    esac
    if [ -n "$RELEASE_BASE_URL" ]; then
        case "$RELEASE_BASE_URL" in
            https://*|http://127.0.0.1*|http://localhost*|file://*) ;;
            *)
                echo "Error: Refusing unsafe KRAY_RELEASE_BASE_URL '$RELEASE_BASE_URL' (expected https:// or local test URL)." >&2
                exit 2
                ;;
        esac
        case "$RELEASE_BASE_URL" in
            *"$_LF"*|*"$_CR"*|*" "*)
                echo "Error: Invalid whitespace/control character in KRAY_RELEASE_BASE_URL." >&2
                exit 2
                ;;
        esac
    fi
}

check_python_runtime() {
    if ! command -v python3 >/dev/null 2>&1; then
        echo "Error: python3 (>= 3.9) is required to run kray CLI." >&2
        exit 1
    fi
    if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)'; then
        echo "Error: python3 >= 3.9 is required (found $(python3 --version 2>&1))." >&2
        exit 1
    fi
}

check_linux_glibc_runtime() {
    if [ "$OS_NAME" != "Linux" ] || [ "$INSTALL_DAEMON" != "1" ]; then
        return 0
    fi
    if command -v ldd >/dev/null 2>&1; then
        _ldd_out="$(ldd --version 2>&1 || true)"
        case "$_ldd_out" in
            *musl*)
                echo "Error: Prebuilt kray-daemon targets GNU C Library (glibc >= 2.34); musl libc detected." >&2
                echo "Hint: Use --no-daemon for CLI-only installation." >&2
                exit 1
                ;;
        esac
    fi
    if command -v getconf >/dev/null 2>&1; then
        _glibc_ver="$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}' || true)"
        if [ -n "$_glibc_ver" ]; then
            if ! python3 -c 'import sys; p=[int(x) for x in sys.argv[1].split(".")[:2]]; sys.exit(0 if tuple(p) >= (2, 34) else 1)' "$_glibc_ver" 2>/dev/null; then
                echo "Error: Prebuilt kray-daemon requires glibc >= 2.34 (detected glibc $_glibc_ver)." >&2
                exit 1
            fi
        fi
    fi
}

download_file() {
    _url="$1"
    _dest="$2"
    if command -v curl >/dev/null 2>&1; then
        case "$_url" in
            https://*)
                curl --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 -fsSL -o "$_dest" -- "$_url"
                ;;
            *)
                curl --connect-timeout 15 --max-time 120 -fsSL -o "$_dest" -- "$_url"
                ;;
        esac
    elif command -v wget >/dev/null 2>&1; then
        wget --timeout=30 --tries=2 -qO "$_dest" -- "$_url"
    else
        echo "Error: Neither 'curl' nor 'wget' is available to download release files." >&2
        exit 1
    fi
}

atomic_install_file() {
    _src="$1"
    _dst="$2"
    _mode="$3"
    _dir="$(dirname -- "$_dst")"
    _base="$(basename -- "$_dst")"
    _tmp="$_dir/.${_base}.tmp.$$"
    mkdir -p -- "$_dir"
    cp -- "$_src" "$_tmp"
    chmod -- "$_mode" "$_tmp"
    mv -f -- "$_tmp" "$_dst"
}

compute_file_sha256() {
    _file="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$_file" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 "$_file" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then
        openssl dgst -sha256 "$_file" | awk '{print $NF}'
    else
        echo "Error: No SHA-256 verification tool found (sha256sum, shasum, or openssl required)." >&2
        exit 1
    fi
}

install_from_release() {
    resolve_release_target
    validate_release_inputs

    if [ -n "$RELEASE_BASE_URL" ]; then
        _base_url="${RELEASE_BASE_URL%/}"
    elif [ "$VERSION" = "latest" ]; then
        _base_url="https://github.com/$REPO/releases/latest/download"
    else
        _base_url="https://github.com/$REPO/releases/download/$VERSION"
    fi

    echo "[*] Installing kray from prebuilt release (OS=$OS_NAME, TARGET=$RELEASE_TARGET, VERSION=$VERSION, PREFIX=$PREFIX)..."
    if [ "$DRY_RUN" -eq 1 ]; then
        echo "[dry-run] Release URL:    $_base_url/SHA256SUMS"
        echo "[dry-run] Target archive: kray-${VERSION}-${RELEASE_TARGET}.tar.gz"
        echo "[dry-run] Target bin dir: $PREFIX/bin (kray$([ "$OS_NAME" = "Linux" ] && [ "$INSTALL_DAEMON" = "1" ] && printf ', kray-daemon, tracer_daemon'))"
        echo "[dry-run] Target lib dir: $PREFIX/lib/kray"
        exit 0
    fi

    check_python_runtime
    check_linux_glibc_runtime

    TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/kray-install.XXXXXX")"
    trap 'rm -rf -- "$TMP_DIR"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    _sums_file="$TMP_DIR/SHA256SUMS"
    echo "[*] Downloading release checksum manifest..."
    if ! download_file "$_base_url/SHA256SUMS" "$_sums_file"; then
        echo "Error: Failed to download $_base_url/SHA256SUMS" >&2
        echo "Hint: Verify that release '$VERSION' exists on https://github.com/$REPO/releases" >&2
        exit 1
    fi

    if [ "$VERSION" = "latest" ]; then
        _match_line="$(awk -v tgt="-${RELEASE_TARGET}.tar.gz" 'NF >= 2 { f=$2; sub(/^\*/, "", f); if (index(f, "kray-") == 1 && substr(f, length(f) - length(tgt) + 1) == tgt) { print $1 " " f; exit } }' "$_sums_file")"
    else
        _want_name="kray-${VERSION}-${RELEASE_TARGET}.tar.gz"
        _match_line="$(awk -v want="$_want_name" 'NF >= 2 { f=$2; sub(/^\*/, "", f); if (f == want) { print $1 " " f; exit } }' "$_sums_file")"
    fi

    if [ -z "$_match_line" ]; then
        echo "Error: No matching release asset for target '$RELEASE_TARGET' (version '$VERSION') in SHA256SUMS." >&2
        exit 1
    fi

    _expected_sha="${_match_line%% *}"
    _asset_name="${_match_line#* }"

    case "$_asset_name" in
        *[!A-Za-z0-9._-]*|*..*|"")
            echo "Error: Refusing unsafe asset filename '$_asset_name' from SHA256SUMS." >&2
            exit 1
            ;;
    esac
    case "$_expected_sha" in
        *[!0-9a-fA-F]*|"")
            echo "Error: Malformed SHA-256 digest in SHA256SUMS." >&2
            exit 1
            ;;
    esac
    if [ "${#_expected_sha}" -ne 64 ]; then
        echo "Error: Expected 64-character SHA-256 digest in SHA256SUMS." >&2
        exit 1
    fi

    _archive_path="$TMP_DIR/$_asset_name"
    echo "[*] Downloading $_asset_name..."
    download_file "$_base_url/$_asset_name" "$_archive_path"

    _actual_sha="$(compute_file_sha256 "$_archive_path" | tr 'A-F' 'a-f')"
    _expected_lower="$(printf '%s' "$_expected_sha" | tr 'A-F' 'a-f')"
    if [ "$_actual_sha" != "$_expected_lower" ]; then
        echo "Error: SHA-256 checksum mismatch for $_asset_name!" >&2
        echo "  Expected: $_expected_lower" >&2
        echo "  Actual:   $_actual_sha" >&2
        exit 1
    fi
    echo "[+] Verified SHA-256 checksum for $_asset_name."

    _extract_dir="$TMP_DIR/extract"
    mkdir -p -- "$_extract_dir"
    if ! python3 - "$_archive_path" "$_extract_dir" <<'PYEOF'
import os
import posixpath
import shutil
import stat
import sys
import tarfile
from pathlib import Path

archive_path = Path(sys.argv[1])
dest_root = Path(sys.argv[2]).resolve()

with tarfile.open(archive_path, "r:gz") as tf:
    members = tf.getmembers()
    for member in members:
        raw_name = member.name
        if not raw_name or "\x00" in raw_name or raw_name.startswith("/"):
            sys.stderr.write(f"Error: Refusing archive containing unsafe path traversal entry: {raw_name!r}\n")
            sys.exit(1)
        norm_rel = posixpath.normpath(raw_name)
        parts = norm_rel.split("/")
        if norm_rel in (".", "..") or norm_rel.startswith("../") or ".." in parts:
            sys.stderr.write(f"Error: Refusing archive containing unsafe path traversal entry: {raw_name!r}\n")
            sys.exit(1)
        if member.issym() or member.islnk() or member.isdev() or member.isfifo():
            sys.stderr.write(f"Error: Refusing archive containing unsafe path traversal link/special entry: {raw_name!r}\n")
            sys.exit(1)
        if not (member.isdir() or member.isfile()):
            sys.stderr.write(f"Error: Refusing unsupported archive entry type: {raw_name!r}\n")
            sys.exit(1)
        target_path = (dest_root / norm_rel).resolve()
        try:
            target_path.relative_to(dest_root)
        except ValueError:
            sys.stderr.write(f"Error: Refusing archive containing unsafe path traversal target: {raw_name!r}\n")
            sys.exit(1)
        if member.isdir():
            target_path.mkdir(parents=True, exist_ok=True)
            os.chmod(target_path, 0o755)
        else:
            target_path.parent.mkdir(parents=True, exist_ok=True)
            src_fh = tf.extractfile(member)
            if src_fh is None:
                sys.stderr.write(f"Error: Failed to read archive entry: {raw_name!r}\n")
                sys.exit(1)
            with src_fh, open(target_path, "wb") as dst_fh:
                shutil.copyfileobj(src_fh, dst_fh)
            safe_mode = 0o755 if (member.mode & stat.S_IXUSR) else 0o644
            os.chmod(target_path, safe_mode)
PYEOF
    then
        exit 1
    fi

    _top_name="${_asset_name%.tar.gz}"
    _stage_dir="$_extract_dir/$_top_name"
    if [ ! -f "$_stage_dir/bin/kray" ] || [ ! -f "$_stage_dir/lib/kray/kray/__init__.py" ]; then
        echo "Error: Extracted release archive is missing required kray files." >&2
        exit 1
    fi

    if [ "$OS_NAME" = "Linux" ] && [ "$INSTALL_DAEMON" = "1" ] && [ ! -f "$_stage_dir/bin/kray-daemon" ]; then
        echo "Error: Linux release archive is missing required binary bin/kray-daemon." >&2
        exit 1
    fi

    mkdir -p -- "$PREFIX/bin" "$PREFIX/lib/kray"
    _lib_new="$PREFIX/lib/kray/.kray.new.$$"
    _lib_old="$PREFIX/lib/kray/.kray.old.$$"
    rm -rf -- "$_lib_new" "$_lib_old"
    cp -R -- "$_stage_dir/lib/kray/kray" "$_lib_new"
    if [ -e "$PREFIX/lib/kray/kray" ]; then
        mv -f -- "$PREFIX/lib/kray/kray" "$_lib_old"
    fi
    mv -f -- "$_lib_new" "$PREFIX/lib/kray/kray"
    rm -rf -- "$_lib_old"

    atomic_install_file "$_stage_dir/bin/kray" "$PREFIX/bin/kray" 0755

    if [ "$OS_NAME" = "Linux" ] && [ "$INSTALL_DAEMON" = "1" ]; then
        atomic_install_file "$_stage_dir/bin/kray-daemon" "$PREFIX/bin/kray-daemon" 0755
        _alias_tmp="$PREFIX/bin/.tracer_daemon.tmp.$$"
        ln -sf -- kray-daemon "$_alias_tmp"
        mv -f -- "$_alias_tmp" "$PREFIX/bin/tracer_daemon"
        echo "[+] Installed prebuilt CO-RE eBPF daemon to $PREFIX/bin/kray-daemon (alias: tracer_daemon)"
    fi

    if [ -f "$_stage_dir/share/zsh/site-functions/_kray" ]; then
        atomic_install_file "$_stage_dir/share/zsh/site-functions/_kray" "$PREFIX/share/zsh/site-functions/_kray" 0644
    fi
    if [ -f "$_stage_dir/share/bash-completion/completions/kray" ]; then
        atomic_install_file "$_stage_dir/share/bash-completion/completions/kray" "$PREFIX/share/bash-completion/completions/kray" 0644
    fi
    if [ -f "$_stage_dir/share/fish/vendor_completions.d/kray.fish" ]; then
        atomic_install_file "$_stage_dir/share/fish/vendor_completions.d/kray.fish" "$PREFIX/share/fish/vendor_completions.d/kray.fish" 0644
    fi
}

check_linux_daemon_toolchain() {
    if [ -x "$SCRIPT_DIR/tracer_daemon" ]; then
        return 0
    fi
    missing=""
    command -v make >/dev/null 2>&1 || missing="$missing make"
    command -v clang >/dev/null 2>&1 || missing="$missing clang"
    bpftool_bin="$(command -v bpftool 2>/dev/null || true)"
    if [ -z "$bpftool_bin" ]; then
        for p in /usr/sbin/bpftool /sbin/bpftool /usr/bin/bpftool /usr/local/sbin/bpftool; do
            if [ -x "$p" ]; then
                bpftool_bin="$p"
                break
            fi
        done
    fi
    [ -n "$bpftool_bin" ] || missing="$missing bpftool"
    if [ ! -f /usr/include/bpf/libbpf.h ] && [ ! -f /usr/local/include/bpf/libbpf.h ]; then
        missing="$missing libbpf-headers"
    fi
    if [ ! -f "$SCRIPT_DIR/ref/local/rocky9.8-kernel-5.14.0-687.10.1.el9_8.0.1/btf-and-headers/vmlinux.h" ] && [ ! -r /sys/kernel/btf/vmlinux ]; then
        missing="$missing /sys/kernel/btf/vmlinux"
    fi
    if [ -n "$missing" ]; then
        echo "Error: Missing Linux eBPF build prerequisites:$missing" >&2
        echo "Remediation:" >&2
        echo "  Rocky/RHEL/Fedora: sudo dnf install -y make clang llvm bpftool libbpf-devel elfutils-libelf-devel zlib-devel" >&2
        echo "  Ubuntu/Debian:     sudo apt-get install -y make clang llvm bpftool libbpf-dev libelf-dev zlib1g-dev" >&2
        echo "  Prebuilt release:  ./install.sh --source release --prefix \"$PREFIX\"" >&2
        echo "  CLI-only install:  ./install.sh --prefix \"$PREFIX\" --no-daemon" >&2
        exit 1
    fi
}

install_from_local_checkout() {
    echo "[*] Installing kray (OS=$OS_NAME, PREFIX=$PREFIX, METHOD=$METHOD)..."

    if [ "$DRY_RUN" -eq 1 ]; then
        echo "[dry-run] Target bin dir: $PREFIX/bin (kray$([ "$OS_NAME" = "Linux" ] && [ "$INSTALL_DAEMON" = "1" ] && printf ', kray-daemon, tracer_daemon'))"
        echo "[dry-run] Target lib dir: $PREFIX/lib/kray"
        echo "[dry-run] Completions:    $PREFIX/share/zsh/site-functions/_kray, $PREFIX/share/bash-completion/completions/kray, $PREFIX/share/fish/vendor_completions.d/kray.fish"
        exit 0
    fi

    check_python_runtime

    if [ "$METHOD" != "pip" ] && ! command -v make >/dev/null 2>&1; then
        echo "Error: 'make' is required for --method $METHOD (or retry with --method pip)." >&2
        exit 1
    fi

    if [ "$OS_NAME" = "Linux" ] && [ "$INSTALL_DAEMON" = "1" ]; then
        check_linux_daemon_toolchain
    fi

    if [ "$METHOD" = "pip" ]; then
        python3 -m pip install --no-build-isolation --no-deps --prefix "$PREFIX" "$SCRIPT_DIR"
        if [ "$OS_NAME" = "Linux" ] && [ "$INSTALL_DAEMON" = "1" ]; then
            make -C "$SCRIPT_DIR" install-daemon "PREFIX=$PREFIX"
        fi
    else
        if [ "$OS_NAME" = "Linux" ] && [ "$INSTALL_DAEMON" = "1" ]; then
            make -C "$SCRIPT_DIR" install "PREFIX=$PREFIX"
        else
            make -C "$SCRIPT_DIR" install-cli "PREFIX=$PREFIX"
        fi
    fi
}

if [ "$EFFECTIVE_SOURCE" = "release" ]; then
    install_from_release
else
    install_from_local_checkout
fi

echo "[+] Installation complete."
case ":$PATH:" in
    *":$PREFIX/bin:"*) ;;
    *)
        echo "[!] Note: '$PREFIX/bin' is not currently on your PATH."
        echo "    Add this line to ~/.zshrc or ~/.bashrc:"
        echo "      export PATH=\"$PREFIX/bin:\$PATH\""
        ;;
esac
echo "[*] Verify installation with:"
echo "      $PREFIX/bin/kray --version"
echo "      $PREFIX/bin/kray doctor"
