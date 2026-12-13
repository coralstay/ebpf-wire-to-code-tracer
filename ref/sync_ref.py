#!/usr/bin/env python3
# ---
# title: ref.sync_ref
# description: 공식 문서 스냅샷 다운로드·오픈소스 연결/동기화·업스트림 변경 감지·오프라인 검색 도구
# authors: [antigravity]
# license: AGPL-3.0-only
# status: active
# created_date: '2026-12-13'
# updated_date: '2026-12-13'
# ---
# [왜] README와 설계 판단의 근거가 되는 공식 문서·커널 헤더·IETF RFC·오픈소스 저장소를
#   ref/sources.tsv 단일 정본으로 묶어 오프라인에서 즉시 열람·검색하고, 업스트림 문서나
#   저장소가 갱신될 때마다 한 명령으로 변경 여부를 감지해 재동기화하기 위함이다
#   (dev-toolchain decision-26: Python 3.9+ 표준 라이브러리 전용).
# [동작] 입력: 서브커맨드(fetch | check | status | search | list)와 ref/sources.tsv →
#   처리: doc/raw 항목은 HTTP로 내려받아 ref/snapshots/<id>.txt 및 state.json(SHA-256·ETag)에
#   저장하고, oss-git 항목은 로컬 references/ 사본을 상대 심볼릭 링크하거나 git clone --depth 1로
#   ref/oss/<id>에 배치하며, oss-link(대용량)는 포인터 파일(.url)과 git ls-remote로 추적 →
#   출력: 동기화/변경 감지 요약표 또는 오프라인 검색 일치 줄(종료 코드 0=성공, 1=일부 실패).
# [확인] python3 ref/sync_ref.py fetch/status/check/search 실실행, test_cli_installable.py 단위 테스트,
#   ruff check 및 source-header lint로 검증.
# [한계] fetch와 check는 외부 네트워크(HTTPS/Git)가 필요하며, 안티봇(Anubis PoW) 차단 도메인은
#   sources.tsv에서 배제하고 공식 미러(docs.kernel.org·raw.githubusercontent.com 등)만 사용한다.

"""Offline reference snapshot synchronizer, upstream drift checker, and searcher for ref/."""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import datetime
import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Sequence
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

REF_DIR = Path(__file__).resolve().parent
REPO_ROOT = REF_DIR.parent
MANIFEST_PATH = REF_DIR / "sources.tsv"
SNAPSHOT_DIR = REF_DIR / "snapshots"
OSS_DIR = REF_DIR / "oss"
STATE_PATH = SNAPSHOT_DIR / "state.json"

VALID_KINDS = ("doc", "raw", "oss-git", "oss-link")
USER_AGENT = "kray-ref-sync/2.0 (+https://github.com/coralstay/ebpf-wire-to-code-tracer)"
BLOCK_TAGS = frozenset(
    {
        "p",
        "div",
        "section",
        "article",
        "main",
        "header",
        "footer",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "li",
        "tr",
        "pre",
        "blockquote",
        "br",
        "hr",
        "dt",
        "dd",
    }
)
SKIP_TAGS = frozenset({"script", "style", "noscript", "svg", "template"})  # ---- 1


@dataclass(frozen=True)
class SourceEntry:
    """Single row in ref/sources.tsv."""

    source_id: str
    group: str
    kind: str
    title: str
    url: str
    local_hint: str
    why_needed: str


class ReadableHTMLTextExtractor(HTMLParser):
    """Extract clean, searchable plain text from official HTML docs using stdlib only."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._in_title = False
        self._title_parts: list[str] = []
        self._chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        if lower in SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if lower == "title":
            self._in_title = True
        if lower in BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower in SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
            return
        if self._skip_depth > 0:
            return
        if lower == "title":
            self._in_title = False
        if lower in BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        if self._in_title:
            self._title_parts.append(data)
        self._chunks.append(data)

    def render(self) -> tuple[str, str]:
        page_title = " ".join("".join(self._title_parts).split())
        raw_text = html.unescape("".join(self._chunks))
        lines: list[str] = []
        blank_run = 0
        for raw_line in raw_text.splitlines():
            cleaned = " ".join(raw_line.split())
            if not cleaned:
                blank_run += 1
                if blank_run <= 1 and lines:
                    lines.append("")
                continue
            blank_run = 0
            lines.append(cleaned)
        return page_title, "\n".join(lines).strip() + "\n"


def load_manifest(path: Path = MANIFEST_PATH) -> list[SourceEntry]:
    """Load and validate ref/sources.tsv."""
    if not path.is_file():
        raise FileNotFoundError(f"Manifest not found: {path}")
    entries: list[SourceEntry] = []
    seen_ids: set[str] = set()
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle, delimiter="\t")
        expected = ["id", "group", "kind", "title", "url", "local_hint", "why_needed"]
        if reader.fieldnames != expected:
            raise ValueError(f"Invalid TSV header: expected {expected}, got {reader.fieldnames}")
        for idx, row in enumerate(reader, start=2):
            source_id = (row["id"] or "").strip()
            kind = (row["kind"] or "").strip()
            url = (row["url"] or "").strip()
            if not source_id or source_id in seen_ids:
                raise ValueError(f"Duplicate or empty id at line {idx}: {source_id!r}")
            if kind not in VALID_KINDS:
                raise ValueError(f"Invalid kind at line {idx}: {kind!r}")
            if not url.startswith("https://"):
                raise ValueError(f"Non-HTTPS URL at line {idx}: {url!r}")
            seen_ids.add(source_id)
            entries.append(
                SourceEntry(
                    source_id=source_id,
                    group=(row["group"] or "").strip(),
                    kind=kind,
                    title=(row["title"] or "").strip(),
                    url=url,
                    local_hint=(row["local_hint"] or "-").strip(),
                    why_needed=(row["why_needed"] or "").strip(),
                )
            )
    return entries


def load_state(path: Path = STATE_PATH) -> dict[str, Any]:
    """Load snapshot state JSON if present."""
    if not path.is_file():
        return {"updated_at": None, "sources": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("sources"), dict):
            return data
    except (OSError, ValueError):
        pass
    return {"updated_at": None, "sources": {}}


def save_state(state: dict[str, Any], path: Path = STATE_PATH) -> None:
    """Persist snapshot state JSON atomically."""
    path.parent.mkdir(parents=True, exist_ok=True)
    state["updated_at"] = utc_now_iso()
    tmp_path = path.with_suffix(".json.tmp")
    tmp_path.write_text(json.dumps(state, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp_path, path)


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def filter_entries(
    entries: Sequence[SourceEntry],
    *,
    docs_only: bool = False,
    oss_only: bool = False,
    group: str | None = None,
    source_id: str | None = None,
) -> list[SourceEntry]:
    """Filter manifest entries by CLI flags."""
    result: list[SourceEntry] = []
    for entry in entries:
        if docs_only and entry.kind not in ("doc", "raw"):
            continue
        if oss_only and entry.kind not in ("oss-git", "oss-link"):
            continue
        if group and entry.group != group:
            continue
        if source_id and entry.source_id != source_id:
            continue
        result.append(entry)
    return result


def normalize_doc_payload(entry: SourceEntry, raw_bytes: bytes, content_type: str) -> tuple[str, str]:
    """Convert raw HTTP payload into clean UTF-8 snapshot text and page title."""
    decoded = raw_bytes.decode("utf-8", errors="replace")
    if entry.kind == "raw" or "text/plain" in content_type.lower():
        return entry.title, decoded
    extractor = ReadableHTMLTextExtractor()
    extractor.feed(decoded)
    extractor.close()
    page_title, extracted = extractor.render()
    header = (
        f"# {entry.title}\n"
        f"# Source ID: {entry.source_id}\n"
        f"# URL: {entry.url}\n"
        f"# Page Title: {page_title or entry.title}\n"
        f"# Why: {entry.why_needed}\n"
        "========================================================================\n\n"
    )
    return page_title or entry.title, header + extracted


def fetch_http_doc(entry: SourceEntry, timeout: float) -> tuple[str, dict[str, Any]]:
    """Download one doc or raw source into ref/snapshots/<id>.txt."""
    req = urllib.request.Request(entry.url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            content_type = resp.headers.get("Content-Type", "")
            etag = resp.headers.get("ETag", "")
            last_modified = resp.headers.get("Last-Modified", "")
            raw_bytes = resp.read()
    except (urllib.error.HTTPError, urllib.error.URLError, TimeoutError, OSError) as exc:
        return "ERROR", {"error": str(exc), "url": entry.url, "kind": entry.kind}

    page_title, text = normalize_doc_payload(entry, raw_bytes, content_type)
    if "Making sure you're not a bot" in text[:600]:  # ---- 2
        return "ERROR", {"error": "Blocked by anti-bot challenge", "url": entry.url, "kind": entry.kind}

    encoded = text.encode("utf-8")
    digest = hashlib.sha256(encoded).hexdigest()
    SNAPSHOT_DIR.mkdir(parents=True, exist_ok=True)
    snap_path = SNAPSHOT_DIR / f"{entry.source_id}.txt"
    snap_path.write_bytes(encoded)
    record = {
        "kind": entry.kind,
        "group": entry.group,
        "title": entry.title,
        "page_title": page_title,
        "url": entry.url,
        "status": status,
        "sha256": digest,
        "bytes": len(encoded),
        "etag": etag,
        "last_modified": last_modified,
        "snapshot": str(snap_path.relative_to(REPO_ROOT)),
        "fetched_at": utc_now_iso(),
    }
    return "OK", record


def query_git_remote_head(url: str, timeout: float) -> str | None:
    """Query remote HEAD commit SHA via git ls-remote without cloning."""
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    try:
        proc = subprocess.run(
            ["git", "ls-remote", "--symref", url, "HEAD"],
            capture_output=True,
            text=True,
            env=env,
            timeout=max(timeout, 45.0),
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0 or not proc.stdout.strip():
        return None
    for line in proc.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "HEAD" and len(parts[0]) == 40:
            return parts[0]
    return None


def local_git_head(repo_dir: Path) -> str | None:
    """Read local git HEAD commit SHA if directory is a git checkout."""
    try:
        proc = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip()
    return None


def sync_oss_entry(
    entry: SourceEntry,
    *,
    include_large: bool,
    timeout: float,
) -> tuple[str, dict[str, Any]]:
    """Link existing local OSS copy, shallow-clone repo, or write pointer file for large repos."""
    OSS_DIR.mkdir(parents=True, exist_ok=True)
    target = OSS_DIR / entry.source_id

    if entry.kind == "oss-link" and not include_large:
        pointer_path = OSS_DIR / f"{entry.source_id}.url"
        remote_head = query_git_remote_head(entry.url, timeout=timeout)
        local_note = entry.local_hint if entry.local_hint != "-" else "none"
        pointer_text = (
            f"title={entry.title}\n"
            f"url={entry.url}\n"
            f"local_hint={local_note}\n"
            f"remote_head={remote_head or 'unknown'}\n"
            f"note=Multi-GB upstream repo kept link-only by default. "
            f"Run 'python3 ref/sync_ref.py fetch --id {entry.source_id} --include-large' to shallow-clone.\n"
        )
        pointer_path.write_text(pointer_text, encoding="utf-8")
        return "LINKED_URL", {
            "kind": entry.kind,
            "group": entry.group,
            "title": entry.title,
            "url": entry.url,
            "mode": "url-pointer",
            "path": str(pointer_path.relative_to(REPO_ROOT)),
            "remote_head": remote_head,
            "fetched_at": utc_now_iso(),
        }

    # Prefer relative symlink to an already-present local copy in references/ ---- 3
    if entry.local_hint != "-":
        hint_path = REPO_ROOT / entry.local_hint
        if hint_path.exists():
            if target.is_symlink() or target.is_file():
                target.unlink()
            elif target.is_dir():
                shutil.rmtree(target)
            rel_target = os.path.relpath(hint_path, OSS_DIR)
            os.symlink(rel_target, target)
            return "SYMLINKED", {
                "kind": entry.kind,
                "group": entry.group,
                "title": entry.title,
                "url": entry.url,
                "mode": "local-symlink",
                "path": str(target.relative_to(REPO_ROOT)),
                "symlink_target": rel_target,
                "local_head": local_git_head(hint_path),
                "fetched_at": utc_now_iso(),
            }

    # Shallow clone or fast-forward update in ref/oss/<id>
    try:
        if (target / ".git").exists():
            proc = subprocess.run(
                ["git", "-C", str(target), "pull", "--ff-only", "--depth", "1"],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            action = "UPDATED"
        else:
            if target.is_symlink() or target.is_file():
                target.unlink()
            proc = subprocess.run(
                ["git", "clone", "--depth", "1", "--single-branch", entry.url, str(target)],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            action = "CLONED"
    except (OSError, subprocess.SubprocessError) as exc:
        return "ERROR", {"error": str(exc), "url": entry.url, "kind": entry.kind}

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"git exited {proc.returncode}").strip()
        return "ERROR", {"error": err[:240], "url": entry.url, "kind": entry.kind}

    head_sha = local_git_head(target)
    return action, {
        "kind": entry.kind,
        "group": entry.group,
        "title": entry.title,
        "url": entry.url,
        "mode": "git-shallow",
        "path": str(target.relative_to(REPO_ROOT)),
        "local_head": head_sha,
        "remote_head": head_sha,
        "fetched_at": utc_now_iso(),
    }


def check_one_entry(
    entry: SourceEntry,
    prev: dict[str, Any] | None,
    timeout: float,
) -> tuple[str, str, str]:
    """Check whether one upstream doc or OSS repo changed since last fetch."""
    if entry.kind in ("oss-git", "oss-link"):
        remote_head = query_git_remote_head(entry.url, timeout=timeout)
        if not remote_head:
            return entry.source_id, "ERROR", "git ls-remote failed"
        known = None
        target = OSS_DIR / entry.source_id
        if target.exists():
            known = local_git_head(target)
        if not known and prev:
            known = prev.get("remote_head") or prev.get("local_head")
        if not known:
            return entry.source_id, "TRACKED_REMOTE", f"remote={remote_head[:12]}"
        if known == remote_head:
            return entry.source_id, "UP_TO_DATE", f"head={remote_head[:12]}"
        return entry.source_id, "UPDATE_AVAILABLE", f"local={known[:12]} -> remote={remote_head[:12]}"

    headers = {"User-Agent": USER_AGENT}
    if prev:
        if prev.get("etag"):
            headers["If-None-Match"] = str(prev["etag"])
        if prev.get("last_modified"):
            headers["If-Modified-Since"] = str(prev["last_modified"])
    req = urllib.request.Request(entry.url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            content_type = resp.headers.get("Content-Type", "")
            raw_bytes = resp.read()
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return entry.source_id, "UNCHANGED", "HTTP 304 Not Modified"
        return entry.source_id, "ERROR", f"HTTP {exc.code}"
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return entry.source_id, "ERROR", str(exc)

    _, text = normalize_doc_payload(entry, raw_bytes, content_type)
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    prev_sha = (prev or {}).get("sha256")
    if not prev_sha:
        return entry.source_id, "NEW", f"sha256={digest[:12]}"
    if digest == prev_sha:
        return entry.source_id, "UNCHANGED", f"sha256={digest[:12]}"
    return entry.source_id, "UPDATED", f"{prev_sha[:12]} -> {digest[:12]}"


def cmd_fetch(args: argparse.Namespace) -> int:
    entries = filter_entries(
        load_manifest(),
        docs_only=args.docs_only,
        oss_only=args.oss_only,
        group=args.group,
        source_id=args.id,
    )
    if not entries:
        print("No matching entries in ref/sources.tsv.", file=sys.stderr)
        return 1

    state = load_state()
    sources_state: dict[str, Any] = state.setdefault("sources", {})
    doc_entries = [e for e in entries if e.kind in ("doc", "raw")]
    oss_entries = [e for e in entries if e.kind in ("oss-git", "oss-link")]

    errors = 0
    if doc_entries:
        print(f"[ref] Fetching {len(doc_entries)} documentation/source snapshots...")
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
            future_map = {
                pool.submit(fetch_http_doc, entry, args.timeout): entry for entry in doc_entries
            }
            for future in concurrent.futures.as_completed(future_map):
                entry = future_map[future]
                status, record = future.result()
                if status == "OK":
                    sources_state[entry.source_id] = record
                    print(f"  [OK]    {entry.source_id:26s} {record['bytes']:>8d} B  {entry.url}")
                else:
                    errors += 1
                    print(f"  [ERROR] {entry.source_id:26s} {record.get('error')}", file=sys.stderr)

    if oss_entries:
        print(f"[ref] Syncing {len(oss_entries)} OSS repositories into ref/oss/...")
        for entry in oss_entries:
            status, record = sync_oss_entry(
                entry,
                include_large=args.include_large,
                timeout=max(args.timeout, 120.0),
            )
            if status == "ERROR":
                errors += 1
                print(f"  [ERROR] {entry.source_id:26s} {record.get('error')}", file=sys.stderr)
            else:
                sources_state[entry.source_id] = record
                detail = record.get("symlink_target") or record.get("local_head") or record.get("remote_head") or ""
                if len(detail) == 40:
                    detail = detail[:12]
                print(f"  [{status:10s}] {entry.source_id:24s} {detail}")

    save_state(state)
    print(f"[ref] Done: {len(entries) - errors}/{len(entries)} succeeded, {errors} failed.")
    return 0 if errors == 0 else 1


def cmd_check(args: argparse.Namespace) -> int:
    entries = filter_entries(
        load_manifest(),
        docs_only=args.docs_only,
        oss_only=args.oss_only,
        group=args.group,
        source_id=args.id,
    )
    if not entries:
        print("No matching entries in ref/sources.tsv.", file=sys.stderr)
        return 1
    state = load_state()
    sources_state: dict[str, Any] = state.get("sources", {})
    counts: dict[str, int] = {}

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        future_map = {
            pool.submit(check_one_entry, e, sources_state.get(e.source_id), args.timeout): e
            for e in entries
        }
        results: list[tuple[str, str, str]] = [f.result() for f in concurrent.futures.as_completed(future_map)]

    for sid, status, detail in sorted(results):
        counts[status] = counts.get(status, 0) + 1
        print(f"  [{status:16s}] {sid:26s} {detail}")

    summary = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
    print(f"[ref] Check summary ({len(entries)} sources): {summary}")
    return 0 if counts.get("ERROR", 0) == 0 else 1


def cmd_status(_args: argparse.Namespace) -> int:
    entries = load_manifest()
    state = load_state()
    doc_total = sum(1 for e in entries if e.kind in ("doc", "raw"))
    oss_total = sum(1 for e in entries if e.kind in ("oss-git", "oss-link"))

    doc_present = 0
    doc_bytes = 0
    missing: list[str] = []
    oss_symlink = 0
    oss_cloned = 0
    oss_pointer = 0

    for entry in entries:
        if entry.kind in ("doc", "raw"):
            snap = SNAPSHOT_DIR / f"{entry.source_id}.txt"
            if snap.is_file():
                doc_present += 1
                doc_bytes += snap.stat().st_size
            else:
                missing.append(entry.source_id)
        else:
            target = OSS_DIR / entry.source_id
            pointer = OSS_DIR / f"{entry.source_id}.url"
            if target.is_symlink():
                oss_symlink += 1
            elif target.is_dir():
                oss_cloned += 1
            elif pointer.is_file():
                oss_pointer += 1
            else:
                missing.append(entry.source_id)

    print(f"Manifest:         {MANIFEST_PATH.relative_to(REPO_ROOT)} ({len(entries)} total entries)")
    print(f"Last synced:      {state.get('updated_at') or 'never'}")
    print(f"Doc/Raw snaps:    {doc_present}/{doc_total} present ({doc_bytes / 1024:.1f} KiB)")
    print(
        f"OSS repos:        {oss_symlink + oss_cloned + oss_pointer}/{oss_total} present "
        f"(symlink={oss_symlink}, shallow-git={oss_cloned}, url-pointer={oss_pointer})"
    )
    if missing:
        print(f"Missing ({len(missing)}):     {', '.join(missing[:12])}" + (" ..." if len(missing) > 12 else ""))
    else:
        print("Missing:          0 (all manifest entries materialized locally)")
    return 0


def cmd_search(args: argparse.Namespace) -> int:
    flags = re.IGNORECASE if args.ignore_case else 0
    try:
        regex = re.compile(args.pattern, flags)
    except re.error as exc:
        print(f"Invalid regex: {exc}", file=sys.stderr)
        return 2

    targets: list[Path] = []
    for curated in (REF_DIR / "EXCERPTS.md", REF_DIR / "FASTER_AND_BETTER_EBPF.md"):
        if curated.is_file():
            targets.append(curated)
    if SNAPSHOT_DIR.is_dir():
        targets.extend(sorted(SNAPSHOT_DIR.glob("*.txt")))

    hits = 0
    for file_path in targets:
        try:
            lines = file_path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        rel = file_path.relative_to(REPO_ROOT)
        for lineno, line in enumerate(lines, start=1):
            if regex.search(line):
                snippet = line.strip()
                if len(snippet) > 160:
                    snippet = snippet[:157] + "..."
                print(f"{rel}:{lineno}: {snippet}")
                hits += 1
                if hits >= args.max_hits:
                    print(f"[ref] Reached --max-hits={args.max_hits}")
                    return 0
    print(f"[ref] {hits} matches across {len(targets)} local files.")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    entries = filter_entries(load_manifest(), group=args.group)
    if args.kind:
        entries = [e for e in entries if e.kind == args.kind]
    for entry in entries:
        print(f"{entry.source_id:26s} {entry.kind:8s} {entry.group:20s} {entry.url}")
    print(f"Total: {len(entries)}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sync_ref.py",
        description="Download, link, update-check, and search primary references in ref/.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_fetch = sub.add_parser("fetch", help="Download doc/raw snapshots and link/clone OSS repos")
    p_fetch.add_argument("--docs-only", action="store_true", help="Fetch only doc and raw entries")
    p_fetch.add_argument("--oss-only", action="store_true", help="Sync only OSS entries")
    p_fetch.add_argument("--group", help="Filter by manifest group")
    p_fetch.add_argument("--id", help="Filter by single source id")
    p_fetch.add_argument(
        "--include-large",
        action="store_true",
        help="Also shallow-clone multi-GB oss-link repositories (linux, btfhub-archive)",
    )
    p_fetch.add_argument("--timeout", type=float, default=20.0, help="Per-request timeout seconds")
    p_fetch.add_argument("--workers", type=int, default=8, help="Concurrent download threads")
    p_fetch.set_defaults(func=cmd_fetch)

    p_check = sub.add_parser("check", help="Check upstream HTTP ETag/SHA-256 and Git HEAD drift")
    p_check.add_argument("--docs-only", action="store_true", help="Check only doc and raw entries")
    p_check.add_argument("--oss-only", action="store_true", help="Check only OSS entries")
    p_check.add_argument("--group", help="Filter by manifest group")
    p_check.add_argument("--id", help="Filter by single source id")
    p_check.add_argument("--timeout", type=float, default=20.0, help="Per-request timeout seconds")
    p_check.add_argument("--workers", type=int, default=8, help="Concurrent check threads")
    p_check.set_defaults(func=cmd_check)

    p_status = sub.add_parser("status", help="Show offline snapshot and OSS materialization status")
    p_status.set_defaults(func=cmd_status)

    p_search = sub.add_parser("search", help="Search local snapshots and ref/ markdown offline")
    p_search.add_argument("pattern", help="Regular expression or substring to search")
    p_search.add_argument("-i", "--ignore-case", action="store_true", help="Case-insensitive search")
    p_search.add_argument("--max-hits", type=int, default=40, help="Maximum matching lines to print")
    p_search.set_defaults(func=cmd_search)

    p_list = sub.add_parser("list", help="List entries registered in ref/sources.tsv")
    p_list.add_argument("--group", help="Filter by group")
    p_list.add_argument("--kind", choices=VALID_KINDS, help="Filter by kind")
    p_list.set_defaults(func=cmd_list)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())

# ---- 1: HTML 추출 시 <script>/<style>/<svg> 태그 내부 잡음을 완전히 제거해 검색 품질과 해시 안정성을 확보한다.
# ---- 2: 안티봇(Anubis Proof-of-Work 등) 페이지를 정상 문서로 오저장하지 않도록 수신 즉시 차단한다.
# ---- 3: references/ 아래에 이미 로컬 사본이 있는 오픈소스 저장소는 중복 복제 대신 상대 심볼릭 링크로 연결한다.
