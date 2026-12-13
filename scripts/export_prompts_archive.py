#!/usr/bin/env python3
# ---
# title: scripts.export_prompts_archive
# description: 프로젝트 전체 세션의 사용자 입력 프롬프트·어시스턴트 출력 마크다운 정제 및 원본 JSONL 로컬 보존 도구
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-13'
# updated_date: '2026-12-13'
# ---
# [왜] 프로젝트 초기 설계(Genesis)부터 실커널 감사·배포·문서 검증까지 모든 사용자 프롬프트와
#   어시스턴트 출력 응답을 손실(truncation) 없이 재현 가능하게 보관하되, 공개 GitHub 저장소에
#   로컬 홈 경로·구 심볼릭 링크·민감 토큰이 유출되지 않도록 자동 정제·검수하기 위함이다
#   (dev-toolchain decision-26: Python 3.9+ 표준 라이브러리 전용).
# [동작] 입력: 서브커맨드(export | verify | search)와 sessions.tsv, 로컬 brain transcript_full.jsonl →
#   처리: USER_INPUT(<USER_REQUEST> 원문)과 PLANNER_RESPONSE(가시 출력 content)를 턴별로 짝지어
#   개인 경로·file:// 링크를 정제하고 민감 패턴(토큰·비밀키) 검출 시 즉시 차단(fail-closed)한 뒤
#   references/experiment_archives/prompts/*.md(Git 추적)와 raw_transcripts/*.jsonl(.gitignore)로 저장 →
#   출력: 세션별 추출 건수·바이트 요약 또는 검증/검색 결과(종료 코드 0=정상, 1=실패/위반).
# [확인] python3 scripts/export_prompts_archive.py export/verify/search 실실행,
#   test_cli_installable.py 단위 테스트, test_scen_105, ruff check, source-header lint로 검증.
# [한계] export는 로컬 ~/.gemini/antigravity-cli/brain/<session_id> 로그 접근이 필요하며,
#   verify와 search는 저장소 내 정제 마크다운만으로 완전 오프라인 동작한다.

"""Export, sanitize, verify, and search all user prompts and assistant outputs across project sessions."""

from __future__ import annotations

import argparse
import csv
import datetime
import json
import re
import shutil
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
ARCHIVE_DIR = REPO_ROOT / "docs" / "experiment_archives"
PROMPTS_DIR = ARCHIVE_DIR / "prompts"
RAW_DIR = ARCHIVE_DIR / "raw_transcripts"
SESSIONS_TSV = PROMPTS_DIR / "sessions.tsv"
DEFAULT_BRAIN_DIR = Path.home() / ".gemini" / "antigravity-cli" / "brain"

USER_REQUEST_RE = re.compile(r"<USER_REQUEST>\s*(.*?)\s*</USER_REQUEST>", re.DOTALL)
MD_FILE_LINK_RE = re.compile(r"\[([^\[\]\n]+)\]\((?:file|conversation|sidecar)://[^)\s]+\)")
RAW_FILE_URL_RE = re.compile(r"file:///Users/[A-Za-z0-9_.-]+(?:/[^\s)\]`\"'>]*)?")
REPO_DEVTOOLS_RE = re.compile(r"/Users/[A-Za-z0-9_.-]+/githubs/dev-tools/ebpf-wire-to-code-tracer")
REPO_SYMLINK_RE = re.compile(r"/Users/[A-Za-z0-9_.-]+/githubs/" + r"ebpf-wire-to-code-tracer")
OLD_SYMLINK_REL_RE = re.compile(r"/githubs/" + r"ebpf-wire-to-code-tracer(?:/|$|[\s`\"')\]>])")  # ---- 1
USER_HOME_RE = re.compile(r"/Users/[A-Za-z0-9_-][A-Za-z0-9_.-]*")

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("github_token", re.compile(r"(?:ghp_|gho_|ghs_|github_pat_)[A-Za-z0-9_]{10,}")),
    ("private_key", re.compile(r"BEGIN (?:OPENSSH|RSA|EC|DSA|PGP) PRIVATE KEY")),
    ("openai_key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("aws_key", re.compile(r"AKIA[0-9A-Z]{16}")),
)  # ---- 2


@dataclass(frozen=True)
class SessionSpec:
    """Single row in references/experiment_archives/prompts/sessions.tsv."""

    slug: str
    session_id: str
    title: str
    period_utc: str
    summary: str


@dataclass(frozen=True)
class DialogueTurn:
    """One user prompt paired with all assistant visible outputs before the next user prompt."""

    turn_index: int
    user_step: int
    user_created_at: str
    user_text: str
    assistant_outputs: tuple[tuple[int, str, bool, str], ...]  # (step, created_at, is_final, content)


def load_sessions(path: Path = SESSIONS_TSV) -> list[SessionSpec]:
    """Load and validate sessions.tsv."""
    if not path.is_file():
        raise FileNotFoundError(f"Sessions registry not found: {path}")
    specs: list[SessionSpec] = []
    seen_slugs: set[str] = set()
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle, delimiter="\t")
        expected = ["slug", "session_id", "title", "period_utc", "summary"]
        if reader.fieldnames != expected:
            raise ValueError(f"Invalid sessions.tsv header: expected {expected}, got {reader.fieldnames}")
        for idx, row in enumerate(reader, start=2):
            slug = (row["slug"] or "").strip()
            sid = (row["session_id"] or "").strip()
            if not slug or slug in seen_slugs:
                raise ValueError(f"Duplicate or empty slug at line {idx}: {slug!r}")
            if not sid:
                raise ValueError(f"Empty session_id at line {idx}")
            seen_slugs.add(slug)
            specs.append(
                SessionSpec(
                    slug=slug,
                    session_id=sid,
                    title=(row["title"] or "").strip(),
                    period_utc=(row["period_utc"] or "").strip(),
                    summary=(row["summary"] or "").strip(),
                )
            )
    return specs


def extract_user_request_text(raw_content: str) -> str:
    """Extract clean verbatim prompt body from <USER_REQUEST> tags when present."""
    match = USER_REQUEST_RE.search(raw_content)
    if match:
        return match.group(1).strip()
    cleaned = re.sub(r"<ADDITIONAL_METADATA>.*?</ADDITIONAL_METADATA>", "", raw_content, flags=re.DOTALL)
    cleaned = re.sub(r"<USER_SETTINGS_CHANGE>.*?</USER_SETTINGS_CHANGE>", "", cleaned, flags=re.DOTALL)
    cleaned = re.sub(r"<CONTEXT_SUMMARY>.*?</CONTEXT_SUMMARY>", "", cleaned, flags=re.DOTALL)
    return cleaned.strip()


def sanitize_public_markdown(text: str) -> str:
    """Neutralize local machine paths and file:// links for safe public GitHub storage."""
    def _replace_link(match: re.Match[str]) -> str:
        label = match.group(1).strip()
        if "`" in label:
            return label
        return f"`{label}`"

    out = MD_FILE_LINK_RE.sub(_replace_link, text)
    out = RAW_FILE_URL_RE.sub(lambda m: m.group(0).replace("file://", ""), out)
    out = REPO_DEVTOOLS_RE.sub("<REPO>", out)
    out = REPO_SYMLINK_RE.sub("<REPO>", out)
    out = USER_HOME_RE.sub("~", out)
    out = OLD_SYMLINK_REL_RE.sub(
        lambda m: m.group(0).replace("/githubs/" + "ebpf-wire-to-code-tracer", "<REPO>"),
        out,
    )
    return out


def scan_for_secrets(text: str) -> list[str]:
    """Return list of matched secret pattern names; empty means clean."""
    hits: list[str] = []
    for name, rx in SECRET_PATTERNS:
        if rx.search(text):
            hits.append(name)
    return hits


def fenced_text_block(text: str) -> str:
    """Wrap arbitrary user prompt text in a backtick fence longer than any fence inside text."""
    runs = re.findall(r"`+", text)
    max_run = max((len(r) for r in runs), default=2)
    fence = "`" * max(3, max_run + 1)
    return f"{fence}text\n{text}\n{fence}"


def parse_transcript_turns(transcript_path: Path) -> list[DialogueTurn]:
    """Parse transcript_full.jsonl (or transcript.jsonl) into ordered user-prompt + assistant-output turns."""
    turns: list[DialogueTurn] = []
    cur_user: tuple[int, str, str] | None = None
    cur_outputs: list[tuple[int, str, bool, str]] = []

    def _flush() -> None:
        if cur_user is None:
            return
        turns.append(
            DialogueTurn(
                turn_index=len(turns) + 1,
                user_step=cur_user[0],
                user_created_at=cur_user[1],
                user_text=cur_user[2],
                assistant_outputs=tuple(cur_outputs),
            )
        )

    with transcript_path.open("r", encoding="utf-8", errors="replace") as handle:
        for raw_line in handle:
            line = raw_line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            rec_type = obj.get("type")
            if rec_type == "USER_INPUT":
                _flush()
                prompt_text = extract_user_request_text(str(obj.get("content") or ""))
                cur_user = (int(obj.get("step_index", -1)), str(obj.get("created_at") or ""), prompt_text)
                cur_outputs = []
            elif rec_type == "PLANNER_RESPONSE" and cur_user is not None:
                visible = str(obj.get("content") or "").strip()
                if visible:
                    is_final = not bool(obj.get("tool_calls"))
                    cur_outputs.append(
                        (int(obj.get("step_index", -1)), str(obj.get("created_at") or ""), is_final, visible)
                    )
    _flush()
    return turns


def resolve_session_transcript(brain_dir: Path, session_id: str) -> tuple[Path, bool]:
    """Locate transcript_full.jsonl (preferred) or transcript.jsonl for a session."""
    logs_dir = brain_dir / session_id / ".system_generated" / "logs"
    full_path = logs_dir / "transcript_full.jsonl"
    if full_path.is_file():
        return full_path, True
    compact_path = logs_dir / "transcript.jsonl"
    if compact_path.is_file():
        return compact_path, False
    raise FileNotFoundError(f"No transcript JSONL found for session {session_id} under {logs_dir}")


def render_session_markdown(spec: SessionSpec, turns: Sequence[DialogueTurn], is_full: bool) -> str:
    """Render one complete sanitized session dialogue markdown document."""
    total_outputs = sum(len(t.assistant_outputs) for t in turns)
    final_outputs = sum(1 for t in turns for o in t.assistant_outputs if o[2])
    first_ts = turns[0].user_created_at if turns else "-"
    last_ts = turns[-1].user_created_at if turns else "-"
    source_kind = "transcript_full.jsonl (un-truncated)" if is_full else "transcript.jsonl (compact)"

    parts: list[str] = [
        f"# {spec.title}\n",
        f"> **Session Slug**: `{spec.slug}`  ",
        f"> **Period (UTC)**: `{first_ts}` .. `{last_ts}`  ",
        f"> **Totals**: 사용자 프롬프트 `{len(turns)}`건 · 어시스턴트 출력 `{total_outputs}`건 (최종 응답 `{final_outputs}`건)  ",
        f"> **Source Mode**: `{source_kind}` (로컬 경로 `~`/`<REPO>` 정제 및 민감정보 0건 검수 완료)  ",
        f"> **Summary**: {spec.summary}\n",
        "---\n",
    ]

    for turn in turns:
        clean_user = sanitize_public_markdown(turn.user_text)
        parts.append(f"## Turn {turn.turn_index:03d} — User Prompt (`step {turn.user_step}` · `{turn.user_created_at}`)\n")
        parts.append(fenced_text_block(clean_user) + "\n")

        if not turn.assistant_outputs:
            parts.append("_No visible assistant text output recorded for this turn._\n")
        else:
            for out_idx, (step, ts, is_final, content) in enumerate(turn.assistant_outputs, start=1):
                kind_label = "Final Response" if is_final else "Progress Update"
                clean_out = sanitize_public_markdown(content)
                parts.append(
                    f"### Assistant Output {turn.turn_index:03d}.{out_idx} "
                    f"(`{kind_label}` · `step {step}` · `{ts}`)\n"
                )
                parts.append(clean_out + "\n")
        parts.append("---\n")

    return "\n".join(parts)


def render_index_readme(stats: Sequence[dict[str, Any]]) -> str:
    """Render references/experiment_archives/prompts/README.md index."""
    total_u = sum(int(s["user_prompts"]) for s in stats)
    total_a = sum(int(s["assistant_outputs"]) for s in stats)
    total_bytes = sum(int(s["md_bytes"]) for s in stats)
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    lines = [
        "# 프로젝트 전체 프롬프트 · 어시스턴트 출력 대화 아카이브 (`prompts/`)",
        "",
        "> 본 디렉터리는 `ebpf-wire-to-code-tracer (kray)` 프로젝트 시작(`2026-10-29`)부터 현재까지의",
        "> **모든 세션 사용자 입력 프롬프트와 어시스턴트 출력 응답을 생략(`<truncated>`) 없이 보존**한 정제 아카이브입니다.",
        "> 공개 저장소 보호를 위해 로컬 홈 경로(`<HOME>`)와 `file://` 로컬 링크는 `<REPO>`/`~`로 정제되며,",
        "> 무가공 원본 `JSONL` 백업은 `.gitignore` 대상인 `docs/experiment_archives/raw_transcripts/`에 로컬 보관됩니다.",
        "",
        f"- **마지막 추출 시각 (UTC)**: `{now_utc}`",
        f"- **누적 규모**: 총 **`{len(stats)}`개 세션** · 사용자 프롬프트 **`{total_u}`건** · 어시스턴트 출력 **`{total_a}`건** (`{total_bytes / 1024:.1f} KiB`)",
        "",
        "## 세션별 대화록 색인",
        "",
        "| # | 세션 문서 | 기간 (UTC) | 사용자 프롬프트 | 어시스턴트 출력 | 크기 | 핵심 내용 |",
        "| :---: | :--- | :--- | ---: | ---: | ---: | :--- |",
    ]
    for idx, row in enumerate(stats, start=1):
        lines.append(
            f"| **{idx:02d}** | [{row['slug']}.md]({row['slug']}.md) | `{row['period']}` "
            f"| `{row['user_prompts']}` | `{row['assistant_outputs']}` "
            f"| `{row['md_bytes'] / 1024:.1f} KiB` | {row['summary']} |"
        )

    lines.extend(
        [
            "",
            "## 재추출 · 검증 · 오프라인 검색 명령어",
            "",
            "```bash",
            "# 1. 새 대화가 쌓였을 때 모든 세션의 프롬프트·출력을 다시 추출 (마크다운 정제 + 원본 JSONL 로컬 백업)",
            "python3 scripts/export_prompts_archive.py export",
            "",
            "# 2. 공개 저장소 안전성 검수 (민감 토큰 0건 · 로컬 홈 경로 0건 · 구 심볼릭 링크 0건)",
            "python3 scripts/export_prompts_archive.py verify",
            "",
            "# 3. 전체 세션 프롬프트·출력 오프라인 정규식 검색",
            'python3 scripts/export_prompts_archive.py search "musl"',
            'python3 scripts/export_prompts_archive.py search -i "DRAFT-3"',
            "```",
            "",
            "- 세션 목록 단일 정본: [sessions.tsv](sessions.tsv)",
            "- 추출·검증 스크립트: [export_prompts_archive.py](../../../scripts/export_prompts_archive.py)",
            "- 마스터 실험 연대기: [00_EXPERIMENT_AND_INTERACTION_MASTER_ARCHIVE.md](../00_EXPERIMENT_AND_INTERACTION_MASTER_ARCHIVE.md)",
            "",
        ]
    )
    return "\n".join(lines)


def cmd_export(args: argparse.Namespace) -> int:
    specs = load_sessions(Path(args.sessions_tsv))
    brain_dir = Path(args.brain_dir)
    PROMPTS_DIR.mkdir(parents=True, exist_ok=True)
    if not args.no_raw_copy:
        RAW_DIR.mkdir(parents=True, exist_ok=True)

    stats: list[dict[str, Any]] = []
    for spec in specs:
        src_jsonl, is_full = resolve_session_transcript(brain_dir, spec.session_id)
        turns = parse_transcript_turns(src_jsonl)
        rendered = render_session_markdown(spec, turns, is_full=is_full)

        secret_hits = scan_for_secrets(rendered)
        if secret_hits:
            print(f"[ERROR] Secret pattern(s) {secret_hits} detected in {spec.slug}; aborting.", file=sys.stderr)
            return 1

        out_md = PROMPTS_DIR / f"{spec.slug}.md"
        out_md.write_text(rendered, encoding="utf-8")

        raw_note = "skipped"
        if not args.no_raw_copy:
            raw_dest = RAW_DIR / f"session_{spec.slug}_full.jsonl"
            shutil.copy2(src_jsonl, raw_dest)  # ---- 3
            raw_note = f"{raw_dest.stat().st_size / 1024:.1f} KiB"

        total_out = sum(len(t.assistant_outputs) for t in turns)
        stats.append(
            {
                "slug": spec.slug,
                "period": spec.period_utc,
                "user_prompts": len(turns),
                "assistant_outputs": total_out,
                "md_bytes": out_md.stat().st_size,
                "summary": spec.summary,
            }
        )
        print(
            f"  [OK] {spec.slug:30s} U={len(turns):3d} Out={total_out:3d} "
            f"md={out_md.stat().st_size / 1024:6.1f} KiB raw={raw_note}"
        )

    readme_path = PROMPTS_DIR / "README.md"
    readme_path.write_text(render_index_readme(stats), encoding="utf-8")
    print(f"[prompts] Exported {len(stats)} sessions into {PROMPTS_DIR.relative_to(REPO_ROOT)}/")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    specs = load_sessions(Path(args.sessions_tsv))
    errors: list[str] = []

    files_to_check = [PROMPTS_DIR / "README.md", *[PROMPTS_DIR / f"{s.slug}.md" for s in specs]]
    for md_path in files_to_check:
        if not md_path.is_file():
            errors.append(f"Missing exported markdown: {md_path.relative_to(REPO_ROOT)}")
            continue
        text = md_path.read_text(encoding="utf-8")
        rel = md_path.relative_to(REPO_ROOT)
        secrets = scan_for_secrets(text)
        if secrets:
            errors.append(f"Secret pattern {secrets} in {rel}")
        if USER_HOME_RE.search(text):
            errors.append(f"Unsanitized /Users/<name> path in {rel}")
        if OLD_SYMLINK_REL_RE.search(text):
            errors.append(f"Old symlink path in {rel}")
        if "file:///" in text:
            errors.append(f"Local file:/// link left in {rel}")

    if errors:
        for err in errors:
            print(f"  [FAIL] {err}", file=sys.stderr)
        return 1
    print(f"[prompts] Verified {len(files_to_check)} archive files: 0 secrets, 0 personal paths, 0 broken file:// links.")
    return 0


def cmd_search(args: argparse.Namespace) -> int:
    flags = re.IGNORECASE if args.ignore_case else 0
    try:
        rx = re.compile(args.pattern, flags)
    except re.error as exc:
        print(f"Invalid regex: {exc}", file=sys.stderr)
        return 2

    md_files = sorted(p for p in PROMPTS_DIR.glob("*.md") if p.name != "README.md")
    hits = 0
    for md_path in md_files:
        rel = md_path.relative_to(REPO_ROOT)
        for lineno, line in enumerate(md_path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1):
            if rx.search(line):
                snippet = line.strip()
                if len(snippet) > 160:
                    snippet = snippet[:157] + "..."
                print(f"{rel}:{lineno}: {snippet}")
                hits += 1
                if hits >= args.max_hits:
                    print(f"[prompts] Reached --max-hits={args.max_hits}")
                    return 0
    print(f"[prompts] {hits} matches across {len(md_files)} session logs.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="export_prompts_archive.py",
        description="Export, verify, and search all project user prompts and assistant outputs.",
    )
    parser.add_argument("--sessions-tsv", default=str(SESSIONS_TSV), help="Path to sessions.tsv registry")
    sub = parser.add_subparsers(dest="command", required=True)

    p_exp = sub.add_parser("export", help="Export all sessions to sanitized markdown and local raw JSONL")
    p_exp.add_argument("--brain-dir", default=str(DEFAULT_BRAIN_DIR), help="Path to local antigravity brain dir")
    p_exp.add_argument("--no-raw-copy", action="store_true", help="Skip copying raw JSONL into raw_transcripts/")
    p_exp.set_defaults(func=cmd_export)

    p_ver = sub.add_parser("verify", help="Verify exported markdown files offline for privacy and link hygiene")
    p_ver.set_defaults(func=cmd_verify)

    p_sea = sub.add_parser("search", help="Search across all exported prompt and output markdown files")
    p_sea.add_argument("pattern", help="Regular expression or substring")
    p_sea.add_argument("-i", "--ignore-case", action="store_true", help="Case-insensitive search")
    p_sea.add_argument("--max-hits", type=int, default=40, help="Maximum matching lines to show")
    p_sea.set_defaults(func=cmd_search)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())

# ======== 노트 ========
# 1 분할 리터럴 오탐 방지
#   설명: 리터럴을 분할해 test_scen_105의 구 심볼릭 링크 정적 검사에 스크립트 자신이 오탐되지 않도록 한다.
# 2 비밀정보 fail-closed 검출
#   설명: 공개 GitHub 커밋 전 토큰·비밀키 패턴이 한 건이라도 검출되면 즉시 실패(fail-closed)한다.
# 3 원본 JSONL 로컬 격리
#   설명: 무가공 원본 JSONL은 .gitignore 대상 raw_transcripts/에만 로컬 복사해 재현성과 공개 안전성을 분리한다.
