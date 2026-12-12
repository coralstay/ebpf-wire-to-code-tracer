# ---
# title: kray.transport.safe_regex
# description: ReDoS(중첩 수량자·길이 상한) 방어 정규식 검증 및 컴파일 유틸리티
# authors: [antigravity]
# license: AGPL-3.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-12'
# ---
# [왜] 기존 kray.transport.cli_policy가 ANSI 색상·XDG·SIGPIPE·POSIX 인자 파싱과 무관한
#   ReDoS 정규식 컴파일러를 함께 포함하고 상위 도메인 매개변수명 'focus_symbol'을 오류 메시지에
#   하드코딩했다(클린 소프트웨어 SRP/DIP, 리팩터링 2판 Extract Module).
#   단일 레벨 정규식 블랙리스트뿐 아니라 기존 가변 수량자 8개 허용·무제한 BRANCH 연쇄 정책도
#   `(a|a|)*21+b`(무수량자 지수 폭발) 및 `a*a*...*b`/`.*.*...*!`(다항식 O(n^8) 폭발)에 우회된다.
#   따라서 무제한 수량자 상한(<=1), BRANCH 노드 상한(<=2, 대안<=8), 상태 예산(<=256/무제한 동반 시<=16),
#   매칭 시 입력 길이 상한을 함께 강제한다.
#   참고: OWASP ASVS v5.0, OWASP ReDoS Prevention Cheat Sheet / MITRE CWE-1333,
#   NIST SP 800-218 SSDF PW.1/PW.2, 실용주의 프로그래머(Resource Bounds & Defense in Depth),
#   ISO/IEC/IEEE 29119-4:2021, 만들면서 배우는 클린아키텍처(Dependency Rule).
# [동작] 입력: 사용자 정규식 패턴 문자열, 최대 길이, 매개변수 이름(field_name) → 처리: 타입·
#   길이 상한 검사 → re._parser/sre_parse AST 파싱 → 모든 깊이의 중첩 수량자·반복 내부
#   선택(BRANCH)/전후방탐색(ASSERT)·역참조(GROUPREF)·BRANCH 연쇄(<=2)·무제한 수량자(<=1)·
#   조합 상태 예산(<=256) 차단 후 re.compile(), safe_regex_search로 입력 길이 제한 →
#   출력: 컴파일된 Pattern[str] 또는 안전한 매치 결과.
# [확인] test_unit_transport_and_sla.py, test_advanced_quality.py(ReDoS 지수·다항식 적대 벡터 <50ms) 통과.
# [한계] 보수적 AST 구조 거부 정책으로 인해 2개 이상의 무제한 수량자(*,+) 또는 3개 이상의 BRANCH 패턴은 차단한다.

"""ReDoS-guarded regular expression compilation utility using stdlib regex AST analysis."""

from __future__ import annotations

import re
from dataclasses import dataclass
from re import Match, Pattern
from typing import Any

try:
    import re._parser as _re_parser  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - Python 3.9/3.10 fallback
    import sre_parse as _re_parser  # type: ignore[no-redef]

__all__ = [
    "compile_safe_regex",
    "compile_safe_symbol_regex",
    "safe_regex_search",
]

_MAX_SAFE_REGEX_LEN = 128
_MAX_VARIABLE_QUANTIFIERS = 8
_MAX_UNBOUNDED_QUANTIFIERS = 1
_MAX_BRANCH_NODES = 2
_MAX_BRANCH_ALTERNATIVES = 8
_MAX_STATE_BUDGET = 256
_MAX_STATE_BUDGET_WITH_UNBOUNDED = 16
_MAX_MATCH_INPUT_LEN = 256
_MAXREPEAT = getattr(_re_parser, "MAXREPEAT", 4294967295)
_REPEAT_OPS = tuple(
    op
    for op in (
        _re_parser.MAX_REPEAT,
        _re_parser.MIN_REPEAT,
        getattr(_re_parser, "POSSESSIVE_REPEAT", None),
    )
    if op is not None
)
_ATOMIC_GROUP_OP = getattr(_re_parser, "ATOMIC_GROUP", None)
_BACKREF_OPS = (_re_parser.GROUPREF, _re_parser.GROUPREF_EXISTS)
_ASSERT_OPS = (_re_parser.ASSERT, _re_parser.ASSERT_NOT)


@dataclass
class _AstBudget:
    """Mutable complexity counters accumulated during regex AST traversal."""

    var_quantifiers: int = 0
    unbounded_quantifiers: int = 0
    branch_nodes: int = 0
    state_budget: int = 1

    def check_limits(self, field_name: str) -> None:
        if self.var_quantifiers > _MAX_VARIABLE_QUANTIFIERS:
            raise ValueError(f"{field_name} pattern rejected: excessive quantifiers risk ReDoS")
        if self.unbounded_quantifiers > _MAX_UNBOUNDED_QUANTIFIERS:
            raise ValueError(
                f"{field_name} pattern rejected: multiple unbounded quantifiers risk ReDoS"
            )
        if self.branch_nodes > _MAX_BRANCH_NODES:
            raise ValueError(f"{field_name} pattern rejected: chained alternations risk ReDoS")
        budget_cap = (
            _MAX_STATE_BUDGET_WITH_UNBOUNDED if self.unbounded_quantifiers > 0 else _MAX_STATE_BUDGET
        )
        if self.state_budget > budget_cap:
            raise ValueError(f"{field_name} pattern rejected: combinatorial backtracking risks ReDoS")


def _validate_repeat_node(
    av: Any,
    *,
    in_repeat: bool,
    field_name: str,
    budget: _AstBudget,
) -> None:
    min_count, max_count, subpattern = av
    is_variable = min_count != max_count
    if in_repeat and (is_variable or max_count > 1):
        raise ValueError(f"{field_name} pattern rejected: nested quantifiers risk ReDoS")
    if is_variable:
        budget.var_quantifiers += 1
        if max_count == _MAXREPEAT:
            budget.unbounded_quantifiers += 1
        else:
            budget.state_budget *= (max_count - min_count) + 1
        budget.check_limits(field_name)
    _validate_ast(
        subpattern,
        in_repeat=in_repeat or max_count > 1,
        field_name=field_name,
        budget=budget,
    )


def _validate_branch_node(
    av: Any,
    *,
    in_repeat: bool,
    field_name: str,
    budget: _AstBudget,
) -> None:
    if in_repeat:
        raise ValueError(f"{field_name} pattern rejected: alternation inside quantifier risks ReDoS")
    branches = av[1]
    if len(branches) > _MAX_BRANCH_ALTERNATIVES:
        raise ValueError(f"{field_name} pattern rejected: excessive alternation branches risk ReDoS")
    budget.branch_nodes += 1
    budget.state_budget *= max(1, len(branches))
    budget.check_limits(field_name)
    for branch in branches:
        _validate_ast(branch, in_repeat=False, field_name=field_name, budget=budget)


def _validate_node(
    op: Any,
    av: Any,
    *,
    in_repeat: bool,
    field_name: str,
    budget: _AstBudget,
) -> None:
    if op in _BACKREF_OPS:
        raise ValueError(f"{field_name} pattern rejected: backreferences risk ReDoS")
    if op in _REPEAT_OPS:
        _validate_repeat_node(av, in_repeat=in_repeat, field_name=field_name, budget=budget)
        return
    if op == _re_parser.SUBPATTERN:
        _validate_ast(av[3], in_repeat=in_repeat, field_name=field_name, budget=budget)
        return
    if _ATOMIC_GROUP_OP is not None and op == _ATOMIC_GROUP_OP:
        _validate_ast(av, in_repeat=in_repeat, field_name=field_name, budget=budget)
        return
    if op == _re_parser.BRANCH:
        _validate_branch_node(av, in_repeat=in_repeat, field_name=field_name, budget=budget)
        return
    if op in _ASSERT_OPS:
        if in_repeat:
            raise ValueError(f"{field_name} pattern rejected: lookaround inside quantifier risks ReDoS")
        _validate_ast(av[1], in_repeat=False, field_name=field_name, budget=budget)


def _validate_ast(
    subpattern: Any,
    *,
    in_repeat: bool,
    field_name: str,
    budget: _AstBudget,
) -> None:
    for op, av in subpattern:
        _validate_node(op, av, in_repeat=in_repeat, field_name=field_name, budget=budget)


def compile_safe_regex(
    pattern: str,
    max_length: int = _MAX_SAFE_REGEX_LEN,
    *,
    field_name: str = "pattern",
) -> Pattern[str]:
    """Validate and compile an untrusted regular expression with AST ReDoS bounds (EC-11)."""  # ---- 1
    if not isinstance(pattern, str):
        raise TypeError(f"{field_name} must be a string")
    if len(pattern) > max_length:
        raise ValueError(f"{field_name} pattern exceeds {max_length} characters")
    try:
        parsed = _re_parser.parse(pattern)
    except re.error as exc:
        raise ValueError(f"Invalid {field_name} regular expression: {exc}") from exc
    _validate_ast(parsed, in_repeat=False, field_name=field_name, budget=_AstBudget())
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"Invalid {field_name} regular expression: {exc}") from exc


def compile_safe_symbol_regex(
    pattern: str,
    max_length: int = _MAX_SAFE_REGEX_LEN,
    *,
    field_name: str = "focus_symbol",
) -> Pattern[str]:
    """Compile a symbol filter regex with ReDoS protection and configurable field label."""
    return compile_safe_regex(pattern, max_length=max_length, field_name=field_name)


def safe_regex_search(
    compiled: Pattern[str],
    text: str,
    *,
    max_input_len: int = _MAX_MATCH_INPUT_LEN,
) -> Match[str] | None:
    """Execute regex search on a length-bounded prefix to cap worst-case match time."""
    if not isinstance(text, str):
        return None
    return compiled.search(text[:max_input_len])


# ======== 노트 ========
# 1 AST 기반 ReDoS 안전 정규식 컴파일러
#   설명: 길이 상한(128자)·re._parser/sre_parse AST 기반 중첩 수량자/반복 내부 선택·전후방탐색/역참조/가변 수량자 상한 차단·re.error→ValueError 변환을 범용 field_name으로 제공한다.
#   관련: kray/runtime/diagnostics_builder.py, kray/symbolicator/symbolicator.py, test_unit_transport_and_sla.py
#   개념: OWASP ReDoS / CWE-1333, ISO/IEC/IEEE 29119-4:2021, 클린 소프트웨어(DIP/SRP)
