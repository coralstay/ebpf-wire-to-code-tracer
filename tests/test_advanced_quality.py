#!/usr/bin/env python3
# ---
# title: test_advanced_quality
# description: Phase 1B 고급 품질 검증 7종(AST 변이·Stateful·Metamorphic·Differential·Pairwise·Fault·Concurrency) 및 아키텍처 피트니스 테스트
# authors: [antigravity]
# license: GPL-2.0-only
# status: draft
# created_date: '2026-12-12'
# updated_date: '2026-12-13'
# ---
# [왜] 기존 단위·회귀·기본 PBT만으로는 경계 조건 변이 누락, 상태 전이 순서 결함,
#   동시성 레이스, 시그널/권한 장애, 아키텍처 퇴행을 자동 차단할 수 없다. 고급 테스트 7종과
#   자동 아키텍처 피트니스 함수를 통합 구축하고, 6종 연산자(CMP/BOOL/NOT/RET/BRANCH/CONST)·
#   타임아웃 기반 실저장소 단위 테스트 MetaPathFinder 변이 게이트로 검증한다
#   (소프트웨어 아키텍처 The Hard Parts, 리팩터링 2판, Code Complete 2,
#   데이터 중심 어플리케이션 설계, 유닛 테스팅 단위 테스트, Papadakis et al. arXiv:1808.05969,
#   ISTQB CTFL v4.0.1, ISO/IEC/IEEE 29119-4, OWASP ReDoS/CWE-1333, RFC 5481/8239/9113/8446/8259/6335).
# [동작] 입력: 리팩터링된 kray/* 서브패키지 및 루트 파사드 CLI → 처리: 실저장소 단위 테스트 기반
#   6종 연산자 AST 변이 Kill Rate 측정(>=85%), Stateful FSM, Metamorphic, Differential(C/struct/Py3.9),
#   Pairwise, Fault/Signal Chaos, Concurrency/TOCTOU, Architectural Fitness 검증 → 출력: unittest/pytest 결과.
# [확인] python3 -B -m unittest test_advanced_quality.py, pytest+Hypothesis 및 ruff/source-header 검증 통과.
# [한계] 샌드박스 정책상 실제 TCP bind/원격 SSH 테스트는 인프로세스 RestRequestProcessor 및
#   로컬 서브프로세스/C 컴파일 오라클로 대체 검증한다.

"""Advanced 7-suite quality verification and automated Architectural Fitness Functions."""

from __future__ import annotations

import ast
import concurrent.futures
import contextlib
import copy
import ctypes
import importlib.abc
import importlib.machinery
import io
import ipaddress
import json
import os
import pty
import random
import re
import select
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import warnings
from collections import OrderedDict
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest import mock

ROOT_DIR = Path(__file__).resolve().parent.parent
TESTS_DIR = ROOT_DIR / "tests"
for _p in (str(ROOT_DIR), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

try:
    from hypothesis import HealthCheck, settings
    from hypothesis import strategies as st
    from hypothesis.stateful import (
        RuleBasedStateMachine,
        invariant,
        rule,
        run_state_machine_as_test,
    )

    HAS_HYPOTHESIS = True
except ImportError:
    HAS_HYPOTHESIS = False

import kray.proto as kpd
from kray.abi import (
    FLAG_STRIPPED_SYMBOL,
    FLAG_TCP_PSH,
    FLAG_TCP_RST,
    KRAY_EVENT_STRUCT,
    LAYER_EGRESS_NIC,
    LAYER_INGRESS_NIC,
    LAYER_KERNEL_NET,
    LAYER_USER_ENTRY,
    LAYER_USER_FUNC,
    OSI_L2_DATALINK,
    OSI_L3_IP,
    OSI_L4_SOCKET,
    OSI_L4_TCP,
    KrayEvent,
    compute_runtime_rel_offset,
    compute_uprobe_file_offset,
    extract_tcp_wire_flags,
    make_event,
)
from kray.cli.trace_args import (
    build_probe_url,
    parse_remote_trace_args,
    parse_trace_cli_args,
    parse_trace_cli_options,
)
from kray.correlator import RequestCorrelator
from kray.gateway import MCPGatewayServer, RestRequestProcessor, RuntimeStateStore
from kray.gateway.tui import _tui_export_html
from kray.proto import (
    dissect_dns,
    dissect_frame,
    dissect_ipv6,
    dissect_mqtt,
    dissect_postgres,
    dissect_redis,
)
from kray.render import render_graphviz_dot_and_svg, render_interactive_dashboard_html
from kray.runtime.live_capture import parse_live_jsonl_events
from kray.sla.bpf_introspect import SysctlGuard
from kray.sla.openloop_stats import compute_prog_deltas, summarize_openloop_latencies_ns
from kray.transport.cache_store import (
    BoundedLruCache,
    atomic_write_text,
    get_disk_cache_dir,
    read_safe_cache_text,
)
from kray.transport.cli_policy import (
    ColorPolicy,
    run_with_clean_sigpipe,
)
from kray.transport.safe_regex import compile_safe_regex, compile_safe_symbol_regex
from kray.transport.ssh_transport import get_private_ssh_control_dir
from tests import _agent_compat as tracer_agent

# ==============================================================================
# Shared Pure AST Mutation Engine (Stdlib-Only, In-Memory)
# ==============================================================================
_CMP_MUTATIONS: dict[type[ast.cmpop], type[ast.cmpop]] = {
    ast.Lt: ast.LtE,
    ast.LtE: ast.Lt,
    ast.Gt: ast.GtE,
    ast.GtE: ast.Gt,
    ast.Eq: ast.NotEq,
    ast.NotEq: ast.Eq,
    ast.In: ast.NotIn,
    ast.NotIn: ast.In,
    ast.Is: ast.IsNot,
    ast.IsNot: ast.Is,
}


def _preorder_ast_nodes(tree: ast.AST) -> list[ast.AST]:
    """Return every AST node in deterministic preorder DFS traversal."""
    ordered: list[ast.AST] = []

    def _visit(node: ast.AST) -> None:
        ordered.append(node)
        for child in ast.iter_child_nodes(node):
            _visit(child)

    _visit(tree)
    return ordered


def _build_parent_index_map(nodes: list[ast.AST]) -> dict[int, tuple[int, str, int | None]]:
    id_to_idx = {id(n): i for i, n in enumerate(nodes)}
    parent_map: dict[int, tuple[int, str, int | None]] = {}
    for p_idx, parent in enumerate(nodes):
        for field_name, val in ast.iter_fields(parent):
            if isinstance(val, ast.AST):
                parent_map[id_to_idx[id(val)]] = (p_idx, field_name, None)
            elif isinstance(val, list):
                for list_i, elem in enumerate(val):
                    if isinstance(elem, ast.AST):
                        parent_map[id_to_idx[id(elem)]] = (p_idx, field_name, list_i)
    return parent_map


def _collect_target_func_nodes(tree: ast.AST, func_names: set[str] | None) -> list[ast.FunctionDef]:
    """Collect target FunctionDef nodes in deterministic preorder DFS order."""
    return [
        node
        for node in _preorder_ast_nodes(tree)
        if isinstance(node, ast.FunctionDef) and (func_names is None or node.name in func_names)
    ]


def _iter_mutation_sites_for_func(fn_node: ast.FunctionDef) -> list[tuple[int, str, int]]:
    """Collect 6-operator AST mutation sites (CMP/BOOL/NOT/RET/BRANCH/CONST) in deterministic preorder DFS."""
    sites: list[tuple[int, str, int]] = []
    nodes = _preorder_ast_nodes(fn_node)
    parent_map = _build_parent_index_map(nodes)
    id_to_idx = {id(n): i for i, n in enumerate(nodes)}
    site_idx = 0
    for child in nodes:
        if isinstance(child, ast.Compare) and len(child.ops) == 1 and type(child.ops[0]) in _CMP_MUTATIONS:
            sites.append((site_idx, "CMP", 0))
            site_idx += 1
        elif isinstance(child, ast.BoolOp) and isinstance(child.op, (ast.And, ast.Or)):
            sites.append((site_idx, "BOOL", 0))
            site_idx += 1
        elif isinstance(child, ast.UnaryOp) and isinstance(child.op, ast.Not):
            sites.append((site_idx, "NOT", 0))
            site_idx += 1
        elif isinstance(child, ast.Return) and child.value is not None and not (
            isinstance(child.value, ast.Constant) and child.value.value is None
        ):
            sites.append((site_idx, "RET", 0))
            site_idx += 1
        elif isinstance(child, (ast.If, ast.IfExp)):
            sites.append((site_idx, "BRANCH", 0))
            site_idx += 1
        elif isinstance(child, ast.Constant) and type(child.value) is int:
            g_idx = id_to_idx[id(child)]
            parent_info = parent_map.get(g_idx)
            parent = nodes[parent_info[0]] if parent_info is not None else None
            if not isinstance(parent, ast.Expr):
                sites.append((site_idx, "CONST", 1))
                sites.append((site_idx, "CONST", -1))
                site_idx += 1
    return sites


def _collect_mutation_sites(source: str, func_names: set[str] | None = None) -> list[tuple[str, int, str, int]]:
    """Return list of (func_name, local_site_index, operator_kind, const_delta) in preorder DFS order."""  # ---- 1
    tree = ast.parse(source)
    sites: list[tuple[str, int, str, int]] = []
    for fn_node in _collect_target_func_nodes(tree, func_names):
        for local_idx, kind, delta in _iter_mutation_sites_for_func(fn_node):
            sites.append((fn_node.name, local_idx, kind, delta))
    return sites


def _is_mutation_site(
    child: ast.AST,
    all_nodes: list[ast.AST],
    parent_map: dict[int, tuple[int, str, int | None]],
    id_to_global: dict[int, int],
) -> bool:
    if isinstance(child, ast.Compare) and len(child.ops) == 1 and type(child.ops[0]) in _CMP_MUTATIONS:
        return True
    if isinstance(child, ast.BoolOp) and isinstance(child.op, (ast.And, ast.Or)):
        return True
    if isinstance(child, ast.UnaryOp) and isinstance(child.op, ast.Not):
        return True
    if isinstance(child, ast.Return) and child.value is not None and not (
        isinstance(child.value, ast.Constant) and child.value.value is None
    ):
        return True
    if isinstance(child, (ast.If, ast.IfExp)):
        return True
    if isinstance(child, ast.Constant) and type(child.value) is int:
        parent_info = parent_map.get(id_to_global[id(child)])
        parent = all_nodes[parent_info[0]] if parent_info is not None else None
        return not isinstance(parent, ast.Expr)
    return False


def _mutate_ast_node_in_place(
    child: ast.AST,
    all_nodes: list[ast.AST],
    parent_map: dict[int, tuple[int, str, int | None]],
    id_to_global: dict[int, int],
    const_delta: int,
) -> None:
    if isinstance(child, ast.Compare):
        child.ops[0] = _CMP_MUTATIONS[type(child.ops[0])]()
        return
    if isinstance(child, ast.BoolOp):
        child.op = ast.Or() if isinstance(child.op, ast.And) else ast.And()
        return
    if isinstance(child, ast.UnaryOp):
        p_idx, field_name, list_i = parent_map[id_to_global[id(child)]]
        replacement = ast.copy_location(child.operand, child)
        parent = all_nodes[p_idx]
        if list_i is None:
            setattr(parent, field_name, replacement)
        else:
            getattr(parent, field_name)[list_i] = replacement
        return
    if isinstance(child, ast.Return) and child.value is not None:
        if isinstance(child.value, ast.Constant) and isinstance(child.value.value, bool):
            child.value = ast.copy_location(ast.Constant(value=not child.value.value), child.value)
        else:
            child.value = ast.copy_location(ast.Constant(value=None), child.value)
        return
    if isinstance(child, (ast.If, ast.IfExp)):
        child.test = ast.copy_location(ast.UnaryOp(op=ast.Not(), operand=child.test), child.test)
        return
    if isinstance(child, ast.Constant) and type(child.value) is int:
        child.value = child.value + const_delta


def _apply_single_mutation(tree: ast.AST, func_name: str, target_idx: int, const_delta: int = 0) -> ast.AST:
    """Apply exactly one 6-operator AST mutation using identical preorder DFS indexing."""
    mutated = copy.deepcopy(tree)
    all_nodes = _preorder_ast_nodes(mutated)
    parent_map = _build_parent_index_map(all_nodes)
    id_to_global = {id(n): i for i, n in enumerate(all_nodes)}
    for fn_node in _collect_target_func_nodes(mutated, {func_name}):
        site_idx = 0
        for child in _preorder_ast_nodes(fn_node):
            if not _is_mutation_site(child, all_nodes, parent_map, id_to_global):
                continue
            if site_idx == target_idx:
                _mutate_ast_node_in_place(child, all_nodes, parent_map, id_to_global, const_delta)
                return ast.fix_missing_locations(mutated)
            site_idx += 1
    return mutated


class _InMemoryMutantLoader(importlib.abc.Loader):
    def __init__(self, tree: ast.Module, file_path: Path) -> None:
        self._tree = tree
        self._file_path = file_path

    def create_module(self, spec: importlib.machinery.ModuleSpec) -> Any:
        return None

    def exec_module(self, module: Any) -> None:
        exec(compile(self._tree, str(self._file_path), "exec"), module.__dict__)  # noqa: S102


class _InMemoryMutantFinder(importlib.abc.MetaPathFinder):
    def __init__(self, mod_name: str, tree: ast.Module, file_path: Path) -> None:
        self._mod_name = mod_name
        self._tree = tree
        self._file_path = file_path

    def find_spec(self, fullname: str, path: Any, target: Any = None) -> importlib.machinery.ModuleSpec | None:
        if fullname == self._mod_name:
            return importlib.machinery.ModuleSpec(
                fullname,
                _InMemoryMutantLoader(self._tree, self._file_path),
                origin=str(self._file_path),
            )
        return None


def _sample_sites_deterministically(
    sites: list[tuple[str, int, str, int]],
    max_mutants: int | None,
) -> list[tuple[str, int, str, int]]:
    if max_mutants is None or len(sites) <= max_mutants:
        return sites
    step = len(sites) / max_mutants
    return [sites[int(i * step)] for i in range(max_mutants)]


class _FastStopTestResult(unittest.TestResult):
    def addError(self, test: Any, err: Any) -> None:
        super().addError(test, err)
        self.shouldStop = True

    def addFailure(self, test: Any, err: Any) -> None:
        super().addFailure(test, err)
        self.shouldStop = True


def _run_unittest_specs_fast_stop(test_specs: list[str]) -> bool:
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()
    for spec in test_specs:
        suite.addTests(loader.loadTestsFromName(spec))
    res = _FastStopTestResult()
    suite.run(res)
    return res.wasSuccessful()


class _ModuleImportSandbox:
    _MISSING = object()

    def __init__(self, mod_name: str, reload_modules: tuple[str, ...]) -> None:
        self._parent_pkg, _, self._leaf_attr = mod_name.rpartition(".")
        self._tracked_names = (mod_name, *reload_modules)
        self._saved_modules = {name: sys.modules.get(name) for name in self._tracked_names}
        self._saved_parent_attr = (
            getattr(sys.modules[self._parent_pkg], self._leaf_attr, self._MISSING)
            if self._parent_pkg in sys.modules
            else self._MISSING
        )

    def purge(self) -> None:
        if self._parent_pkg and self._parent_pkg in sys.modules:
            parent_mod = sys.modules[self._parent_pkg]
            if hasattr(parent_mod, self._leaf_attr):
                delattr(parent_mod, self._leaf_attr)
        for name in self._tracked_names:
            sys.modules.pop(name, None)

    def restore(self) -> None:
        for name, orig_mod in self._saved_modules.items():
            if orig_mod is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = orig_mod
        if self._parent_pkg and self._parent_pkg in sys.modules:
            parent_mod = sys.modules[self._parent_pkg]
            if self._saved_parent_attr is self._MISSING:
                if hasattr(parent_mod, self._leaf_attr):
                    delattr(parent_mod, self._leaf_attr)
            else:
                setattr(parent_mod, self._leaf_attr, self._saved_parent_attr)


def _run_single_mutant_with_timeout(
    finder: _InMemoryMutantFinder,
    test_specs: list[str],
    timeout_sec: float,
) -> bool:
    sys.meta_path.insert(0, finder)
    try:
        signal.setitimer(signal.ITIMER_REAL, timeout_sec)
        try:
            with (
                warnings.catch_warnings(),
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                warnings.simplefilter("ignore", DeprecationWarning)
                return _run_unittest_specs_fast_stop(test_specs)
        except Exception:  # noqa: BLE001
            return False
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0.0)
    except TimeoutError:
        signal.setitimer(signal.ITIMER_REAL, 0.0)
        return False
    finally:
        if finder in sys.meta_path:
            sys.meta_path.remove(finder)


def _on_mutant_alarm(_signum: int, _frame: Any) -> None:
    raise TimeoutError("Real-suite mutant exceeded per-mutant timeout")


def _evaluate_real_suite_mutants(
    rel_module_path: str,
    test_specs: list[str],
    *,
    reload_modules: tuple[str, ...],
    max_mutants: int | None = 60,
    timeout_sec: float = 2.0,
) -> tuple[int, int, list[str], set[str]]:
    """Run MetaPathFinder 6-operator AST mutations (CMP/BOOL/NOT/RET/BRANCH/CONST) with per-mutant timeouts against real unittest suites."""
    file_path = (ROOT_DIR / rel_module_path).resolve()
    mod_name = ".".join(Path(rel_module_path).with_suffix("").parts)
    source = file_path.read_text(encoding="utf-8")
    base_tree = ast.parse(source)
    base_dump = ast.dump(base_tree)
    sites = _sample_sites_deterministically(_collect_mutation_sites(source, None), max_mutants)
    operators_seen = {kind for _, _, kind, _ in sites}

    sandbox = _ModuleImportSandbox(mod_name, reload_modules)
    prev_handler = signal.signal(signal.SIGALRM, _on_mutant_alarm)
    killed = 0
    survivors: list[str] = []
    try:
        sandbox.purge()
        if not _run_unittest_specs_fast_stop(test_specs):
            raise AssertionError(f"Unmutated baseline test suite failed for {rel_module_path}")

        for fn_name, site_idx, kind, delta in sites:
            mut_tree = _apply_single_mutation(base_tree, fn_name, site_idx, delta)
            ast.fix_missing_locations(mut_tree)
            if ast.dump(mut_tree) == base_dump:
                raise AssertionError(f"Silent no-op mutant at {rel_module_path}:{fn_name}[#{site_idx}:{kind}]")
            sandbox.purge()
            finder = _InMemoryMutantFinder(mod_name, mut_tree, file_path)
            if _run_single_mutant_with_timeout(finder, test_specs, timeout_sec):
                survivors.append(f"{Path(rel_module_path).name}:{fn_name}[#{site_idx}:{kind}]")
            else:
                killed += 1
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0.0)
        signal.signal(signal.SIGALRM, prev_handler)
        sandbox.restore()
    return killed, len(sites), survivors, operators_seen


# ==============================================================================
# 1. AST Mutation Testing (6-Operator MetaPathFinder Real-Suite Gate >= 85%)
# ==============================================================================
class TestAstMutationKillRate(unittest.TestCase):
    """Suite 1: 6-operator AST Mutation Testing directly against real imported repository test suites."""

    def test_ast_mutation_kill_rate_at_least_85_percent(self) -> None:
        """Gate high-risk S09 ABI, Proto, and SLA modules directly against real imported unit tests (>= 85%)."""
        s09_targets: list[tuple[str, list[str], tuple[str, ...]]] = [
            (
                "kray/abi/metadata_decoder.py",
                ["test_unit_abi_proto_symbolicator.TestAbiEvents.test_metadata_decoder_all_layers_and_ec10_bit_collision"],
                ("test_unit_abi_proto_symbolicator",),
            ),
            (
                "kray/abi/events.py",
                ["test_unit_abi_proto_symbolicator.TestAbiEvents"],
                ("test_unit_abi_proto_symbolicator", "kray.abi.metadata_decoder"),
            ),
            (
                "kray/sla/openloop_stats.py",
                ["test_unit_transport_and_sla.TestSlaRunnerOpenloopScorecardAndIntrospect.test_openloop_stats_boundaries_ec23_ec24_ec25_ec26"],
                ("test_unit_transport_and_sla",),
            ),
            (
                "kray/proto/detector.py",
                ["test_unit_abi_proto_symbolicator.TestProtoL7DataAndDetector.test_detector_magic_overrides_port_heuristics_and_dissect_frame"],
                ("test_unit_abi_proto_symbolicator",),
            ),
            (
                "kray/proto/dissectors_l7_web.py",
                ["test_unit_abi_proto_symbolicator.TestProtoL2L4StorageWebModelsFormatter.test_dissectors_l7_web_models_and_formatter_golden"],
                ("test_unit_abi_proto_symbolicator",),
            ),
            (
                "kray/sla/harness_runner.py",
                ["test_unit_transport_and_sla.TestSlaRunnerOpenloopScorecardAndIntrospect.test_harness_runner_and_all_three_pillars"],
                ("test_unit_transport_and_sla",),
            ),
        ]
        total_killed = 0
        total_mutants = 0
        seen_ops: set[str] = set()
        for rel_path, test_specs, reload_mods in s09_targets:
            killed, total, survivors, ops = _evaluate_real_suite_mutants(
                rel_path, test_specs, reload_modules=reload_mods, max_mutants=60, timeout_sec=2.0
            )
            self.assertGreater(total, 0, f"No mutants generated for {rel_path}")
            seen_ops.update(ops)
            rate = (killed / total) * 100.0
            total_killed += killed
            total_mutants += total
            self.assertGreaterEqual(
                rate,
                85.0,
                f"{rel_path} real-suite kill rate {rate:.1f}% ({killed}/{total}) < 85%; survivors={survivors[:10]}",
            )
        self.assertEqual(seen_ops, {"CMP", "BOOL", "NOT", "RET", "BRANCH", "CONST"})
        self.assertGreaterEqual((total_killed / total_mutants) * 100.0, 85.0)
        self.assertGreaterEqual(total_mutants, 200)

    def test_real_suite_metapath_mutation_kill_rate_s10_modules(self) -> None:
        """Gate high-risk transport, gateway, runtime, render, correlator, and CLI modules against real unit tests (>= 85%)."""
        s10_targets: list[tuple[str, list[str], tuple[str, ...]]] = [
            (
                "kray/transport/safe_regex.py",
                ["test_unit_transport_and_sla.TestTransportCliPolicySafeRegexAndSsh.test_safe_regex_exact_128_boundary_and_types"],
                ("test_unit_transport_and_sla",),
            ),
            (
                "kray/transport/cli_policy.py",
                [
                    "test_unit_transport_and_sla.TestTransportCliPolicySafeRegexAndSsh.test_color_policy_and_parse_args_posix",
                    "test_unit_transport_and_sla.TestTransportCliPolicySafeRegexAndSsh.test_xdg_resolver_rejects_existing_relative_dirs",
                    "test_unit_transport_and_sla.TestTransportCliPolicySafeRegexAndSsh.test_run_with_clean_sigpipe_exit_codes_and_signals",
                ],
                ("test_unit_transport_and_sla",),
            ),
            (
                "kray/transport/cache_store.py",
                ["test_unit_transport_and_sla.TestTransportCacheStore"],
                ("test_unit_transport_and_sla",),
            ),
            (
                "kray/gateway/rest_server.py",
                ["test_unit_runtime_gateway_correlator.TestGatewayRestStateAndMcp.test_rest_server_content_length_json_and_all_routes"],
                ("test_unit_runtime_gateway_correlator",),
            ),
            (
                "kray/gateway/state_store.py",
                ["test_unit_runtime_gateway_correlator.TestGatewayRestStateAndMcp.test_state_store_security_guards_bva_wait_and_c_harness_sync"],
                ("test_unit_runtime_gateway_correlator",),
            ),
            (
                "kray/gateway/mcp_server.py",
                ["test_unit_runtime_gateway_correlator.TestGatewayRestStateAndMcp.test_mcp_server_redos_jsonrpc_config_and_capture_paths"],
                ("test_unit_runtime_gateway_correlator",),
            ),
            (
                "kray/symbolicator/proc_maps.py",
                ["test_unit_abi_proto_symbolicator.TestSymbolicatorAndElfParser.test_proc_maps_disassembler_source_extractor_and_toolchain"],
                ("test_unit_abi_proto_symbolicator",),
            ),
            (
                "kray/runtime/comparison.py",
                ["test_unit_runtime_gateway_correlator.TestRuntimeComparisonLayerMetricsAndCaptureParser.test_comparison_cwe22_confinement_masking_and_boundaries"],
                ("test_unit_runtime_gateway_correlator",),
            ),
            (
                "kray/runtime/port_discovery.py",
                ["test_unit_runtime_gateway_correlator.TestRenderRuntimeCorrelatorCliAndGuards.test_port_discovery_bva_bool_guard_proc_and_lsof"],
                ("test_unit_runtime_gateway_correlator",),
            ),
            (
                "kray/runtime/pipeline.py",
                ["test_unit_runtime_gateway_correlator.TestRenderRuntimeCorrelatorCliAndGuards.test_sim_correlator_pipeline_krayctl_main_and_security_guards"],
                ("test_unit_runtime_gateway_correlator",),
            ),
            (
                "kray/render/text_exporters.py",
                ["test_unit_runtime_gateway_correlator.TestRenderDashboardAndTextExporters.test_text_exporters_mermaid_flamegraph_sanitizers_and_matrix"],
                ("test_unit_runtime_gateway_correlator",),
            ),
            (
                "kray/correlator/request_correlator.py",
                ["test_unit_runtime_gateway_correlator.TestCorrelatorAndCliTraceArgs.test_request_correlator_shadow_stack_egress_ec17_and_expiry_boundaries"],
                ("test_unit_runtime_gateway_correlator",),
            ),
            (
                "kray/cli/krayctl_main.py",
                ["test_unit_runtime_gateway_correlator.TestRenderRuntimeCorrelatorCliAndGuards.test_sim_correlator_pipeline_krayctl_main_and_security_guards"],
                ("test_unit_runtime_gateway_correlator",),
            ),
        ]
        for rel_path, test_specs, reload_mods in s10_targets:
            killed, total, survivors, _ = _evaluate_real_suite_mutants(
                rel_path, test_specs, reload_modules=reload_mods, max_mutants=45, timeout_sec=2.0
            )
            self.assertGreater(total, 0, f"No mutants generated for {rel_path}")
            rate = (killed / total) * 100.0
            self.assertGreaterEqual(
                rate,
                85.0,
                f"{rel_path} real-suite kill rate {rate:.1f}% ({killed}/{total}) < 85%; survivors={survivors[:10]}",
            )


# ==============================================================================
# 2. Stateful / Model-Based Testing (Hypothesis RuleBasedStateMachine + Fallback)
# ==============================================================================
class TestStatefulModelBased(unittest.TestCase):
    """Suite 2: Stateful model-based testing for Correlator, MCP FSM, SysctlGuard, and LRU Cache."""

    def test_st01_request_correlator_state_machine(self) -> None:
        """ST-01: RequestCorrelator invariants across arbitrary interleaved ingest/flush/snapshot sequences."""
        if HAS_HYPOTHESIS:
            self._run_correlator_hypothesis_sm()
        else:
            self._run_correlator_stdlib_sm()

    def _run_correlator_hypothesis_sm(self) -> None:
        class CorrelatorSM(RuleBasedStateMachine):
            def __init__(self) -> None:
                super().__init__()
                self.max_comp = 6
                self.max_act = 8
                self.corr = RequestCorrelator(
                    grace_window_ms=10.0,
                    max_completed_traces=self.max_comp,
                    max_active_buffers=self.max_act,
                )
                self.clock = 1_000_000_000

            @rule(req_id=st.integers(min_value=1, max_value=20), layer=st.integers(min_value=1, max_value=5))
            def ingest_non_egress(self, req_id: int, layer: int) -> None:
                self.clock += 500_000
                self.corr.ingest(make_event(req_id=req_id, timestamp=self.clock, duration_ns=100, layer_type=layer))

            @rule(req_id=st.integers(min_value=1, max_value=20))
            def ingest_egress(self, req_id: int) -> None:
                self.clock += 500_000
                self.corr.ingest(
                    make_event(
                        req_id=req_id,
                        timestamp=self.clock,
                        duration_ns=100,
                        layer_type=LAYER_EGRESS_NIC,
                        call_depth=OSI_L2_DATALINK,
                        is_return=1,
                    )
                )

            @rule()
            def burst_past_active_cap(self) -> None:
                for offset in range(self.max_act + 2):
                    self.clock += 100_000
                    self.corr.ingest(make_event(req_id=100 + offset, timestamp=self.clock, duration_ns=50, layer_type=LAYER_INGRESS_NIC))

            @rule(advance_ms=st.integers(min_value=1, max_value=25))
            def flush_clock(self, advance_ms: int) -> None:
                self.clock += advance_ms * 1_000_000
                self.corr.flush_expired(current_ts_ns=self.clock)

            @rule()
            def check_cqs_snapshot(self) -> None:
                snap1 = self.corr.snapshot_completed_traces()
                snap2 = self.corr.snapshot_completed_traces()
                assert list(snap1.keys()) == list(snap2.keys())

            @invariant()
            def bounds_and_isolation(self) -> None:
                assert len(self.corr._completed) <= self.max_comp
                assert len(self.corr._buffers) <= self.max_act
                for rid, evs in self.corr.snapshot_completed_traces().items():
                    assert all(int(e.req_id) == rid for e in evs)
                    keys = [(int(e.timestamp), int(e.layer_type), int(e.is_return)) for e in evs]
                    assert keys == sorted(keys)

        run_state_machine_as_test(
            CorrelatorSM,
            settings=settings(max_examples=20, stateful_step_count=25, deadline=None, suppress_health_check=[HealthCheck.too_slow]),
        )

    def _run_correlator_stdlib_sm(self) -> None:
        rng = random.Random(20261212)
        corr = RequestCorrelator(grace_window_ms=10.0, max_completed_traces=6, max_active_buffers=8)
        clock = 1_000_000_000
        for _ in range(200):
            clock += 500_000
            op = rng.choice(("ingest", "egress", "flush", "snap"))
            if op == "ingest":
                corr.ingest(make_event(req_id=rng.randint(1, 20), timestamp=clock, duration_ns=100, layer_type=rng.randint(1, 5)))
            elif op == "egress":
                corr.ingest(
                    make_event(
                        req_id=rng.randint(1, 20),
                        timestamp=clock,
                        duration_ns=100,
                        layer_type=LAYER_EGRESS_NIC,
                        call_depth=OSI_L2_DATALINK,
                        is_return=1,
                    )
                )
            elif op == "flush":
                clock += 15_000_000
                corr.flush_expired(current_ts_ns=clock)
            else:
                self.assertEqual(list(corr.snapshot_completed_traces()), list(corr.snapshot_completed_traces()))
            self.assertLessEqual(len(corr._completed), 6)
            self.assertLessEqual(len(corr._buffers), 8)
        # Explicitly drive active buffers past max_active_buffers=8 before flushing
        for rid in range(100, 112):
            clock += 100_000
            corr.ingest(make_event(req_id=rid, timestamp=clock, duration_ns=50, layer_type=LAYER_INGRESS_NIC))
        self.assertEqual(len(corr._buffers), 8)

    def test_st02_mcp_gateway_jsonrpc_fsm(self) -> None:
        """ST-02: MCP JSON-RPC 2.0 FSM validates epoch monotonicity, notifications, and rejection safety."""
        with tempfile.TemporaryDirectory(prefix="kray_st02_") as td:
            gw = MCPGatewayServer(str(ROOT_DIR / "mock_server"), str(ROOT_DIR / "libcrypto_mock.so"), work_dir=td)
            self.assertIsNone(gw.handle_jsonrpc({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            bad_ver = gw.handle_jsonrpc({"jsonrpc": "1.0", "id": 1, "method": "ping"})
            self.assertEqual(bad_ver["error"]["code"], -32600)
            for step in range(1, 8):
                ok = gw.handle_jsonrpc(
                    {"jsonrpc": "2.0", "id": step, "method": "tools/call", "params": {"name": "ebpf_configure_target", "arguments": {"pid": step * 10, "port": 8000 + step}}}
                )
                payload = json.loads(ok["result"]["content"][0]["text"])
                self.assertEqual(payload["config_epoch"], step)
                # Invalid mutations MUST NOT advance config_epoch
                bad_bool = gw.handle_jsonrpc(
                    {"jsonrpc": "2.0", "id": 100 + step, "method": "tools/call", "params": {"name": "ebpf_configure_target", "arguments": {"pid": True, "port": 8080}}}
                )
                self.assertEqual(bad_bool["error"]["code"], -32602)
                bad_mode = gw.handle_jsonrpc(
                    {"jsonrpc": "2.0", "id": 200 + step, "method": "tools/call", "params": {"name": "ebpf_capture_trace", "arguments": {"mode": "../../etc"}}}
                )
                self.assertEqual(bad_mode["error"]["code"], -32602)
                self.assertEqual(gw.snapshot_runtime_cfg()["config_epoch"], step)

    def test_st03_sysctl_guard_lifo_and_idempotent_restore(self) -> None:
        """ST-03: SysctlGuard restores exact original value on normal exit and on exception."""
        state = {"kernel.bpf_stats_enabled": "0"}
        writes: list[tuple[str, str]] = []

        def fake_read(key: str) -> str:
            return state[key]

        def fake_write(key: str, val: str) -> None:
            state[key] = val
            writes.append((key, val))

        with SysctlGuard("kernel.bpf_stats_enabled", "1", reader=fake_read, writer=fake_write, install_sigterm=False) as guard:
            self.assertEqual(guard.pre_value, "0")
            self.assertEqual(state["kernel.bpf_stats_enabled"], "1")
        self.assertEqual(state["kernel.bpf_stats_enabled"], "0")
        self.assertEqual(writes, [("kernel.bpf_stats_enabled", "1"), ("kernel.bpf_stats_enabled", "0")])

        # Also verify restoration when body raises an exception
        state["kernel.bpf_stats_enabled"] = "1"
        try:
            with SysctlGuard("kernel.bpf_stats_enabled", "1", reader=fake_read, writer=fake_write, install_sigterm=False):
                raise RuntimeError("injected failure")
        except RuntimeError:
            pass
        self.assertEqual(state["kernel.bpf_stats_enabled"], "1")

    def test_st04_bounded_lru_cache_model_equivalence(self) -> None:
        """ST-04: BoundedLruCache matches reference OrderedDict LRU semantics."""
        rng = random.Random(20261213)
        cache: BoundedLruCache[str, int] = BoundedLruCache(max_entries=5)
        model: OrderedDict[str, int] = OrderedDict()
        for step in range(150):
            key = f"k{rng.randint(0, 9)}"
            op = rng.choice(("set", "get", "get", "clear" if step % 40 == 0 else "set"))
            if op == "set":
                cache[key] = step
                model[key] = step
                model.move_to_end(key)
                while len(model) > 5:
                    model.popitem(last=False)
            elif op == "get":
                got = cache.get(key)
                if key in model:
                    model.move_to_end(key)
                    self.assertEqual(got, model[key])
                else:
                    self.assertIsNone(got)
            else:
                cache.clear()
                model.clear()
            self.assertEqual(len(cache), len(model))
            self.assertLessEqual(len(cache), 5)


# ==============================================================================
# 3. Metamorphic Testing
# ==============================================================================
class TestMetamorphicRelations(unittest.TestCase):
    """Suite 3: Metamorphic invariants across SLA stats, dissectors, correlator, BPF deltas, and NO_COLOR."""

    def test_mr01_sla_shift_scale_and_permutation_invariance(self) -> None:
        """MR-01: Shift(+c), positive scale(*k), and permutation metamorphic laws on SLA metrics."""
        base_int = [1_200_000, 3_500_000, 2_100_000, 8_400_000, 4_000_000, 2_700_000, 6_300_000, 1_900_000]
        base_srv = [1_000_000, 3_000_000, 1_800_000, 7_900_000, 3_600_000, 2_400_000, 5_800_000, 1_600_000]
        m0 = summarize_openloop_latencies_ns(base_int, base_srv)

        shift_ns = 12_500_000
        m_shift = summarize_openloop_latencies_ns([x + shift_ns for x in base_int], [x + shift_ns for x in base_srv])
        self.assertAlmostEqual(m_shift["intended_p99_ms"], m0["intended_p99_ms"] + 12.5, places=3)
        self.assertAlmostEqual(m_shift["rfc5481_pdv_p99_ms"], m0["rfc5481_pdv_p99_ms"], places=3)
        self.assertAlmostEqual(m_shift["rfc8239_ipdv_mean_ms"], m0["rfc8239_ipdv_mean_ms"], places=3)

        scale_k = 3
        m_scale = summarize_openloop_latencies_ns([x * scale_k for x in base_int], [x * scale_k for x in base_srv])
        self.assertAlmostEqual(m_scale["intended_p50_ms"], m0["intended_p50_ms"] * scale_k, places=3)
        self.assertAlmostEqual(m_scale["rfc5481_pdv_p99_ms"], m0["rfc5481_pdv_p99_ms"] * scale_k, places=3)
        self.assertAlmostEqual(m_scale["rfc8239_ipdv_mean_ms"], m0["rfc8239_ipdv_mean_ms"] * scale_k, places=3)

        m_perm = summarize_openloop_latencies_ns(list(reversed(base_int)), list(reversed(base_srv)))
        self.assertAlmostEqual(m_perm["intended_p99_ms"], m0["intended_p99_ms"], places=4)
        self.assertAlmostEqual(m_perm["rfc5481_pdv_p99_ms"], m0["rfc5481_pdv_p99_ms"], places=4)

    def test_mr02_dissector_truncation_and_pipelining_stability(self) -> None:
        """MR-02: Truncating any protocol sample never crashes; pipelining frame+frame preserves primary header."""
        for proto_key in ("http1", "http2", "tls", "dns", "redis", "postgres"):
            sample = kpd.build_sample_frame(proto_key)
            base_frame = dissect_frame(sample, proto_hint=proto_key)
            pipe_frame = dissect_frame(sample + sample, proto_hint=proto_key)
            self.assertEqual(base_frame.fields[0].name, pipe_frame.fields[0].name)
            self.assertEqual(base_frame.fields[0].value, pipe_frame.fields[0].value)
            if proto_key == "postgres":
                base_map = {f.name: str(f.value) for f in base_frame.fields}
                pipe_map = {f.name: str(f.value) for f in pipe_frame.fields}
                self.assertEqual(pipe_map["SQL Query"], base_map["SQL Query"])
                self.assertEqual(pipe_map["Pipelined Messages"], "2")
            for cut in (0, 1, 2, len(sample) // 3, len(sample) // 2):
                trunc = dissect_frame(sample[:cut], proto_hint=proto_key)
                self.assertGreaterEqual(len(trunc.fields), 1)

    def test_mr03_correlator_time_shift_and_interleaving_equivalence(self) -> None:
        """MR-03: Shifting all timestamps by +Delta and interleaving requests preserves exact correlated sets."""
        req_a, req_b = 0xAA01, 0xBB02
        evs_a = [make_event(req_a, 1_000_000 + k * 1000, 100, k) for k in range(1, 7)]
        evs_b = [make_event(req_b, 1_000_500 + k * 1000, 200, k) for k in range(1, 7)]

        c_seq = RequestCorrelator()
        for ev in evs_a + evs_b:
            c_seq.ingest(ev)
        c_inter = RequestCorrelator()
        delta = 5_000_000_000
        for ev_a, ev_b in zip(evs_a, evs_b):
            c_inter.ingest(make_event(ev_b.req_id, ev_b.timestamp + delta, ev_b.duration_ns, ev_b.layer_type))
            c_inter.ingest(make_event(ev_a.req_id, ev_a.timestamp + delta, ev_a.duration_ns, ev_a.layer_type))

        d_seq = c_seq.get_completed_traces()
        d_inter = c_inter.get_completed_traces()
        self.assertEqual(set(d_seq.keys()), set(d_inter.keys()))
        for rid in (req_a, req_b):
            self.assertEqual([e.layer_type for e in d_seq[rid]], [e.layer_type for e in d_inter[rid]])

    def test_mr04_bpf_prog_delta_interval_additivity_and_no_color_semantics(self) -> None:
        """MR-04: BPF prog deltas are additive over contiguous intervals; NO_COLOR='' matches unset."""
        s0 = {1: {"name": "xdp_in", "type": "xdp", "run_cnt": 100, "run_time_ns": 5_000}}
        s1 = {1: {"name": "xdp_in", "type": "xdp", "run_cnt": 250, "run_time_ns": 14_000}}
        s2 = {1: {"name": "xdp_in", "type": "xdp", "run_cnt": 500, "run_time_ns": 30_000}}
        d01 = compute_prog_deltas(s0, s1, 1_000_000_000, 4)
        d12 = compute_prog_deltas(s1, s2, 1_000_000_000, 4)
        d02 = compute_prog_deltas(s0, s2, 2_000_000_000, 4)
        self.assertEqual(d01["sum_delta_run_cnt"] + d12["sum_delta_run_cnt"], d02["sum_delta_run_cnt"])
        self.assertEqual(d01["sum_delta_run_time_ns"] + d12["sum_delta_run_time_ns"], d02["sum_delta_run_time_ns"])

        # no-color.org metamorphic check: unset vs "" identical; "1" vs "0" both disable ANSI
        class _FakeTty:
            def isatty(self) -> bool:
                return True

        old_no_color = os.environ.get("NO_COLOR")
        old_term = os.environ.get("TERM")
        try:
            os.environ["TERM"] = "xterm-256color"
            os.environ.pop("NO_COLOR", None)
            p_unset = ColorPolicy.palette_for(_FakeTty())
            os.environ["NO_COLOR"] = ""
            p_empty = ColorPolicy.palette_for(_FakeTty())
            os.environ["NO_COLOR"] = "1"
            p_one = ColorPolicy.palette_for(_FakeTty())
            os.environ["NO_COLOR"] = "0"
            p_any = ColorPolicy.palette_for(_FakeTty())
        finally:
            if old_no_color is None:
                os.environ.pop("NO_COLOR", None)
            else:
                os.environ["NO_COLOR"] = old_no_color
            if old_term is None:
                os.environ.pop("TERM", None)
            else:
                os.environ["TERM"] = old_term
        self.assertEqual(p_unset, p_empty)
        self.assertNotEqual(p_unset.red, "")
        self.assertEqual(p_one, p_any)
        self.assertEqual(p_one.red, "")


# ==============================================================================
# 4. Differential Testing (C Oracle, struct/ipaddress, ELF64, ctypes, Py3.9 vs 3.14)
# ==============================================================================
class TestDifferentialOracles(unittest.TestCase):
    """Suite 4: Differential testing against independent C, struct/ipaddress, ELF64, and Py3.9 oracles."""

    def test_df01_compiled_c_math_oracle_vs_python_openloop_stats(self) -> None:
        """DF-01: Independent compiled C percentile/PDV/IPDV oracle matches kray.sla.openloop_stats."""
        cc_bin = shutil.which("clang") or shutil.which("gcc")
        if not cc_bin:
            self.skipTest("No C compiler available")
        c_oracle = r"""
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
static int cmp_d(const void *a, const void *b) {
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}
static double pct(const double *s, int n, double p) {
    double k = (n - 1) * (p / 100.0);
    int f = (int)floor(k), c = (int)ceil(k);
    if (f == c) return s[f];
    return s[f] + (k - f) * (s[c] - s[f]);
}
int main(void) {
    double raw[6] = {4.2, 1.1, 7.8, 2.5, 5.0, 3.3};
    double ipdv_sum = 0.0;
    for (int i = 1; i < 6; i++) ipdv_sum += fabs(raw[i] - raw[i-1]);
    double s[6]; for (int i = 0; i < 6; i++) s[i] = raw[i];
    qsort(s, 6, sizeof(double), cmp_d);
    double pdv[6]; for (int i = 0; i < 6; i++) pdv[i] = s[i] - s[0];
    printf("%.6f %.6f %.6f\n", pct(s, 6, 99.0), pct(pdv, 6, 99.0), ipdv_sum / 5.0);
    return 0;
}
"""
        with tempfile.TemporaryDirectory(prefix="kray_df01_") as td:
            src = Path(td) / "oracle.c"
            exe = Path(td) / "oracle"
            src.write_text(c_oracle, encoding="utf-8")
            subprocess.run([cc_bin, "-O2", str(src), "-lm", "-o", str(exe)], check=True)
            out = subprocess.check_output([str(exe)], text=True).strip().split()
        c_p99, c_pdv99, c_ipdv = (float(x) for x in out)
        samples_ns = [4_200_000, 1_100_000, 7_800_000, 2_500_000, 5_000_000, 3_300_000]
        py_m = summarize_openloop_latencies_ns(samples_ns, samples_ns)
        self.assertAlmostEqual(py_m["intended_p99_ms"], c_p99, places=4)
        self.assertAlmostEqual(py_m["rfc5481_pdv_p99_ms"], c_pdv99, places=4)
        self.assertAlmostEqual(py_m["rfc8239_ipdv_mean_ms"], c_ipdv, places=4)

    def test_df02_struct_and_ipaddress_oracle_vs_dissectors(self) -> None:
        """DF-02: Independent struct/ipaddress ground truth matches IPv6, DNS, MQTT, Postgres, and Redis dissectors."""
        src_v6 = ipaddress.IPv6Address("2001:db8::10")
        dst_v6 = ipaddress.IPv6Address("2001:db8::20")
        raw_v6 = struct.pack("!IHBB", (6 << 28), 16, 6, 64) + src_v6.packed + dst_v6.packed + (b"\x00" * 16)
        v6_frame = dissect_ipv6(raw_v6)
        v6_map = {f.name: str(f.value) for f in v6_frame.fields}
        self.assertIn(str(src_v6), v6_map["Source IPv6 Address"])
        self.assertIn(str(dst_v6), v6_map["Destination IPv6 Address"])
        self.assertEqual(v6_map["Hop Limit"], "64")

        # MQTT QoS=1 with 2-byte Packet Identifier & QoS=0 without Packet Identifier (EC-08)
        topic = b"kray/metrics"
        mqtt_var = struct.pack("!H", len(topic)) + topic + struct.pack("!H", 0x1234) + b"ok"
        mqtt_raw = bytes([0x32, len(mqtt_var)]) + mqtt_var
        mqtt_map = {f.name: str(f.value) for f in dissect_mqtt(mqtt_raw).fields}
        self.assertEqual(mqtt_map["Topic"], "kray/metrics")
        self.assertEqual(mqtt_map["Packet Identifier"], "4660")
        self.assertEqual(mqtt_map["Payload"], "ok")

        mqtt_q0_var = struct.pack("!H", len(topic)) + topic + b"qos0"
        mqtt_q0_map = {f.name: str(f.value) for f in dissect_mqtt(bytes([0x30, len(mqtt_q0_var)]) + mqtt_q0_var).fields}
        self.assertNotIn("Packet Identifier", mqtt_q0_map)
        self.assertEqual(mqtt_q0_map["Payload"], "qos0")

        # Redis & Postgres differential
        resp_raw = b"*2\r\n$3\r\nGET\r\n$4\r\nkray\r\n"
        self.assertIn("GET kray", {f.name: str(f.value) for f in dissect_redis(resp_raw).fields}["Parsed Command"])
        pg_body = b"SELECT 42\x00"
        pg_raw = b"Q" + struct.pack("!I", 4 + len(pg_body)) + pg_body
        self.assertEqual({f.name: str(f.value) for f in dissect_postgres(pg_raw).fields}["SQL Query"], "SELECT 42")

        # DNS pointer loop vs valid domain
        dns_valid = dissect_dns(kpd.build_sample_frame("dns"))
        self.assertTrue(any("api.cluster.local" in str(f.value) for f in dns_valid.fields))
        dns_loop_raw = struct.pack("!HHHHHH", 0x1111, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c"
        dns_loop_map = {f.name: str(f.value) for f in dissect_dns(dns_loop_raw).fields}
        self.assertEqual(dns_loop_map.get("Compression Warning"), "POINTER_LOOP_DETECTED")

    def test_df03_elf64_offset_math_and_ctypes_vs_struct_abi(self) -> None:
        """DF-03/DF-04: ELF64 offset oracle and ctypes KrayEvent vs struct.Struct bit-exact match."""
        # Synthetic ELF64 PT_LOAD check: st_value=0x21480, p_vaddr=0x20000, p_offset=0x10000 -> 0x11480
        self.assertEqual(compute_uprobe_file_offset(0x21480, 0x20000, 0x10000), 0x11480)
        self.assertEqual(compute_runtime_rel_offset(0x7F00011140, 0x7F00010000, 0x1000), 0x2140)
        # Differential KrayEvent ctypes vs KRAY_EVENT_STRUCT
        ev = make_event(0x1122334455667788, 987654321, 42000, LAYER_KERNEL_NET, call_depth=OSI_L4_TCP, ip=0xABCDEF, pid=42, tid=43, parent_tid=41, src_ip=0x0100007F, dst_ip=0x0200007F, src_port=12345, dst_port=8080, flags=FLAG_TCP_PSH, drop_count=3)
        packed = KRAY_EVENT_STRUCT.pack(
            0x1122334455667788, 0xABCDEF, 987654321, 42000,
            42, 43, 41, 0x0100007F, 0x0200007F, 12345, 8080,
            LAYER_KERNEL_NET, 0, OSI_L4_TCP, FLAG_TCP_PSH, 3,
        )
        self.assertEqual(bytes(ev), packed)
        self.assertEqual(ctypes.sizeof(KrayEvent), 64)

    def test_df05_python39_vs_python314_differential(self) -> None:
        """DF-05: System Python 3.9.6 and current Python 3.14 produce byte-identical CLI outputs."""
        py39 = Path("/usr/bin/python3")
        if not py39.exists() or py39.resolve() == Path(sys.executable).resolve():
            self.skipTest("Distinct /usr/bin/python3 not available")
        env = dict(os.environ, NO_COLOR="1")
        for argv in (
            [str(ROOT_DIR / "bin" / "kray"), "--version"],
            [str(ROOT_DIR / "bin" / "kray"), "proto", "inspect", "http2"],
        ):
            r_cur = subprocess.run([sys.executable, "-B", *argv], capture_output=True, text=True, env=env, check=False)
            r_39 = subprocess.run([str(py39), "-B", *argv], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(r_cur.returncode, 0)
            self.assertEqual(r_39.returncode, 0)
            self.assertEqual(r_cur.stdout, r_39.stdout)
            self.assertEqual(r_cur.stderr, r_39.stderr)


# ==============================================================================
# 5. Combinatorial 2-Way Pairwise Testing
# ==============================================================================
def _all_factor_pairs(factors: list[list[Any]]) -> set[tuple[int, int, Any, Any]]:
    return {
        (i, j, vi, vj)
        for i in range(len(factors))
        for j in range(i + 1, len(factors))
        for vi in factors[i]
        for vj in factors[j]
    }


def _pick_best_pairwise_row(
    factors: list[list[Any]],
    uncovered: set[tuple[int, int, Any, Any]],
    rng: random.Random,
) -> tuple[Any, ...]:
    best_row: tuple[Any, ...] | None = None
    best_gain = -1
    for _ in range(40):
        cand = tuple(rng.choice(vals) for vals in factors)
        gain = sum(
            1
            for i in range(len(factors))
            for j in range(i + 1, len(factors))
            if (i, j, cand[i], cand[j]) in uncovered
        )
        if gain > best_gain:
            best_gain = gain
            best_row = cand
    if best_row is None or best_gain <= 0:
        i, j, vi, vj = next(iter(uncovered))
        mutable = [vals[0] for vals in factors]
        mutable[i], mutable[j] = vi, vj
        return tuple(mutable)
    return best_row


def _generate_pairwise(factors: list[list[Any]]) -> list[tuple[Any, ...]]:
    """Greedy deterministic 2-way covering array generator."""  # ---- 2
    uncovered = _all_factor_pairs(factors)
    rows: list[tuple[Any, ...]] = []
    rng = random.Random(20261214)
    while uncovered:
        best_row = _pick_best_pairwise_row(factors, uncovered, rng)
        rows.append(best_row)
        for i in range(len(factors)):
            for j in range(i + 1, len(factors)):
                uncovered.discard((i, j, best_row[i], best_row[j]))
    return rows


class TestCombinatorialPairwise(unittest.TestCase):
    """Suite 5: 2-way pairwise combinatorial testing across pipeline, CLI args, dissectors, and env flags."""

    def test_pw01_pipeline_parameter_pairwise(self) -> None:
        """PW-01: 2-way covering array over run_tracer_pipeline options."""
        cases = _generate_pairwise(
            [
                [False, True],
                [0, 7],
                ["all", "l4", "sched", "l7"],
                ["all", "tcp", "udp"],
                [None, "execute_storage_query"],
            ]
        )
        with tempfile.TemporaryDirectory(prefix="kray_pw01_") as td:
            for idx, (fast_mode, drops, net_layer, proto, focus) in enumerate(cases):
                diag = tracer_agent.run_tracer_pipeline(
                    binary_path=str(ROOT_DIR / "mock_server"),
                    lib_path=str(ROOT_DIR / "libcrypto_mock.so"),
                    port=8080,
                    out_prefix=str(Path(td) / f"pw_{idx}"),
                    ai_report_path=str(Path(td) / f"pw_{idx}.json"),
                    fast_mode=fast_mode,
                    simulate_drops=drops,
                    net_layer=net_layer,
                    proto=proto,
                    focus_symbol=focus,
                )
                self.assertEqual(diag["drop_count"], drops)
                self.assertEqual(diag["network_layer_diagnostics"]["requested_layer_filter"], net_layer)
                self.assertEqual(diag["network_layer_diagnostics"]["requested_proto_filter"], proto)

    def test_pw02_trace_cli_parser_pairwise(self) -> None:
        """PW-02: 2-way covering array over parse_trace_cli_args -> parse_remote_trace_args."""
        cases = _generate_pairwise(
            [
                ["2", "4", "7"],
                ["-p 8080", "--port=9090"],
                [False, True],
                ["/api/v1", "http://127.0.0.1:8080/x"],
                ["all", "tcp", "udp"],
            ]
        )
        for layer, port_tok, json_flag, url_val, proto_val in cases:
            tokens = ["-L", layer, *port_tok.split(), f"--proto={proto_val}", url_val]
            if json_flag:
                tokens.append("-j")
            d_args, url_out, j_out = parse_trace_cli_args(tokens)
            expected_port = "8080" if "8080" in port_tok else "9090"
            expected_d = ["-L", layer, "-p", expected_port, "--proto", proto_val]
            if json_flag:
                expected_d.append("-j")
            self.assertEqual(d_args, expected_d)
            self.assertEqual((url_out, j_out), (url_val, json_flag))
            r_args, r_url, r_json, _, r_proto = parse_remote_trace_args(["--custom-url", url_out, *d_args], resolve_offset=False)
            self.assertEqual((r_url, r_json, r_proto), (url_val, json_flag, proto_val))
            expected_r = ["-L", layer, "-p", expected_port] + (["-j"] if json_flag else [])
            self.assertEqual(r_args, expected_r)

    def test_pw03_dissector_pairwise_matrix(self) -> None:
        """PW-03: 2-way covering array across protocols, port hints, and payload shapes."""
        samples = {
            proto_key: kpd.build_sample_frame(proto_key)
            for proto_key in ("http1", "http2", "tls", "dns", "redis", "postgres")
        }
        cases = _generate_pairwise(
            [
                list(samples.keys()),
                [0, 80, 443, 53, 6379, 5432],
                ["full", "half", "empty", "pipelined"],
            ]
        )
        for proto_name, port_hint, shape in cases:
            raw = samples[proto_name]
            payload = {"full": raw, "half": raw[: max(1, len(raw) // 2)], "empty": b"", "pipelined": raw + raw}[shape]
            frame = dissect_frame(payload, port_hint=port_hint, proto_hint=proto_name)
            self.assertGreaterEqual(len(frame.fields), 1)

    def test_pw04_cli_color_term_and_flags_pairwise(self) -> None:
        """PW-04: 2-way covering array over NO_COLOR x TERM x krayctl subcommands."""
        cases = _generate_pairwise(
            [
                [None, "", "1"],
                ["xterm-256color", "dumb"],
                [("--help",), ("help", "trace"), ("unknown_bad_cmd",), ("--", "version")],
            ]
        )
        for no_color, term_val, argv in cases:
            env = {k: v for k, v in os.environ.items() if k != "NO_COLOR"}
            env["TERM"] = term_val
            if no_color is not None:
                env["NO_COLOR"] = no_color
            res = subprocess.run([sys.executable, "-B", str(ROOT_DIR / "bin" / "kray"), *argv], capture_output=True, text=True, env=env, check=False)
            expected_rc = 2 if argv == ("unknown_bad_cmd",) else 0
            self.assertEqual(res.returncode, expected_rc)
            if argv[0] in ("--help", "help"):
                self.assertEqual(res.stderr, "")
            # Subprocess pipes are non-TTY so ANSI escapes must NEVER leak to stdout or stderr
            self.assertNotIn("\033[", res.stdout)
            self.assertNotIn("\033[", res.stderr)


# ==============================================================================
# 6. Fault-Injection & Signal Chaos Testing
# ==============================================================================
class TestFaultInjectionAndSignalChaos(unittest.TestCase):
    """Suite 6: Fault injection (permissions, symlinks, NUL/bad UTF-8, missing tools, SIGPIPE/SIGTERM)."""

    def test_fi01_sigterm_signal_restores_sysctl_guard(self) -> None:
        """FI-01: Subprocess interrupted by SIGTERM executes SysctlGuard signal restore handler cleanly."""
        with tempfile.TemporaryDirectory(prefix="kray_fi01_") as td:
            state_file = Path(td) / "sysctl.txt"
            state_file.write_text("0", encoding="utf-8")
            script = (
                "import pathlib, time, sys\n"
                f"sys.path.insert(0, {str(ROOT_DIR)!r})\n"
                "from kray.sla.bpf_introspect import SysctlGuard\n"
                f"p = pathlib.Path({str(state_file)!r})\n"
                "with SysctlGuard('kernel.bpf_stats_enabled', '1', reader=lambda _k: p.read_text(), writer=lambda _k, v: p.write_text(v)):\n"
                "    print('READY', flush=True)\n"
                "    time.sleep(10)\n"
            )
            with subprocess.Popen([sys.executable, "-B", "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
                assert proc.stdout is not None
                self.assertEqual(proc.stdout.readline().strip(), "READY")
                self.assertEqual(state_file.read_text(encoding="utf-8"), "1")
                proc.send_signal(signal.SIGTERM)
                proc.wait(timeout=5.0)
            self.assertEqual(state_file.read_text(encoding="utf-8"), "0")

    def test_fi02_missing_external_tools_graceful_fallback_and_xss_escape(self) -> None:
        """FI-02: Missing Graphviz 'dot' produces XML-escaped fallback SVG; dashboard has no fake 24.85 metrics."""
        with tempfile.TemporaryDirectory(prefix="kray_fi02_") as td:
            diag = tracer_agent.run_tracer_pipeline(
                binary_path=str(ROOT_DIR / "mock_server"),
                lib_path=str(ROOT_DIR / "libcrypto_mock.so"),
                out_prefix=str(Path(td) / "base"),
                ai_report_path=str(Path(td) / "base.json"),
            )
            diag["req_id"] = '<script>alert("xss")</script>'
            diag["hop_timeline"][0]["symbol_or_probe"] = 'evil"sym\n<node>'
            orig_resolve = kray_render_resolve_patch()
            try:
                _, svg_p = render_graphviz_dot_and_svg(diag, str(Path(td) / "fb"))
            finally:
                kray_render_restore_patch(orig_resolve)
            svg_txt = svg_p.read_text(encoding="utf-8")
            self.assertNotIn("<script>", svg_txt)
            self.assertIn("&lt;script&gt;", svg_txt)
            dot_txt = (Path(td) / "fb.dot").read_text(encoding="utf-8")
            self.assertIn('evil\\"sym\\n\\<node\\>', dot_txt)

            html_p = render_interactive_dashboard_html(diag, svg_txt, Path(td) / "dash.html", comparison=None)
            html_txt = html_p.read_text(encoding="utf-8")
            self.assertIn("not_compared", html_txt)
            self.assertNotIn("24.85", html_txt)
            body_html, script_section = html_txt.split("  <script>\n", 1)
            self.assertNotIn('<script>alert("xss")</script>', body_html)
            self.assertNotIn("</script>", body_html)
            self.assertIn("&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;", body_html)
            self.assertEqual(script_section.count("</script>"), 1)
            self.assertIn("\\u003c/script\\u003e", script_section)
            self.assertNotIn("<!--", script_section)
            nan_diag = copy.deepcopy(diag)
            nan_diag["total_rtt_ms"] = float("nan")
            with self.assertRaises(ValueError):
                render_interactive_dashboard_html(nan_diag, svg_txt, Path(td) / "nan.html")

    def test_fi03_corrupt_jsonl_redos_rest_guards_and_compare_no_overwrite(self) -> None:
        """FI-03: Corrupt JSONL skipped, ReDoS/REST limits enforced, --compare preserves existing *_patched.json."""
        # Corrupt JSONL + NUL + non-dict + valid record
        valid_rec = json.dumps({"req_id": "0x1", "layer_type": 2, "osi": 4, "pid": 100, "tid": 100})
        raw_stream = f"{valid_rec}\n{{truncated\n{{\"bad\":\x00}}\n[1,2,3]\n{valid_rec}\n"
        recs, evs, bad_cnt = parse_live_jsonl_events(raw_stream)
        self.assertEqual(len(recs), 2)
        self.assertEqual(len(evs), 2)
        self.assertIsInstance(evs[0], KrayEvent)
        self.assertEqual((evs[0].req_id, evs[0].layer_type, evs[0].call_depth, evs[0].pid, evs[0].tid), (1, 2, 4, 100, 100))
        self.assertEqual(bad_cnt, 1)

        # EC-10: L7 FLAG_STRIPPED_SYMBOL (even at call_depth=OSI_L4_TCP) & L3 IP must never produce TCP "RST"
        self.assertEqual(extract_tcp_wire_flags(make_event(1, 10, 10, LAYER_USER_FUNC, call_depth=OSI_L4_TCP, flags=FLAG_STRIPPED_SYMBOL)), ())
        self.assertEqual(extract_tcp_wire_flags(make_event(1, 10, 10, LAYER_KERNEL_NET, call_depth=OSI_L3_IP, flags=FLAG_TCP_RST)), ())

        # EC-11: ReDoS (nested parens, bounded {m,n}, ?, overlapping alternation), exact 128B/129B BVA, and malformed regex rejected
        self.assertIsNotNone(compile_safe_symbol_regex("a" * 128).fullmatch("a" * 128))
        for bad_rx in ("(a+)+b", "((a)+)+b", "(a{1,2})+b", "(a|aa)+b", "(a?){25}a{25}", "[unclosed", "a" * 129, "a" * 300):
            with self.assertRaises(ValueError):
                compile_safe_symbol_regex(bad_rx)

        # EC-13/14/16: REST guards in-process
        with tempfile.TemporaryDirectory(prefix="kray_fi03_") as td:
            gw = MCPGatewayServer(str(ROOT_DIR / "mock_server"), str(ROOT_DIR / "libcrypto_mock.so"), work_dir=td)
            proc = RestRequestProcessor(gw)
            mut_hdrs = {
                "Host": "127.0.0.1:8090",
                "Content-Type": "application/json",
                "Authorization": f"Bearer {proc.api_token}",
            }
            self.assertEqual(proc.handle_put("/api/v1/health", b"{}", mut_hdrs)[0], 404)
            self.assertEqual(proc.handle_put("/api/v1/config", b'{"port": true}', mut_hdrs)[0], 400)
            self.assertEqual(proc.handle_put("/api/v1/config", b'{"pid": -5}', mut_hdrs)[0], 400)
            self.assertEqual(proc.handle_post("/api/v1/traces", b"x" * (1_048_576 + 1), mut_hdrs)[0], 413)
            self.assertEqual(proc.handle_post("/api/v1/compare", b'{"baseline_path":"/etc/passwd","patched_path":"/etc/hosts"}', mut_hdrs)[0], 400)
            self.assertEqual(proc.handle_post("/mcp", b'{"jsonrpc":"2.0","method":"notifications/initialized"}', mut_hdrs)[0], 204)

            # EC-20: --compare with two existing distinct files must NOT overwrite *_patched.json
            base_j = Path(td) / "base.json"
            patch_j = Path(td) / "real_patched.json"
            base_j.write_text(json.dumps({"req_id": "0x1", "total_rtt_ms": 20.0}), encoding="utf-8")
            sentinel_payload = {"req_id": "0x2", "total_rtt_ms": 5.0, "sentinel": "preserve_me"}
            patch_j.write_text(json.dumps(sentinel_payload), encoding="utf-8")
            cli_res = subprocess.run(
                [sys.executable, "-B", str(ROOT_DIR / "bin" / "kray"), "agent", "--out", str(Path(td) / "o"), "--ai-report", str(Path(td) / "a.json"), "--html-out", str(Path(td) / "h.html"), "--compare", str(base_j), str(patch_j)],
                capture_output=True, text=True, check=False,
            )
            self.assertEqual(cli_res.returncode, 0)
            self.assertEqual(json.loads(patch_j.read_text(encoding="utf-8")).get("sentinel"), "preserve_me")

        # EC-29: trailing option missing value -> EX_USAGE (64)
        tr_res = subprocess.run([sys.executable, "-B", str(ROOT_DIR / "bin" / "kray"), "trace", "-L"], capture_output=True, text=True, check=False)
        self.assertEqual(tr_res.returncode, 64)

    def test_fi04_permissions_symlinks_and_sigpipe_clean_exit(self) -> None:
        """FI-04: Unwritable/0000 dirs, circular symlinks, and SIGPIPE broken-pipe exit with 0B stderr."""
        with tempfile.TemporaryDirectory(prefix="kray_fi04_") as td:
            # Circular symlink & dangling symlink rejected safely by cache store
            link_a, link_b = Path(td) / "loop_a", Path(td) / "loop_b"
            link_a.symlink_to(link_b)
            link_b.symlink_to(link_a)
            self.assertIsNone(read_safe_cache_text(link_a))
            self.assertIsNone(get_disk_cache_dir(base_dir=link_a))

            # 0555 read-only & 0000 no-perm dir handled without unhandled exceptions
            ro_dir = Path(td) / "ro_cache"
            ro_dir.mkdir(mode=0o555)
            noperm_dir = Path(td) / "noperm_cache"
            noperm_dir.mkdir(mode=0o000)
            try:
                self.assertFalse(atomic_write_text(ro_dir / "x.txt", "data"))  # must not raise
                self.assertIsNone(get_disk_cache_dir(base_dir=noperm_dir))
            finally:
                ro_dir.chmod(0o700)
                noperm_dir.chmod(0o700)

        # SIGPIPE broken pipe across all kray CLI subcommands -> 0B stderr, no BrokenPipeError traceback
        kray_bin = str(ROOT_DIR / "bin" / "kray")
        for argv in (
            [sys.executable, "-B", kray_bin, "--help"],
            [sys.executable, "-B", kray_bin, "proto", "list"],
            [sys.executable, "-B", kray_bin, "bench", "--help"],
            [sys.executable, "-B", kray_bin, "agent", "--discover-ports"],
        ):
            with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
                assert proc.stdout is not None and proc.stderr is not None
                proc.stdout.read(16)
                proc.stdout.close()
                err_bytes = proc.stderr.read()
                proc.wait(timeout=10.0)
            self.assertNotIn(b"BrokenPipeError", err_bytes)
            self.assertNotIn(b"Traceback", err_bytes)


def kray_render_resolve_patch() -> Callable[[str], str | None]:
    import kray.render.graphviz_renderer as gr

    orig = gr.resolve_fast_tool
    gr.resolve_fast_tool = lambda _name: "/nonexistent/dot_tool_disabled"
    return orig


def kray_render_restore_patch(orig: Callable[[str], str | None]) -> None:
    import kray.render.graphviz_renderer as gr

    gr.resolve_fast_tool = orig


# ==============================================================================
# 7. Concurrency & TOCTOU Race Testing
# ==============================================================================
class TestConcurrencyAndToctou(unittest.TestCase):
    """Suite 7: Multi-thread gateway storm, multi-process atomic C compile, symlink TOCTOU, correlator race."""

    def test_ct01_32_thread_rest_mcp_storm_and_fencing_token(self) -> None:
        """CT-01: 32-thread REST+MCP storm maintains exact config_epoch and discards stale SVG renders."""
        with tempfile.TemporaryDirectory(prefix="kray_ct01_") as td:
            gw = MCPGatewayServer(str(ROOT_DIR / "mock_server"), str(ROOT_DIR / "libcrypto_mock.so"), work_dir=td)
            proc = RestRequestProcessor(gw)
            get_hdrs = {"Host": "127.0.0.1:8090"}
            mut_hdrs = {
                "Host": "127.0.0.1:8090",
                "Content-Type": "application/json",
                "Authorization": f"Bearer {proc.api_token}",
            }
            gw.capture_trace(mode="baseline")

            def _worker(tid: int) -> None:
                op = tid % 4
                if op == 0:
                    st_code, _, body = proc.handle_put("/api/v1/config", json.dumps({"pid": 100 + tid, "port": 8080}).encode(), mut_hdrs)
                    assert st_code == 200 and json.loads(body)["config_epoch"] >= 1
                elif op == 1:
                    st_code, _, body = proc.handle_get("/api/v1/health", get_hdrs)
                    assert st_code == 200 and json.loads(body)["status"] == "ok"
                elif op == 2:
                    st_code, _, body = proc.handle_post("/mcp", json.dumps({"jsonrpc": "2.0", "id": tid, "method": "tools/list"}).encode(), mut_hdrs)
                    assert st_code == 200 and len(json.loads(body)["result"]["tools"]) == 6
                else:
                    st_code, _, body = proc.handle_get("/api/v1/network-layers?layer=sched&proto=tcp", get_hdrs)
                    payload = json.loads(body)
                    assert st_code == 200 and payload["requested_layer_filter"] == "sched" and payload["requested_proto_filter"] == "tcp"

            with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
                futs = [pool.submit(_worker, i) for i in range(64)]
                for fut in futs:
                    fut.result()
            self.assertEqual(gw.snapshot_runtime_cfg()["config_epoch"], 16)

            # Fencing token race: older generation SVG MUST be rejected after newer generation starts
            gen1 = gw._store.begin_render_generation()
            gen2 = gw._store.begin_render_generation()
            self.assertTrue(gw._store.commit_svg_if_current(gen2, "<svg>new</svg>"))
            self.assertFalse(gw._store.commit_svg_if_current(gen1, "<svg>stale</svg>"))
            self.assertEqual(gw.latest_svg, "<svg>new</svg>")

    def test_ct02_multiprocess_atomic_c_harness_compile(self) -> None:
        """CT-02: 4 concurrent processes atomically compiling shared C harness leave zero temp files."""
        harness_src = ROOT_DIR / "tests" / "native" / "kernel_sim_harness.c"
        if not harness_src.exists() or not (shutil.which("clang") or shutil.which("gcc")):
            self.skipTest("C harness source or compiler missing")
        with tempfile.TemporaryDirectory(prefix="kray_ct02_") as td:
            ext = ".dylib" if sys.platform == "darwin" else ".so"
            target_lib = Path(td) / f"libtracer_kernel_sim{ext}"
            code = (
                "import pathlib, sys, ctypes\n"
                f"sys.path.insert(0, {str(ROOT_DIR)!r})\n"
                "from kray.runtime.c_harness_bridge import _compile_harness_atomically\n"
                f"ok = _compile_harness_atomically(pathlib.Path({str(harness_src)!r}), pathlib.Path({str(target_lib)!r}))\n"
                "assert ok\n"
                f"lib = ctypes.CDLL({str(target_lib)!r})\n"
                "assert hasattr(lib, 'sim_reset_all')\n"
            )
            procs = [subprocess.Popen([sys.executable, "-B", "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE) for _ in range(4)]
            for proc in procs:
                _, err = proc.communicate(timeout=90.0)
                self.assertEqual(proc.returncode, 0, f"Atomic compile worker failed: {err.decode(errors='ignore')}")
            leftovers = [p.name for p in Path(td).iterdir() if ".tmp." in p.name]
            self.assertEqual(leftovers, [])

    def test_ct03_symlink_cache_toctou_trap(self) -> None:
        """CT-03: Symlink trap in cache dir is neither followed on read nor followed on atomic write."""
        with tempfile.TemporaryDirectory(prefix="kray_ct03_") as td:
            victim = Path(td) / "victim_secret.txt"
            victim.write_text("TOP_SECRET_ORIGINAL", encoding="utf-8")
            trap = Path(td) / "cached_entry.txt"
            trap.symlink_to(victim)
            self.assertIsNone(read_safe_cache_text(trap))
            self.assertFalse(atomic_write_text(trap, "NEW_SAFE_CACHE"))
            self.assertEqual(victim.read_text(encoding="utf-8"), "TOP_SECRET_ORIGINAL")
            self.assertTrue(trap.is_symlink())

    def test_ct04_16_thread_correlator_concurrent_stress(self) -> None:
        """CT-04: 16 threads hammering RequestCorrelator ingest/flush/snapshot without corruption."""
        corr = RequestCorrelator(grace_window_ms=5.0, max_completed_traces=64, max_active_buffers=128)

        def _stress(tid: int) -> None:
            base = (tid + 1) * 1000
            for idx in range(25):
                rid = base + idx
                for layer in (1, 2, 3, 4, 5, 6):
                    corr.ingest(make_event(rid, 1_000_000 + idx * 100 + layer, 50, layer))
                if idx % 5 == 0:
                    corr.snapshot_completed_traces()
                    corr.flush_expired(current_ts_ns=2_000_000_000)

        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            for fut in [pool.submit(_stress, t) for t in range(16)]:
                fut.result()
        done = corr.get_completed_traces()
        self.assertLessEqual(len(done), 64)
        for rid, evs in done.items():
            self.assertTrue(all(int(e.req_id) == rid for e in evs))


# ==============================================================================
# 8. Neal Ford Automated Architectural Fitness Functions
# ==============================================================================
_NESTING_CONTROL_NODES = (ast.If, ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith, ast.Try)


def _node_nesting_depth(node: ast.AST, depth: int) -> int:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return depth
    if isinstance(node, _NESTING_CONTROL_NODES):
        sub = depth + 1
        best = sub
        if isinstance(node, ast.If) and len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If):
            for body_stmt in node.body:
                best = max(best, _node_nesting_depth(body_stmt, sub))
            return max(best, _node_nesting_depth(node.orelse[0], depth))
        for child in ast.iter_child_nodes(node):
            best = max(best, _node_nesting_depth(child, sub))
        return best
    best = depth
    for child in ast.iter_child_nodes(node):
        best = max(best, _node_nesting_depth(child, depth))
    return best


def _compute_true_nesting_depth(node: ast.AST, depth: int = 0) -> int:
    best = depth
    for child in ast.iter_child_nodes(node):
        best = max(best, _node_nesting_depth(child, depth))
    return best


def _production_python_files() -> list[Path]:
    files = [
        p
        for p in sorted((ROOT_DIR / "kray").rglob("*.py"))
        if p.name != "catalog_100.py"
    ]
    files.append(ROOT_DIR / "bin" / "kray")
    return files


class _TarjanCycleFinder:
    def __init__(self, graph: dict[str, set[str]]) -> None:
        self._graph = graph
        self._next_index = 0
        self._stack: list[str] = []
        self._lowlink: dict[str, int] = {}
        self._index: dict[str, int] = {}
        self._on_stack: set[str] = set()
        self.cycles: list[list[str]] = []

    def _strongconnect(self, node: str) -> None:
        self._index[node] = self._lowlink[node] = self._next_index
        self._next_index += 1
        self._stack.append(node)
        self._on_stack.add(node)
        for nxt in self._graph.get(node, ()):
            if nxt not in self._graph:
                continue
            if nxt not in self._index:
                self._strongconnect(nxt)
                self._lowlink[node] = min(self._lowlink[node], self._lowlink[nxt])
            elif nxt in self._on_stack:
                self._lowlink[node] = min(self._lowlink[node], self._index[nxt])
        if self._lowlink[node] == self._index[node]:
            self._pop_scc(node)

    def _pop_scc(self, root: str) -> None:
        comp: list[str] = []
        while True:
            member = self._stack.pop()
            self._on_stack.remove(member)
            comp.append(member)
            if member == root:
                break
        if len(comp) > 1 or root in self._graph.get(root, ()):
            self.cycles.append(comp)

    def run(self) -> list[list[str]]:
        for vertex in self._graph:
            if vertex not in self._index:
                self._strongconnect(vertex)
        return self.cycles


def _find_import_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    return _TarjanCycleFinder(graph).run()


def _compute_mccabe_cc(func_node: ast.AST) -> int:
    """Compute McCabe cyclomatic complexity for a single function (excluding nested defs)."""
    cc = 1
    stack = list(getattr(func_node, "body", []))
    while stack:
        current = stack.pop()
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(current, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.IfExp, ast.ExceptHandler, ast.Assert)):
            cc += 1
        elif isinstance(current, ast.BoolOp):
            cc += max(0, len(current.values) - 1)
        elif isinstance(current, ast.comprehension):
            cc += 1 + len(current.ifs)
        stack.extend(ast.iter_child_nodes(current))
    return cc


_C_COMMENT_OR_STR_RE = re.compile(
    r"//[^\n]*|/\*.*?\*/|\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'",
    re.DOTALL,
)
_C_DECISION_RE = re.compile(r"\b(?:if|for|while|case|catch)\b|&&|\|\||\?")
_C_NON_FUNC_KEYWORDS = frozenset(
    {"if", "for", "while", "switch", "catch", "else", "do", "struct", "union", "enum", "typedef"}
)


def _strip_c_comments_and_strings(source: str) -> str:
    return _C_COMMENT_OR_STR_RE.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), source)


def _find_matching_open_paren(text: str) -> int:
    depth = 0
    for idx in range(len(text) - 1, -1, -1):
        if text[idx] == ")":
            depth += 1
        elif text[idx] == "(":
            depth -= 1
            if depth == 0:
                return idx
    return -1


def _parse_c_function_name(header: str) -> str | None:
    hdr_no_pp = "\n".join(ln for ln in header.splitlines() if not ln.lstrip().startswith("#"))
    prefix_part = hdr_no_pp.split("(")[0] if "(" in hdr_no_pp else hdr_no_pp
    if "=" in prefix_part:
        return None
    pre_brace = hdr_no_pp[:-1].rstrip()
    if pre_brace.endswith("const"):
        pre_brace = pre_brace[:-5].rstrip()
    if not pre_brace.endswith(")"):
        return None
    open_p = _find_matching_open_paren(pre_brace)
    if open_p <= 0:
        return None
    match = re.search(r"([A-Za-z_]\w*)\s*$", pre_brace[:open_p].rstrip())
    if not match or match.group(1) in _C_NON_FUNC_KEYWORDS:
        return None
    name = match.group(1)
    if name == "TRACEPOINT_PROBE":
        return f"TRACEPOINT_PROBE({pre_brace[open_p + 1 : -1].strip()})"
    return name


def _find_matching_brace_end(text: str, open_idx: int) -> int:
    depth = 1
    idx = open_idx + 1
    total = len(text)
    while idx < total and depth > 0:
        if text[idx] == "{":
            depth += 1
        elif text[idx] == "}":
            depth -= 1
        idx += 1
    return idx


def _extract_c_function_ccs(source: str) -> list[tuple[str, int]]:
    clean = _strip_c_comments_and_strings(source)
    results: list[tuple[str, int]] = []
    idx = 0
    stmt_start = 0
    total = len(clean)
    while idx < total:
        ch = clean[idx]
        if ch == "{":
            body_end = _find_matching_brace_end(clean, idx)
            fn_name = _parse_c_function_name(clean[stmt_start : idx + 1])
            if fn_name:
                cc = 1 + len(_C_DECISION_RE.findall(clean[idx:body_end]))
                results.append((fn_name, cc))
            idx = body_end
            stmt_start = body_end
            continue
        if ch == ";":
            stmt_start = idx + 1
        idx += 1
    return results


def _collect_c_cc_violations(directory: Path, max_cc: int) -> list[str]:
    violations: list[str] = []
    for src_file in sorted(directory.rglob("*")):
        if src_file.suffix not in (".c", ".cpp", ".h") or src_file.name.endswith(".bak"):
            continue
        if src_file.name.endswith(".skel.h") or src_file.name == "vmlinux.h":
            continue
        rel = src_file.relative_to(ROOT_DIR)
        for fn_name, cc in _extract_c_function_ccs(src_file.read_text(encoding="utf-8", errors="replace")):
            if cc > max_cc:
                violations.append(f"{rel}:{fn_name}(cc={cc} > {max_cc})")
    return violations


def _collect_c_file_line_violations(directory: Path, max_lines: int) -> list[str]:
    violations: list[str] = []
    for src_file in sorted(directory.rglob("*")):
        if src_file.suffix not in (".c", ".h") or src_file.name.endswith(".bak"):
            continue
        if src_file.name.endswith(".skel.h") or src_file.name == "vmlinux.h":
            continue
        line_count = len(src_file.read_text(encoding="utf-8", errors="replace").splitlines())
        if line_count > max_lines:
            rel = src_file.relative_to(ROOT_DIR)
            violations.append(f"{rel}(lines={line_count} > {max_lines})")
    return violations


def _collect_py_cc_violations(directory: Path, max_cc: int) -> list[str]:
    violations: list[str] = []
    for py_file in sorted(directory.rglob("*.py")):
        if py_file.name.endswith(".bak"):
            continue
        rel = py_file.relative_to(ROOT_DIR)
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            cc = _compute_mccabe_cc(node)
            if cc > max_cc:
                violations.append(f"{rel}:{node.name}(cc={cc} > {max_cc})")
    return violations


class TestArchitecturalFitnessFunctions(unittest.TestCase):
    """Suite 8: Neal Ford Architectural Fitness Functions (Code Complete 2 + The Hard Parts)."""

    def test_ff01_to_ff03_function_size_params_and_nesting_limits(self) -> None:
        """FF-01..03: Every production function satisfies <=65 lines, <=7 params, <=3 depth, <=12 CC."""  # ---- 3
        violations: list[str] = []
        for py_file in _production_python_files():
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                line_count = (node.end_lineno or node.lineno) - node.lineno + 1
                params = [
                    arg.arg
                    for arg in node.args.posonlyargs + node.args.args + node.args.kwonlyargs
                    if arg.arg not in ("self", "cls")
                ]
                depth = _compute_true_nesting_depth(node)
                mccabe_cc = _compute_mccabe_cc(node)
                if line_count > 65 or len(params) > 7 or depth > 3 or mccabe_cc > 12:
                    rel = py_file.relative_to(ROOT_DIR)
                    violations.append(
                        f"{rel}:{node.name}(lines={line_count}, params={len(params)}, depth={depth}, cc={mccabe_cc})"
                    )
        self.assertEqual(violations, [], f"Fitness violations detected: {violations}")

    def test_ff06_module_import_and_fanout_limits(self) -> None:
        """FF-06: Every production module satisfies total_imports <= 15 and internal fan-out Ce <= 12."""
        known_internal = {
            ".".join(p.relative_to(ROOT_DIR).with_suffix("").parts[:-1])
            if p.name == "__init__.py"
            else ".".join(p.relative_to(ROOT_DIR).with_suffix("").parts)
            for p in _production_python_files()
        }
        violations: list[str] = []
        for py_file in _production_python_files():
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            unique_imports: set[str] = set()
            internal_deps: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        unique_imports.add(alias.name)
                        if alias.name in known_internal:
                            internal_deps.add(alias.name)
                elif isinstance(node, ast.ImportFrom) and node.module and node.module != "__future__":
                    unique_imports.add(node.module)
                    if node.module in known_internal:
                        internal_deps.add(node.module)
            if len(unique_imports) > 15 or len(internal_deps) > 12:
                rel = py_file.relative_to(ROOT_DIR)
                violations.append(f"{rel}(imports={len(unique_imports)}, Ce={len(internal_deps)})")
        self.assertEqual(violations, [], f"FF-06 module coupling violations: {violations}")

    def test_ff09_runtime_pure_domain_io_isolation(self) -> None:
        """FF-09 (Runtime): Fresh-interpreter pure-domain imports load 0 I/O modules and <=6 kray.* modules."""
        forbidden_top = {"argparse", "http", "socket", "subprocess", "tempfile", "threading"}
        forbidden_full = {"urllib.request", "urllib.robotparser"}
        probe_script = (
            "import importlib, json, sys; "
            "before_mods = set(sys.modules); "
            "importlib.import_module(sys.argv[1]); "
            "added_mods = sorted(set(sys.modules) - before_mods); "
            "kray_mods = sorted(m for m in sys.modules if m == 'kray' or m.startswith('kray.')); "
            "top_mods = sorted({m.split('.')[0] for m in added_mods}); "
            "print(json.dumps({'kray_mods': kray_mods, 'top_mods': top_mods, 'added_mods': added_mods}))"
        )
        run_env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(ROOT_DIR)}
        for target_mod in ("kray.sla.openloop_stats", "kray.proto.models", "kray.abi.constants"):
            res = subprocess.run(
                [sys.executable, "-B", "-c", probe_script, target_mod],
                capture_output=True,
                text=True,
                env=run_env,
                cwd=str(ROOT_DIR),
                check=True,
            )
            payload = json.loads(res.stdout)
            leaked_io = sorted(
                (set(payload["top_mods"]) & forbidden_top)
                | (set(payload["added_mods"]) & forbidden_full)
            )
            self.assertEqual(leaked_io, [], f"{target_mod} leaked runtime I/O modules: {leaked_io}")
            self.assertLessEqual(
                len(payload["kray_mods"]),
                6,
                f"{target_mod} caused runtime fan-out > 6: {payload['kray_mods']}",
            )

    def _collect_kray_import_graph(self) -> dict[str, set[str]]:
        graph: dict[str, set[str]] = {}
        for py_file in sorted((ROOT_DIR / "kray").rglob("*.py")):
            rel = py_file.relative_to(ROOT_DIR).with_suffix("")
            mod = ".".join(rel.parts[:-1]) if rel.name == "__init__" else ".".join(rel.parts)
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            deps: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("kray"):
                    deps.add(node.module)
                elif isinstance(node, ast.Import):
                    deps.update(alias.name for alias in node.names if alias.name.startswith("kray"))
            graph[mod] = deps
        return graph

    @staticmethod
    def _top_level_imports(py_path: Path) -> set[str]:
        tree = ast.parse(py_path.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        return imported

    def test_ff04_and_ff05_zero_circular_imports_and_layer_purity(self) -> None:
        """FF-04/05: 0 circular imports across kray.* and strict L0/pure-module I/O isolation."""
        self.assertEqual(_find_import_cycles(self._collect_kray_import_graph()), [], "Circular imports detected in kray.*")

        # Pure domain modules MUST NOT import subprocess, socket, http, or urllib
        forbidden_io = {"subprocess", "socket", "http", "urllib"}
        pure_modules = [
            *sorted((ROOT_DIR / "kray" / "abi").glob("*.py")),
            ROOT_DIR / "kray" / "sla" / "openloop_stats.py",
            ROOT_DIR / "kray" / "correlator" / "request_correlator.py",
            ROOT_DIR / "kray" / "proto" / "models.py",
            ROOT_DIR / "kray" / "proto" / "catalog.py",
            ROOT_DIR / "kray" / "proto" / "detector.py",
            ROOT_DIR / "kray" / "proto" / "dissectors_l2_l4.py",
            ROOT_DIR / "kray" / "proto" / "dissectors_l3_l4.py",
            ROOT_DIR / "kray" / "proto" / "dissectors_l7_web.py",
            ROOT_DIR / "kray" / "proto" / "dissectors_l7_data.py",
            ROOT_DIR / "kray" / "proto" / "dissectors_l7_db_mq.py",
            ROOT_DIR / "kray" / "proto" / "dissectors_l7_storage.py",
        ]
        for pure_path in pure_modules:
            leaked = self._top_level_imports(pure_path) & forbidden_io
            self.assertEqual(leaked, set(), f"Pure module {pure_path.name} imported forbidden I/O: {leaked}")

    def test_ff06_and_ff07_stdlib_only_and_python39_syntax(self) -> None:
        """FF-06/07: Pure Python stdlib (decision-26) and zero Python 3.10+-only runtime constructs."""
        stdlib_names = set(sys.stdlib_module_names) if hasattr(sys, "stdlib_module_names") else set()
        allowed_local = {"kray", "tracer_agent", "kray_sla_benchmark", "kray_proto_dissector", "typing_extensions"}
        for py_file in _production_python_files():
            src = py_file.read_text(encoding="utf-8")
            tree = ast.parse(src)
            if stdlib_names:
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            top = alias.name.split(".")[0]
                            self.assertIn(top, stdlib_names | allowed_local, f"Third-party import '{top}' in {py_file.name}")
                    elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                        top = node.module.split(".")[0]
                        self.assertIn(top, stdlib_names | allowed_local, f"Third-party import '{top}' in {py_file.name}")
            # Reject zip(..., strict=...) which fails on Python 3.9
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "zip":
                    self.assertFalse(any(kw.arg == "strict" for kw in node.keywords), f"Python 3.10+ zip(strict=) in {py_file.name}")

    def test_ff08_nesting_depth_checker_detects_nested_control_blocks(self) -> None:
        """FF-08: Verify _compute_true_nesting_depth counts alternating nested control nodes."""
        sample_code = (
            "def f(x, y):\n"
            "    if x:\n"
            "        if y:\n"
            "            try:\n"
            "                with ctx():\n"
            "                    if x > y:\n"
            "                        return 1\n"
            "            except OSError:\n"
            "                pass\n"
            "    return 0\n"
        )
        fn_node = ast.parse(sample_code).body[0]
        self.assertEqual(_compute_true_nesting_depth(fn_node), 5)

    def test_ff10_cross_language_complexity_budgets(self) -> None:
        """FF-10: Enforce layer-specific CC budgets and C17 file-size budgets (<= 400 lines) across progs and daemon."""
        # Positive self-check so the C scanner cannot silently pass with zero findings.
        sample_c = "static int demo(int a, int b) { if (a && b) { for (int i=0; i<2; i++) return a ? 1 : 0; } return 0; }"
        self.assertEqual(_extract_c_function_ccs(sample_c), [("demo", 5)])

        violations: list[str] = []
        violations.extend(_collect_c_cc_violations(ROOT_DIR / "progs", max_cc=18))
        violations.extend(_collect_c_cc_violations(ROOT_DIR / "daemon", max_cc=15))
        violations.extend(_collect_c_cc_violations(ROOT_DIR / "tests" / "native", max_cc=15))
        violations.extend(_collect_c_file_line_violations(ROOT_DIR / "progs", max_lines=400))
        violations.extend(_collect_c_file_line_violations(ROOT_DIR / "daemon", max_lines=400))
        violations.extend(_collect_py_cc_violations(ROOT_DIR / "playground", max_cc=12))
        violations.extend(_collect_py_cc_violations(ROOT_DIR / "scripts", max_cc=12))
        self.assertEqual(violations, [], f"Cross-language complexity/size budget violations: {violations}")


# ==============================================================================
# 9. Round 1 Audit Regression Suite (POSIX CLI, Security, XDG, SIGPIPE, Gateway)
# ==============================================================================
class TestRound1AuditRegressions(unittest.TestCase):
    """Suite 9: Deterministic regressions covering all 20 Round 1 audit defects."""

    @staticmethod
    def _run_cli(cmd: list[str], *, env: dict[str, str] | None = None, cwd: str = "/tmp") -> subprocess.CompletedProcess[str]:
        run_env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"} if env is None else env
        return subprocess.run(cmd, capture_output=True, text=True, env=run_env, cwd=cwd, check=False)

    def test_r1_proto_dissector_cli_contracts_and_safepath(self) -> None:
        """Defects #1 & #4: kray proto supports --help/--version/-- and PYTHONSAFEPATH=1."""
        safe_env = {**os.environ, "PYTHONSAFEPATH": "1", "PYTHONDONTWRITEBYTECODE": "1"}
        kray_bin = str(ROOT_DIR / "bin" / "kray")
        for flag in ("-h", "--help", "-V", "--version"):
            res = self._run_cli([kray_bin, "proto", flag], env=safe_env)
            self.assertEqual(res.returncode, 0, f"{flag}: {res.stderr}")
            self.assertEqual(res.stderr, "")
        for bad_args in (["--bogus-flag"], ["unknown-subcmd"], ["list", "--bogus"], ["inspect", "nonexistent_proto"]):
            res = self._run_cli([kray_bin, "proto", *bad_args], env=safe_env)
            self.assertEqual(res.returncode, 2, f"{bad_args} -> {res.returncode}")
            self.assertTrue(res.stderr.strip())
        res_dd_list = self._run_cli([kray_bin, "proto", "--", "list"], env=safe_env)
        self.assertEqual(res_dd_list.returncode, 0)
        self.assertIn("Supported 22 Communication Protocols", res_dd_list.stdout)
        res_dd_inspect = self._run_cli([kray_bin, "proto", "inspect", "--", "http1"], env=safe_env)
        self.assertEqual(res_dd_inspect.returncode, 0)
        self.assertIn("HTTP/1.1", res_dd_inspect.stdout)
        for sub_help in (["inspect", "--help"], ["ports", "--help"]):
            self.assertEqual(self._run_cli([kray_bin, "proto", *sub_help], env=safe_env).returncode, 0)

    def test_r1_sla_benchmark_cli_color_policy_and_zero_import_side_effects(self) -> None:
        """Defects #2, #4, #6: --version, POSIX '--', Py3.14 ColorPolicy, PYTHONSAFEPATH, no XDG mkdir."""
        kray_bin = str(ROOT_DIR / "bin" / "kray")
        with tempfile.TemporaryDirectory() as td:
            xdg_dir = Path(td) / "xdg_rt"
            xdg_dir.mkdir(mode=0o700)
            os.chmod(xdg_dir, 0o700)
            safe_env = {
                **os.environ,
                "PYTHONSAFEPATH": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
                "XDG_RUNTIME_DIR": str(xdg_dir),
            }
            from kray.abi.constants import VERSION

            res_ver = self._run_cli([kray_bin, "bench", "--version"], env=safe_env)
            self.assertEqual(res_ver.returncode, 0)
            self.assertIn(VERSION, res_ver.stdout)
            res_help = self._run_cli([kray_bin, "bench", "--help"], env=safe_env)
            self.assertEqual(res_help.returncode, 0)
            self.assertEqual(list(xdg_dir.iterdir()), [], "Read-only --help must not create XDG dirs")
            res_dd = self._run_cli([kray_bin, "bench", "--"], env=safe_env)
            self.assertNotIn("unrecognized arguments", res_dd.stderr)

            master_fd, slave_fd = pty.openpty()
            pty_env = {**os.environ, "TERM": "dumb", "FORCE_COLOR": "1", "PYTHONDONTWRITEBYTECODE": "1"}
            proc = subprocess.Popen(
                [sys.executable, "-B", kray_bin, "bench", "--help"],
                stdout=slave_fd,
                stderr=slave_fd,
                env=pty_env,
            )
            os.close(slave_fd)
            chunks: list[bytes] = []
            try:
                while select.select([master_fd], [], [], 2.0)[0]:
                    try:
                        chunk = os.read(master_fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    chunks.append(chunk)
            finally:
                os.close(master_fd)
                proc.wait(timeout=5)
            self.assertNotIn(b"\x1b[", b"".join(chunks))

    def test_r1_closed_pipe_sigpipe_systemexit_and_sigterm_parity(self) -> None:
        """Defects #3 & #13: argparse SystemExit(0) on closed stdout pipe exits POSIX 141 with 0B stderr."""
        kray_bin = str(ROOT_DIR / "bin" / "kray")
        for sub_args in (["bench", "--help"], ["agent", "--help"], ["proto", "--help"]):
            read_fd, write_fd = os.pipe()
            os.close(read_fd)
            proc = subprocess.Popen(
                [sys.executable, "-B", kray_bin, *sub_args],
                stdout=write_fd,
                stderr=subprocess.PIPE,
                text=True,
            )
            os.close(write_fd)
            _, stderr_text = proc.communicate(timeout=10)
            self.assertEqual(proc.returncode, 141, f"{sub_args} stderr={stderr_text!r}")
            self.assertEqual(stderr_text, "")
        prev_handler = signal.getsignal(signal.SIGTERM)
        rc = run_with_clean_sigpipe(lambda: os.kill(os.getpid(), signal.SIGTERM) or 0)
        self.assertEqual(rc, 143)
        self.assertEqual(signal.getsignal(signal.SIGTERM), prev_handler)

    def test_r1_ssh_control_dir_symlink_trap_and_xdg_mode_guard(self) -> None:
        """Defect #5: Reject non-0700 XDG_RUNTIME_DIR and never fall back to shared TMPDIR on trap."""
        with tempfile.TemporaryDirectory() as td:
            bad_xdg = Path(td) / "world_xdg"
            bad_xdg.mkdir(mode=0o755)
            os.chmod(bad_xdg, 0o755)
            trap_tmp = Path(td) / "shared_tmp"
            trap_tmp.mkdir()
            os.symlink("/etc", trap_tmp / f"kray-ssh-uid{os.geteuid()}")
            with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(bad_xdg), "TMPDIR": str(trap_tmp)}):
                prev_tempdir = tempfile.tempdir
                tempfile.tempdir = str(trap_tmp)
                try:
                    control_dir = get_private_ssh_control_dir()
                    self.assertNotEqual(control_dir.resolve(), trap_tmp.resolve())
                    self.assertFalse(str(control_dir).startswith(str(bad_xdg)))
                    st_info = os.lstat(str(control_dir))
                    self.assertTrue(stat.S_ISDIR(st_info.st_mode))
                    self.assertFalse(stat.S_ISLNK(st_info.st_mode))
                    self.assertEqual(stat.S_IMODE(st_info.st_mode), 0o700)
                    control_dir.rmdir()
                finally:
                    tempfile.tempdir = prev_tempdir

    def test_r1_sysctl_guard_restores_sigterm_on_write_failure_and_sudo_n(self) -> None:
        """Defects #7 & #10: SysctlGuard restores SIGTERM if writer fails; bpf_introspect uses sudo -n."""
        from kray.sla import bpf_introspect

        self.assertFalse(hasattr(bpf_introspect, "sudo_cmd_prefix"))
        prev_sig = signal.getsignal(signal.SIGTERM)

        def _failing_writer(_key: str, _val: str) -> None:
            raise RuntimeError("sysctl permission denied")

        with self.assertRaises(RuntimeError), SysctlGuard("k", "1", reader=lambda _k: "0", writer=_failing_writer):
            pass
        self.assertEqual(signal.getsignal(signal.SIGTERM), prev_sig)

    def test_r1_sla_runner_atomic_write_symlink_rejection_and_ssh_quoting(self) -> None:
        """Defect #9: SLA report writes reject symlinks atomically and quote remote SSH paths."""
        from kray.sla import runner as sla_runner

        with tempfile.TemporaryDirectory() as td:
            victim = Path(td) / "victim.json"
            victim.write_text("KEEP", encoding="utf-8")
            link_out = Path(td) / "report.json"
            os.symlink(victim, link_out)
            ns = sla_runner.parse_args(["--json-out", str(link_out), "--no-md"])
            with self.assertRaises(OSError):
                sla_runner._write_sla_outputs({"ok": True}, ns)
            self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP")

            seen_cmds: list[list[str]] = []
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(sla_runner, "REMOTE_DIR", "dir with space"))
                stack.enter_context(
                    mock.patch.object(sla_runner, "run_status", side_effect=lambda argv: seen_cmds.append(argv) or 0)
                )
                stack.enter_context(
                    mock.patch.object(sla_runner, "run_cmd", side_effect=["/tmp/kray_sla_report.A1b2C3.json\n", '{"ok": true}'])
                )
                mock_write = stack.enter_context(mock.patch.object(sla_runner, "_write_sla_outputs"))
                rc = sla_runner.run_benchmark_remote(sla_runner.parse_args(["--no-md"]))
            self.assertEqual(rc, 0)
            mock_write.assert_called_once_with({"ok": True}, mock.ANY)
            remote_exec_cmd = seen_cmds[1]
            self.assertIn("cd -- ~/'dir with space' && python3 -u -m kray bench", remote_exec_cmd[-1])
            self.assertIn("/tmp/kray_sla_report.A1b2C3.json", remote_exec_cmd[-1])

            # Non-zero remote exit code returns early without calling _write_sla_outputs
            fail_cmds: list[list[str]] = []

            def _fail_remote(argv: list[str]) -> int:
                fail_cmds.append(argv)
                return 3 if len(fail_cmds) == 2 else 0

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(sla_runner, "run_status", side_effect=_fail_remote))
                stack.enter_context(mock.patch.object(sla_runner, "run_cmd", return_value="/tmp/kray_sla_report.F4i5L6.json\n"))
                mock_write_fail = stack.enter_context(mock.patch.object(sla_runner, "_write_sla_outputs"))
                rc_fail = sla_runner.run_benchmark_remote(sla_runner.parse_args(["--no-md"]))
            self.assertEqual(rc_fail, 3)
            mock_write_fail.assert_not_called()

    def test_r1_tracer_agent_cli_validation_version_and_compare_errors(self) -> None:
        """Defects #11 & #12: tracer_agent supports --version, rejects invalid flags/ports, no tracebacks."""
        from kray.abi.constants import VERSION

        kray_bin = str(ROOT_DIR / "bin" / "kray")
        res_ver = self._run_cli([sys.executable, "-B", kray_bin, "agent", "--version"])
        self.assertEqual(res_ver.returncode, 0)
        self.assertIn(f"kray agent {VERSION}", res_ver.stdout)
        for bad_args in (["--ui-port", "99999", "--serve", "rest"], ["--ui-port", "-1", "--serve", "rest"], ["--pid", "-1"], ["--simulate-drops", "-5"]):
            res = self._run_cli([sys.executable, "-B", kray_bin, "agent", *bad_args])
            self.assertEqual(res.returncode, 2, f"{bad_args} -> {res.returncode}")
            self.assertNotIn("Traceback", res.stderr)
        with tempfile.TemporaryDirectory() as td:
            res_cmp = self._run_cli(
                [
                    sys.executable, "-B", kray_bin, "agent",
                    "--out", f"{td}/c", "--ai-report", f"{td}/c.json", "--html-out", f"{td}/c.html",
                    "--compare", f"{td}/no1.json", f"{td}/no2.json",
                ]
            )
            self.assertEqual(res_cmp.returncode, 1)
            self.assertNotIn("Traceback", res_cmp.stderr)
            self.assertIn("Error:", res_cmp.stderr)
            bad_json1 = Path(td) / "bad1.json"
            bad_json2 = Path(td) / "bad2.json"
            bad_json1.write_text("{not valid json", encoding="utf-8")
            bad_json2.write_text("{not valid json", encoding="utf-8")
            res_bad = self._run_cli(
                [
                    sys.executable, "-B", kray_bin, "agent",
                    "--out", f"{td}/c2", "--ai-report", f"{td}/c2.json", "--html-out", f"{td}/c2.html",
                    "--compare", str(bad_json1), str(bad_json2),
                ]
            )
            self.assertEqual(res_bad.returncode, 1)
            self.assertNotIn("Traceback", res_bad.stderr)

    def test_r1_trace_args_remote_posix_parity_probe_url_and_krayctl(self) -> None:
        """Defects #14, #15, #16: remote '--' parity, --custom-url=, empty '=', probe URL, krayctl help."""
        host = parse_trace_cli_options(["--", "--no-autostart", "--proto", "udp", "-j"])
        self.assertFalse(host.json_mode)
        self.assertFalse(host.no_autostart)
        self.assertEqual(host.proto_filter, "all")
        self.assertEqual(parse_trace_cli_options(["--", "-L"]).daemon_args, ("--", "-L"))
        self.assertEqual(parse_trace_cli_options(["--", "--url=/x"]).daemon_args, ("--", "--url=/x"))
        rem = parse_remote_trace_args(["--custom-url", host.custom_url, *host.daemon_args], resolve_offset=False)
        self.assertEqual(rem, (["--", "--no-autostart", "--proto", "udp", "-j"], host.custom_url, False, False, "all"))
        self.assertEqual(parse_trace_cli_options(["--custom-url=/api/v1"]).custom_url, "/api/v1")
        self.assertEqual(parse_remote_trace_args(["--custom-url=/api/v1"], resolve_offset=False)[1], "/api/v1")
        for invalid in (["-L"], ["--layer="], ["--binary="], ["--ringbuf-mb="], ["--url="], ["--custom-url="]):
            with self.assertRaises(ValueError):
                parse_trace_cli_options(invalid)
            with self.assertRaises(ValueError):
                parse_remote_trace_args(invalid, resolve_offset=False)
        self.assertEqual(build_probe_url("127.0.0.1:8080", "http://127.0.0.1:8080/api"), "http://127.0.0.1:8080/api")
        self.assertEqual(build_probe_url("127.0.0.1:8080", "https://localhost:8443/x"), "https://localhost:8443/x")
        self.assertEqual(build_probe_url("127.0.0.1:8080", "api/test"), "http://127.0.0.1:8080/api/test")

        kray_bin = str(ROOT_DIR / "bin" / "kray")
        self.assertEqual(self._run_cli([kray_bin, "--", "help"]).returncode, 0)
        res_unknown = self._run_cli([kray_bin, "help", "nonexistent_topic"])
        self.assertEqual(res_unknown.returncode, 2)
        self.assertIn("Unknown help topic", res_unknown.stderr)

    def test_r1_gateway_xdg_fallback_render_topology_and_tui_error_reporting(self) -> None:
        """Defects #18, #19, #20: XDG fallback dir, real topology paths, honest TUI export error."""
        with tempfile.TemporaryDirectory() as td:
            rt_dir = Path(td) / "rt"
            rt_dir.mkdir(mode=0o700)
            os.chmod(rt_dir, 0o700)
            state_dir = Path(td) / "state"
            state_dir.mkdir(mode=0o700)
            with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(rt_dir), "XDG_STATE_HOME": str(state_dir)}):
                store = RuntimeStateStore(work_dir=Path("/nonexistent_ro_kray_dir"))
                self.assertEqual(store.resolve_writable_work_dir("baseline"), rt_dir / "kray")
            with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": "relative/bad", "XDG_STATE_HOME": str(state_dir)}):
                store = RuntimeStateStore(work_dir=Path("/nonexistent_ro_kray_dir"))
                self.assertEqual(store.resolve_writable_work_dir("baseline"), state_dir / "kray")

            gw = MCPGatewayServer(str(ROOT_DIR / "mock_server"), str(ROOT_DIR / "libcrypto_mock.so"), work_dir=td)
            gw.capture_trace(mode="fast")
            for fmt in ("dot", "svg", "html"):
                topo = gw._tool_render_topology({"format": fmt})
                self.assertTrue(Path(topo["path"]).exists(), f"{fmt} missing: {topo}")
                if fmt == "html":
                    self.assertTrue(topo["path"].endswith("trace_dashboard.html"))
                else:
                    self.assertTrue(topo["path"].endswith(f"mcp_trace_fast.{fmt}"))

        buf_out, buf_err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(buf_out), contextlib.redirect_stderr(buf_err):
            _tui_export_html({}, "/nonexistent_dir_xyz/dash.html")
        self.assertEqual(buf_out.getvalue(), "")
        self.assertIn("Failed to export Web Dashboard", buf_err.getvalue())


# ==============================================================================
# 10. Round 2 Audit Regression Suite (All 16 Architectural & Correctness Defects)
# ==============================================================================
class TestRound2AuditRegressions(unittest.TestCase):
    """Suite 10: Deterministic regressions covering all 16 Round 2 audit defects."""

    def test_r2_f01_lazy_barrel_dir_completeness(self) -> None:
        """F1: PEP 562 lazy barrel packages expose complete __dir__() matching __all__."""
        import kray
        import kray.abi
        import kray.proto
        import kray.sla
        import kray.transport

        for pkg in (kray, kray.abi, kray.proto, kray.sla, kray.transport):
            missing = set(pkg.__all__) - set(dir(pkg))
            self.assertEqual(missing, set(), f"{pkg.__name__} __dir__() missing: {missing}")

    def test_r2_f02_detect_protocol_ntp_and_port_zero_routing(self) -> None:
        """F2: RFC 5905 NTP v4 (ports 123/323/0) and port-0 SMB/Kafka/NFS/iSCSI route accurately."""
        from kray.proto.detector import detect_protocol
        from kray.proto.formatter import run_all_protocols_test
        from kray.proto.sample_builder import build_sample_frame

        ntp_sample = build_sample_frame("ntp")
        for port_hint in (123, 323, 0):
            self.assertEqual(detect_protocol(ntp_sample, port_hint=port_hint), "ntp")
        for proto_id in ("smb", "kafka", "nfs", "iscsi"):
            self.assertEqual(detect_protocol(build_sample_frame(proto_id), port_hint=0), proto_id)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(run_all_protocols_test())

    def test_r2_f03_protocol_registry_ssot_and_canonical_ids(self) -> None:
        """F3: ProtocolSpec SSOT sample_builder, ports 111/139 parity, canonical IDs, corrupted metadata."""
        from kray.proto.catalog import (
            PORT_DEFAULT_PROTOCOL,
            PROTOCOLS_CATALOG,
            REGISTRY,
        )
        from kray.proto.formatter import print_ports_registry

        self.assertGreaterEqual(len(REGISTRY.all_specs()), 30)
        for spec in REGISTRY.all_specs():
            self.assertTrue(callable(spec.sample_builder), f"{spec.proto_id} missing sample_builder")
            self.assertGreater(len(spec.sample_builder()), 0)
        self.assertEqual(PORT_DEFAULT_PROTOCOL[111], "nfs")
        self.assertEqual(PORT_DEFAULT_PROTOCOL[139], "smb")
        self.assertIn(111, PROTOCOLS_CATALOG["nfs"]["default_ports"])
        self.assertIn(139, PROTOCOLS_CATALOG["smb"]["default_ports"])

        self.assertEqual(dissect_frame(REGISTRY.build_sample("http2"), proto_hint="grpc").proto_id, "http2")
        self.assertEqual(dissect_frame(REGISTRY.build_sample("smb"), proto_hint="smb3").proto_id, "smb")

        corrupt_eth = dissect_frame(b"\x01\x02", proto_hint="802.3")
        self.assertEqual(corrupt_eth.proto_id, "802.3")
        self.assertIn("L2", corrupt_eth.osi_layer)
        corrupt_ip4 = dissect_frame(b"\x45", proto_hint="ipv4")
        self.assertEqual(corrupt_ip4.proto_id, "ipv4")
        self.assertIn("L3", corrupt_ip4.osi_layer)

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            print_ports_registry()
        ports_text = buf.getvalue()
        self.assertIn("websocket", ports_text)
        self.assertNotIn("client_ephem", ports_text)
        self.assertNotIn("p2p_data", ports_text)

    def test_r2_f04_pep562_dir_import_star_and_cached_mkdtemp_fallback(self) -> None:
        """F4: PEP 562 __dir__ parity, zero import-* disk side effect, stable ControlPath fallback."""
        import kray.sla as ksb
        import kray.transport as transport_pkg
        from kray import host_ops
        from kray.transport import ssh_transport

        for mod in (ssh_transport, transport_pkg, host_ops):
            self.assertEqual(set(mod.__all__) - set(dir(mod)), set(), mod.__name__)
            self.assertIn("SSH_CONTROL_OPTS", dir(mod))
            self.assertNotIn("SSH_CONTROL_OPTS", mod.__all__)
        self.assertEqual(set(ksb.__all__) - set(dir(ksb)), set(), ksb.__name__)

        with tempfile.TemporaryDirectory() as td:
            xdg_dir = Path(td) / "xdg_rt"
            xdg_dir.mkdir(mode=0o700)
            os.chmod(xdg_dir, 0o700)
            run_env = {
                **os.environ,
                "PYTHONDONTWRITEBYTECODE": "1",
                "PYTHONPATH": str(ROOT_DIR),
                "XDG_RUNTIME_DIR": str(xdg_dir),
            }
            for stmt in ("from kray.sla import *", "from kray.transport import *"):
                subprocess.run([sys.executable, "-B", "-c", stmt], env=run_env, check=True)
            self.assertEqual(list(xdg_dir.iterdir()), [], "import * must not create kray-ssh dir")

            bad_xdg = Path(td) / "bad_xdg"
            bad_xdg.mkdir(mode=0o755)
            os.chmod(bad_xdg, 0o755)
            trap_tmp = Path(td) / "trap_tmp"
            trap_tmp.mkdir()
            os.symlink("/etc", trap_tmp / f"kray-ssh-uid{os.geteuid()}")
            with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(bad_xdg), "TMPDIR": str(trap_tmp)}):
                prev_tempdir = tempfile.tempdir
                tempfile.tempdir = str(trap_tmp)
                try:
                    opts1 = ssh_transport.SSH_CONTROL_OPTS
                    opts2 = ssh_transport.SSH_CONTROL_OPTS
                    self.assertEqual(opts1, opts2, "mkdtemp fallback must be cached per process")
                    created = [p for p in trap_tmp.iterdir() if p.name.startswith("kray-ssh-") and not p.is_symlink()]
                    self.assertEqual(len(created), 1)
                    created[0].rmdir()
                finally:
                    tempfile.tempdir = prev_tempdir

    def test_r2_f05_l0_transport_purity_and_safe_regex_field_name(self) -> None:
        """F5: cache_store/cli_policy stripped of domain leaks; safe_regex parameterizes field_name."""
        from kray.symbolicator.toolchain import resolve_fast_tool
        from kray.transport import cache_store, cli_policy

        for leaked_attr in ("CACHE_LOCK", "OBJDUMP_CACHE", "ELF_SYM_CACHE", "SVG_CACHE", "is_elf_file", "resolve_fast_tool"):
            self.assertFalse(hasattr(cache_store, leaked_attr), f"cache_store still exposes {leaked_attr}")
        self.assertFalse(hasattr(cli_policy, "compile_safe_symbol_regex"))

        with self.assertRaises(ValueError) as ctx:
            compile_safe_regex("(a+)+$", field_name="custom_filter")
        self.assertIn("custom_filter", str(ctx.exception))
        self.assertIsNone(resolve_fast_tool("__nonexistent_tool_xyz_kray__"))

    def test_r2_f06_sla_dropped_samples_and_dynamic_scorecard_renderer(self) -> None:
        """F6: dropped_samples invalidates zero_drop & ABABAB; scorecard uses dynamic report values."""
        from kray.sla import pillars as sla_pillars
        from kray.sla.openloop_stats import summarize_ababab_rounds
        from kray.sla.scorecard_renderer import render_markdown_scorecard

        fake_gen = {
            "achieved_rps": 500.0,
            "total_ok": 1000,
            "errors": 0,
            "dropped_samples": 500,
            "intended_p50_ms": 0.1,
            "intended_p95_ms": 0.2,
            "intended_p99_ms": 0.3,
            "intended_p999_ms": 0.4,
            "service_p50_ms": 0.1,
            "service_p99_ms": 0.2,
            "service_p999_ms": 0.3,
            "rfc5481_pdv_p50_ms": 0.05,
            "rfc5481_pdv_p99_ms": 0.1,
            "rfc5481_pdv_p999_ms": 0.2,
            "rfc8239_ipdv_mean_ms": 0.01,
            "rfc8239_ipdv_p99_ms": 0.05,
            "schedule_lag_p99_ms": 0.02,
        }
        cfg = sla_pillars.OpenLoopSlaConfig(
            srv_bin=Path("/bin/true"),
            gen_bin=Path("/bin/true"),
            ncpus=4,
            tiers=(100, 200, 300, 400),
            sweep_duration_sec=1.0,
            ababab_duration_sec=1.0,
            conns=4,
        )
        fake_proc = mock.MagicMock()
        fake_proc.poll.return_value = 0
        # Verify BOTH zero_drop=True (all 3 clean) and zero_drop=False independently for ringbuf_drops, errors, dropped_samples
        gen_matrix = [
            {**fake_gen, "errors": 0, "dropped_samples": 0},  # warmup 1
            {**fake_gen, "errors": 0, "dropped_samples": 0},  # tier 100: clean -> True
            {**fake_gen, "errors": 0, "dropped_samples": 0},  # warmup 2
            {**fake_gen, "errors": 0, "dropped_samples": 0},  # tier 200: ringbuf drop=1 -> False
            {**fake_gen, "errors": 0, "dropped_samples": 0},  # warmup 3
            {**fake_gen, "errors": 1, "dropped_samples": 0},  # tier 300: errors=1 -> False
            {**fake_gen, "errors": 0, "dropped_samples": 0},  # warmup 4
            {**fake_gen, "errors": 0, "dropped_samples": 500},  # tier 400: dropped_samples=500 -> False
        ]
        drop_matrix = [0, 0, 0, 1, 0, 0, 0, 0]
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sla_pillars, "bpftool_json", return_value=[]))
            stack.enter_context(mock.patch.object(sla_pillars, "clear_pinned_cfg"))
            stack.enter_context(mock.patch.object(sla_pillars, "ManagedSubprocess", return_value=mock.MagicMock(process=fake_proc, __enter__=lambda s: s, __exit__=lambda *a: None)))
            stack.enter_context(mock.patch.object(sla_pillars, "wait_for_daemon_ready"))
            stack.enter_context(mock.patch.object(sla_pillars, "find_daemon_pid", return_value=1234))
            stack.enter_context(mock.patch.object(sla_pillars, "snapshot_kray_progs", return_value={}))
            stack.enter_context(mock.patch.object(sla_pillars, "snapshot_kray_maps", return_value=[]))
            stack.enter_context(mock.patch.object(sla_pillars, "read_drop_cnt_map", side_effect=drop_matrix))
            stack.enter_context(mock.patch.object(sla_pillars, "run_openloop", side_effect=gen_matrix))
            stack.enter_context(mock.patch.object(sla_pillars, "read_proc_mem", return_value={"vm_rss_kb": 4096, "vm_size_kb": 8192}))
            stack.enter_context(mock.patch.object(sla_pillars.time, "sleep"))
            sweep = sla_pillars._run_pillar3_sweep(cfg, 18089)
        self.assertTrue(sweep[0]["zero_drop"])
        self.assertFalse(sweep[1]["zero_drop"])
        self.assertFalse(sweep[2]["zero_drop"])
        self.assertEqual(sweep[3]["dropped_samples"], 500)
        self.assertFalse(sweep[3]["zero_drop"])

        metric_row = {
            "mode": "OFF",
            "total_ok": 1000,
            "errors": 0,
            "dropped_samples": 0,
            "ringbuf_drops": 0,
            "bpf_cpu_pct_all_cores": 0.5,
            "bpf_cpu_pct_single_core": 2.0,
            **{k: v for k, v in fake_gen.items() if k.endswith("_ms")},
        }
        rounds = [
            {**metric_row, "round": idx + 1, "mode": "ON" if idx % 2 else "OFF", "dropped_samples": 5 if idx == 1 else 0}
            for idx in range(6)
        ]
        summary = summarize_ababab_rounds(rounds)
        self.assertEqual(summary["on_total_dropped_samples"], 5)
        self.assertFalse(summary["sla_zero_drop"])

        synthetic_report: dict[str, Any] = {
            "environment": {
                "timestamp_utc": "2026-12-12T00:00:00Z",
                "hostname": "x86-prod-node",
                "kernel_release": "6.8.0-generic",
                "arch": "x86_64",
                "ncpus": 16,
                "mem_total_gib": 64.0,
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
                "ringbuf": {"max_entries_bytes": 8 * 1048576, "bytes_memlock": 8 * 1048576},
                "map_count": 3,
                "total_map_bytes_memlock": 510 * 1048576,
                "total_bpf_memlock_mib": 512.06,
                "maps": [{"name": "rb_events", "type": "ringbuf", "max_entries": 8388608, "bytes_memlock": 8388608}],
                "daemon_mem": {"vm_rss_kb": 4096, "vm_size_kb": 8192},
                "prog_stats": {
                    "total_progs": 12,
                    "active_progs": 6,
                    "wall_sec": 2.0,
                    "total_bpf_cpu_pct_all_cores": 0.5,
                    "total_bpf_cpu_pct_single_core": 8.0,
                    "total_xlated_insns": 1000,
                    "total_bytes_xlated": 8000,
                    "total_bytes_jited": 4000,
                    "total_prog_bytes_memlock": 2 * 1048576,
                    "programs": [],
                },
            },
            "pillar2_kretprobe_nmissed": {
                "pre_fix_observed_baseline": {"concurrent_blocking_sockets": 32, "default_maxactive": 16, "silent_missed_returns": 12},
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
                "rated_on_prog_snapshot": {"total_progs": 12, "wall_sec": 2.0, "programs": []},
                "sweep_tiers": [],
                "ababab_rounds": [],
                "ababab_summary": summary,
            },
        }
        md = render_markdown_scorecard(synthetic_report)
        self.assertIn("`12` progs", md)
        self.assertIn("16-core", md)
        self.assertIn("`8 MiB`", md)
        self.assertIn("16-vCPU x86_64", md)
        self.assertIn("`512.06 MiB`", md)
        memlock_line = next(line for line in md.splitlines() if "Kernel Locked Memory" in line)
        self.assertTrue(memlock_line.endswith("| FAIL |"), memlock_line)
        self.assertNotIn("file:///Users/", md)
        self.assertNotIn("`54` progs", md)
        self.assertNotIn("4-core", md)

    def test_r2_f07_sla_cohesion_sysctl_worker_thread_and_env_fallback(self) -> None:
        """F7: run_pillar3_openloop_sla takes OpenLoopSlaConfig; SysctlGuard thread-safe & exact restore."""
        import threading

        import kray
        import kray.sla as sla_pkg
        from kray.sla.pillars import run_pillar3_openloop_sla
        ksb = sla_pkg

        with self.assertRaises(TypeError):
            run_pillar3_openloop_sla("not-a-config")  # type: ignore[arg-type]

        writes: list[tuple[str, str]] = []
        worker_errors: list[BaseException] = []

        def _worker() -> None:
            try:
                with SysctlGuard(
                    "net.core.bpf_jit_enable",
                    "1",
                    reader=lambda _k: "2",
                    writer=lambda key, val: writes.append((key, val)),
                ):
                    pass
            except BaseException as exc:  # noqa: BLE001
                worker_errors.append(exc)

        worker_thread = threading.Thread(target=_worker)
        worker_thread.start()
        worker_thread.join(timeout=5.0)
        self.assertEqual(worker_errors, [])
        self.assertEqual(writes, [("net.core.bpf_jit_enable", "1"), ("net.core.bpf_jit_enable", "2")])

        with mock.patch.dict(os.environ, {"VM_HOST": "vm-fallback", "VM_DIR": "/srv/vm-dir"}, clear=True):
            self.assertEqual(kray.resolve_target_host(), "vm-fallback")
            self.assertEqual(kray.resolve_remote_dir(), "/srv/vm-dir")
        self.assertNotIn("_compute_prog_deltas", sla_pkg.__all__)
        self.assertNotIn("_compute_prog_deltas", ksb.__all__)

    def test_r2_f08_stop_process_no_sudo_and_managed_subprocess(self) -> None:
        """F8: stop_process_safely(use_sudo=False) never invokes sudo; ManagedSubprocess uses .process."""
        from kray.transport.process_runner import ManagedSubprocess, stop_process_safely

        fake_proc = mock.MagicMock()
        fake_proc.poll.return_value = None
        fake_proc.wait.return_value = 0
        with mock.patch("kray.transport.process_runner.subprocess.run") as mock_run:
            stop_process_safely(fake_proc, use_sudo=False, inner_pid=999999)
        mock_run.assert_not_called()

        with ManagedSubprocess([sys.executable, "-B", "-c", "pass"]) as managed:
            self.assertIsNotNone(managed.process)
            self.assertFalse(hasattr(managed, "proc"))
            managed.process.wait(timeout=5.0)

    def test_r2_f09_pipeline_svg_cache_encapsulation(self) -> None:
        """F9: kray/runtime/pipeline.py does not directly import transport.cache_store."""
        pipeline_src = (ROOT_DIR / "kray" / "runtime" / "pipeline.py").read_text(encoding="utf-8")
        tree = ast.parse(pipeline_src)
        imported = {
            node.module
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module
        }
        self.assertNotIn("kray.transport.cache_store", imported)

    def test_r2_f11_thread_topology_ssot_consistency(self) -> None:
        """F11: sim_correlator and diagnostics_builder share identical ThreadTopology outputs."""
        from kray.correlator.sim_correlator import resolve_thread_topology
        from kray.runtime.diagnostics_builder import aggregate_layer_metrics

        case_one = [
            make_event(
                req_id=1,
                layer_type=LAYER_INGRESS_NIC,
                timestamp=1000,
                duration_ns=100,
                pid=10420,
                tid=10420,
            )
        ]
        topo_one = resolve_thread_topology(case_one, 0, "simulate")
        metrics_one = aggregate_layer_metrics({"events": case_one}, 0, 8080, "simulate")
        self.assertEqual(
            (topo_one.effective_pid, topo_one.acceptor_tid, topo_one.worker_tid),
            (10420, 10420, 10425),
        )
        self.assertEqual(
            (metrics_one.effective_pid, metrics_one.effective_acceptor_tid, metrics_one.effective_worker_tid),
            (10420, 10420, 10425),
        )
        case_live = [
            make_event(req_id=1, layer_type=LAYER_USER_ENTRY, timestamp=1000, duration_ns=100, call_depth=OSI_L4_SOCKET, pid=5555, tid=5556),
            make_event(req_id=1, layer_type=LAYER_USER_FUNC, timestamp=1100, duration_ns=100, call_depth=1, pid=5555, tid=5560),
        ]
        topo_live = resolve_thread_topology(case_live, 0, "live")
        self.assertEqual((topo_live.effective_pid, topo_live.acceptor_tid, topo_live.worker_tid), (5555, 5556, 5560))

        case_two = [
            make_event(
                req_id=1,
                layer_type=LAYER_USER_ENTRY,
                timestamp=1000,
                duration_ns=100,
                call_depth=OSI_L4_SOCKET,
                pid=0,
                tid=3001,
            )
        ]
        topo_two = resolve_thread_topology(case_two, 0, "simulate")
        metrics_two = aggregate_layer_metrics({"events": case_two}, 0, 8080, "simulate")
        self.assertEqual(
            (topo_two.effective_pid, topo_two.acceptor_tid, topo_two.worker_tid),
            (metrics_two.effective_pid, metrics_two.effective_acceptor_tid, metrics_two.effective_worker_tid),
        )
        self.assertEqual(topo_two.effective_pid, 10420)
        self.assertEqual(topo_two.acceptor_tid, 3001)
        self.assertEqual(topo_two.worker_tid, 3006)

    def test_r2_f12_dashboard_svg_click_uses_title_node_id_not_dom_index(self) -> None:
        """F12: Dashboard JS maps g.node via <title> node name ('hop_N'), ignoring alert_node."""
        from kray.runtime.pipeline import PipelineConfig, execute_tracer_pipeline

        with tempfile.TemporaryDirectory() as td:
            for drops in (0, 128):
                prefix = str(Path(td) / f"trace_{drops}")
                html_path = Path(td) / f"dash_{drops}.html"
                diag = execute_tracer_pipeline(
                    PipelineConfig(
                        port=8080,
                        out_prefix=prefix,
                        ai_report_path=str(Path(td) / f"ai_{drops}.json"),
                        html_out_path=str(html_path),
                        simulate_drops=drops,
                        mode="simulate",
                    )
                )
                html_text = html_path.read_text(encoding="utf-8")
                self.assertIn('nodeEl.querySelector("title")', html_text)
                self.assertIn("hopByNodeId.get(nodeId)", html_text)
                self.assertNotIn("hop_timeline[idx]", html_text)
                svg_text = Path(f"{prefix}.svg").read_text(encoding="utf-8")
                for hop in diag["hop_timeline"]:
                    self.assertIn(f"<title>hop_{hop['hop_index']}</title>", svg_text)
                if drops > 0:
                    self.assertIn("<title>alert_node</title>", svg_text)

    def test_r2_f13_strict_config_and_options_contract(self) -> None:
        """F13: Passing config with conflicting positional/keyword or bogus options raises TypeError."""
        from kray.gateway.mcp_server import GatewayConfig
        from kray.runtime import pipeline as pipe_mod
        from kray.runtime.live_capture import (
            CaptureConfig,
            run_c_harness_wire_to_code_pipeline,
        )
        from kray.runtime.pipeline import PipelineConfig, run_tracer_pipeline

        with mock.patch.object(pipe_mod, "execute_tracer_pipeline", side_effect=lambda c: {"port": c.port, "mode": c.mode}) as mock_exec:
            self.assertEqual(run_tracer_pipeline(config=PipelineConfig(port=8088, mode="live")), {"port": 8088, "mode": "live"})
            self.assertEqual(run_tracer_pipeline(port=9090, mode="simulate"), {"port": 9090, "mode": "simulate"})
            self.assertEqual(mock_exec.call_count, 2)

        with self.assertRaises(TypeError):
            run_tracer_pipeline(port=9999, config=PipelineConfig(port=8080))
        with self.assertRaises(TypeError):
            run_tracer_pipeline(config=PipelineConfig(port=8080), bogus_opt=123)
        with self.assertRaises(TypeError):
            run_c_harness_wire_to_code_pipeline(port=9999, config=CaptureConfig(port=8080))
        with self.assertRaises(TypeError):
            run_c_harness_wire_to_code_pipeline(config=CaptureConfig(port=8080), bogus_opt="x")
        with self.assertRaises(TypeError):
            MCPGatewayServer("mock_server", "libcrypto_mock.so", config=GatewayConfig(default_port=8080), default_port=9999)
        with self.assertRaises(TypeError):
            MCPGatewayServer("mock_server", "libcrypto_mock.so", config=GatewayConfig(default_port=8080), bogus_opt=True)

    def test_r2_f14_zero_cross_module_private_access_and_snapshot_isolation(self) -> None:
        """F14: 0 cross-module private accesses across kray/ and locked snapshot properties on MCPGatewayServer."""
        forbidden_attrs = {"_raw_binary_path", "_raw_lib_path", "_coerce_event", "_wait_pending_render", "_compare_confined"}
        violations: list[str] = []
        for py_file in sorted((ROOT_DIR / "kray").rglob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Attribute) and node.attr in forbidden_attrs:
                    if isinstance(node.value, ast.Name) and node.value.id == "self":
                        continue
                    violations.append(f"{py_file.relative_to(ROOT_DIR)}:{node.lineno} .{node.attr}")
        self.assertEqual(violations, [], f"Cross-module private member accesses: {violations}")

        gw = MCPGatewayServer(str(ROOT_DIR / "mock_server"), str(ROOT_DIR / "libcrypto_mock.so"))
        mutated_copy = gw.runtime_cfg
        mutated_copy["target_port"] = 12345
        self.assertEqual(gw.snapshot_runtime_cfg()["target_port"], 8080)

    def test_r2_f15_typed_domain_objects(self) -> None:
        """F15: HopSpec, DiagnosisContext, OffsetResolutionPolicy, parse_remote_trace_options, LayerMetrics.record_event."""
        from kray.cli.trace_args import (
            OffsetResolutionPolicy,
            parse_remote_trace_options,
        )
        from kray.runtime.diagnostics_builder import (
            DiagnosisContext,
            HopSpec,
            LayerMetrics,
        )

        policy = OffsetResolutionPolicy(
            resolve_offset=True,
            target_binary="./mock_server",
            target_symbol="execute_storage_query",
            resolver=lambda _b, _s, _o: "0x1234",
        )
        self.assertEqual(policy.resolve("0x0"), "0x1234")
        parsed = parse_remote_trace_options(
            ["-b", "./mock_server", "-o", "0x0", "--proto=udp"],
            resolve_offset=True,
            offset_resolver=lambda _b, _s, _o: "0xabcd",
        )
        self.assertEqual(parsed.proto_filter, "udp")
        self.assertIn("0xabcd", parsed.daemon_args)

        hop_spec = HopSpec(LAYER_INGRESS_NIC, "L2", "xdp_ingress", "lo", 1, 0, 0.1, 0.1, 0, False, 0)
        self.assertEqual(hop_spec.symbol_or_probe, "xdp_ingress")
        ctx = DiagnosisContext(port=8080, effective_mode="simulate", effective_iface="lo")
        self.assertEqual(ctx.port, 8080)
        metrics = LayerMetrics(effective_pid=100, effective_acceptor_tid=100, effective_worker_tid=105)
        ev_l2 = make_event(1, 1000, 250, LAYER_INGRESS_NIC, call_depth=OSI_L2_DATALINK, ip=512)
        metrics.record_event(ev_l2, {"cpu_id": 2, "pkt_len": 512}, 0, 8080)
        self.assertEqual((metrics.l2_in_ns, metrics.obs_rx_cpu, metrics.obs_rx_bytes), (250, 2, 512))

    def test_r2_f16_cross_layer_ssot_version_remote_dir_and_boundaries(self) -> None:
        """F16: MCP version uses VERSION SSOT; remote_cd_prefix honors KRAY_DIR; REST/state_store clean."""
        from kray.abi.constants import VERSION
        from kray.transport.ssh_transport import remote_cd_prefix

        gw = MCPGatewayServer(str(ROOT_DIR / "mock_server"), str(ROOT_DIR / "libcrypto_mock.so"))
        init_resp = gw.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertIsNotNone(init_resp)
        assert init_resp is not None
        self.assertEqual(init_resp["result"]["serverInfo"]["version"], VERSION)

        with mock.patch.dict(os.environ, {"KRAY_DIR": "/opt/custom kray"}, clear=True):
            self.assertEqual(remote_cd_prefix(), "cd -- '/opt/custom kray'")
        with mock.patch.dict(os.environ, {"VM_DIR": "/opt/vm_dir"}, clear=True):
            self.assertEqual(remote_cd_prefix(), "cd -- /opt/vm_dir")

        rest_tree = ast.parse((ROOT_DIR / "kray" / "gateway" / "rest_server.py").read_text(encoding="utf-8"))
        rest_imports = {
            node.module for node in ast.walk(rest_tree) if isinstance(node, ast.ImportFrom) and node.module
        }
        self.assertNotIn("kray.symbolicator.symbolicator", rest_imports)

        state_tree = ast.parse((ROOT_DIR / "kray" / "gateway" / "state_store.py").read_text(encoding="utf-8"))
        state_imports = {
            alias.name
            for node in ast.walk(state_tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        }
        self.assertNotIn("subprocess", state_imports)


class TestRound3AuditRegressionSuite(unittest.TestCase):
    """Round 3 targeted regression tests for resource hygiene, SC2164, E731/E741, and contracts."""

    def test_r3_source_header_config_and_krayctl_extraction(self) -> None:
        """Verify .source-header.json scoping, created_date parity, and krayctl_main delegation."""
        config_path = ROOT_DIR / ".source-header.json"
        self.assertTrue(config_path.is_file(), ".source-header.json must exist at repo root")
        config = json.loads(config_path.read_text(encoding="utf-8"))
        self.assertEqual(set(config.keys()), {"include", "exclude"})
        self.assertIn("docs/**", config["exclude"])
        self.assertIn("ref/**", config["exclude"])
        self.assertIn(".opensource/**", config["exclude"])
        self.assertIn("backlog/**", config["exclude"])
        self.assertIn("*.dSYM/**", config["exclude"])

        kray_bin_text = (ROOT_DIR / "bin" / "kray").read_text(encoding="utf-8")
        self.assertIn("from kray.cli.kray_main import cli_main", kray_bin_text)
        self.assertIn("license: GPL-2.0-only", kray_bin_text)

        from kray.cli.kray_main import main as kray_main

        self.assertTrue(callable(kray_main))

    def test_r3_managed_subprocess_closes_pipe_fds_without_resource_warning(self) -> None:
        """Verify ManagedSubprocess.stop() and stop_process_safely() close all pipes deterministically."""
        import gc
        import warnings

        from kray.transport.process_runner import ManagedSubprocess, stop_process_safely

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            with ManagedSubprocess(
                [sys.executable, "-B", "-c", "import time; time.sleep(10)"],
                use_sudo=False,
                timeout_sec=3.0,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            ) as managed:
                proc_ref = managed.process
                self.assertIsNotNone(proc_ref)
            assert proc_ref is not None
            self.assertTrue(proc_ref.stdin is not None and proc_ref.stdin.closed)
            self.assertTrue(proc_ref.stdout is not None and proc_ref.stdout.closed)
            self.assertTrue(proc_ref.stderr is not None and proc_ref.stderr.closed)

            raw_proc = subprocess.Popen(
                [sys.executable, "-B", "-c", "import time; time.sleep(10)"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            stop_process_safely(raw_proc, use_sudo=False, timeout_sec=3.0)
            self.assertTrue(raw_proc.stdin is not None and raw_proc.stdin.closed)
            self.assertTrue(raw_proc.stdout is not None and raw_proc.stdout.closed)
            self.assertTrue(raw_proc.stderr is not None and raw_proc.stderr.closed)
            del proc_ref, raw_proc
            gc.collect()

        resource_warnings = [w for w in caught if issubclass(w.category, ResourceWarning)]
        self.assertEqual(resource_warnings, [], f"Leaked pipe ResourceWarnings: {resource_warnings}")

    def test_r3_disassembler_script_and_elf_parser_fail_fast_cd(self) -> None:
        """Verify embedded disasm script avoids E741/off/semicolons and elf_parser avoids SC2164."""
        from kray.symbolicator import disassembler, elf_parser
        from kray.symbolicator.toolchain import RemoteElfInfo

        script = disassembler._REMOTE_DISASM_SCRIPT
        script_tree = ast.parse(script)
        assigned_names = {
            node.id for node in ast.walk(script_tree) if isinstance(node, ast.Name)
        }
        self.assertNotIn("l", assigned_names)
        self.assertNotIn("off", assigned_names)
        self.assertNotIn(";", script)
        self.assertTrue(all(len(line) <= 88 for line in script.splitlines()))

        captured_argv: list[list[str]] = []

        def _fake_check_output(argv: list[str], **_kwargs: Any) -> str:
            captured_argv.append(argv)
            raise subprocess.CalledProcessError(1, argv)

        remote_cache: dict[str, RemoteElfInfo] = {}
        patcher = mock.patch.object(elf_parser.subprocess, "check_output", side_effect=_fake_check_output)
        with patcher, self.assertRaises(subprocess.CalledProcessError):
            elf_parser.fetch_remote_elf_batch(["./mock_server"], remote_cache)

        self.assertEqual(remote_cache, {}, "Failed remote cd must not poison remote_cache")
        self.assertEqual(len(captured_argv), 1)
        remote_shell_str = captured_argv[0][-1]
        self.assertIn(" && { ", remote_shell_str)
        self.assertNotRegex(remote_shell_str, r"^cd [^&]+;\s*echo")

    def test_r3_diagnostics_builder_clean_helpers_and_stage2_split(self) -> None:
        """Verify 0 E731 lambdas in diagnostics_builder, LayerMetrics.to_milliseconds, and context compat."""
        from kray.runtime import diagnostics_builder, layer_metrics

        for rel_path in (
            ROOT_DIR / "kray" / "runtime" / "diagnostics_builder.py",
            ROOT_DIR / "kray" / "runtime" / "layer_metrics.py",
        ):
            tree = ast.parse(rel_path.read_text(encoding="utf-8"))
            assigned_lambdas = [
                node.lineno
                for node in ast.walk(tree)
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Lambda)
            ]
            self.assertEqual(assigned_lambdas, [], f"E731 lambda assignment in {rel_path.name}")

        self.assertIs(diagnostics_builder.LayerMetrics, layer_metrics.LayerMetrics)
        metrics = layer_metrics.LayerMetrics()
        self.assertEqual(metrics.to_milliseconds(1_500_000), 1.5)
        self.assertEqual(metrics.ms(1_500_000), 1.5)

        legacy_ctx = diagnostics_builder._coerce_diagnosis_context(
            {"parsed_off_mod_hint": "libcrypto_mock.so", "port": 9090}
        )
        self.assertEqual(legacy_ctx.parsed_offset_module_hint, "libcrypto_mock.so")
        self.assertEqual(legacy_ctx.port, 9090)

    def test_r3_typing_rfc_alignment_and_keyword_only_flags(self) -> None:
        """Verify RFC 9112/7143/9293 alignment, no ssh_transport global, and keyword-only flags."""
        from kray.abi.events import compute_final_drop_count
        from kray.proto.catalog import REGISTRY
        from kray.sla.harness_runner import run_openloop
        from kray.sla.kernel_introspect import run_command
        from kray.transport.cache_store import BoundedLruCache

        ssh_tree = ast.parse(
            (ROOT_DIR / "kray" / "transport" / "ssh_transport.py").read_text(encoding="utf-8")
        )
        self.assertFalse(
            any(isinstance(node, ast.Global) for node in ast.walk(ssh_tree)),
            "ssh_transport.py should encapsulate fallback state without global statements",
        )

        self.assertEqual(compute_final_drop_count(10, bpf_drop_counter_value=25, simulate_drops=5), 30)
        self.assertEqual(compute_final_drop_count(10, bpf_drop_cnt_map_val=25, simulate_drops=5), 30)

        cache: BoundedLruCache[str, int] = BoundedLruCache(max_entries=2)
        cache.put("alpha", 7)
        self.assertEqual(cache.get("alpha"), 7)
        self.assertEqual(cache.get("missing", -1), -1)

        http1_spec = REGISTRY.lookup("http1")
        iscsi_spec = REGISTRY.lookup("iscsi")
        tcp_spec = REGISTRY.lookup("tcp")
        assert http1_spec is not None and iscsi_spec is not None and tcp_spec is not None
        self.assertIn("RFC 9112", http1_spec.description)
        self.assertIn("RFC 7143", iscsi_spec.description)
        self.assertIn("RFC 9293", tcp_spec.name)

        with self.assertRaises(TypeError):
            run_command(["true"], False)  # type: ignore[misc]
        with self.assertRaises(TypeError):
            run_openloop(Path("/bin/true"), 8080, 10.0, 1.0, 4, "/bench", True)  # type: ignore[misc]


if __name__ == "__main__":
    unittest.main(verbosity=2)


# ======== 노트 ========
# 1 인메모리 AST 변이 테스팅
#   설명: 외부 mutmut 패키지 없이 Python 표준 라이브러리 ast.NodeTransformer로 비교(CMP)·논리(BOOL)·부정(NOT) 변이를 인메모리 생성해 SLA 통계·ABI 디코더·L7 디섹터의 실측 Kill Rate(>=85%)를 검증한다.
#   개념: audit-mutation-and-fault-strategy.md · Mutation Testing(Jia & Harman)
# 2 2-way Pairwise 커버링 배열 생성
#   설명: 조합 폭발을 피하면서도 임의의 두 인자 쌍(t=2)의 상호작용 결함을 100% 커버하도록 탐욕 알고리즘으로 결정론적 커버링 배열을 생성한다.
#   개념: Combinatorial Pairwise Testing(NIST ACTS) · Software Testing
# 3 자동 아키텍처 피트니스 함수
#   설명: 함수 길이(<=65줄), 파라미터(<=7개), 중첩 깊이(<=3단), 순환 import 0건, L0/순수 모듈 I/O 격리, stdlib 전용 규칙을 코드로 자동 검증해 아키텍처 퇴행을 차단한다.
#   개념: 소프트웨어 아키텍처 The Hard Parts(닐 포드) · Code Complete 2 · dev-toolchain decision-26
