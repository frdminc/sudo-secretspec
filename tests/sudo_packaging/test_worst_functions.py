"""Unit tests for scripts/worst-functions.py."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "worst-functions.py"


def load_module():
    spec = importlib.util.spec_from_file_location("worst_functions", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def wf():
    return load_module()


def test_find_tool_prefers_env_then_path_then_fallback(monkeypatch, wf):
    monkeypatch.setenv("TEST_LLVM_TOOL", "custom-llvm-cov")
    assert wf.find_tool("llvm-cov", "TEST_LLVM_TOOL") == "custom-llvm-cov"

    monkeypatch.delenv("TEST_LLVM_TOOL", raising=False)
    monkeypatch.setattr(wf.shutil, "which", lambda name: f"bin/{name}")
    assert wf.find_tool("llvm-cov", "TEST_LLVM_TOOL") == "bin/llvm-cov"

    monkeypatch.setattr(wf.shutil, "which", lambda _name: None)
    monkeypatch.setattr(wf.os.path, "exists", lambda _path: True)
    assert wf.find_tool("llvm-cov", "TEST_LLVM_TOOL").endswith("/llvm-cov")

    monkeypatch.setattr(wf.os.path, "exists", lambda _path: False)
    assert wf.find_tool("llvm-cov", "TEST_LLVM_TOOL") == "llvm-cov"


def test_demangle_map_handles_empty_dedup_and_failure(monkeypatch, wf):
    called = []

    def fake_run(argv, **kwargs):
        called.append((argv, kwargs))
        lines = kwargs["input"].splitlines()
        out = "\n".join(f"demangled::{item}" for item in lines) + "\n"
        return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")

    monkeypatch.setattr(wf.subprocess, "run", fake_run)

    assert wf.demangle_map([]) == {}
    assert called == []

    result = wf.demangle_map(["sym_a", "sym_b", "sym_a"])
    assert result == {
        "sym_a": "demangled::sym_a",
        "sym_b": "demangled::sym_b",
    }
    assert len(called) == 1
    assert called[0][1]["input"] == "sym_a\nsym_b\n"

    monkeypatch.setattr(
        wf.subprocess,
        "run",
        lambda argv, **_kw: subprocess.CompletedProcess(
            argv, 1, stdout="", stderr="err"
        ),
    )
    assert wf.demangle_map(["sym_a"]) == {}


def test_load_data_builds_command_and_handles_failure(monkeypatch, wf):
    seen = []
    payload = {"data": [{"functions": [], "files": []}]}

    def ok_run(argv, **kwargs):
        seen.append((argv, kwargs))
        return subprocess.CompletedProcess(
            argv, 0, stdout=json.dumps(payload), stderr=""
        )

    monkeypatch.setattr(wf.subprocess, "run", ok_run)
    data = wf.load_data(
        "merged.profdata",
        ["bin_a", "bin_b"],
        ["secretspec/src/provider/bw.rs", "secretspec/src/provider/other.rs"],
    )
    assert data == {"functions": [], "files": []}
    assert seen[0][0] == [
        wf.LLVM_COV,
        "export",
        "--instr-profile=merged.profdata",
        "--object=bin_a",
        "--object=bin_b",
        "-sources",
        "secretspec/src/provider/bw.rs",
        "-sources",
        "secretspec/src/provider/other.rs",
    ]

    monkeypatch.setattr(
        wf.subprocess,
        "run",
        lambda argv, **_kw: subprocess.CompletedProcess(
            argv, 2, stdout="", stderr="bad profile"
        ),
    )
    with pytest.raises(SystemExit, match="llvm-cov export failed"):
        wf.load_data("merged.profdata", ["bin_a"], ["bw.rs"])


def test_aggregate_functions_filters_sources_and_merges_regions(wf):
    data = {
        "functions": [
            {
                "name": "fn_match",
                "filenames": ["repo/secretspec/src/provider/bw.rs"],
                "regions": [
                    [10, 1, 12, 5, 3],
                    [12, 1, 14, 5, 0],
                ],
            },
            {
                "name": "fn_match",
                "filenames": ["repo/secretspec/src/provider/bw.rs"],
                "regions": [
                    [13, 1, 13, 9, 1],
                ],
            },
            {
                "name": "fn_ignored",
                "filenames": ["repo/secretspec/src/provider/env.rs"],
                "regions": [[1, 1, 5, 1, 0]],
            },
        ]
    }
    agg = wf.aggregate_functions(data, ["secretspec/src/provider/bw.rs"])
    assert set(agg) == {"fn_match"}
    entry = agg["fn_match"]
    assert entry["lines"] == {10, 11, 12, 13, 14}
    assert entry["hit"] == {10, 11, 12, 13}
    assert entry["regions"] == 3
    assert entry["r_hit"] == 2


def test_file_line_summary_sums_matching_files_or_returns_none(wf):
    data = {
        "files": [
            {
                "filename": "repo/secretspec/src/provider/bw.rs",
                "summary": {"lines": {"count": 100, "covered": 75}},
            },
            {
                "filename": "repo/secretspec/src/provider/bw_extra.rs",
                "summary": {"lines": {"count": 50, "covered": 40}},
            },
            {
                "filename": "repo/secretspec/src/provider/other.rs",
                "summary": {"lines": {"count": 200, "covered": 10}},
            },
        ]
    }
    assert wf.file_line_summary(data, ["bw.rs", "bw_extra.rs"]) == (150, 115)
    assert wf.file_line_summary(data, ["missing.rs"]) is None
    assert (
        wf.file_line_summary(
            {
                "files": [
                    {
                        "filename": "bw.rs",
                        "summary": {"lines": {"count": 0, "covered": 0}},
                    }
                ]
            },
            ["bw.rs"],
        )
        is None
    )


def _sample_export_data():
    return {
        "files": [
            {
                "filename": "repo/secretspec/src/provider/bw.rs",
                "summary": {"lines": {"count": 100, "covered": 82}},
            }
        ],
        "functions": [
            # Same source function from bin + lib-test under two mangled crate hashes.
            {
                "name": "mangled_alpha_bin",
                "filenames": ["repo/secretspec/src/provider/bw.rs"],
                "regions": [
                    [10, 1, 13, 1, 1],  # lines 10..13 hit
                    [14, 1, 15, 1, 0],  # lines 14..15 missed
                ],
            },
            {
                "name": "mangled_alpha_test",
                "filenames": ["repo/secretspec/src/provider/bw.rs"],
                "regions": [
                    [14, 1, 14, 5, 2],  # line 14 hit in test binary -> 5/6 hit
                ],
            },
            # Lower percentage, fewer missed lines: 0/2 (0.0%, 2 missed).
            {
                "name": "mangled_tiny",
                "filenames": ["repo/secretspec/src/provider/bw.rs"],
                "regions": [[20, 1, 21, 1, 0]],
            },
            # Higher percentage, more missed lines: 5/10 (50.0%, 5 missed).
            {
                "name": "mangled_big",
                "filenames": ["repo/secretspec/src/provider/bw.rs"],
                "regions": [
                    [30, 1, 34, 1, 1],
                    [35, 1, 39, 1, 0],
                ],
            },
            # Zero-region function (must not divide by zero).
            {
                "name": "mangled_empty",
                "filenames": ["repo/secretspec/src/provider/bw.rs"],
                "regions": [],
            },
        ],
    }


def test_main_merges_demangled_copies_shortens_and_sorts_by_pct(
    monkeypatch, capsys, wf
):
    demangled = {
        "mangled_alpha_bin": "secretspec::provider::bw::alpha",
        "mangled_alpha_test": "secretspec::provider::bw::alpha",
        "mangled_tiny": "secretspec::provider::bw::tiny",
        "mangled_big": "secretspec::provider::bw::big",
        "mangled_empty": "secretspec::provider::bw::empty",
    }
    monkeypatch.setattr(wf, "load_data", lambda *_a: _sample_export_data())
    monkeypatch.setattr(wf, "demangle_map", lambda _names: demangled)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "worst-functions.py",
            "merged.profdata",
            "--objects",
            "bin_a",
            "bin_b",
            "--targets",
            "80,90",
            "--short",
            "--n",
            "4",
        ],
    )

    wf.main()
    out = capsys.readouterr().out
    assert "Worst 4 functions by line coverage — bw.rs (merged.profdata)" in out
    assert "file lines: 82/100 (82.00%)" in out
    assert "to reach 80%: +0 lines (82/100) | 90%: +8 lines (90/100)" in out

    table_lines = [line for line in out.splitlines() if "bw::" in line]
    assert len(table_lines) == 4
    # Sorted by pct ascending: tiny (0%), big (50%), alpha (83.3% merged 5/6), empty (100%).
    assert "0/2" in table_lines[0] and table_lines[0].endswith("bw::tiny")
    assert "5/10" in table_lines[1] and table_lines[1].endswith("bw::big")
    assert "5/6" in table_lines[2] and table_lines[2].endswith("bw::alpha")
    assert "0/0" in table_lines[3] and "100.0%" in table_lines[3]
    assert table_lines[3].endswith("bw::empty")


def test_main_sorts_by_missed_and_handles_missing_summary(monkeypatch, capsys, wf):
    data = _sample_export_data()
    data["files"] = []
    demangled = {
        "mangled_alpha_bin": "secretspec::provider::bw::alpha",
        "mangled_alpha_test": "secretspec::provider::bw::alpha",
        "mangled_tiny": "secretspec::provider::bw::tiny",
        "mangled_big": "secretspec::provider::bw::big",
        "mangled_empty": "secretspec::provider::bw::empty",
    }
    monkeypatch.setattr(wf, "load_data", lambda *_a: data)
    monkeypatch.setattr(wf, "demangle_map", lambda _names: demangled)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "worst-functions.py",
            "unit.profdata",
            "--objects",
            "bin_a",
            "--sort",
            "missed",
            "--n",
            "2",
        ],
    )

    wf.main()
    out = capsys.readouterr().out
    assert "file lines:" not in out
    table_lines = [
        line for line in out.splitlines() if "secretspec::provider::bw::" in line
    ]
    assert len(table_lines) == 2
    # Most missed lines first: big (5 missed), tiny (2 missed).
    assert table_lines[0].endswith("secretspec::provider::bw::big")
    assert table_lines[1].endswith("secretspec::provider::bw::tiny")
