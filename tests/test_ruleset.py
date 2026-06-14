"""mcp_tool_guard accessor + manifest↔実ファイル整合テスト (opengrep 不要)。"""
from __future__ import annotations

import mcp_tool_guard


def test_rules_dir_exists() -> None:
    assert mcp_tool_guard.RULES_DIR.is_dir()


def test_version_semver() -> None:
    v = mcp_tool_guard.version()
    assert v == mcp_tool_guard.__version__
    assert v.count(".") == 2 and all(p.isdigit() for p in v.split("."))


def test_manifest_metadata() -> None:
    m = mcp_tool_guard.load_manifest()
    assert m["id"] == "mcp-tool-guard"
    assert m["license"] == "MIT"
    assert len(m["rules"]) == 7


def test_manifest_and_files_align() -> None:
    files = {p.name for p in mcp_tool_guard.rule_files()}
    manifest_files = {r["file"] for r in mcp_tool_guard.load_manifest()["rules"]}
    assert manifest_files == files  # 双方向一致 (orphan / 未登録 無し)


def test_rule_ids_unique() -> None:
    ids = mcp_tool_guard.rule_ids()
    assert len(ids) == len(set(ids)) == 7
    assert "mcp-tool-arg-taint-to-sink" in ids
