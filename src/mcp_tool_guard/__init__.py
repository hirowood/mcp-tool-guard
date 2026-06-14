"""mcp-tool-guard — opengrep ruleset for MCP server security.

MCP server 実装の危険パターン (tool poisoning / injection / SSRF / 秘密露出 / arg→sink taint)
を検出する opengrep (Semgrep CE 互換) ルール集。errand/tool_guard から分離した独立パッケージ。

使い方:
    # CLI
    opengrep scan --config $(python -c "import mcp_tool_guard,sys;sys.stdout.write(str(mcp_tool_guard.RULES_DIR))") <target>
    # Python
    import mcp_tool_guard
    cfg_path = str(mcp_tool_guard.RULES_DIR)
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

__version__ = "0.1.0"

_HERE = Path(__file__).resolve().parent
RULES_DIR = _HERE / "rules"            # opengrep --config に渡すディレクトリ (*.yaml のみ)
_MANIFEST_PATH = _HERE / "ruleset.json"


def load_manifest() -> dict[str, Any]:
    """ruleset manifest (id/version/rules 等) を返す。"""
    return json.loads(_MANIFEST_PATH.read_text(encoding="utf-8"))


def version() -> str:
    """ruleset バージョン (semver)。"""
    return str(load_manifest()["version"])


def rule_files() -> tuple[Path, ...]:
    """RULES_DIR 内の opengrep rule ファイル (*.yaml) を名前順で返す。"""
    return tuple(sorted(RULES_DIR.glob("*.yaml")))


def rule_ids() -> tuple[str, ...]:
    """manifest に列挙された rule id。"""
    return tuple(r["id"] for r in load_manifest()["rules"])
