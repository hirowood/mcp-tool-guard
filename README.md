# mcp-tool-guard

opengrep / Semgrep-compatible **security rules for MCP (Model Context Protocol) server implementations**.
Detects dangerous patterns in `@mcp.tool` functions — tool poisoning, command/code injection, SSRF,
path traversal, secret exposure, prompt-injection in descriptions, and taint flow from tool args to sinks.

> errand の三相 tool-call ガード (Phase1 静的検査) から分離した独立 ruleset。
> opengrep 1.22.0 で検証済 (各 rule に vuln/safe サンプルで実発火確認)。

## Rules (v0.1.0)

| rule | detects | severity | CWE |
|---|---|---|---|
| `mcp-tool-command-injection` | os.system / subprocess(shell=True) / eval / exec in a tool | ERROR | CWE-78 |
| `mcp-tool-unsafe-deserialization` | pickle.loads/load / yaml.load in a tool | ERROR | CWE-502 |
| `mcp-tool-arg-taint-to-sink` | **taint**: tool arg → command/eval/open/network sink | ERROR | 77/78/22/918 |
| `mcp-tool-ssrf` | requests / httpx / urllib egress in a tool | WARNING | CWE-918 |
| `mcp-tool-file-access` | open() in a tool (arg-driven path traversal) | WARNING | CWE-22 |
| `mcp-tool-secret-exposure` | os.environ / os.getenv in a tool (leak via return value) | WARNING | CWE-200 |
| `mcp-tool-description-injection` | LLM-directed instructions in tool docstring / `description=` | WARNING | CWE-77 |

- Matches both `@mcp.tool` and `@mcp.tool()` decorator forms; non-tool functions are ignored.
- Safe equivalents (`subprocess.run(..., shell=False)` with constant, `yaml.safe_load`, constant sinks)
  do **not** fire. The taint rule is the high-precision ERROR; pattern rules are broader WARNING nets.
- **Triage**: ERROR (esp. `arg-taint-to-sink`) first, WARNING as secondary review.

## Install

```bash
pip install mcp-tool-guard   # (公開後) — それまでは pip install git+https://github.com/hirowood/mcp-tool-guard
```

Also requires the [opengrep](https://github.com/opengrep/opengrep) binary (`install.ps1` / GitHub release).

## Usage

### opengrep CLI
```bash
RULES=$(python -c "import mcp_tool_guard; print(mcp_tool_guard.RULES_DIR)")
opengrep scan --json --config "$RULES" path/to/mcp_server/
```

### Python
```python
import mcp_tool_guard
print(mcp_tool_guard.version())      # "0.1.0"
print(mcp_tool_guard.rule_ids())     # ("mcp-tool-command-injection", ...)
rules_dir = str(mcp_tool_guard.RULES_DIR)   # opengrep --config に渡す
```

### CI (pre-merge gate)
`.github/workflows/` example scans MCP server source on every PR.

## Versioning
semver。`ruleset.json` が manifest (id / version / rules)。rule 追加・severity 変更は minor、
誤検知修正は patch。

## License
MIT (see `LICENSE`). Rules authored by the errand / tool_guard project.

## Sources
OWASP LLM Top 10 (LLM01 Prompt Injection / LLM06 過剰権限) · CWE-77/78/22/918/502/200 ·
MCP tool poisoning。opengrep = Semgrep CE fork (LGPL2.1・rules は本リポジトリ MIT)。
