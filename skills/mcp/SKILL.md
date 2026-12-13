---
name: eb-stack-mcp
description: Serve the eb-stack commands over stdio as a Model Context Protocol server. Use when a client should call inspect, plan, bump, stack SBOM, or pr-overlap without parsing the CLI. The server reads one JSON-RPC object per line.
---

# Serve the command over stdio

Start the server from the repository root. `--workspace` is the root for the recipe file tools and the one directory a tool call writes in. `--read-root` names a directory a tool call may also read; repeat it for more. The process speaks newline-delimited JSON-RPC on stdin and stdout.

```sh
mkdir -p /tmp/eon-mcp
eb-stack mcp --workspace /tmp/eon-mcp --read-root .
```

Every path argument is resolved, symlinks included, before the tool runs. A path the tool writes has to lie in the workspace, and a path it reads in the workspace or a read root; anything else is a tool error that starts with `argument NAME:`. A relative path starts at the server's current directory.

A client sends `initialize`, then `notifications/initialized`, then `tools/list` or `tools/call`. This session, driven from the repository root, inspects the conda-forge eOn recipe. It is the same work as `eb-stack package inspect`.

```sh
python3 - <<'PY'
import json
import subprocess

proc = subprocess.Popen(
    ["eb-stack", "mcp", "--workspace", "/tmp/eon-mcp", "--read-root", "."],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    text=True,
)

def call(message):
    proc.stdin.write(json.dumps(message) + "\n")
    proc.stdin.flush()
    return json.loads(proc.stdout.readline())

init = call({
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2024-11-05",
        "capabilities": {},
        "clientInfo": {"name": "probe", "version": "0"},
    },
})
assert init["result"]["serverInfo"]["name"] == "eb-stack"
proc.stdin.write(json.dumps({
    "jsonrpc": "2.0",
    "method": "notifications/initialized",
}) + "\n")
proc.stdin.flush()
result = call({
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/call",
    "params": {
        "name": "eb_package_inspect",
        "arguments": {
            "source": "fixtures/foreign_ingest/conda_eon/recipe.yaml",
            "format": "conda-forge",
            "toolchain": "foss/2026.1",
            "package_configs": [
                "examples/packages/common.toml",
                "examples/packages/eon.toml",
            ],
            "out_dir": "/tmp/eon-mcp/inspect",
        },
    },
})
assert result["result"]["isError"] is False
proc.stdin.close()
proc.wait(timeout=5)
PY
```

`tools/list` returns the catalog.
This page does not keep a count.
Read the names from that response.
`docs/orgmode/reference/mcp.org` lists one tool for each CLI command.
The names that mirror the commands above are `eb_package_inspect`, `eb_package_plan`, `eb_package_bump`, `eb_stack_sbom`, and `eb_pr_overlap`.
Each package tool's input schema requires `toolchain` as `name/version`.
Inspect and plan also accept `toolchain_version` alone and default the name to `foss`.
Bump does not: it requires `toolchain`, or both `toolchain_name` and `toolchain_version`.
`eb_stack_sbom` takes `lock` and optional `out`, `backport_list`, `cve`, `osv_cache`, and `reachability`.
`eb_pr_overlap` takes `pr` as an array of paths and `easyconfigs` as an array of directories.

`eb_target_list`, `eb_target_doctor`, and `eb_campaign_run` read the target configuration files the server was started with (`eb-stack mcp --config FILE`, repeatable, or `EB_STACK_MCP_TARGET_CONFIGS`). Leave `configs` out of the call; a path in it that is not one of those files is a tool error.

`eb_build_test`, `eb_easyblock_dry_run`, and `eb_campaign_run` run only when the server was started with `EB_STACK_ALLOW_BUILD=1`; without it each is a tool error that names the variable.

# Registry manifest and client configuration

`server.json` names this server `io.github.stackhands/eb-stack` for the cargo package `eb_stack`. Client files for desktop and editor MCP clients, Visual Studio Code and Copilot among them, are on the manual page `docs/orgmode/reference/mcp.org`. `eb-stack mcp --help` prints `--workspace` and exits 0. The 0.3.0 release binary's `mcp` command has no `--workspace`. Build from main for this server.
