---
name: antistrefo-mcp
description: Onboard antistrefo as a Cursor MCP server. Use when the user wants antistrefo MCP wired up, tools/list empty for antistrefo, or asks to install/launch/connect the antistrefo MCP server without manual config.
---

# antistrefo MCP onboarding

Wire antistrefo into Cursor as an MCP server: locate or fetch the binary, write a portable MCP entry, start/connect, and smoke-check `tools/list`.

Do not invent product-specific sample binaries. Prefer a release or local build of antistrefo itself.

## When to use

- User asks to set up, install, or connect antistrefo MCP
- Agent needs antistrefo tools and they are missing from the MCP catalog
- `.cursor/mcp.json` has a machine-specific or `--attach` path that should be generalized

## Modes (read before editing config)

| Mode | Command | When |
|---|---|---|
| **Stdio (default)** | `antistrefo mcp` | Cursor starts the process and speaks JSON-RPC over stdin/stdout. Use this for normal onboarding. |
| **Attach (GUI bridge)** | `antistrefo mcp --attach [<endpoint>]` | A running antistrefo GUI already hosts a side channel (`tcp:127.0.0.1:<port>` or `unix:/tmp/antistrefo-mcp-<pid>.sock`). Attach only relays stdio to that endpoint. Needs `ANTISTREFO_MCP`, an explicit endpoint, or the GUI path file. |

Default onboarding always uses **stdio**. Do not copy old configs that hardcode `--attach tcp:127.0.0.1:52565`; that port is machine- and session-specific.

## Steps

### 1. Locate or fetch the binary

Search in order. Stop at the first working executable.

1. **On PATH**
   - Linux/macOS: `command -v antistrefo`
   - Windows (PowerShell): `Get-Command antistrefo.exe -ErrorAction SilentlyContinue`
2. **Local clang-release build** (repo root = directory that contains `CMakeLists.txt` / `.cursor/`)
   - Linux: `<repo>/build/clang-release/bin/antistrefo`
   - Windows: `<repo>/build/clang-release/bin/antistrefo.exe` or `<repo>/build/clang-cl-release/bin/antistrefo.exe`
3. **GitHub release** from `zolowhos/antistrefo` (latest; assets named like `antistrefo-v*-linux-x86_64` / `antistrefo-v*-windows-x86_64.exe`)
   - Resolve latest: `https://api.github.com/repos/zolowhos/antistrefo/releases/latest`
   - Download the asset for this OS/arch into a stable user location (for example `~/.local/bin/antistrefo` on Linux, or `%LOCALAPPDATA%\antistrefo\antistrefo.exe` on Windows)
   - Linux: `chmod +x` the binary
   - Verify: `<binary> --help` or `<binary> triage --help` exits 0

If none of the above works and the repo is present, offer a local build:

```console
cmake --preset clang-release
cmake --build --preset clang-release
```

Do not add a Python shim or wrap the product binary in a script runtime dependency.

### 2. Ensure the MCP entry

Edit **project** config at `<repo>/.cursor/mcp.json`, or the user global `~/.cursor/mcp.json` if the user asked for a global install.

Merge an `antistrefo` server (do not wipe unrelated servers). Use an absolute path to the binary found above, or a bare command name if it is on PATH.

**Stdio template** (copy from [mcp.json.example](mcp.json.example)):

```json
{
  "mcpServers": {
    "antistrefo": {
      "command": "/absolute/path/to/antistrefo",
      "args": ["mcp"]
    }
  }
}
```

Windows example:

```json
{
  "mcpServers": {
    "antistrefo": {
      "command": "C:\\Users\\you\\AppData\\Local\\antistrefo\\antistrefo.exe",
      "args": ["mcp"]
    }
  }
}
```

If the binary is on PATH:

```json
{
  "mcpServers": {
    "antistrefo": {
      "command": "antistrefo",
      "args": ["mcp"]
    }
  }
}
```

**Attach template** (only when a GUI side channel is already up):

```json
{
  "mcpServers": {
    "antistrefo": {
      "command": "/absolute/path/to/antistrefo",
      "args": ["mcp", "--attach", "tcp:127.0.0.1:PORT"]
    }
  }
}
```

Replace `PORT` with the live endpoint from the GUI / `ANTISTREFO_MCP`. Prefer env-based attach when possible: `args: ["mcp", "--attach"]` with `env: { "ANTISTREFO_MCP": "tcp:127.0.0.1:PORT" }`.

### 3. Start / connect

- **Stdio:** Cursor launches `command` + `args` when the MCP server is enabled. After writing `mcp.json`, reload MCP servers or restart the agent session so Cursor picks up the new entry.
- **Attach:** Confirm the GUI is running and the endpoint is reachable, then enable the MCP entry that uses `--attach`.

### 4. Smoke-check (`tools/list`)

Prefer the live Cursor MCP tool list once the server shows as connected. If you must verify the binary yourself without Cursor's MCP client:

```bash
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"antistrefo-mcp-skill","version":"1.0"}}}' \
  '{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' \
| /absolute/path/to/antistrefo mcp
```

Expect two JSON-RPC response frames: `initialize` then `tools/list`. The tools list should include at least `open_database`, `check_connection`, `list_functions`, and `decompile_function` (ida-mcp style surface; dozens of tools).

On Windows PowerShell, pipe the same three lines into `antistrefo.exe mcp` (UTF-8, no BOM).

Repo fixture for the same handshake: `tests/mcp_tools_list.jsonl`.

### 5. Tell the user what still needs a human

Automates:

- Finding or downloading the binary
- Writing/updating `.cursor/mcp.json`
- Stdio smoke-check via `tools/list`

Does **not** automate (ask the user):

- Clicking **Enable** / approving the MCP server in Cursor Settings → MCP (or the MCP status UI) if Cursor requires a trust prompt
- Keeping a GUI session open when using `--attach`
- Granting network permission to fetch a release if the environment blocks GitHub

## Install this skill elsewhere

This skill ships in-repo at `.cursor/skills/antistrefo-mcp/`. Opening the antistrefo repo loads it. To reuse in another project:

```bash
mkdir -p .cursor/skills
cp -r /path/to/antistrefo/.cursor/skills/antistrefo-mcp .cursor/skills/
```

Or copy into `~/.cursor/skills/antistrefo-mcp/` for a personal global skill.

## References

- Portable snippet: [mcp.json.example](mcp.json.example)
- Product MCP overview: repository `README.md` section "As an MCP server"
- Implementation: `src/cli/app/main.cpp` (`run_mcp`), `src/mcp/re_mcp.cpp` (stdio), `src/mcp/re_mcp_side.cpp` (`--attach`)
