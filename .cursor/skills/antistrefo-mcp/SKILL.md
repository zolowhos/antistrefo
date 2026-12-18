---
name: antistrefo-mcp
description: Onboard antistrefo as an MCP server for Cursor, Claude Code, Codex, Devin, Freebuff, and similar hosts. Use when wiring antistrefo MCP, tools/list is empty for antistrefo, or the user asks to install/launch/connect antistrefo without manual config.
---

# antistrefo MCP onboarding (multi-host)

Wire antistrefo into the current agent host as an MCP server: locate or fetch the binary, write that host's usual MCP entry, start/connect, and smoke-check `tools/list`.

Works for **Cursor**, **Claude Code** (and Claude Desktop), **Codex**, **Devin**, **Freebuff**, and other hosts that speak MCP stdio. Detect the host from the session (product name, config paths already present, or ask once). Do not invent proprietary host APIs; use the documented paths below.

Do not invent product-specific sample binaries. Prefer a release or local build of antistrefo itself. Do not add a Python shim or wrap the product binary in a script runtime.

## When to use

- User asks to set up, install, or connect antistrefo MCP on any supported host
- Agent needs antistrefo tools and they are missing from the MCP catalog
- An MCP config still has a machine-specific path or a hardcoded `--attach` port

## Modes (read before editing config)

| Mode | Command | When |
|---|---|---|
| **Stdio (default)** | `antistrefo mcp` | The host starts the process and speaks JSON-RPC over stdin/stdout. Use this for normal onboarding on every host below. |
| **Attach (GUI bridge)** | `antistrefo mcp --attach [<endpoint>]` | A running antistrefo GUI already hosts a side channel (`tcp:127.0.0.1:<port>` or `unix:/tmp/antistrefo-mcp-<pid>.sock`). Attach only relays stdio to that endpoint. Needs `ANTISTREFO_MCP`, an explicit endpoint, or the GUI path file. |

Default onboarding always uses **stdio**. Do not copy old configs that hardcode `--attach tcp:127.0.0.1:52565`; that port is machine- and session-specific. Prefer attach only when the user needs the live GUI session.

## Steps

### 1. Locate or fetch the binary

Search in order. Stop at the first working executable.

1. **On PATH**
   - Linux/macOS: `command -v antistrefo`
   - Windows (PowerShell): `Get-Command antistrefo.exe -ErrorAction SilentlyContinue`
2. **Local clang-release build** (repo root = directory that contains `CMakeLists.txt`)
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

### 2. Detect the host and ensure its MCP entry

Merge an `antistrefo` server (do not wipe unrelated servers). Use an absolute path to the binary found above, or a bare `antistrefo` / `antistrefo.exe` command if it is on PATH.

Canonical stdio payload (JSON hosts share this shape):

```json
{
  "command": "antistrefo",
  "args": ["mcp"]
}
```

| Host | Where to write | How |
|---|---|---|
| **Cursor** | Project `.cursor/mcp.json` or user `~/.cursor/mcp.json` | `{ "mcpServers": { "antistrefo": { "command": "...", "args": ["mcp"] } } }` — see [mcp.json.example](mcp.json.example) |
| **Claude Code** | Project `.mcp.json` (shared), or `claude mcp add` into user/local `~/.claude.json` | Same `mcpServers` JSON; optional `"type": "stdio"`. CLI: `claude mcp add --transport stdio --scope project antistrefo -- antistrefo mcp` |
| **Claude Desktop** | macOS `~/Library/Application Support/Claude/claude_desktop_config.json`; Windows `%APPDATA%\Claude\claude_desktop_config.json` | Same `mcpServers` JSON (Desktop is global; not the same file as Claude Code) |
| **Codex** | `~/.codex/config.toml` or project `.codex/config.toml` (trusted projects) | TOML `[mcp_servers.antistrefo]` — see [config.toml.example](config.toml.example). CLI: `codex mcp add antistrefo -- antistrefo mcp` |
| **Devin** | Project `.devin/mcp_config.json`, local `.devin/mcp_config.local.json`, or user `~/.config/devin/mcp_config.json` (`%APPDATA%\devin\` on Windows); cloud: Customize → MCPs | Same `mcpServers` JSON for CLI. CLI: `devin mcp add antistrefo -- antistrefo mcp`. Cloud UI: custom MCP, transport **STDIO**, command + args |
| **Freebuff** | Project `.agents/mcp.json`, or user `~/.agents/mcp.json`; Desktop: Settings → MCP → Add server | Same `mcpServers` JSON (optional `"type": "stdio"`). Desktop: paste JSON, then approve |

Full snippets and trust notes: [references/hosts.md](references/hosts.md).

**Attach** (any JSON host that launches a local command): set `args` to `["mcp", "--attach", "tcp:127.0.0.1:PORT"]` or `["mcp", "--attach"]` with `env: { "ANTISTREFO_MCP": "tcp:127.0.0.1:PORT" }`. Codex: `args = ["mcp", "--attach", "tcp:127.0.0.1:PORT"]` under the same table.

### 3. Start / connect

- **Stdio:** the host launches `command` + `args` when the server is enabled. After writing config, reload MCP / start a new session so the host re-reads the file.
- **Attach:** confirm the GUI is running and the endpoint is reachable, then enable the MCP entry that uses `--attach`.

### 4. Smoke-check (`tools/list`)

Prefer the host's live MCP tool list once the server shows as connected. If you must verify the binary without the host client:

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
- Writing/updating the host's MCP config (JSON or Codex TOML)
- Stdio smoke-check via `tools/list`

Does **not** automate (ask the user):

- Host trust / enable / approve prompts (Cursor Enable, Claude Code project-server approval, Freebuff Desktop "Needs approval", Devin cloud Use MCP, Codex project trust)
- Keeping a GUI session open when using `--attach`
- Granting network permission to fetch a release if the environment blocks GitHub
- Hosts that only accept remote HTTP MCP and cannot spawn local stdio (antistrefo is a local binary; those hosts need a different bridge outside this skill)

## Install this skill elsewhere

This skill ships in-repo at `.cursor/skills/antistrefo-mcp/` (Cursor loads project skills from there). Opening the antistrefo repo is enough for Cursor. For other hosts, copy the folder into that host's skill path if it has one, or follow [references/hosts.md](references/hosts.md) and apply the matching config snippet manually.

```bash
mkdir -p .cursor/skills
cp -r /path/to/antistrefo/.cursor/skills/antistrefo-mcp .cursor/skills/
```

Or copy into `~/.cursor/skills/antistrefo-mcp/` for a personal Cursor global skill.

## References

- Portable JSON: [mcp.json.example](mcp.json.example)
- Codex TOML: [config.toml.example](config.toml.example)
- Per-host paths and CLI: [references/hosts.md](references/hosts.md)
- Product overview: repository `README.md` section "As an MCP server"
- Implementation: `src/cli/app/main.cpp` (`run_mcp`), `src/mcp/re_mcp.cpp` (stdio), `src/mcp/re_mcp_side.cpp` (`--attach`)
