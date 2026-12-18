# Host MCP wiring for antistrefo

Stdio payload everywhere: run `antistrefo mcp` (or an absolute path to the binary with args `["mcp"]`). Replace `antistrefo` with the resolved path when it is not on PATH.

Sources checked against public docs (Claude Code MCP, Codex / ChatGPT Learn MCP, Devin CLI MCP configuration and Customize → MCPs, Freebuff / Codebuff `.agents/mcp.json` and Freebuff Desktop Settings → MCP). Do not invent host-private APIs beyond these.

## Shared JSON (`mcpServers`)

Used by Cursor, Claude Code (`.mcp.json`), Claude Desktop, Devin CLI config files, and Freebuff.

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

Optional on Claude Code / Freebuff: `"type": "stdio"`. Absolute Windows path example: `"C:\\Users\\you\\AppData\\Local\\antistrefo\\antistrefo.exe"`.

## Cursor

| | |
|---|---|
| Project file | `.cursor/mcp.json` |
| User file | `~/.cursor/mcp.json` |
| Shape | Shared JSON above |
| After write | Reload MCP / new agent session; user may need Settings → MCP → Enable |

## Claude Code

| | |
|---|---|
| Project (shared) | `.mcp.json` at repo root |
| User / local | `~/.claude.json` (`%USERPROFILE%\.claude.json` on Windows); local scope is per-project inside that file |
| Shape | Shared JSON; optional `"type": "stdio"` |
| CLI | `claude mcp add --transport stdio --scope project antistrefo -- antistrefo mcp` |
| After write | New session; approve project servers if prompted (`/mcp`, or `claude mcp reset-project-choices`) |

Claude Code does **not** read Claude Desktop's config file.

## Claude Desktop

| | |
|---|---|
| macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Windows | `%APPDATA%\Claude\claude_desktop_config.json` |
| Shape | Shared JSON (`mcpServers`) |
| After write | Restart Desktop |

## Codex

| | |
|---|---|
| User file | `~/.codex/config.toml` |
| Project file | `.codex/config.toml` (trusted projects only) |
| Shape | TOML table, not JSON |
| CLI | `codex mcp add antistrefo -- antistrefo mcp` |
| After write | New session or `/mcp` in the TUI; ChatGPT desktop / IDE extension share the same Codex host config |

```toml
[mcp_servers.antistrefo]
command = "antistrefo"
args = ["mcp"]
```

See [config.toml.example](../config.toml.example).

## Devin

Two surfaces:

### Devin CLI

| | |
|---|---|
| Project (shared) | `.devin/mcp_config.json` |
| Local (gitignored secrets) | `.devin/mcp_config.local.json` |
| User | `~/.config/devin/mcp_config.json` (Windows: `%APPDATA%\devin\mcp_config.json`) |
| Shape | Shared JSON `mcpServers` |
| CLI | `devin mcp add antistrefo -- antistrefo mcp` (add `-s project` / `-s user` as needed) |
| After write | `devin mcp list`; tools appear in the next CLI session |

Older Devin CLI builds (before the dedicated `mcp_config*.json` files) stored `mcpServers` inside the main `.devin/config.json` / user config; current docs migrate those automatically.

### Devin cloud / web

Customize → MCPs → add custom MCP → transport **STDIO** → Command `antistrefo` (or absolute path), Arguments `mcp`. Use **Use MCP** / session tools to verify (stdio Test tools may be disabled until a session runs). Do not confuse this with Devin's own remote server at `https://mcp.devin.ai/mcp` (that is Devin-as-a-server for other clients, not antistrefo).

## Freebuff

| | |
|---|---|
| Project CLI | `.agents/mcp.json` (also parent `../.agents/mcp.json`, then `~/.agents/mcp.json`) |
| Desktop | Settings → MCP → Add server → paste shared JSON |
| Shape | Shared JSON; optional `"type": "stdio"`; env values may use `$VAR` expansion in CLI docs |
| After write | Restart CLI / new chat; Desktop shows **Needs approval** → review command → enable tools |

## Attach mode (any local-stdio host)

Only when a GUI side channel is already up:

```json
{
  "mcpServers": {
    "antistrefo": {
      "command": "antistrefo",
      "args": ["mcp", "--attach", "tcp:127.0.0.1:PORT"]
    }
  }
}
```

Or `args: ["mcp", "--attach"]` with `"env": { "ANTISTREFO_MCP": "tcp:127.0.0.1:PORT" }`.

Codex:

```toml
[mcp_servers.antistrefo]
command = "antistrefo"
args = ["mcp", "--attach", "tcp:127.0.0.1:PORT"]
```

## Human steps that stay manual

- Trust / enable / approve prompts in the host UI
- Codex project trust before `.codex/config.toml` MCP is applied
- Keeping the antistrefo GUI alive for `--attach`
- Hosts that only support remote HTTP MCP and cannot spawn local processes (out of scope for this stdio binary)
