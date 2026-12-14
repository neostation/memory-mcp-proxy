<p align="center"><img src="assets/banner.en.png" alt="memory-mcp-proxy: shared local memory for AI coding assistants" width="100%"></p>

# memory-mcp-proxy

[![Tests](https://github.com/neostation/memory-mcp-proxy/actions/workflows/test.yml/badge.svg)](https://github.com/neostation/memory-mcp-proxy/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)
![Platforms](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey.svg)
![MCP](https://img.shields.io/badge/MCP-server-8A2BE2.svg)

[正體中文](README.md) | English

**One local memory shared by all your AI coding assistants, synced peer-to-peer and encrypted across your own computers.**

memory-mcp-proxy is a local [MCP](https://modelcontextprotocol.io/) server. Claude Code, Codex, Antigravity and other assistants connect to it to read and write memory, and it syncs that memory directly between your devices — no cloud in between.

- Platforms: macOS, Windows, Linux
- Requirements: Python 3.11+; [uv](https://docs.astral.sh/uv/) recommended

> The installer and service messages (sync progress, write receipts, etc.) follow your system language (English or Traditional Chinese); force the installer with `--lang en` / `--lang zh-TW`, or the service with the `MEMORY_MCP_LANG` environment variable. Developer docs (AGENTS.md, CONTRIBUTING.md) are in Traditional Chinese.

![Architecture](assets/architecture.en.svg)


## Features

- **Shared memory**: local SQLite full-text search; likely secrets and paths protected by `.agentignore` are blocked before anything is written.
- **Multi-device sync**: devices in the same group discover each other on the LAN, transfer with AES-GCM encryption, and use three-way merge. On conflict, a copy is kept rather than overwritten.
- **Security**: accepts local connections only and requires a token; a new device is trusted only after you manually verify its fingerprint.
- **Guided installer**: preview by default; backs up and writes a restore script before applying, and rolls back automatically on failure. Configures the MCP connection for each AI assistant.
- **Remote Hindsight (optional)**: can also forward to a remote memory server.

## Install

1. Download `memory-installer-<version>.zip` from [Releases](../../releases) and unzip it.
2. In the unzipped folder, preview first, then add `--apply` once you're happy:

   macOS / Linux:
   ```sh
   ./install.sh auto            # preview
   ./install.sh auto --apply    # apply
   ```

   Windows (PowerShell):
   ```powershell
   .\install.ps1 auto
   .\install.ps1 auto --apply
   ```

3. Restart your AI assistants. Check the service with `./install.sh status`.

`auto` decides whether this is a new install, upgrade, update or repair. A new install also offers to create a default `~/.agents/AGENTS.md` (an existing file is never touched).

### Where things live

All code, memory and settings live in `~/.agents/` (`%USERPROFILE%\.agents\` on Windows). The service runs as a macOS LaunchAgent, a Windows scheduled task or a Linux systemd user service, named `com.agents.memory-mcp-proxy` (Windows: `AgentsMemoryMcpProxy`).

### Restore

Every apply leaves a backup in `~/.agents/backups/installer-<version>-<time>/`. Run the `restore.sh` inside it (`restore.ps1` on Windows) to roll back.

## Connect a remote Hindsight (optional)

[Hindsight](https://github.com/hindsightai/hindsight) is a separate open-source (MIT) agent memory server you can self-host (Docker) or use as a cloud service. **Skip this section if you don't need it** — memory-mcp-proxy works fully in local-only mode. When enabled, memory is also written to Hindsight; while offline it is queued and sent once the connection returns. This installer only configures the connection; it does not install Hindsight itself.

```sh
./install.sh hindsight --hindsight-action setup --apply
```

Follow the prompts for endpoint, bank and authentication; secrets are never echoed. To go back to local-only: `--hindsight-action disable --apply`.

## Install and maintain through your AI assistant

Besides running commands yourself, you can ask an AI assistant to do it. Assistants only preview first; **anything that writes (`--apply`) is confirmed with you**.

**First install**: paste this to any AI assistant (Claude Code, Codex, Gemini CLI or Antigravity):

> Install memory-mcp-proxy for me following the README at https://github.com/neostation/memory-mcp-proxy: download the latest Release bundle and verify SHA256SUMS, run `auto` as a preview and explain the changes, and only add `--apply` after I confirm.

**Maintain by voice after installing**: run these two commands and assistants will understand the maintenance phrases:

```sh
./install.sh shim --apply      # create the memory-installer shortcut
./install.sh trigger --apply   # add the maintenance trigger block to ~/.agents/AGENTS.md
```

| Say | What the assistant does |
|---|---|
| "memory install status" /「記憶安裝狀態」 | Show the current install status (runs directly) |
| "install memory" /「記憶安裝」 | Preview a new install; applies only after you confirm |
| "upgrade memory" /「記憶升級」 | Preview an upgrade or update; applies only after you confirm |
| "repair memory" /「記憶修復」 | Preview repairing each assistant's connection; applies only after you confirm |

The trigger block only pre-authorizes previews and status checks; every write or service change needs your explicit approval each time. To remove it: `./install.sh trigger --remove --apply`.

## Per-assistant setup

The installer detects and configures the assistants you have; to limit it, add `--clients claude,codex`. Each assistant gets two things: an **MCP connection** (so it can call this service's tools) and a **managed block in its global instructions file that imports `~/.agents/AGENTS.md`** (so it follows the shared rules). The managed block is marked `<!-- BEGIN MEMORY_MCP_POLICY_IMPORT -->`; your own content is left untouched.

### Claude Code

| Item | Location |
|---|---|
| MCP connection | Written to `~/.claude.json` via `claude mcp add --scope user` |
| Global instructions | `~/.claude/CLAUDE.md` |
| Skills | `~/.claude/skills` |

- Requires a working `claude` command; without it, `~/.claude.json` is not edited directly and the result says manual wiring is needed.
- Check: run `/mcp` in Claude Code and look for `memory-mcp-proxy`.

### Codex

| Item | Location |
|---|---|
| MCP connection | `[mcp_servers.memory_mcp_proxy]` in `~/.codex/config.toml` |
| Global instructions | `~/.codex/AGENTS.md` |
| Skills | `~/.codex/skills` |

- If `config.toml` can't be parsed safely it is skipped rather than force-edited.
- Check: run `/mcp` in Codex and look for `memory_mcp_proxy`.

### Gemini CLI

| Item | Location |
|---|---|
| MCP connection | `mcpServers` in `~/.gemini/settings.json` |
| Global instructions | `~/.gemini/GEMINI.md` |
| Skills | `~/.gemini/skills` |

- Check: run `/mcp` in Gemini CLI.

### Antigravity

| Item | Location |
|---|---|
| MCP connection | `~/.gemini/config/mcp_config.json` (older location: `~/.gemini/antigravity/mcp_config.json`) |
| Global instructions | Shares `~/.gemini/GEMINI.md` with Gemini CLI |
| Skills | `~/.gemini/antigravity/skills` (Antigravity's built-in skills are managed by Antigravity; `skills` mode skips them by default) |

- Check: `memory-mcp-proxy` should appear in Antigravity's MCP server settings.

**Restart each assistant** after setup so the new MCP connection and instructions take effect.

## Sync across devices

1. On the first device, generate a group key: `./install.sh pair --generate-key --group <group> --apply`
2. Copy `~/.agents/conf/<group>.key` to your other devices by an offline or otherwise trusted method (never through chat), and import it there: `./install.sh pair --key-file <key file> --apply`
3. On each device, run `./install.sh pair --group <group> --interactive --apply`, enter the peer's fingerprint, compare the SAS code, and approve.
4. Say "Sync memory" to your AI assistant (or call `memory_sync`) to confirm.

Devices must reach each other on UDP 49200 and TCP 49201.

## Sharing skills

Each AI assistant keeps its own skills folder (e.g. `~/.claude/skills`, `~/.codex/skills`, `~/.gemini/antigravity/skills`) and can also use the skills in the shared `~/.agents/skills`. A shared skill is installed once, works in every assistant, and syncs to your other devices. The shared folder starts empty on a new install.

```sh
./install.sh skills --link                         # preview: which shared-skill links would be added to each assistant
./install.sh skills --link --apply                 # apply: add a link to each shared skill in every assistant's folder
./install.sh skills --share my-skill --from claude --apply   # share Claude's my-skill (the original becomes a link)
```

- An assistant's own skills are never moved or deleted; no link is added where a skill with the same name exists, and differing ones are listed for you to resolve.
- Skills folders managed by the assistant itself (e.g. Antigravity's built-in Google Cloud skills, which contain a hidden manifest file) are skipped by default; add `--include-managed` if you really want to.
- When new shared skills arrive from another device, run `skills --link --apply` again to make them appear in each assistant.
- Every apply leaves `restore_skills.py` in `~/.agents/backups/skills-<time>/`; run it to restore.
- The default `AGENTS.md` tells assistants to check both places for an existing skill before installing a new one, and to ask whether to install it shared or for the current assistant only, so nothing is installed twice.

## Project scaffold (project_health / project_scaffold)

Gives AI assistants the same starting point in every new project: a progress log, a feature list, and a quick check script. No hooks are installed in any assistant; the MCP tools handle it.

| File | Purpose |
|---|---|
| `progress.md` | Progress log: what was done and what's next, so another assistant or device can pick up |
| `feature_list.json` | Feature/task list (starts as `{"features": []}`) |
| `init.sh`, `init.py` | Check that the scaffold files are present (`./init.sh` or `python3 init.py`) |

**How to use**

- Ask your AI assistant to "check the project scaffold" or "create the project scaffold".
- With the default `AGENTS.md`, assistants check and create it automatically before coding in a new project that lacks these files.
- Or call the tools directly:

```json
{"name": "project_health",   "arguments": {"project_root": "/path/to/project"}}
{"name": "project_scaffold", "arguments": {"project_root": "/path/to/project", "dry_run": true}}
```

**Behavior and safety**

- `project_health` is read-only: it reports present and missing files and the number of global and project `.agentignore` rules.
- `project_scaffold` **only creates missing files and never overwrites existing ones**; `dry_run: true` previews only.
- `project_root` must be an existing folder; symlinks are refused.
- These files are local working state; add them to your project's `.gitignore` if you don't want to commit them.
- When several AI assistants work in parallel (e.g. in Herdr), pass `"herdr": true` to also create the handoff file `docs/handoff.md` and add only that file to `.gitignore`. Don't use it for a single assistant.

## Phrases your assistant understands

The default `AGENTS.md` teaches your AI assistants these phrases (English or Chinese), with no extra confirmation:

| Say | Action |
|---|---|
| "Remember: …" /「記住：…」 | Save to memory |
| "Recall: …" /「查記憶：…」 | Search memory |
| "Sync memory" /「記憶同步」 | Sync with your other devices now |

## MCP tools

| Tool | Purpose |
|---|---|
| `memory_retain` / `memory_recall` / `memory_reflect` | Write, search, and summarize memory |
| `memory_sync` / `memory_sync_status` | Sync now, check progress |
| `memory_status` | Health and sync diagnostics |
| `agentignore_check` | Check whether a path is protected |
| `project_health` / `project_scaffold` | Check and create a project skeleton |

Endpoint: `http://127.0.0.1:49210/mcp`

## Security & privacy

- Local connections only, token required. Memory never leaves your devices unless you enable Hindsight.
- Likely secrets and `.agentignore`-protected content are blocked before writing; local keys, tokens and path settings are never synced.
- To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Development

Development setup, tests and conventions (including running several AI agents in parallel) are in [AGENTS.md](AGENTS.md); how to contribute is in [CONTRIBUTING.md](CONTRIBUTING.md). Both are in Traditional Chinese.

## Dependencies & acknowledgements

- [cryptography](https://github.com/pyca/cryptography) (Apache-2.0 / BSD): device-to-device encryption; fetched by uv at install time, not redistributed here.
- [Model Context Protocol](https://modelcontextprotocol.io/): the protocol between AI assistants and this service.
- [Hindsight](https://github.com/hindsightai/hindsight) (MIT): optional remote memory server.

## License

[MIT](LICENSE)
