<p align="center"><img src="assets/banner.png" alt="memory-mcp-proxy: shared local memory for AI coding assistants" width="100%"></p>

# memory-mcp-proxy

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)
![Platforms](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey.svg)
![MCP](https://img.shields.io/badge/MCP-server-8A2BE2.svg)

[正體中文](README.md) | English

**One local memory shared by all your AI coding assistants, synced peer-to-peer and encrypted across your own computers.**

memory-mcp-proxy is a local [MCP](https://modelcontextprotocol.io/) server. Claude Code, Codex, Antigravity and other assistants connect to it to read and write memory, and it syncs that memory directly between your devices — no cloud in between.

- Platforms: macOS, Windows, Linux
- Requirements: Python 3.11+; [uv](https://docs.astral.sh/uv/) recommended

> The installer prompts and most documentation are in Traditional Chinese. Commands and options are the same in every language.

![Architecture](assets/architecture.svg)

*(The diagram labels are in Chinese: assistants on this computer connect over MCP to the local proxy, which syncs peer-to-peer with your other computers and can optionally forward to a remote Hindsight server.)*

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

## Sync across devices

1. On the first device, generate a group key: `./install.sh pair --generate-key --group <group> --apply`
2. Copy `~/.agents/conf/<group>.key` to your other devices by an offline or otherwise trusted method (never through chat), and import it there: `./install.sh pair --key-file <key file> --apply`
3. On each device, run `./install.sh pair --group <group> --interactive --apply`, enter the peer's fingerprint, compare the SAS code, and approve.
4. Ask your AI assistant to sync memory (or call `memory_sync`) to confirm.

Devices must reach each other on UDP 49200 and TCP 49201.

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

## License

[MIT](LICENSE)
