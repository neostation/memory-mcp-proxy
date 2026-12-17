<p align="center"><img src="assets/banner.en.png" alt="memory-mcp-proxy: shared local memory for AI coding assistants" width="100%"></p>

# memory-mcp-proxy

[![Tests](https://github.com/neostation/memory-mcp-proxy/actions/workflows/test.yml/badge.svg)](https://github.com/neostation/memory-mcp-proxy/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)
![Platforms](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey.svg)
![MCP](https://img.shields.io/badge/MCP-server-8A2BE2.svg)

English | [繁體中文](README.zh-TW.md)

**One local memory shared by all your AI coding assistants, synced peer-to-peer and encrypted across your own computers.**

memory-mcp-proxy is a local [MCP](https://modelcontextprotocol.io/) server. Claude Code, Codex, Antigravity, and other assistants connect to it to read and write memory, and it syncs that memory directly between your devices — no cloud in between.

- Platforms: macOS, Windows, Linux
- Requirements: Python 3.11+; [uv](https://docs.astral.sh/uv/) recommended

![Architecture](assets/architecture.en.svg)


## Contents

- [Features](#features)
- [Install](#install)
- [Uninstall](#uninstall)
- [Connect remote Hindsight (optional)](#connect-remote-hindsight-optional)
- [Multi-device sync (nmem)](#multi-device-sync-nmem)
- [Per-assistant configuration](#per-assistant-configuration)
  - [Claude Code](#claude-code)
  - [Codex](#codex)
  - [Gemini CLI](#gemini-cli)
  - [Antigravity](#antigravity)
  - [AI assistants installed later](#ai-assistants-installed-later)
- [Install and maintain via an AI assistant](#install-and-maintain-via-an-ai-assistant)
- [Shared skills](#shared-skills)
- [Project scaffold (`project_health` / `project_scaffold`)](#project-scaffold-project_health--project_scaffold)
- [Common phrases](#common-phrases)
  - [Memory Gateway Receipt](#memory-gateway-receipt)
- [Automatic memory: layered and verifiable](#automatic-memory-layered-and-verifiable)
- [MCP tools](#mcp-tools)
- [Security and privacy](#security-and-privacy)
- [Development](#development)
- [Dependencies and acknowledgements](#dependencies-and-acknowledgements)
  - [Co-authors](#co-authors)
- [Impact](#impact)
  - [Development history](#development-history)
  - [Context and token savings](#context-and-token-savings)
  - [Storage](#storage)
- [License](#license)

## Features

- **Shared memory**: local SQLite full-text search; likely secrets and content protected by `.agentignore` are blocked before anything is written.
- **Multi-device sync**: create or join a group with the `nmem` menu. Devices on the same LAN holding the same group key trust each other automatically, sync with AES-GCM encryption, and keep a copy on conflict instead of overwriting.
- **Shared skills and rules**: all AI assistants share `~/.agents/skills` and `~/.agents/AGENTS.md`.
- **Guided installer**: previews by default, backs up and writes a restore script before applying, and rolls back automatically on failure; configures MCP connections for each AI assistant; supports full uninstall.
- **Remote Hindsight (optional)**: connect to a self-hosted or cloud [Hindsight](https://github.com/hindsightai/hindsight) memory service; works completely without it.

## Install

1. Download `memory-installer-<version>.zip` from [Releases](../../releases) and unzip it.
2. In the unzipped folder, preview first, then add `--apply` once you're happy:

| | macOS / Linux | Windows (PowerShell) |
|---|---|---|
| Preview | `./install.sh auto` | `.\install.ps1 auto` |
| Apply | `./install.sh auto --apply` | `.\install.ps1 auto --apply` |
| Check status | `./install.sh status` | `.\install.ps1 status` |

3. Restart your AI assistants to start using it.

- `auto` automatically detects whether to perform a fresh install, upgrade, update, or repair.
- After installation, the **`nmem`** command is created (interactive menu; see "Multi-device sync" below). `nmem` is placed in `~/.local/bin` (`%USERPROFILE%\.local\bin` on Windows), which `uv` usually adds to `PATH`; if `nmem` is not found, add that folder to your `PATH`.
- Installer and service messages follow your system language (English or Traditional Chinese); force the installer with `--lang zh-TW` or `--lang en`, or the service with the `MEMORY_MCP_LANG` environment variable.
- Fresh installs create a default `~/.agents/AGENTS.md` (existing files are left untouched).

**Data location**: code, memory, and settings live in `~/.agents/` (`%USERPROFILE%\.agents\` on Windows). The service name is `com.agents.memory-mcp-proxy` (macOS LaunchAgent, Linux systemd user service) or `AgentsMemoryMcpProxy` (Windows Scheduled Task).

**Restore a previous install**: every apply creates `~/.agents/backups/installer-<version>-<timestamp>/`. Run `restore.sh` (`restore.ps1` on Windows) inside it.

## Uninstall

Run `nmem` and choose `7 Uninstall` (easiest), or run from the unzipped installer folder:

| | macOS / Linux | Windows (PowerShell) |
|---|---|---|
| Preview | `./install.sh uninstall` | `.\install.ps1 uninstall` |
| Uninstall | `./install.sh uninstall --apply` | `.\install.ps1 uninstall --apply` |
| Uninstall and delete all data | `./install.sh uninstall --apply --purge` | `.\install.ps1 uninstall --apply --purge` |

Uninstalling will:

- Stop and remove the background service.
- Remove the `@~/.agents/AGENTS.md` import block added during installation from `~/.claude/CLAUDE.md`, `~/.codex/AGENTS.md`, and `~/.gemini/GEMINI.md` (your own content is preserved).
- Remove the `memory-mcp-proxy` MCP connection from each assistant's config (Claude Code, Codex, Gemini CLI, Antigravity).
- Remove the `nmem` and `memory-installer` commands.
- Memory data, keys, skills, and `~/.agents/AGENTS.md` are **kept by default**; only `--purge` (or typing `DELETE` in the menu) archives `~/.agents` as a backup and deletes it.

All modified or deleted files are backed up first to `.memory-mcp-proxy-uninstall-<timestamp>/` in your home directory. Run `restore_uninstall.py` inside it to restore the files, then re-run the installer to bring the service back.

## Connect remote Hindsight (optional)

[Hindsight](https://github.com/hindsightai/hindsight) is another open-source (MIT) AI agent memory service you can self-host (Docker) or use in the cloud. **Skip this section if you don't need it**; when enabled, memory is also written to Hindsight, queued when offline, and flushed once reconnected. This installer only configures the connection and does not install Hindsight itself.

| | macOS / Linux | Windows (PowerShell) |
|---|---|---|
| Guided setup | `./install.sh hindsight --hindsight-action setup --apply` | `.\install.ps1 hindsight --hindsight-action setup --apply` |
| Check status | `./install.sh hindsight --hindsight-action status` | `.\install.ps1 hindsight --hindsight-action status` |
| Switch to local-only | `./install.sh hindsight --hindsight-action disable --apply` | `.\install.ps1 hindsight --hindsight-action disable --apply` |

Follow the prompts to enter the endpoint, bank, and auth method; keys are hidden on screen.

## Multi-device sync (nmem)

![nmem multi-device sync flow](assets/nmem-flow.en.svg)

Run `nmem` in your terminal and pick an option by number:

```
 memory-mcp-proxy 1.7.1
  Service: running  Version: 1.7.1
  Sync groups: home
  Devices:
    - 1A2B3C4D  this device
    - 5E6F7A8B  Peer_5E6F7A8B  192.168.x.x  trusted

 1) Status and devices
 2) Create a sync group
 3) Join a sync group (or update its key)
 4) Remove a device
 5) Leave a sync group
 6) Update / repair the install
 7) Uninstall
 0) Exit
```

**First device**: choose `2 Create a sync group` → enter a group name (e.g. `home`) → a key is displayed; write it down or save it in a password manager (it is shown only once).

**Every other device** (2nd, 3rd, 4th…): choose `3 Join a sync group` → enter the same group name → paste the key (hidden while typing). Once done, devices on the same LAN holding this key **automatically trust each other and start syncing**, with no per-device approval needed.

**Remove a device**: choose `4 Remove a device` → select the device from the list → confirm. The removed device is revoked and the group rotates to a new key; on your other devices, choose `3` and paste the new key to update. Without the new key, the removed device can no longer sync.

**Leave a group**: choose `5`. Your local key is backed up before removal, and the device stops syncing with that group.

**Automatic sync (heartbeat)**: you don't need to say "Sync memory" every time. In the background the service exchanges a tiny "state summary" with devices in the group about every 30 seconds and **only syncs when something actually changed**; new memories reach your other devices within about 10 seconds. While an AI assistant is reading or writing memory, automatic sync steps aside so it never blocks memory work; when no other device has been online for a while, the heartbeat slows down to every 10 minutes to save resources.

**Notes**

- The group key is membership: any device holding it is a member. Guard it like a password and never paste it into chat or hand it to an AI assistant (paste it yourself at the prompt when joining).
- Devices must be on the same LAN with UDP 49200 and TCP 49201 reachable between them.
- Tell your AI assistant `"Sync memory" /「記憶同步」` to trigger an immediate sync.
- All devices must run 1.7.0 or later (sync protocol v5); older devices do not sync, and `p2p_outdated_peers` in `memory_status` lists the ones that need updating. Upgrade all devices together.

**Journal compaction (1.7.0)**

`turn_checkpoint` events written by older versions contain local paths and conversation snippets. `scripts/journal_compact.py` removes them from the local journals and memory.db and prevents other devices from syncing them back.

- Dry run by default: it lists how many events and bytes would be removed. Add `--apply --confirm turn_checkpoint` to actually remove them. Run and confirm on each device separately.
- Before applying, a backup with a `restore.py` (stop the service, then run it with `--apply` for a merge restore) is written to `~/.agents/memory/compaction_backups/`. Backups contain the original text and can be deleted after you verify; `compaction_ledger.jsonl` and `compacted_event_hashes.json` contain no original text and **must not be deleted** — they are what prevents backfill.
- This is a logical deletion from the database; it does not guarantee physical erasure on SSDs, filesystem snapshots, or other copies. `--vacuum` additionally rebuilds the database file.
- If the compacted set is corrupted, sync pauses and the `compaction` field in `memory_status` points to `--repair-set --confirm repair-set`, which rebuilds it from the compaction ledger.

## Per-assistant configuration

The installer auto-detects and configures installed assistants; pass `--clients claude,codex` to target specific ones. Each assistant gets two things: an **MCP connection**, and a **managed block referencing `~/.agents/AGENTS.md`** in its global rules file (marked with `<!-- BEGIN MEMORY_MCP_POLICY_IMPORT -->`; your existing content is untouched, and the block is removed on uninstall).

### Claude Code

| Item | Location |
|---|---|
| MCP connection | Written to `~/.claude.json` via `claude mcp add --scope user` |
| Global rules | `~/.claude/CLAUDE.md` |
| Own skills | `~/.claude/skills` |

- Requires the `claude` CLI on `PATH`; if not found, `~/.claude.json` is not edited directly and the install summary marks it as needing manual wiring.
- Verify: run `/mcp` in Claude Code and check that `memory-mcp-proxy` is listed.

### Codex

| Item | Location |
|---|---|
| MCP connection | `[mcp_servers.memory_mcp_proxy]` in `~/.codex/config.toml` |
| Global rules | `~/.codex/AGENTS.md` |
| Own skills | `~/.codex/skills` |

- Skips `config.toml` without forcing edits if its format cannot be parsed safely.
- Verify: run `/mcp` in Codex and check that `memory-mcp-proxy` is listed.

### Gemini CLI

| Item | Location |
|---|---|
| MCP connection | `mcpServers` in `~/.gemini/settings.json` |
| Global rules | `~/.gemini/GEMINI.md` |
| Own skills | `~/.gemini/skills` |

- Verify: run `/mcp` in Gemini CLI.

### Antigravity

| Item | Location |
|---|---|
| MCP connection | `~/.gemini/config/mcp_config.json` (legacy path `~/.gemini/antigravity/mcp_config.json`) |
| Global rules | Shared `~/.gemini/GEMINI.md` with Gemini CLI |
| Own skills | `~/.gemini/antigravity/skills` |

- Verify: check Antigravity's MCP server settings for `memory-mcp-proxy`.

After configuring, **restart your assistants** for the new MCP connections and rules to take effect.

### AI assistants installed later

If you install a new AI assistant after memory-mcp-proxy (for example Codex or Antigravity later on), connect it in any of these ways, then restart that assistant:

| Way | How |
|---|---|
| `nmem` (easiest) | Run `nmem` → choose `6 Update / repair the install` → review the preview and enter `y` |
| Command | From the installer folder: macOS / Linux `./install.sh repair` to preview, `./install.sh repair --apply` to apply; Windows `.\install.ps1 repair`, `.\install.ps1 repair --apply` (or `memory-installer repair --apply` if you created the `memory-installer` command) |
| Ask your assistant | "repair memory" /「記憶修復」 (after setting up the trigger in "Install and maintain via an AI assistant"); it previews first and applies only after you confirm |

Repair only adds the MCP connection and the `@~/.agents/AGENTS.md` import for newly detected assistants; already configured assistants, the service and your memory data are left as they are. The new assistant also follows the shared rules and uses `~/.agents/skills`.

## Install and maintain via an AI assistant

**First-time install**: paste this prompt into any AI assistant (Claude Code, Codex, Gemini CLI, or Antigravity):

> Install memory-mcp-proxy for me following the README at https://github.com/neostation/memory-mcp-proxy: download the latest Release bundle and verify SHA256SUMS, run `auto` as a preview and explain the changes, and only add `--apply` after I confirm.

**Chat-based maintenance after install**: run these two commands first so your assistant recognizes the maintenance phrases.

| | macOS / Linux | Windows (PowerShell) |
|---|---|---|
| Create `memory-installer` command | `./install.sh shim --apply` | `.\install.ps1 shim --apply` |
| Add maintenance trigger block | `./install.sh trigger --apply` | `.\install.ps1 trigger --apply` |
| Remove trigger block | `./install.sh trigger --remove --apply` | `.\install.ps1 trigger --remove --apply` |

| Say to your assistant | What the assistant does |
|---|---|
| `"memory install status" /「記憶安裝狀態」` | Check install status (runs directly) |
| `"install memory" /「記憶安裝」` | Preview fresh install; applies only after you confirm |
| `"upgrade memory" /「記憶升級」` | Preview upgrade or update; applies only after you confirm |
| `"repair memory" /「記憶修復」` | Preview repair of assistant connections; applies only after you confirm |

Assistants only preview first; **any write or service change requires your explicit confirmation every time**. For multi-device sync (creating, joining, or removing devices), use `nmem` directly instead of an AI assistant so keys never enter chat history.

## Shared skills

`~/.agents/skills` is the shared skills folder for all AI assistants and syncs to your other devices along with your memory.

- The default `AGENTS.md` tells each assistant to also look in `~/.agents/skills` when it needs a skill, and to install new skills there by default so other assistants inherit them automatically.
- Assistants ask before installing, and skip if a skill with the same name already exists.
- Each assistant's own skills folder is left untouched.

## Project scaffold (`project_health` / `project_scaffold`)

Gives every new project a consistent starting point and lets different AI assistants hand off work to each other. No hooks need to be installed in any assistant — the MCP tools handle it directly.

| File | Purpose |
|---|---|
| `docs/handoff.md` | **Handoff file**: current owner, goal, status, related files, completed work, and next steps; the next assistant reads it first and updates it before finishing (added to `.gitignore` by default) |
| `progress.md` | Progress log |
| `feature_list.json` | Feature / task list (initialized as `{"features": []}`) |
| `init.sh`, `init.py` | Check that scaffold files are complete (`./init.sh` or `python3 init.py`) |

**How to use**

- Tell your AI assistant `"check the project scaffold"` or `"create the project scaffold"` (Chinese:「檢查專案骨架」、「建立專案骨架」).
- With the default `AGENTS.md`, assistants automatically check and create these files before writing code in a new project that lacks them.
- You can also pass tool arguments directly:

```json
{"name": "project_health",   "arguments": {"project_root": "/path/to/project"}}
{"name": "project_scaffold", "arguments": {"project_root": "/path/to/project", "dry_run": true}}
```

**Behavior and safety**

- `project_health` is read-only: it reports present and missing files, plus the number of `.agentignore` rules.
- `project_scaffold` **only creates missing files and never overwrites existing ones**; `dry_run: true` previews only.
- `project_root` must be an existing directory; symlinks are rejected.
- In multi-agent environments like Herdr, pass `"herdr": true` to use the Herdr handoff template.

## Common phrases

The default `AGENTS.md` teaches AI assistants these phrases (in English or Chinese) without extra confirmation:

| Phrase | Action |
|---|---|
| `"Remember: …" /「記住：…」` | Write to memory |
| `"Recall: …" /「查記憶：…」` | Search memory |
| `"Sync memory" /「記憶同步」` | Sync with other devices immediately |
| `"Review memory" /「整理記憶」` | List notes awaiting review; check them against the original files and mark them right or wrong |

### Memory Gateway Receipt

After every memory write action (`memory_retain`, `memory_forget`, `memory_verify`) the service returns a receipt. It is placed both in the text response and in the structured response's `receipt` field, so it shows up whichever one a client displays (Claude Code, for example, shows only the structured response). The default `AGENTS.md` tells assistants to paste it verbatim, never rewriting, omitting, or filling in values (since 1.7.1):

```text
🧠 [Memory Gateway Receipt]
├─ 💾 Layer 1 (Machine Core) : Written (~/.agents/memory/memory.db, event ID: evt_…)
└─ 🌐 Layer 2 (Hindsight Index): Synced (scope: <project>, operation ID: <operation_id>)
```

| Field | Meaning |
|---|---|
| Layer 1 (Machine Core) | Result and event ID of the local SQLite + journal write; later synced to your other devices over P2P |
| Layer 2 (Hindsight Index) | Result of the remote Hindsight write: "Synced" with an operation ID; "queued for background retry" means the remote is temporarily offline and it will be resent; nothing is sent when Hindsight is not configured or `local_only` is set |
| Note status (appended below) | Notes without evidence are marked unverified: leads only, never put in the project index |

- Identical content is not written twice; the receipt reports the existing event ID instead.
- If the write fails, Layer 1 shows the reason and Layer 2 shows "not queued".
- Deleting a memory (`memory_forget`) also returns a receipt, noting that remote data is not deleted; marking a note's status (`memory_verify`) returns a receipt whose Layer 2 says "not sent to remote", since status changes sync over P2P.
- "Synced" is shown only when the remote explicitly accepts the write (an operation ID or a success flag); a remote tool error, an empty response, or anything undeterminable stays in the retry queue and the receipt shows the queued state.
- The structured response also carries a `layer2` field (`status`: synced / queued / local_only / not_queued, `operation_id`, `scope`) for programs to read.
- To check Layer 2 afterwards: `outbox_pending` and `outbox_failed` in `memory_status` both 0 means every queued write was accepted by the remote (indexing on the remote side may still be in progress).

## Automatic memory: layered and verifiable

When a different AI assistant or another device picks up a project, it knows where things stand as soon as it enters, without you repeating yourself. The design follows Anthropic's "The components of agent memory": write down little but important things on the spot, then check and tidy them later.

| Layer | Contents | Rule |
|---|---|---|
| Original records | journals (append-only, synced across devices) | The factual basis for every note |
| Notes | `memory_retain` with a kind (fact / decision / failure lesson / rule), evidence (file + quoted text, or an event ID), and an owning assistant | Evidence is checked on write: passes = verified, none = unverified, mismatch = stale |
| Project index | `memory_index` returned by `project_health` | Links to verified notes only, capped at 4 KB / 60 lines |

**Fewer memory hallucinations**

- Notes without evidence are leads only: searches flag them as unverified, and they never enter the project index.
- The service checks evidence mechanically (file exists, quoted text still present, content hash), with no AI judgment.
- On "Review memory", `memory_consolidate` lists unverified and stale notes with their evidence (read-only, writes nothing); the assistant checks them and marks each with `memory_verify`. Volatile and frequently used notes come first.
- New unverified notes unused for 30 days are archived automatically (not deleted; `include_archived` still finds them). Memories from before the upgrade are never auto-archived.
- The rules forbid recording your personal traits, habits, schedule, or devices unless you explicitly say "remember". There are no wiki-style summary pages, so no personal profile gets assembled.

**No database bloat or SSD wear**

- Writes happen only at milestones (task done, before a handoff, end of work); identical content is deduplicated and not written.
- Structured notes are capped at 2048 characters; a status change is one small event; archiving is derived at query time and writes nothing.
- Access counts accumulate in memory and are written to a local file at most every 5 minutes, never synced.
- The WAL file is capped at 8 MB; free pages are reclaimed only above 20%, incrementally after the first time.
- `storage` in `memory_status` shows database size, free-page ratio, and writes in the last 24 hours, and warns above 200 MB.

## MCP tools

| Tool | Purpose |
|---|---|
| `memory_retain` / `memory_recall` / `memory_reflect` | Write, search, and summarize memory |
| `memory_sync` / `memory_sync_status` | Sync immediately, check progress |
| `memory_status` | Health, sync, and storage diagnostics |
| `memory_verify` / `memory_consolidate` | Mark a note's status, list notes awaiting review |
| `agentignore_check` | Check if a path is protected |
| `project_health` / `project_scaffold` | Check and create project scaffold |

Server URL: `http://127.0.0.1:49210/mcp`

## Security and privacy

- Accepts local connections only and requires a token; memory is never uploaded to any cloud (unless you enable Hindsight yourself).
- Inter-device sync is encrypted and authenticated with the group key using AES-GCM; devices without the key cannot join, decrypt, or impersonate a member.
- Likely secrets and content protected by `.agentignore` are blocked before writing; local keys, tokens, and path settings are never synced.
- See [SECURITY.md](SECURITY.md) for vulnerability reporting.

## Development

See [AGENTS.md](AGENTS.md#english) for the dev environment, tests, and guidelines (including parallel multi-agent development), and [CONTRIBUTING.md](CONTRIBUTING.md#english) for how to contribute.

## Dependencies and acknowledgements

- [cryptography](https://github.com/pyca/cryptography) (Apache-2.0 / BSD): inter-device encryption, fetched by `uv` at install time and not distributed with this repo.
- [Model Context Protocol](https://modelcontextprotocol.io/): protocol between AI assistants and this server.
- [Hindsight](https://github.com/hindsightai/hindsight) (MIT): optional remote memory service.

### Co-authors

This project is developed together with the following AI assistants, credited in commit messages with `Co-authored-by`:

```text
Co-authored-by: Claude <noreply@anthropic.com>
Co-authored-by: Codex <267193182+codex@users.noreply.github.com>
Co-authored-by: Google Antigravity <antigravity@google.com>
```

## Impact

What changed after this project started using its own tools (shared memory, path-only handoff between agents, zero host hooks, journal compaction). Each figure is tagged with where it comes from: **[repo]** can be checked from this repository, **[bench]** is reproducible with a script in this repository, **[maintainer]** was measured on the maintainer's machines and cannot be checked independently.

### Development history

![Test functions in the repository, by day](assets/impact-growth.en.svg)

- **[repo]** Test functions grew from **135 to 760 (5.6×)** between 2026-11-29 and 2026-12-17 (UTC+8), counted at each day's last commit with `git grep -h -E '^[[:space:]]*def test_' <commit> -- '*.py' | wc -l`.
- **[repo]** 9 tags (v1.3.0 → v1.7.1) were created between 12-14 and 12-16; every push runs CI on macOS, Windows, and Linux.
- These are activity and scale indicators from the project's own history, not a controlled experiment. They show the pace the project sustained; they do not measure task time or quality, or how much of the pace the architecture alone caused.

### Context and token savings

| Mechanism | Result | Source |
| --- | --- | --- |
| `memory_recall` instead of loading every note | 200 synthetic notes total 66,167 characters (~16.5k tokens). A top-5 recall response is a median **3,791 characters (~950 tokens, −94%)** for topic queries and 927 characters (−98.6%) for exact lookups; 10/10 target notes found; p50 latency 2.2 ms | **[bench]** `python scripts/bench_recall_context.py` |
| Zero host hooks | The installer registers no `PreToolUse` / `PostToolUse` hooks, so this project adds no text to ordinary tool calls; memory enters context only when an assistant calls a memory tool. No before/after baseline was measured, so no savings figure is claimed | Architecture |
| Path-only handoff | 92 task briefs and reports (~275k characters) stayed in files; dispatch messages carried only a file path. The receiving agent still reads the file once, so this keeps briefs out of the lead agent's context rather than eliminating them; token savings were not measured | **[maintainer]** snapshot of the git-ignored `docs/` folder, 2026-12-17 |

Token estimates use characters ÷ 4, a common approximation for English text; real tokenizers vary.

### Storage

- **[maintainer]** Journal compaction (v1.7.0) followed by `VACUUM` on the maintainer's Mac: journal 728 KB → 180 KB (−75%), `memory.db` 3.4 MB → 0.78 MB (−77%), backups excluded. This is disk size, not tokens.

## License

[MIT](LICENSE)
