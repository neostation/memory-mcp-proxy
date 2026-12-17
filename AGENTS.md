# AGENTS.md — memory-mcp-proxy 開發規範 / Development Guidelines

[繁體中文](#繁體中文) | [English](#english)

## 繁體中文

本檔寫給在此專案開發的人與 AI 代理（Claude Code、Codex、Antigravity 等）。使用者的即時指示優先於本檔；你自己的全域代理規範（例如 `~/.agents/AGENTS.md`）若有更嚴格的要求，以較嚴格者為準。

### 1. 專案概要

- 本機 MCP 記憶服務與多設備點對點同步，Python 3.11 以上，核心只用標準函式庫；設備間加密另需 `cryptography>=42`。
- 程式碼：`scripts/`（服務主程式與管理腳本）、`mesh/`（同步）、`memory/`（儲存與隱私閘門）、`security/`（配對）、`installer/`（安裝引導）。
- 開發中的程式**不會**影響你本機正在執行的服務（服務執行於 `~/.agents`）；要部署請用安裝引導包，見 README。

### 2. 開發環境

1. 安裝 Python 3.11+ 與 [uv](https://docs.astral.sh/uv/)。
2. （建議）啟用提交守門，擋下金鑰、權杖與個人路徑誤提交。它會設定**全域** `core.hooksPath`；不加 `--apply` 只預覽，`--remove --apply` 可還原：
   ```sh
   python3 scripts/install_git_guard.py --apply
   ```
3. 執行測試：
   ```sh
   uv run --no-project --python 3.13 --with 'cryptography>=42' python -m unittest discover -s scripts -p 'test_*.py'
   (cd installer && uv run --no-project --python 3.13 python -m unittest discover -s tests)
   ```
   全套測試會先載入 `test_00_port_isolation.py`，把服務連接埠導向空閒的假埠，不會碰到本機正式服務的 49210。單獨執行某個測試檔時，請自行設定 `MEMORY_MCP_PROXY_PORT` 為其他連接埠。

### 3. 修改規範

- 程式註解與文件用繁體中文；沿用既有命名與風格，做最小必要修改。
- 每次修改後執行相關測試；修 bug 時一併新增能重現該問題的回歸測試。
- 不得新增外部依賴（`cryptography` 除外）。
- 不得變更 mesh 協定欄位與加密流程，除非先開 issue 討論並取得維護者同意。
- 測試與基準測試一律使用 `tempfile` 隔離，需要時把 `HOME` 指到暫存目錄；**不得讀取或修改真實的 `~/.agents`**（`memory.db`、journals、`conf/*.key`、`security/*.token`、`local_paths.json`）。
- 不得提交金鑰、權杖、個人帳號、本機絕對路徑或 IP；測試需要時使用明顯的假值。
- 提交訊息格式：`<類別或任務代號>: <摘要>`，例如 `FIX: …`、`FEAT: …`、`DOCS: …`。

### 4. 多代理並行開發（選用）

同時讓多個 AI 代理在本專案工作時，建議遵守以下做法。可用任何終端多工工具（Herdr、tmux、zellij、多個終端視窗等），不限特定工具。

- **一個任務一個 worktree 與分支**，避免互相覆蓋：
  ```sh
  git worktree add ../memory_mcp_proxy-<任務> -b work/<任務>
  ```
- **認領任務防止重工**：以原子操作 `mkdir` 在主目錄的 `.agent-claims/` 認領，成功才算認領到（此目錄已排除在 git 之外）：
  ```sh
  CLAIMS="$(git rev-parse --path-format=absolute --git-common-dir)/../.agent-claims"
  mkdir -p "$CLAIMS" && mkdir "$CLAIMS/<任務>" && echo "<代理名稱> $(date -u +%FT%TZ)" > "$CLAIMS/<任務>/owner"
  ```
  完成或放棄後刪除該認領目錄。
- **只改任務範圍內的檔案**；需要動到範圍外時先停下來交由人類決定。
- **代理不得自行 push、merge 或 rebase 他人分支**；整合由人類負責。
- **交接**：需要在代理間交接狀態時，使用專案內的 `docs/handoff.md`（已排除在 git 之外），只寫檔案路徑與待辦，不貼大段程式或日誌。使用 Herdr 時，`project_scaffold` 帶 `herdr: true` 可自動建立此檔。
- 建議分工：一個代理主導與核心修改，另一個負責審查與針對性除錯。

### 5. 回報

完成修改時回報：變更的檔案、執行過的指令與測試結果、剩餘風險、還原方式。

## English

This file is for people and AI agents (Claude Code, Codex, Antigravity, etc.) developing this project. The user's live instructions take precedence over this file; if your own global agent rules (e.g. `~/.agents/AGENTS.md`) are stricter, the stricter rule wins.

### 1. Project overview

- Local MCP memory service with multi-device peer-to-peer sync. Python 3.11+, core uses only the standard library; device-to-device encryption additionally needs `cryptography>=42`.
- Code: `scripts/` (service and admin scripts), `mesh/` (sync), `memory/` (storage and privacy gate), `security/` (pairing), `installer/` (installer).
- Code under development does **not** affect the service running on your machine (it runs from `~/.agents`); to deploy, use the installer package (see README).

### 2. Development environment

1. Install Python 3.11+ and [uv](https://docs.astral.sh/uv/).
2. (Recommended) Enable the commit guard, which blocks accidental commits of keys, tokens, and personal paths. It sets a **global** `core.hooksPath`; without `--apply` it only previews, and `--remove --apply` reverts it:
   ```sh
   python3 scripts/install_git_guard.py --apply
   ```
3. Run the tests:
   ```sh
   uv run --no-project --python 3.13 --with 'cryptography>=42' python -m unittest discover -s scripts -p 'test_*.py'
   (cd installer && uv run --no-project --python 3.13 python -m unittest discover -s tests)
   ```
   The full suite loads `test_00_port_isolation.py` first, which points the service port at a free fake port, so the live service on 49210 is never touched. When running a single test file, set `MEMORY_MCP_PROXY_PORT` to another port yourself.

### 3. Change guidelines

- Write code comments and docs in Traditional Chinese; follow existing naming and style; make the smallest necessary change.
- Run the relevant tests after every change; when fixing a bug, add a regression test that reproduces it.
- Do not add external dependencies (except `cryptography`).
- Do not change mesh protocol fields or the encryption flow without first opening an issue and getting maintainer approval.
- Tests and benchmarks must be isolated with `tempfile`, pointing `HOME` at a temp directory when needed; **never read or modify the real `~/.agents`** (`memory.db`, journals, `conf/*.key`, `security/*.token`, `local_paths.json`).
- Never commit keys, tokens, personal accounts, local absolute paths, or IPs; use obviously fake values in tests.
- Commit message format: `<category or task ID>: <summary>`, e.g. `FIX: …`, `FEAT: …`, `DOCS: …`.

### 4. Parallel multi-agent development (optional)

When several AI agents work on this project at once, the following practices are recommended. Any terminal multiplexer works (Herdr, tmux, zellij, multiple terminal windows, etc.).

- **One worktree and branch per task**, so agents don't overwrite each other:
  ```sh
  git worktree add ../memory_mcp_proxy-<task> -b work/<task>
  ```
- **Claim a task to avoid duplicate work**: claim it atomically with `mkdir` under `.agent-claims/` in the main checkout; only a successful `mkdir` counts as a claim (this directory is excluded from git):
  ```sh
  CLAIMS="$(git rev-parse --path-format=absolute --git-common-dir)/../.agent-claims"
  mkdir -p "$CLAIMS" && mkdir "$CLAIMS/<task>" && echo "<agent name> $(date -u +%FT%TZ)" > "$CLAIMS/<task>/owner"
  ```
  Delete the claim directory when done or abandoned.
- **Only change files within the task's scope**; if you need to go beyond it, stop and let a human decide.
- **Agents must not push, merge, or rebase other branches on their own**; humans handle integration.
- **Handoff**: to hand off state between agents, use the project's `docs/handoff.md` (excluded from git) with only file paths and to-dos, no large code or log blocks. With Herdr, `project_scaffold` with `herdr: true` creates this file automatically.
- Suggested split: one agent leads and makes core edits; another reviews and does targeted debugging.

### 5. Reporting

When finishing a change, report: changed files, commands run and test results, remaining risks, and how to revert.
