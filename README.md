<p align="center"><img src="assets/banner.png" alt="memory-mcp-proxy：AI 助理共用本機記憶，多台電腦 P2P 加密同步" width="100%"></p>

# memory-mcp-proxy

[![Tests](https://github.com/neostation/memory-mcp-proxy/actions/workflows/test.yml/badge.svg)](https://github.com/neostation/memory-mcp-proxy/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)
![Platforms](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey.svg)
![MCP](https://img.shields.io/badge/MCP-server-8A2BE2.svg)

正體中文 | [English](README.en.md)

**讓多個 AI 程式助理共用同一份本機記憶，並在你自己的多台電腦之間點對點加密同步。**

memory-mcp-proxy 是在本機執行的 [MCP](https://modelcontextprotocol.io/) 服務。Claude Code、Codex、Antigravity 等助理都連到它來讀寫記憶；記憶再由它在你的設備之間直接同步，不經過雲端。

- 平台：macOS、Windows、Linux
- 需求：Python 3.11 以上，建議安裝 [uv](https://docs.astral.sh/uv/)

![架構圖](assets/architecture.svg)

## 功能

- **共用記憶**：本機 SQLite 全文檢索；寫入前會攔截疑似密鑰與受 `.agentignore` 保護的內容。
- **多設備同步**：同群組設備在區域網路自動探索、AES-GCM 加密傳輸、三方合併，衝突時保留副本不覆蓋。
- **安全**：只接受本機連線並需權杖；新設備須人工核對指紋才會被信任。
- **安裝引導**：預設只預覽，套用前自動備份並產生還原腳本，失敗自動回滾；自動設定各 AI 助理的 MCP 連線。
- **遠端 Hindsight（選用）**：可接上自架或雲端的 [Hindsight](https://github.com/hindsightai/hindsight) 記憶服務，跨網路共用記憶；不用也能完整使用。

## 安裝

1. 到 [Releases](../../releases) 下載 `memory-installer-<版本>.zip` 並解壓縮。
2. 在解壓後的目錄先預覽，確認無誤再加 `--apply` 套用：

   macOS / Linux：
   ```sh
   ./install.sh auto            # 預覽
   ./install.sh auto --apply    # 套用
   ```

   Windows（PowerShell）：
   ```powershell
   .\install.ps1 auto
   .\install.ps1 auto --apply
   ```

3. 重新啟動 AI 助理即可使用。確認服務：`./install.sh status`。

`auto` 會自動判斷要新安裝、升級、更新或修復。安裝程式與服務訊息（同步進度、寫入回執等）依系統語言顯示正體中文或英文；安裝程式可用 `--lang zh-TW` 或 `--lang en` 指定，服務可設定環境變數 `MEMORY_MCP_LANG`。新安裝時會詢問並建立預設的 `~/.agents/AGENTS.md`（已存在則不動）。

### 資料位置

所有程式、記憶與設定都放在 `~/.agents/`（Windows 為 `%USERPROFILE%\.agents\`）；服務以 macOS LaunchAgent、Windows 排程工作或 Linux systemd 使用者服務常駐，名稱為 `com.agents.memory-mcp-proxy`（Windows：`AgentsMemoryMcpProxy`）。

### 還原

每次套用都會在 `~/.agents/backups/installer-<版本>-<時間>/` 留下備份，執行其中的 `restore.sh`（Windows 為 `restore.ps1`）即可還原。

## 連接遠端 Hindsight（選用）

[Hindsight](https://github.com/hindsightai/hindsight) 是另一個開源（MIT）的 AI 代理記憶服務，可自行架設（Docker）或使用其雲端版本。**不需要時可略過本節**，本服務預設以純本機模式運作；啟用後，記憶會同時寫入 Hindsight，離線時先排入佇列，恢復連線後補送。本安裝程式只設定連線，不會安裝 Hindsight 本身。

```sh
./install.sh hindsight --hindsight-action setup --apply
```

依提示輸入端點、bank 與驗證方式；金鑰不會顯示在畫面上。切回純本機：`--hindsight-action disable --apply`。

## 透過 AI 助理安裝與維護

除了自己執行指令，也可以請 AI 助理代勞。助理只會先預覽，**任何實際寫入（`--apply`）都會先問過你**。

**首次安裝**：把下面這段話貼給任一 AI 助理（Claude Code、Codex、Gemini CLI、Antigravity 皆可）：

> 請依 https://github.com/neostation/memory-mcp-proxy 的 README 幫我安裝 memory-mcp-proxy：下載最新 Release 的安裝包並驗證 SHA256SUMS，先執行 `auto` 預覽並說明會做哪些變更，等我確認後再加 `--apply` 套用。

**安裝後用說的維護**：執行下面兩個指令後，助理就認得維護用語：

```sh
./install.sh shim --apply      # 建立 memory-installer 快捷指令
./install.sh trigger --apply   # 在 ~/.agents/AGENTS.md 加入維護觸發區塊
```

| 對助理說 | 助理會做的事 |
|---|---|
| 「記憶安裝狀態」／"memory install status" | 查看目前安裝狀態（可直接執行） |
| 「記憶安裝」／"install memory" | 預覽全新安裝，確認後才套用 |
| 「記憶升級」／"upgrade memory" | 預覽升級或更新，確認後才套用 |
| 「記憶修復」／"repair memory" | 預覽修復各助理的連線設定，確認後才套用 |

觸發區塊只預先允許「預覽」與「狀態查詢」；任何寫入或服務變更每次都需要你明確同意。移除觸發區塊：`./install.sh trigger --remove --apply`。

## 各 AI 助理的設定

安裝程式會自動偵測並設定已安裝的助理；只想處理部分助理時加 `--clients claude,codex`。每個助理會被設定兩件事：**MCP 連線**（讓助理能呼叫本服務的工具），以及在它的全域規範檔加入一段**引用 `~/.agents/AGENTS.md` 的受管區塊**（讓助理遵守共同規範）。受管區塊以 `<!-- BEGIN MEMORY_MCP_POLICY_IMPORT -->` 標記，你原有的內容不會被改動。

### Claude Code

| 項目 | 位置 |
|---|---|
| MCP 連線 | 由 `claude mcp add --scope user` 寫入 `~/.claude.json` |
| 全域規範 | `~/.claude/CLAUDE.md` |
| Skills | `~/.claude/skills` |

- 需要可執行的 `claude` 指令；找不到時不會直接改寫 `~/.claude.json`，安裝結果會標示「需手動接線」。
- 確認：在 Claude Code 中執行 `/mcp`，應看到 `memory-mcp-proxy`。

### Codex

| 項目 | 位置 |
|---|---|
| MCP 連線 | `~/.codex/config.toml` 的 `[mcp_servers.memory_mcp_proxy]` |
| 全域規範 | `~/.codex/AGENTS.md` |
| Skills | `~/.codex/skills` |

- `config.toml` 格式無法安全判定時會略過，不會硬改。
- 確認：在 Codex 中執行 `/mcp`，應看到 `memory_mcp_proxy`。

### Gemini CLI

| 項目 | 位置 |
|---|---|
| MCP 連線 | `~/.gemini/settings.json` 的 `mcpServers` |
| 全域規範 | `~/.gemini/GEMINI.md` |
| Skills | `~/.gemini/skills` |

- 確認：在 Gemini CLI 中執行 `/mcp`。

### Antigravity

| 項目 | 位置 |
|---|---|
| MCP 連線 | `~/.gemini/config/mcp_config.json`（舊版位置 `~/.gemini/antigravity/mcp_config.json`） |
| 全域規範 | 與 Gemini CLI 共用 `~/.gemini/GEMINI.md` |
| Skills | `~/.gemini/antigravity/skills`（Antigravity 內建 skills 由它自行管理，`skills` 模式預設不寫入） |

- 確認：在 Antigravity 的 MCP 伺服器設定中應看到 `memory-mcp-proxy`。

所有助理設定完成後請**重新啟動助理**，新的 MCP 連線與規範才會生效。

## 多台設備同步

1. 第一台產生群組金鑰：`./install.sh pair --generate-key --group <群組> --apply`
2. 用離線等可信方式把 `~/.agents/conf/<群組>.key` 複製到其他設備（不要經由聊天傳送），在該設備匯入：`./install.sh pair --key-file <金鑰檔> --apply`
3. 兩台各自執行 `./install.sh pair --group <群組> --interactive --apply`，依畫面輸入對端指紋、核對 SAS 後核准。
4. 對 AI 助理說「記憶同步」（或英文 "Sync memory"）確認結果。

設備之間需互通 UDP 49200 與 TCP 49201。

## Skills（技能）共用

每個 AI 助理都保留自己的 skills 目錄（例如 `~/.claude/skills`、`~/.codex/skills`、`~/.gemini/antigravity/skills`），另外可以使用共用目錄 `~/.agents/skills` 裡的 skills。共用的 skill 只需安裝一次，所有助理都能用，並會隨記憶同步到你的其他設備。新安裝時共用目錄是空的。

```sh
./install.sh skills --link                         # 預覽：各助理目錄將加入哪些共用 skill 的捷徑
./install.sh skills --link --apply                 # 套用：在各助理目錄為每個共用 skill 建立捷徑
./install.sh skills --share my-skill --from claude --apply   # 把 Claude 的 my-skill 分享到共用目錄（原處改為捷徑）
```

- 助理原有的 skill 不會被搬動或刪除；已有同名 skill 的助理不會再加捷徑，同名但內容不同的會列出來讓你自行處理。
- 由助理自行管理的內建 skills 目錄（例如 Antigravity 內建的 Google Cloud skills，目錄內有隱藏清單檔）預設不寫入，需要時加 `--include-managed`。
- 從其他設備同步來的新共用 skill，再執行一次 `skills --link --apply` 即會出現在各助理中。
- 每次套用都會在 `~/.agents/backups/skills-<時間>/` 留下 `restore_skills.py`，執行即可還原。
- 預設 `AGENTS.md` 會要求 AI 助理安裝新 skill 前先檢查兩邊是否已有同名 skill，並詢問你要裝成共用還是只給目前的助理，不會重複安裝。

## 專案骨架（project_health／project_scaffold）

讓 AI 助理在每個新專案都有一致的起點：一份進度紀錄、一份功能清單，以及可快速確認骨架完整的檢查腳本。不需要在各助理安裝任何 hook，由 MCP 工具直接處理。

| 檔案 | 用途 |
|---|---|
| `progress.md` | 進度紀錄：做了什麼、下一步，方便換助理或換設備時接手 |
| `feature_list.json` | 功能／任務清單（初始為 `{"features": []}`） |
| `init.sh`、`init.py` | 檢查骨架檔是否齊全（`./init.sh` 或 `python3 init.py`） |

**怎麼用**

- 直接對 AI 助理說「檢查專案骨架」或「建立專案骨架」（英文："check the project scaffold"、"create the project scaffold"）。
- 使用預設 `AGENTS.md` 時，助理在缺少上述檔案的新專案開始寫程式前，會自動先檢查並建立。
- 也可指定工具參數：

```json
{"name": "project_health",   "arguments": {"project_root": "/path/to/project"}}
{"name": "project_scaffold", "arguments": {"project_root": "/path/to/project", "dry_run": true}}
```

**行為與安全**

- `project_health` 只讀不寫：回報已有與缺少的檔案，以及全域與專案 `.agentignore` 的規則數。
- `project_scaffold` **只建立缺少的檔案，絕不覆寫既有檔案**；`dry_run: true` 只預覽。
- `project_root` 必須是已存在的資料夾，不接受符號連結。
- 這些檔案是本機工作狀態；不想提交到版本控制時，請自行加進專案的 `.gitignore`。
- 多個 AI 助理並行（例如在 Herdr 中）時可加 `"herdr": true`，會額外建立交接檔 `docs/handoff.md` 並只把這個檔案加進 `.gitignore`；一般單一助理使用時不要加。

## 常用說法

預設的 `AGENTS.md` 讓 AI 助理認得下列說法（中英文皆可），不需額外確認：

| 說法 | 動作 |
|---|---|
| 「記住：…」／"Remember: …" | 寫入記憶 |
| 「查記憶：…」／"Recall: …" | 查詢記憶 |
| 「記憶同步」／"Sync memory" | 立即與其他設備同步 |

## MCP 工具

| 工具 | 用途 |
|---|---|
| `memory_retain` / `memory_recall` / `memory_reflect` | 寫入、檢索、彙整記憶 |
| `memory_sync` / `memory_sync_status` | 立即同步、查看進度 |
| `memory_status` | 健康與同步診斷 |
| `agentignore_check` | 檢查路徑是否受保護 |
| `project_health` / `project_scaffold` | 檢查並建立專案骨架 |

服務位址：`http://127.0.0.1:49210/mcp`

## 安全與隱私

- 服務只接受本機連線，並需要權杖；記憶不會上傳到任何雲端（除非你自行啟用 Hindsight）。
- 寫入前攔截疑似密鑰與受 `.agentignore` 保護的內容；本機金鑰、權杖與路徑設定一律不同步。
- 漏洞回報方式見 [SECURITY.md](SECURITY.md)。

## 開發

開發環境、測試與規範（含多個 AI 代理並行開發的做法）見 [AGENTS.md](AGENTS.md)；參與方式見 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 相依套件與致謝

- [cryptography](https://github.com/pyca/cryptography)（Apache-2.0／BSD）：設備間加密，由 uv 於安裝時取得，不隨本專案散布。
- [Model Context Protocol](https://modelcontextprotocol.io/)：AI 助理與本服務之間的通訊協定。
- [Hindsight](https://github.com/hindsightai/hindsight)（MIT）：選用的遠端記憶服務。

## 授權

[MIT](LICENSE)
