<p align="center"><img src="assets/banner.png" alt="memory-mcp-proxy：AI 助理共用本機記憶，多台電腦 P2P 加密同步" width="100%"></p>

# memory-mcp-proxy

[![Tests](https://github.com/neostation/memory-mcp-proxy/actions/workflows/test.yml/badge.svg)](https://github.com/neostation/memory-mcp-proxy/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)
![Platforms](https://img.shields.io/badge/platform-macOS%20%7C%20Windows%20%7C%20Linux-lightgrey.svg)
![MCP](https://img.shields.io/badge/MCP-server-8A2BE2.svg)

[English](README.md) | 繁體中文

**讓多個 AI 程式助理共用同一份本機記憶，並在你自己的多台電腦之間點對點加密同步。**

memory-mcp-proxy 是在本機執行的 [MCP](https://modelcontextprotocol.io/) 服務。Claude Code、Codex、Antigravity 等助理都連到它來讀寫記憶；記憶再由它在你的設備之間直接同步，不經過雲端。

- 平台：macOS、Windows、Linux
- 需求：Python 3.11 以上，建議安裝 [uv](https://docs.astral.sh/uv/)

![架構圖](assets/architecture.svg)


## 目錄

- [功能](#功能)
- [安裝](#安裝)
- [解除安裝](#解除安裝)
- [連接遠端 Hindsight（選用）](#連接遠端-hindsight選用)
- [多台設備同步（nmem）](#多台設備同步nmem)
- [各 AI 助理的設定](#各-ai-助理的設定)
  - [Claude Code](#claude-code)
  - [Codex](#codex)
  - [Gemini CLI](#gemini-cli)
  - [Antigravity](#antigravity)
  - [之後才安裝的 AI 助理](#之後才安裝的-ai-助理)
- [透過 AI 助理安裝與維護](#透過-ai-助理安裝與維護)
- [Skills 共用](#skills-共用)
- [專案骨架（project_health／project_scaffold）](#專案骨架project_healthproject_scaffold)
- [常用說法](#常用說法)
  - [記憶收執聯（Memory Gateway Receipt）](#記憶收執聯memory-gateway-receipt)
- [自動記憶：分層、可驗證](#自動記憶分層可驗證)
- [MCP 工具](#mcp-工具)
- [安全與隱私](#安全與隱私)
- [開發](#開發)
- [相依套件與致謝](#相依套件與致謝)
  - [共同開發者](#共同開發者)
- [導入成效](#導入成效)
  - [開發歷程](#開發歷程)
  - [省下的上下文與 token](#省下的上下文與-token)
  - [儲存空間](#儲存空間)
- [授權](#授權)

## 功能

- **共用記憶**：本機 SQLite 全文檢索；寫入前會攔截疑似密鑰與受 `.agentignore` 保護的內容。
- **多設備同步**：用 `nmem` 選單建立或加入群組，同一區域網路內持有相同群組金鑰的設備會自動互相信任，以 AES-GCM 加密同步，衝突時保留副本不覆蓋。
- **共用 skills 與規範**：所有 AI 助理共用 `~/.agents/skills` 與 `~/.agents/AGENTS.md`。
- **安裝引導**：預設只預覽，套用前自動備份並產生還原腳本，失敗自動回滾；自動設定各 AI 助理的 MCP 連線；可完整解除安裝。
- **遠端 Hindsight（選用）**：可接上自架或雲端的 [Hindsight](https://github.com/hindsightai/hindsight) 記憶服務；不用也能完整使用。

## 安裝

1. 到 [Releases](../../releases) 下載 `memory-installer-<版本>.zip` 並解壓縮。
2. 在解壓後的目錄先預覽，確認無誤再加 `--apply` 套用：

| | macOS / Linux | Windows（PowerShell） |
|---|---|---|
| 預覽 | `./install.sh auto` | `.\install.ps1 auto` |
| 套用 | `./install.sh auto --apply` | `.\install.ps1 auto --apply` |
| 查看狀態 | `./install.sh status` | `.\install.ps1 status` |

3. 重新啟動 AI 助理即可使用。

- `auto` 會自動判斷要新安裝、升級、更新或修復。
- 安裝完成後會建立 **`nmem`** 指令（引導式選單，見下方「多台設備同步」）。`nmem` 放在 `~/.local/bin`（Windows 為 `%USERPROFILE%\.local\bin`），安裝 uv 時通常已加入 PATH；若輸入 `nmem` 找不到，請把該資料夾加入 PATH。
- 安裝程式與服務訊息依系統語言顯示繁體中文或英文；安裝程式可加 `--lang zh-TW` 或 `--lang en`，服務可設定環境變數 `MEMORY_MCP_LANG`。
- 新安裝時會建立預設的 `~/.agents/AGENTS.md`（已存在則不動）。

**資料位置**：程式、記憶與設定都在 `~/.agents/`（Windows：`%USERPROFILE%\.agents\`）。服務名稱為 `com.agents.memory-mcp-proxy`（macOS LaunchAgent、Linux systemd 使用者服務）或 `AgentsMemoryMcpProxy`（Windows 排程工作）。

**還原某次安裝**：每次套用都會留下 `~/.agents/backups/installer-<版本>-<時間>/`，執行其中的 `restore.sh`（Windows：`restore.ps1`）。

## 解除安裝

執行 `nmem` 選 `7 解除安裝`（最簡單），或在安裝包解壓後的目錄執行：

| | macOS / Linux | Windows（PowerShell） |
|---|---|---|
| 預覽 | `./install.sh uninstall` | `.\install.ps1 uninstall` |
| 解除安裝 | `./install.sh uninstall --apply` | `.\install.ps1 uninstall --apply` |
| 連同資料全部刪除 | `./install.sh uninstall --apply --purge` | `.\install.ps1 uninstall --apply --purge` |

解除安裝會：

- 停止並移除背景服務。
- 從 `~/.claude/CLAUDE.md`、`~/.codex/AGENTS.md`、`~/.gemini/GEMINI.md` 移除安裝時加入的 `@~/.agents/AGENTS.md` 引用區塊（你原本的內容保留）。
- 移除各助理設定中的 `memory-mcp-proxy` MCP 連線（Claude Code、Codex、Gemini CLI、Antigravity）。
- 移除 `nmem` 與 `memory-installer` 指令。
- 記憶資料、金鑰、skills 與 `~/.agents/AGENTS.md` **預設保留**；加 `--purge`（或在選單輸入 `DELETE`）才會把整個 `~/.agents` 打包備份後刪除。

所有被修改或刪除的檔案都會先備份到家目錄下的 `.memory-mcp-proxy-uninstall-<時間>/`，執行其中的 `restore_uninstall.py` 即可還原檔案；之後重新執行安裝程式即可恢復服務。

## 連接遠端 Hindsight（選用）

[Hindsight](https://github.com/hindsightai/hindsight) 是另一個開源（MIT）的 AI 代理記憶服務，可自行架設（Docker）或使用其雲端版本。**不需要時可略過本節**；啟用後，記憶會同時寫入 Hindsight，離線時先排入佇列，恢復連線後補送。本安裝程式只設定連線，不會安裝 Hindsight 本身。

| | macOS / Linux | Windows（PowerShell） |
|---|---|---|
| 引導式設定 | `./install.sh hindsight --hindsight-action setup --apply` | `.\install.ps1 hindsight --hindsight-action setup --apply` |
| 查看狀態 | `./install.sh hindsight --hindsight-action status` | `.\install.ps1 hindsight --hindsight-action status` |
| 切回純本機 | `./install.sh hindsight --hindsight-action disable --apply` | `.\install.ps1 hindsight --hindsight-action disable --apply` |

依提示輸入端點、bank 與驗證方式；金鑰不會顯示在畫面上。

## 多台設備同步（nmem）

![nmem 多台設備同步流程](assets/nmem-flow.svg)

在終端機輸入 `nmem`，用數字選擇要做的事：

```
 memory-mcp-proxy 1.7.1
  服務：運作中  版本：1.7.1
  同步群組：home
  設備：
    - 1A2B3C4D  本機
    - 5E6F7A8B  Peer_5E6F7A8B  192.168.x.x  已信任

 1) 查看狀態與設備
 2) 建立同步群組
 3) 加入同步群組（或更新金鑰）
 4) 移除設備
 5) 退出同步群組
 6) 更新／修復安裝
 7) 解除安裝
 0) 離開
```

**第一台**：選 `2 建立同步群組` → 輸入群組名稱（例如 `home`）→ 畫面顯示一把金鑰，請抄下或存進密碼管理器（只顯示這一次）。

**其他每一台**（第二、三、四台…都一樣）：選 `3 加入同步群組` → 輸入相同群組名稱 → 貼上金鑰（輸入時不顯示）。完成後，同一區域網路內持有這把金鑰的設備會**自動互相信任並開始同步**，不需要逐台核准。

**移除設備**：選 `4 移除設備` → 從清單選要移除的設備 → 確認。被移除的設備會被撤銷，群組會換一把新金鑰並顯示；其他設備請選 `3` 貼上新金鑰更新，被移除的設備因為沒有新金鑰就無法再同步。

**退出群組**：選 `5`，本機金鑰會先備份再刪除，之後不再與該群組同步。

**自動同步（心跳）**：不必每次都說「記憶同步」。服務會在背景每約 30 秒和同群組設備交換一個很小的「狀態摘要」，**只有內容有變更時才真正同步**；你寫入新記憶後，約 10 秒內就會推送到其他設備。AI 助理正在讀寫記憶時，自動同步會先讓路，不會卡住記憶工作；長時間沒有其他設備在線時，心跳會逐步放慢到每 10 分鐘以節省資源。

**注意**

- 群組金鑰就是成員資格：持有金鑰的設備即為群組成員，請像密碼一樣保管，不要貼到聊天或交給 AI 助理（加入時請自己在提示處貼上）。
- 設備需在同一個區域網路，並互通 UDP 49200 與 TCP 49201。
- 對 AI 助理說「記憶同步」／"Sync memory" 可立即同步一次。
- 所有設備需使用 1.7.0 以上版本（同步協定第 5 版）；舊版設備不會同步，`memory_status` 的 `p2p_outdated_peers` 會列出需要更新的設備。升級時請所有設備一起更新。

**日誌壓縮（1.7.0）**

舊版自動寫入的 `turn_checkpoint` 事件含本機路徑與對話片段，可用 `scripts/journal_compact.py` 從本機 journal 與 memory.db 移除，並阻止其他設備再同步回來。

- 預設只乾跑，列出將移除的筆數與大小；加 `--apply --confirm turn_checkpoint` 才實際移除。每台設備需各自執行並確認。
- 套用前會在 `~/.agents/memory/compaction_backups/` 備份並附 `restore.py`（停止服務後執行 `--apply` 合併還原）。備份含原文，驗證後可手動刪除；`compaction_ledger.jsonl` 與 `compacted_event_hashes.json` 不含原文，**切勿刪除**，它們是防止回填的依據。
- 這是從資料庫邏輯刪除，不保證 SSD、檔案系統快照或其他副本的物理抹除；`--vacuum` 可額外重整資料庫檔案。
- 已壓縮集合損毀時同步會暫停，`memory_status` 的 `compaction` 欄位會提示以 `--repair-set --confirm repair-set` 依壓縮紀錄重建。

## 各 AI 助理的設定

安裝程式會自動偵測並設定已安裝的助理；只想處理部分助理時加 `--clients claude,codex`。每個助理會被設定兩件事：**MCP 連線**，以及在它的全域規範檔加入一段**引用 `~/.agents/AGENTS.md` 的受管區塊**（以 `<!-- BEGIN MEMORY_MCP_POLICY_IMPORT -->` 標記，你原有的內容不會被改動，解除安裝時會移除）。

### Claude Code

| 項目 | 位置 |
|---|---|
| MCP 連線 | 由 `claude mcp add --scope user` 寫入 `~/.claude.json` |
| 全域規範 | `~/.claude/CLAUDE.md` |
| 自有 skills | `~/.claude/skills` |

- 需要可執行的 `claude` 指令；找不到時不會直接改寫 `~/.claude.json`，安裝結果會標示「需手動接線」。
- 確認：在 Claude Code 中執行 `/mcp`，應看到 `memory-mcp-proxy`。

### Codex

| 項目 | 位置 |
|---|---|
| MCP 連線 | `~/.codex/config.toml` 的 `[mcp_servers.memory_mcp_proxy]` |
| 全域規範 | `~/.codex/AGENTS.md` |
| 自有 skills | `~/.codex/skills` |

- `config.toml` 格式無法安全判定時會略過，不會硬改。
- 確認：在 Codex 中執行 `/mcp`，應看到 `memory_mcp_proxy`。

### Gemini CLI

| 項目 | 位置 |
|---|---|
| MCP 連線 | `~/.gemini/settings.json` 的 `mcpServers` |
| 全域規範 | `~/.gemini/GEMINI.md` |
| 自有 skills | `~/.gemini/skills` |

- 確認：在 Gemini CLI 中執行 `/mcp`。

### Antigravity

| 項目 | 位置 |
|---|---|
| MCP 連線 | `~/.gemini/config/mcp_config.json`（舊版位置 `~/.gemini/antigravity/mcp_config.json`） |
| 全域規範 | 與 Gemini CLI 共用 `~/.gemini/GEMINI.md` |
| 自有 skills | `~/.gemini/antigravity/skills` |

- 確認：在 Antigravity 的 MCP 伺服器設定中應看到 `memory-mcp-proxy`。

所有助理設定完成後請**重新啟動助理**，新的 MCP 連線與規範才會生效。

### 之後才安裝的 AI 助理

memory-mcp-proxy 裝好之後才安裝新的 AI 助理（例如後來才裝 Codex 或 Antigravity），用下列任一方式幫它接上服務，接好後重新啟動該助理即可：

| 方式 | 做法 |
|---|---|
| `nmem`（最簡單） | 執行 `nmem` → 選 `6 更新／修復安裝` → 確認預覽後輸入 `y` |
| 指令 | 在安裝包目錄：macOS / Linux `./install.sh repair` 預覽、`./install.sh repair --apply` 套用；Windows `.\install.ps1 repair`、`.\install.ps1 repair --apply`（已建立 `memory-installer` 指令時也可用 `memory-installer repair --apply`） |
| 對 AI 助理說 | 「記憶修復」／"repair memory"（需先完成「透過 AI 助理安裝與維護」中的 trigger 設定），助理會先預覽，經你確認才套用 |

修復只會為新偵測到的助理加入 MCP 連線與 `@~/.agents/AGENTS.md` 引用，不會更動已設定好的助理、服務或記憶資料；新助理也會自動依共同規範使用 `~/.agents/skills`。

## 透過 AI 助理安裝與維護

**首次安裝**：把下面這段話貼給任一 AI 助理（Claude Code、Codex、Gemini CLI、Antigravity 皆可）：

> 請依 https://github.com/neostation/memory-mcp-proxy 的 README 幫我安裝 memory-mcp-proxy：下載最新 Release 的安裝包並驗證 SHA256SUMS，先執行 `auto` 預覽並說明會做哪些變更，等我確認後再加 `--apply` 套用。

**安裝後用說的維護**：先執行下面兩個指令，助理就認得維護用語。

| | macOS / Linux | Windows（PowerShell） |
|---|---|---|
| 建立 `memory-installer` 指令 | `./install.sh shim --apply` | `.\install.ps1 shim --apply` |
| 加入維護觸發區塊 | `./install.sh trigger --apply` | `.\install.ps1 trigger --apply` |
| 移除觸發區塊 | `./install.sh trigger --remove --apply` | `.\install.ps1 trigger --remove --apply` |

| 對助理說 | 助理會做的事 |
|---|---|
| 「記憶安裝狀態」／"memory install status" | 查看安裝狀態（可直接執行） |
| 「記憶安裝」／"install memory" | 預覽全新安裝，確認後才套用 |
| 「記憶升級」／"upgrade memory" | 預覽升級或更新，確認後才套用 |
| 「記憶修復」／"repair memory" | 預覽修復各助理的連線設定，確認後才套用 |

助理只會先預覽；**任何寫入或服務變更每次都需要你明確同意**。多台設備同步（建立、加入、移除設備）請自己用 `nmem` 操作，不透過 AI 助理，避免金鑰進入對話紀錄。

## Skills 共用

`~/.agents/skills` 是所有 AI 助理共用的 skills 資料夾，會隨記憶同步到你的其他設備。

- 預設 `AGENTS.md` 會告訴每個助理：需要 skill 時也到 `~/.agents/skills` 找；安裝新 skill 時預設裝到這裡，讓其他助理自動繼承。
- 助理安裝前會先問你，且同名 skill 已存在時不會重複安裝。
- 各助理原本的 skills 資料夾不受影響。

## 專案骨架（project_health／project_scaffold）

讓每個新專案都有一致的起點，並讓不同 AI 助理可以互相接手。不需要在各助理安裝任何 hook，由 MCP 工具直接處理。

| 檔案 | 用途 |
|---|---|
| `docs/handoff.md` | **交接檔**：目前負責的助理、目標、狀態、相關檔案、已完成與下一步；換助理時下一個助理先讀它，結束前更新它（預設加入 `.gitignore`） |
| `progress.md` | 進度紀錄 |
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

- `project_health` 只讀不寫：回報已有與缺少的檔案，以及 `.agentignore` 規則數。
- `project_scaffold` **只建立缺少的檔案，絕不覆寫既有檔案**；`dry_run: true` 只預覽。
- `project_root` 必須是已存在的資料夾，不接受符號連結。
- 在 Herdr 等多代理環境可加 `"herdr": true`，交接檔改用 Herdr 分工範本。

## 常用說法

預設的 `AGENTS.md` 讓 AI 助理認得下列說法（中英文皆可），不需額外確認：

| 說法 | 動作 |
|---|---|
| 「記住：…」／"Remember: …" | 寫入記憶 |
| 「查記憶：…」／"Recall: …" | 查詢記憶 |
| 「記憶同步」／"Sync memory" | 立即與其他設備同步 |
| 「整理記憶」／"Review memory" | 列出待核對的筆記，對照原始檔案後標記正確或錯誤 |

### 記憶收執聯（Memory Gateway Receipt）

每次寫入類動作（`memory_retain`、`memory_forget`、`memory_verify`）後，服務都會回傳一份收執聯。收執聯同時放在文字回應與結構化回應的 `receipt` 欄位，因此不論客戶端顯示哪一種（例如 Claude Code 只顯示結構化回應）都看得到；預設的 `AGENTS.md` 要求助理原樣貼出，不得改寫、省略或自行補值（1.7.1 起）：

```text
🧠 [Memory Gateway Receipt]
├─ 💾 Layer 1 (Machine Core) : 成功寫入（~/.agents/memory/memory.db，事件 ID: evt_…）
└─ 🌐 Layer 2 (Hindsight Index): 同步成功（範疇: <專案>，操作 ID: <operation_id>）
```

| 欄位 | 意義 |
|---|---|
| Layer 1 (Machine Core) | 本機 SQLite 與 journal 的寫入結果與事件 ID；之後由 P2P 同步到其他設備 |
| Layer 2 (Hindsight Index) | 遠端 Hindsight 的結果：「同步成功」附操作 ID；「已排入背景重試佇列」表示遠端暫時離線，之後自動補送；未設定 Hindsight 或 `local_only` 時不會送出 |
| 筆記狀態（附在下方） | 未附證據的筆記標為「未驗證」，只當線索、不放進專案索引 |

- 內容與既有記憶相同時不會重複寫入，改回報既有的事件 ID。
- 寫入失敗時 Layer 1 顯示原因，Layer 2 顯示「未排入」。
- 刪除記憶（`memory_forget`）也會回收執聯，並說明遠端資料未刪除；標記筆記狀態（`memory_verify`）的收執聯 Layer 2 寫「未送遠端」，狀態變更經 P2P 同步。
- 只有遠端明確接受（附操作 ID 或回報成功）才顯示「同步成功」；遠端回報工具錯誤、空回應或無法判定時，一律留在重試佇列並顯示佇列狀態。
- 結構化回應另有 `layer2` 欄位（`status`：synced／queued／local_only／not_queued，`operation_id`，`scope`），方便程式判讀。
- 想事後確認 Layer 2：`memory_status` 的 `outbox_pending`（待送）為 0、`outbox_failed`（失敗）為 0 代表所有排隊的寫入都已被遠端接受（遠端索引可能仍在處理）。

## 自動記憶：分層、可驗證

讓不同 AI 助理、不同設備接手同一專案時，一進專案就知道進度，不必你重講。設計參考 Anthropic〈The components of agent memory〉：「當場記下少而關鍵的，事後回頭核對整理」。

| 層級 | 內容 | 規則 |
|---|---|---|
| 原始紀錄 | journals（只增不改，跨設備同步） | 所有筆記的事實依據 |
| 筆記 | `memory_retain` 加上類型（事實／決定／失敗教訓／規則）、證據（檔案＋引用文字，或事件 ID）、負責助理 | 寫入時自動比對證據：通過為「已驗證」，沒證據為「未驗證」，對不上為「過時」 |
| 專案索引 | `project_health` 回傳的 `memory_index` | 只放已驗證筆記的連結，上限 4 KB／60 行 |

**減少記憶幻覺**

- 沒有證據的筆記只當線索，查詢時附「未驗證」提醒，永遠不會放進專案索引。
- 證據由服務機械比對（檔案是否存在、引用文字是否還在、內容雜湊），不需要 AI 判斷。
- 「整理記憶」時，`memory_consolidate` 列出未驗證、過時的筆記與證據（只讀，不寫入），助理核對後用 `memory_verify` 標記。易變、常用的筆記優先。
- 未驗證的新筆記 30 天沒被用到就自動封存（不刪除，查詢加 `include_archived` 仍找得到）；升級前的舊記憶不會自動封存。
- 規範禁止記錄你的個人特徵、習慣、作息與設備，除非你明確說「記住」。不做 wiki 式彙整頁，避免拼出個人側寫。

**避免資料庫肥大與 SSD 耗損**

- 只在里程碑寫入（任務完成、交接前、結束工作），內容相同自動去重，不寫入。
- 結構化筆記上限 2048 字；狀態變更只是一筆小事件；封存由查詢推導，不產生寫入。
- 存取統計只在記憶體累積，最多每 5 分鐘寫入一次本機檔，不同步。
- WAL 暫存檔上限 8 MB；空頁超過 20% 才回收，之後改為分次回收。
- `memory_status` 的 `storage` 顯示資料庫大小、空頁比例、近 24 小時寫入數，超過 200 MB 會提醒。

## MCP 工具

| 工具 | 用途 |
|---|---|
| `memory_retain` / `memory_recall` / `memory_reflect` | 寫入、檢索、彙整記憶 |
| `memory_sync` / `memory_sync_status` | 立即同步、查看進度 |
| `memory_status` | 健康、同步與儲存用量診斷 |
| `memory_verify` / `memory_consolidate` | 標記筆記狀態、列出待核對筆記 |
| `agentignore_check` | 檢查路徑是否受保護 |
| `project_health` / `project_scaffold` | 檢查並建立專案骨架 |

服務位址：`http://127.0.0.1:49210/mcp`

## 安全與隱私

- 服務只接受本機連線，並需要權杖；記憶不會上傳到任何雲端（除非你自行啟用 Hindsight）。
- 設備間同步以群組金鑰 AES-GCM 加密並驗證，沒有金鑰的設備無法加入、解密或冒充成員。
- 寫入前攔截疑似密鑰與受 `.agentignore` 保護的內容；本機金鑰、權杖與路徑設定一律不同步。
- 漏洞回報方式見 [SECURITY.md](SECURITY.md)。

## 開發

開發環境、測試與規範（含多個 AI 代理並行開發的做法）見 [AGENTS.md](AGENTS.md#繁體中文)；參與方式見 [CONTRIBUTING.md](CONTRIBUTING.md#繁體中文)。

## 相依套件與致謝

- [cryptography](https://github.com/pyca/cryptography)（Apache-2.0／BSD）：設備間加密，由 uv 於安裝時取得，不隨本專案散布。
- [Model Context Protocol](https://modelcontextprotocol.io/)：AI 助理與本服務之間的通訊協定。
- [Hindsight](https://github.com/hindsightai/hindsight)（MIT）：選用的遠端記憶服務。

### 共同開發者

本專案由下列 AI 助理協同開發，提交訊息以 `Co-authored-by` 標示：

```text
Co-authored-by: Claude <noreply@anthropic.com>
Co-authored-by: Codex <267193182+codex@users.noreply.github.com>
Co-authored-by: Google Antigravity <antigravity@google.com>
```

## 導入成效

本專案開始使用自身工具（共用記憶、代理之間交接只傳檔案路徑、零 host hook、日誌壓縮）之後的變化。每個數字都標明來源：**[repo]** 可從本 repo 查證；**[bench]** 可用 repo 內的腳本重現；**[maintainer]** 為維護者機器上的實測，無法獨立查證。

### 開發歷程

![專案內測試函式數量（逐日）](assets/impact-growth.svg)

- **[repo]** 測試函式由 **135 增加到 760（5.6 倍）**（2026-11-29 → 2026-12-17，UTC+8），以每天最後一個提交執行 `git grep -h -E '^[[:space:]]*def test_' <commit> -- '*.py' | wc -l` 計算。
- **[repo]** 12-14 至 12-16 建立 9 個標籤（v1.3.0 → v1.7.1）；每次推送都在 macOS、Windows、Linux 執行 CI。
- 以上是專案自身歷程的活動與規模指標，不是對照實驗：呈現實際維持的開發節奏，但沒有量測任務工時或品質，也不代表節奏全部來自架構。

### 省下的上下文與 token

| 機制 | 結果 | 來源 |
| --- | --- | --- |
| 用 `memory_recall` 取代整批載入筆記 | 200 筆合成筆記共 66,167 字元（約 1.65 萬 token）。取前 5 筆的 recall 回應：主題查詢中位數 **3,791 字元（約 950 token，−94%）**，精確查詢 927 字元（−98.6%）；10 筆目標筆記全部找到；延遲 p50 2.2 ms | **[bench]** `python scripts/bench_recall_context.py` |
| 零 host hook | 安裝程式不註冊任何 `PreToolUse`／`PostToolUse` hook，本專案不會在一般工具呼叫中附加任何文字；只有助理呼叫記憶工具時，記憶內容才進入上下文。未量測導入前後的對照基線，因此不宣稱節省數字 | 架構特性 |
| 交接只傳路徑 | 92 份任務說明與回報（約 27.5 萬字元）存在檔案裡，派工訊息只帶檔案路徑。接手的代理仍會讀一次檔案，所以省下的是主導代理的上下文，而不是完全不花；未量測 token 節省 | **[maintainer]** git 忽略的 `docs/` 資料夾快照，2026-12-17 |

token 以「字元數 ÷ 4」估算（英文文字的常用近似）；實際 tokenizer 會有差異。

### 儲存空間

- **[maintainer]** 維護者 Mac 上執行日誌壓縮（v1.7.0）後再 `VACUUM`：日誌 728 KB → 180 KB（−75%），`memory.db` 3.4 MB → 0.78 MB（−77%），不含備份。這是磁碟大小，不是 token。

## 授權

[MIT](LICENSE)
