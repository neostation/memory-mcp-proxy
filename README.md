# memory-mcp-proxy

**讓多個 AI 程式助理共用同一份本機記憶，並在你自己的多台電腦之間點對點加密同步。**

memory-mcp-proxy 是在本機執行的 [MCP](https://modelcontextprotocol.io/) 服務。Claude Code、Codex、Gemini CLI、Antigravity 等助理都連到它來讀寫記憶；記憶再由它在你的設備之間直接同步，不經過雲端。

- 平台：macOS、Windows、Linux
- 需求：Python 3.11 以上，建議安裝 [uv](https://docs.astral.sh/uv/)

## 功能

- **共用記憶**：本機 SQLite 全文檢索；寫入前會攔截疑似密鑰與受 `.agentignore` 保護的內容。
- **多設備同步**：同群組設備在區域網路自動探索、AES-GCM 加密傳輸、三方合併，衝突時保留副本不覆蓋。
- **安全**：只接受本機連線並需權杖；新設備須人工核對指紋才會被信任。
- **安裝引導**：預設只預覽，套用前自動備份並產生還原腳本，失敗自動回滾；自動設定各 AI 助理的 MCP 連線。
- **遠端 Hindsight（選用）**：可另外接上遠端記憶服務。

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

`auto` 會自動判斷要新安裝、升級、更新或修復。新安裝時會詢問並建立預設的 `~/.agents/AGENTS.md`（已存在則不動）。

### 還原

每次套用都會在 `~/.agents/backups/installer-<版本>-<時間>/` 留下備份，執行其中的 `restore.sh`（Windows 為 `restore.ps1`）即可還原。

## 連接遠端 Hindsight（選用）

```sh
./install.sh hindsight --hindsight-action setup --apply
```

依提示輸入端點、bank 與驗證方式；金鑰不會顯示在畫面上。切回純本機：`--hindsight-action disable --apply`。

## 多台設備同步

1. 第一台產生群組金鑰：`./install.sh pair --generate-key --group <群組> --apply`
2. 用離線等可信方式把 `~/.agents/conf/<群組>.key` 複製到其他設備（不要經由聊天傳送），在該設備匯入：`./install.sh pair --key-file <金鑰檔> --apply`
3. 兩台各自執行 `./install.sh pair --group <群組> --interactive --apply`，依畫面輸入對端指紋、核對 SAS 後核准。
4. 對 AI 助理說「記憶同步」確認結果。

設備之間需互通 UDP 49200 與 TCP 49201。

## MCP 工具

| 工具 | 用途 |
|---|---|
| `memory_retain` / `memory_recall` / `memory_reflect` | 寫入、檢索、彙整記憶 |
| `memory_sync` / `memory_sync_status` | 立即同步、查看進度 |
| `memory_status` | 健康與同步診斷 |
| `agentignore_check` | 檢查路徑是否受保護 |
| `project_health` / `project_scaffold` | 檢查並建立專案骨架 |

服務位址：`http://127.0.0.1:49210/mcp`
