# AGENTS.md — memory_mcp_proxy 專案政策

本檔適用於在此專案工作的所有代理，包括 Herdr 內同時執行的多個代理。全域政策 `~/.agents/AGENTS.md` 優先於本檔；使用者的即時指示又優先於全域政策。

## 1. 專案概要

- memory-mcp-proxy 1.3.0 的獨立維護版本，只用 Python 標準函式庫，Python 版本需 3.11 以上。
- 正式服務**仍然從 `~/.agents` 執行**。這個目錄的修改不會影響正式服務，部署只能由人類啟動（見任務 DEP-01）。
- 任務清單與驗收標準：`docs/OPTIMIZATION_PLAN.md`，這是唯一的事實來源。`docs/` 為本機內部文件，已排除在版本控制之外，不隨倉庫公開。

## 2. 多代理協作規則（Herdr）

### 2.1 認領任務

1. 讀 `docs/OPTIMIZATION_PLAN.md` 的「任務總表」，只能認領狀態為 `TODO` 的任務。`NEEDS_HUMAN` 和 `BLOCKED` 的任務一律不得動工。
2. 用原子操作 `mkdir` 認領。成功才算認領到；失敗代表已經有人認領，請改挑別的任務：
   ```bash
   CLAIMS="$(git rev-parse --path-format=absolute --git-common-dir)/../.agent-claims"
   mkdir -p "$CLAIMS" && mkdir "$CLAIMS/OPT-02" && echo "<代理名稱> $(date -u +%FT%TZ)" > "$CLAIMS/OPT-02/owner"
   ```
   上面以 git 共用目錄推出**主目錄**位置，所以在任何 worktree 內執行都會指到同一個認領區。`.agent-claims/` 已經排除在 git 之外。
3. 認領前，檢查「檔案鎖」欄位是否和任何 `IN_PROGRESS` 的任務重疊；有重疊就不能認領。
4. 一個代理同時只能持有一個任務。

### 2.2 隔離工作區

- 每個任務在自己的 git worktree 和分支上進行，分支名稱為 `opt/<任務ID小寫>`：
  ```bash
  git -C "$(git rev-parse --path-format=absolute --git-common-dir)/.." worktree add ../memory_mcp_proxy-opt-02 -b opt/opt-02 codex/memory-mcp-proxy-migration
  ```
- 只修改任務「檔案鎖」列出的檔案。如果需要改到範圍外的檔案，先停下來，在 `docs/OPTIMIZATION_PLAN.md` 的「7. 執行紀錄」寫明原因，再交給人類決定。
- 不得 push、不得 merge 到 `codex/memory-mcp-proxy-migration`、不得 rebase 別人的分支。整合由人類或整合代理負責。

### 2.3 完成與交接

1. 通過任務的驗收標準和共同驗收標準（`docs/OPTIMIZATION_PLAN.md` 第 2 節）。
2. 在自己的分支 commit。訊息格式為 `<任務ID>: <摘要>`，用正體中文，最後加上代理的署名行。
3. 在**自己的分支上**更新 `docs/OPTIMIZATION_PLAN.md`：該任務狀態改為 `REVIEW`，並在「7. 執行紀錄」新增一行。整合時如果這份文件有衝突，以保留雙方紀錄的方式解決。
4. 回報：分支名稱、commit、執行過的指令、測試結果、剩餘風險、還原方式。
5. 任務整合完成後，刪除認領目錄：`rm -r "$CLAIMS/<任務ID>"`。
6. 中途放棄時，同樣刪除認領目錄，並在執行紀錄寫明停在哪個步驟。

## 3. 驗證指令

```bash
python3 -m unittest discover -s scripts -p 'test_*.py'
python3 -I scripts/bench_memory.py
./init.sh
```

- 全套測試會先載入 `test_00_port_isolation.py`，把 `MEMORY_MCP_PROXY_PORT` 指到空閒的假連接埠，測試不會連到本機正式服務的 49210。單獨執行某個測試檔時不經過該模組，請自行設定 `MEMORY_MCP_PROXY_PORT` 為其他連接埠。

## 4. 禁止事項

- 不得讀取、修改或複製 `~/.agents/**` 的實際資料，包括 `memory.db`、journals、`conf/*.key`、`security/*.token`、`local_paths.json`。
- 測試和基準測試一律使用 `tempfile` 隔離；需要時把 `HOME` 指到暫存目錄。
- 不得新增外部依賴（SEC-01 經人類核准後除外）。
- 不得修改 mesh 協定欄位和加密流程，除非是在已核准的 SEC 任務中。
- 持久記憶依全域政策，透過 `memory-mcp-proxy` 的 `memory_retain` 寫入；不要自行把記憶寫成 `.md` 檔（含專案目錄與 `~/.agents/`）。例外：各 Agent 自己的 CLI／Desktop app 管理、位於其自有目錄的內建獨立記憶檔可由該 app 讀寫，但要跨 Agent、跨裝置保留的內容仍走 `memory_retain`。

## 5. 慣例

- 程式註解與文件用正體中文；沿用既有命名與風格，做最小必要修改。
- 每次修改後執行最小相關測試，並回報結果與尚未涵蓋的風險。
