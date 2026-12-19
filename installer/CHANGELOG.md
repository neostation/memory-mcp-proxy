# Changelog

## 1.7.3 (2026-12-19)

### 修正
- 安裝觸發區塊的換行判斷：已有區塊時沿用區塊本身的換行，新插入時依檔案多數行的換行。原本檔內只要有一個 CRLF（例如 Windows 本機專屬的 `LOCAL_DEVICE_PATHS` 區塊）就把整個觸發區塊改成 CRLF，同步回其他設備後會造成來回改寫；修正後 Windows 也可以安全執行 `trigger --apply`。

## 1.7.2 (2026-12-19)

### 修正
- 專案記憶索引（`project_health` 的 `memory_index`）改顯示完整事件 ID；原本只顯示前 8 字元，同一時段的筆記全部變成 `evt_1797` 而無法分辨，也無法直接交給 `memory_verify`。
- 安裝觸發區塊：更新既有區塊時同步更新插入紀錄，之後移除可逐位元組還原，不再落入保守移除。

### 變更
- 安裝觸發區塊改為英文說明（`AGENTS.md` 為英文主檔），觸發語句同時列出英文與中文，中英文介面的使用者都能用自己的語言觸發。
- 預設 `AGENTS.md` 新增 `[SECRET_MASKING]`：任何輸出送出前先避開或遮蔽機密（程序命令列、`--flag 值`、Bearer、網址憑證、email）。

### 升級須知
- 既有的中文觸發區塊會在執行 `trigger --apply` 時換成英文區塊；`upgrade` 不會自動改動 `AGENTS.md`，需另外執行 `trigger --apply`。

## 1.7.1 (2026-12-16)

### 修正
- 記憶收執聯：`memory_retain`、`memory_forget`、`memory_verify` 的 structuredContent 都附完整收執聯 `receipt` 與 `layer2`（狀態、操作 ID、範疇），只顯示結構化結果的客戶端（例如 Claude Code）也看得到操作 ID；內容重複與寫入失敗也輸出收執聯。
- Hindsight 送出只在遠端明確接受（附操作 ID 或 success=true）時才標為已同步；工具層錯誤（isError）、空回應或無法判定一律保留重試，收執聯不再誤稱同步成功。
- 預設 `AGENTS.md`：寫入類動作後必須原樣貼出工具回傳的收執聯，不得改寫、摘要、省略或自行補值。

### 不相容變更
- `memory_verify` 的文字回應由 JSON 改為收執聯；機器可讀欄位仍完整在 structuredContent。

## 1.7.0 (2026-12-16)

### 新增
- 日誌壓縮 `scripts/journal_compact.py`：從 journal 與 `memory.db` 實際移除 `turn_checkpoint` 事件，並防止被其他設備同步回填。預設只預覽；`--apply --confirm turn_checkpoint` 才執行，執行前自動備份並產生 `restore.py`。
- `memory_status` 新增 `compaction` 欄位（已壓縮數量、上限、紀錄檔是否完整）。

### 不相容變更
- 同步協定升為第 5 版；**1.6.0 以前的設備不再同步**，請將所有設備一起更新到 1.7.0。

## 1.5.0 (2026-12-15)

### 新增
- 心跳同步（類似 Syncthing）：設備定期交換以群組金鑰簽章的「狀態摘要」，只有摘要改變或本機有新寫入時才同步；寫入後靜止約 10 秒再推送；記憶讀寫進行中自動同步先讓路，且不再阻塞等待鎖；長時間沒有在線設備時心跳由 30 秒逐步放慢到 10 分鐘。
- `memory_status` 新增 `p2p_outdated_peers`：列出仍使用舊協定、需要更新的設備 IP。

### 不相容變更
- 探索協定升為 v4（封包必帶簽章涵蓋的協定版本與狀態摘要）；**1.4.0 以前的設備不再同步**，請將所有設備更新到 1.5.0。

## 1.4.0 (2026-12-14)

### 新增
- `nmem` 引導式終端選單：查看狀態與設備、建立同步群組（顯示金鑰）、加入同步群組（隱藏輸入金鑰）、移除設備（撤銷並換新金鑰）、退出同步群組、更新／修復、解除安裝。安裝／升級／更新時自動建立 `nmem`（納入安裝交易，可回滾）。
- 有金鑰即群組成員：以群組金鑰通過驗證的設備自動互相信任，第三、四台起不需逐台核准；明確移除的設備不會被自動恢復（`MEMORY_MCP_AUTO_TRUST=0` 可停用）。
- `uninstall` 模式：移除服務、還原各 AI 助理規範檔中的 `@~/.agents/AGENTS.md` 引用區塊與 MCP 連線、移除 `nmem`／`memory-installer`；資料預設保留，`--purge` 先整包備份再刪除 `~/.agents`；附 `restore_uninstall.py`。
- 專案骨架預設建立 `docs/handoff.md`（通用交接範本，讓不同 AI 助理互相接手），並只把該檔加入 `.gitignore`。

### 修正
- 設備身分指紋首次建立與重新載入時不一致（同一設備可能出現兩個指紋），改為一致。
- 信任清單的核准、撤銷、刪除、更新 IP 與自動信任皆使用同一跨程序鎖。
- 自動信任只適用明確設定的群組金鑰；舊版預設金鑰維持人工核准。

### 相容性
- `project_health` 預設將 `docs/handoff.md` 列為必要檔案，`project_scaffold` 預設建立它（原本僅 `herdr=true` 時）。

### 變更
- 多台設備同步改由 `nmem` 操作；安裝程式說明不再提供 `pair`（保留相容，不再列於說明）。
- 移除 `skills` 模式與捷徑做法；改由預設 `AGENTS.md` 規範所有助理共用並預設安裝到 `~/.agents/skills`。
- README 各指令均附 Windows（PowerShell）寫法。

## 1.3.4 (2026-12-14)

### 修正
- MCP 工具 `project_scaffold`／`project_health` 的說明改為實際使用的交接檔路徑 `docs/handoff.md`（原為過時的 `.herdr/handoff.md`）。

### 文件
- README 中英新增「專案骨架」章節。

## 1.3.3 (2026-12-14)

### 新增
- 服務執行訊息中英雙語：同步進度、記憶寫入回執、同步提示與錯誤、配對通知、管理腳本與 mesh 訊息，依系統語言自動切換；可用環境變數 `MEMORY_MCP_LANG=zh-TW|en` 指定。語言模組缺席時維持中文。錯誤代碼、JSON 欄位與同步協定內容不受影響。

## 1.3.2 (2026-12-14)

### 變更
- `skills` 模式改為「各助理保留自有 skills＋共用 skills 逐一連結」：不再把助理的 skills 目錄整個換成連結；`--link` 在各助理目錄為每個共用 skill 建立單一連結；`--share <名稱> --from <助理>` 把指定 skill 收進共用目錄並原處改為連結。
- 偵測由助理自行管理的 skills 目錄（頂層有隱藏 `*manifest*` 清單檔，例如 Antigravity 內建 skills），預設不寫入；`--include-managed` 可覆寫。
- 預設 `AGENTS.md` 的 `[SKILL_INSTALL]` 規則配合調整。

## 1.3.1 (2026-12-14)

### 新增
- 安裝引導中英雙語：依系統語言自動判斷（macOS／Windows 以介面語言為準，Linux 依 LC_ALL／LANG），`--lang zh-TW|en` 可指定。
- `skills` 模式：盤點 Claude Code、Codex、Gemini、Antigravity 的 skills 目錄，獨有的收進共用 `~/.agents/skills`，同名相同略過、同名不同列為衝突不處理；`--link` 會把助理目錄換成連到共用目錄的捷徑（先備份，附 `restore_skills.py`）。新安裝時詢問一次（預設否）。
- 預設 `AGENTS.md` 新增 `[SKILL_INSTALL]` 規則與英文觸發語（Remember／Recall／Sync memory）；安裝觸發區塊加入英文說法。

## 先前未發行項目（已含於 1.3.1）

### 新增
- 新安裝提供預設全域 `AGENTS.md`：僅在 `new` 模式且檔案不存在時建立，納入交易可回滾；升級、更新、修復不使用。
- 互動終端機可引導式增減子代理路由；非互動以 `--agents-routes`、`--agents-add-route`、`--no-default-agents-md` 指定。
- `hindsight --hindsight-action setup`：引導式設定 Hindsight 連線（連線方式、網址、共用 bank、驗證方式），金鑰不回顯、預覽遮蔽、寫入前備份並保留既有欄位，權限 600。

### 修正
- `hindsight init` 範本改為 Proxy 實際讀取的欄位：網址佔位符 `{bank_id}`、驗證放在 `auth.mcp_bearer_token`（原 `transport.api_key` 未被讀取）。

## 1.3.0 (2026-12-06)

### 新增
- INST-01 第 1 輪：建立純 Python 3.11+ 標準函式庫安裝引導核心（`installer/install.py`、`installer/memory_installer/`）。
- 支援 `auto` / `new` / `upgrade` / `update` / `repair` / `ok` / `restore` 模式，預設 dry-run 預覽，傳入 `--apply` 才寫入。
- 新增 `installer/tools/build_payload.py`，由指定 git commit 以白名單匯出 payload 與 `payload_manifest.json`（含 SHA256 校驗）。
- 支援備份至 `<agents_home>/backups/installer-<版本>-<時間戳>/`、產出可獨立執行的 `restore.sh` / `restore.ps1`，以及失敗時自動回滾並重啟舊版。
- 新增集中式機敏資訊遮罩（`redact`），命令列拒絕傳入明文密鑰值。
- 新增 `install.sh` 與 `install.ps1` 入口腳本（缺 `uv` 時不自動下載，提示指引並以結束碼 2 退出）。
