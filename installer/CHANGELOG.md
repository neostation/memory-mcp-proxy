# Changelog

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
