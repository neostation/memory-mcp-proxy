# 嚴格權限模式（`--strict-permissions`）說明

## 1. 預設行為與開關設計

- **預設行為（僅警告）**：`new`、`upgrade`、`update` 模式預設只於環境探測階段回報 `acl_warnings`，**不會自動修改**既有用戶端設定檔的權限。
- **已知行為差異（`repair` 模式）**：當偵測到 `permission_too_open` 時，`probe` 會將 `needs_repair` 設為真並推薦 `repair` 模式；在執行 `repair --apply` 時，既有的用戶端修補流程（`repair_permission_only`）預設會自動收緊過寬的用戶端設定檔權限。
- **明確開關（`--strict-permissions`）**：僅在明確指定 `--strict-permissions` 時，預覽（不帶 `--apply`）會於 `permission_tightening_plan` 列出將收緊的檔案與主體；加上 `--apply` 後才會實際收緊權限。

## 2. 交易備份與失敗回滾

- 實際收緊前，安裝器會將原始權限（POSIX mode 或 Windows SDDL）寫入該次交易備份目錄的 `acl_backup.json`。
- 若收緊後驗證失敗或後續步驟發生錯誤，交易回滾會自動還原為原始權限。

## 3. Windows 主體取捨與還原說明

- 在 Windows 上，Gemini CLI、Codex 等工具的存取主體即為使用者本人帳號。嚴格權限模式**不會也不應移除使用者本人帳號**的讀取權，僅針對多餘的群組或公開讀取權限進行收緊。
- 若因特殊環境需要還原，可從該次交易備份目錄中的還原腳本與 `acl_backup.json` 恢復原始 ACL。
