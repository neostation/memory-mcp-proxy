# 嚴格權限模式（`--strict-permissions`）說明

## 1. 預設行為與開關設計

- **預設行為（僅警告）**：所有模式（`new`、`upgrade`、`update`、`repair`）預設只於環境探測階段回報 `acl_warnings`，**不會自動修改**既有用戶端設定檔的權限。若僅因權限過寬而無其他接線問題，探測結果將回報 `ok_with_warnings`，不重複推薦 `repair`。
- **明確開關（`--strict-permissions`）**：僅在明確指定 `--strict-permissions` 時，預覽（不帶 `--apply`）會於 `permission_tightening_plan` 列出將收緊的檔案與主體；加上 `--apply` 後才會實際收緊權限。

## 2. 交易備份與失敗回滾

- 實際收緊前，安裝器會將原始權限（POSIX mode 或 Windows SDDL）寫入該次交易備份目錄的 `acl_backup.json`。
- 若收緊後驗證失敗或後續步驟發生錯誤，交易回滾會自動還原為原始權限。

## 3. Windows 主體取捨與還原說明

- 在 Windows 上，Claude Code、Codex、Antigravity 等工具的存取主體即為使用者本人帳號。嚴格權限模式**不會也不應移除使用者本人帳號**的讀取權，僅針對多餘的群組或公開讀取權限進行收緊。
- 若因特殊環境需要還原，可從該次交易備份目錄中的還原腳本與 `acl_backup.json` 恢復原始 ACL。
