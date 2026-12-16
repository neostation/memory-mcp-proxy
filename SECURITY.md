# 安全政策 / Security Policy

[繁體中文](#繁體中文) | [English](#english)

## 繁體中文

### 回報漏洞

請**不要**在公開 issue 回報安全問題。請使用 GitHub 的 [Private vulnerability reporting](../../security/advisories/new)（倉庫 Security 頁籤 → Report a vulnerability）私下回報，並附上：

- 受影響版本與平台
- 重現步驟或概念驗證
- 可能的影響

我們會在確認後回覆處理進度，修正釋出前不會公開細節。

### 支援版本

僅最新釋出版本會收到安全修正。

### 設計上的安全邊界

- 服務只綁定 `127.0.0.1`，並要求本機權杖。
- 寫入記憶前攔截疑似密鑰、權杖、私鑰，以及受 `.agentignore` 保護的路徑內容。
- 設備間同步以群組金鑰 AES-GCM 加密、帶時間戳並防重放；新設備須人工核對指紋與 SAS 才被信任。
- 本機金鑰、權杖與路徑設定一律不參與同步。
- 安裝引導預設只預覽；套用前自動備份並產生還原腳本。

## English

### Reporting a vulnerability

Please **do not** report security issues in public issues. Use GitHub's [Private vulnerability reporting](../../security/advisories/new) (repository Security tab → Report a vulnerability) and include:

- Affected version and platform
- Steps to reproduce or a proof of concept
- Possible impact

We will reply with progress once the report is confirmed, and will not disclose details before a fix is released.

### Supported versions

Only the latest release receives security fixes.

### Security boundaries by design

- The service binds only to `127.0.0.1` and requires a local token.
- Before memory is written, suspected secrets, tokens, private keys, and content from paths protected by `.agentignore` are blocked.
- Sync between devices is encrypted with the group key (AES-GCM), timestamped, and replay-protected; a new device is trusted only after its fingerprint and SAS are checked by a person.
- Local keys, tokens, and path settings never take part in sync.
- The installer previews by default; before applying it backs up automatically and generates a restore script.
