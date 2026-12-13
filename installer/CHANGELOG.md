# Changelog

## 未發行

### 新增
- 新安裝提供預設全域 `AGENTS.md`：僅在 `new` 模式且檔案不存在時建立，納入交易可回滾；升級、更新、修復不使用。
- 互動終端機可引導式增減子代理路由；非互動以 `--agents-routes`、`--agents-add-route`、`--no-default-agents-md` 指定。

## 1.3.0 (2026-12-06)

### 新增
- INST-01 第 1 輪：建立純 Python 3.11+ 標準函式庫安裝引導核心（`installer/install.py`、`installer/memory_installer/`）。
- 支援 `auto` / `new` / `upgrade` / `update` / `repair` / `ok` / `restore` 模式，預設 dry-run 預覽，傳入 `--apply` 才寫入。
- 新增 `installer/tools/build_payload.py`，由指定 git commit 以白名單匯出 payload 與 `payload_manifest.json`（含 SHA256 校驗）。
- 支援備份至 `<agents_home>/backups/installer-<版本>-<時間戳>/`、產出可獨立執行的 `restore.sh` / `restore.ps1`，以及失敗時自動回滾並重啟舊版。
- 新增集中式機敏資訊遮罩（`redact`），命令列拒絕傳入明文密鑰值。
- 新增 `install.sh` 與 `install.ps1` 入口腳本（缺 `uv` 時不自動下載，提示指引並以結束碼 2 退出）。
