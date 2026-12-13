# memory-mcp-proxy

**讓多個 AI 程式助理共用同一份本機記憶，並在你自己的多台電腦之間點對點加密同步。**

memory-mcp-proxy 是一個在本機執行的 [MCP](https://modelcontextprotocol.io/)（Model Context Protocol）服務。Claude Code、Codex、Gemini CLI、Antigravity 等 AI 助理都連到同一個服務，透過它讀寫記憶、檢查哪些檔案不可讀取、建立專案骨架；記憶與規範檔再由服務在你的設備之間直接同步，不經過任何雲端伺服器。

- 版本：1.3.0
- 平台：macOS、Windows、Linux（systemd 使用者服務）
- 需求：Python 3.11 以上；建議使用 [uv](https://docs.astral.sh/uv/) 管理執行環境
- 依賴：核心只用 Python 標準函式庫；設備間加密同步另需 `cryptography>=42`（由 uv 自動解析）

---

## 功能

### 統一記憶

- **寫入**（`memory_retain`）：先經隱私與 `.agentignore` 檢查，再以原子交易寫入本機 SQLite（FTS5 全文索引）與日誌；可選擇同時排入遠端 Hindsight 的離線佇列。
- **讀取**（`memory_recall`、`memory_reflect`）：本機優先的全文檢索，可選擇加入遠端 Hindsight 結果並彙整。
- **狀態**（`memory_status`）：健康狀態、待送佇列、點對點同步診斷。

### 設備間點對點同步

- **同一群組金鑰的設備**會在區域網路上自動探索（UDP 49200）並以 TCP 49201 交換資料，背景定時同步；也可用 `memory_sync` 立即觸發。
- **加密與防重放**：AES-GCM 加密，封包帶時間戳，並記錄 nonce 防止重放。
- **配對**：新設備需經指紋、key_id 與 SAS 人工核對才會被信任。
- **同步內容**：記憶資料庫、技能（skills）、規範檔等可攜檔案；本機金鑰、權杖與路徑設定一律不同步。
- **衝突處理**：三方合併，無法自動合併時保留 `.sync-conflict` 副本，不會默默覆蓋。
- **可排除與刪除標記**：可設定不同步的技能或路徑；刪除的技能會留下標記，避免被其他設備同步回來。
- **斷電持久性**：重要狀態寫入前後都做 `fsync`，中斷後可依待恢復紀錄修復。

### 安全防護

- **`.agentignore` 檢查**（`agentignore_check`）：依全域與專案的忽略規則（支援 `!` 白名單）判斷路徑是否受保護。
- **隱私閘門**：寫入記憶前攔截疑似密鑰、權杖、私鑰等內容。
- **本機服務權杖**：只接受本機連線（127.0.0.1），並需要權杖驗證。
- **ACL 否決**：禁止助理直接呼叫遠端 Hindsight 的寫入與刪除 API，一律經過本服務。

### 專案骨架（零 hook）

- `project_health`／`project_scaffold`：檢查並建立新專案的 `init.sh`、`feature_list.json`、`progress.md` 等基本檔案，不需要在各助理安裝 shell hook。

### 安裝引導

- 一個安裝程式涵蓋新安裝、從舊架構升級、同架構更新、修復客戶端設定、還原。
- **預設只預覽**，加上 `--apply` 才實際寫入。
- 每次寫入前自動備份並產生還原腳本，失敗時自動回滾並重啟舊服務。
- 自動為 Claude Code、Codex、Gemini CLI、Antigravity 寫入 MCP 連線設定。
- 新安裝時可產生預設的全域 `AGENTS.md`（代理行為規範），並以問答方式調整子代理路由。

---

## MCP 工具一覽

| 工具 | 用途 |
|---|---|
| `memory_retain` | 寫入持久記憶（隱私檢查 → 本機交易寫入 → 選用的 Hindsight 佇列） |
| `memory_recall` | 檢索記憶（本機全文索引為主，可選擇加入 Hindsight） |
| `memory_reflect` | 檢索並彙整多筆記憶 |
| `memory_sync` | 立即與同群組設備同步（單向觸發，對端保持被動） |
| `memory_sync_status` | 查看同步進度 |
| `memory_status` | 服務健康、佇列、點對點同步診斷 |
| `agentignore_check` | 檢查路徑是否受 `.agentignore` 保護 |
| `project_health` | 檢查專案是否缺少基本骨架檔 |
| `project_scaffold` | 建立專案骨架檔 |

服務位址為 `http://127.0.0.1:49210/mcp`（連接埠可用 `--port` 或環境變數 `MEMORY_MCP_PROXY_PORT` 調整）。

---

## 安裝

### 1. 事前準備

- Python 3.11 以上。
- 建議安裝 [uv](https://docs.astral.sh/uv/getting-started/installation/)。uv 會自動準備 `cryptography` 等依賴；沒有 uv 時，需以 `--python` 指定已安裝 `cryptography>=42` 的 Python。
- 安裝程式**預設不會自動下載任何東西**。缺少 uv 時會提示官方安裝方式；只有加上 `--install-uv`（PowerShell 為 `-InstallUv`）或在互動提示時回答同意，才會執行 uv 官方安裝程式。

### 2. 取得安裝包

下載發行包 `memory-installer-<版本>-<commit>.zip` 並解壓縮。建議先比對 `SHA256SUMS` 確認檔案完整：

```sh
shasum -a 256 -c SHA256SUMS          # macOS / Linux（於發行包所在目錄）
```

```powershell
Get-FileHash .\memory-installer-*.zip -Algorithm SHA256   # Windows，再與 SHA256SUMS 對照
```

解壓縮後的目錄內含 `install.sh`、`install.ps1`、`install.py` 與 `payload/`（要部署的程式與檔案清單）。

### 3. 預覽，再套用

以下指令都在解壓縮後的目錄執行。**先不加 `--apply` 看預覽**，確認要做的變更後再加上 `--apply`。

macOS / Linux：

```sh
./install.sh auto              # 預覽：自動判斷該新安裝、升級、更新或修復
./install.sh auto --apply      # 實際套用
```

Windows（PowerShell）：

```powershell
.\install.ps1 auto
.\install.ps1 auto --apply
```

也可以直接用 uv 執行：`uv run --script install.py auto --apply`。

#### 安裝模式

| 模式 | 用途 |
|---|---|
| `auto` | 依現況自動選擇下列模式（建議） |
| `new` | 全新安裝 |
| `upgrade` | 從舊架構升級到目前架構 |
| `update` | 同架構更新到新版檔案 |
| `repair` | 修復各 AI 助理的 MCP 連線設定 |
| `ok` | 已是最新，不做變更 |
| `restore` | 依備份還原（搭配 `--backup-dir`） |
| `status` | 顯示目前安裝狀態 |

其他輔助模式：`pair`（群組金鑰與設備配對）、`shim`（建立 `memory-installer` 快捷指令）、`trigger`（在 `AGENTS.md` 加入安裝觸發說明）、`hindsight`（遠端 Hindsight 設定）。

#### 常用選項

| 選項 | 說明 |
|---|---|
| `--apply` | 實際寫入；未加時只預覽 |
| `--clients claude,codex,gemini,antigravity` | 只處理指定的 AI 助理 |
| `--port <埠>` | 服務連接埠（預設 49210） |
| `--python <路徑>` | 不使用 uv 時，指定具備 `cryptography>=42` 的 Python |
| `--strict-permissions` | 收緊含權杖設定檔的權限（預設只警告） |
| `--hindsight keep\|enable\|disable` | 安裝時一併設定遠端 Hindsight |
| `--json` | 以 JSON 輸出結果 |

### 4. 新安裝的預設 AGENTS.md

新安裝且 `~/.agents/AGENTS.md` 不存在時，安裝程式會建立一份預設的全域代理規範。內容包括：語言與變更原則、資料庫安全、記憶服務使用方式、子代理路由、技能與變更控制、提示注入防護。

- **互動終端機**：會列出預設的子代理路由，讓你輸入要移除的編號，並可逐筆新增自訂路由（格式「名稱: 說明」）。
- **非互動安裝**：
  - `--agents-routes debug,ai_expert`：只保留指定的預設路由（給空字串則不保留）
  - `--agents-add-route "my_agent: 我的專用子代理"`：新增自訂路由（可重複）
  - `--no-default-agents-md`：不建立
- 已存在的 `AGENTS.md` 不會被覆蓋；升級、更新、修復也都不會碰它。之後可直接編輯檔案調整。

### 5. 連接遠端 Hindsight（選用）

Hindsight 是另外架設的遠端記憶服務；未設定時本服務以純本機模式運作。本安裝程式只設定連線，不安裝 Hindsight 伺服器本身。

引導式設定（需要互動終端機）：

```sh
./install.sh hindsight --hindsight-action setup --apply
```

會依序詢問：

1. 連線方式：`mcp`（MCP 端點）或 `rest`（REST API）
2. 端點網址：`mcp` 模式用 `{bank_id}` 代表 bank 名稱，例如 `https://hs.example.net/mcp/{bank_id}/`
3. 共用 bank 名稱
4. 驗證方式：不需要、Bearer token，或 Cloudflare Access（Client Id 加 Secret）

金鑰輸入時不會顯示在畫面上，預覽時只顯示「已設定」與長度，確認後才寫入 `~/.agents/conf/hindsight.json`（權限 600）。既有設定會先備份到 `~/.agents/backups/hindsight-setup-<時間>/`，原有的其他欄位（例如 bank 對應）會保留；不加 `--apply` 只說明會詢問的項目。

其他操作：

| 指令 | 作用 |
|---|---|
| `hindsight --hindsight-action status` | 查看目前模式與待送佇列，不輸出憑證 |
| `hindsight --hindsight-action enable --config-file <檔案> --apply` | 非互動環境：從準備好的設定檔匯入並啟用 |
| `hindsight --hindsight-action disable --apply` | 切回純本機模式 |

### 6. 驗證安裝

```sh
memory-installer status          # 需先以 shim 模式建立快捷指令；或改用 ./install.sh status
curl -s http://127.0.0.1:49210/health
```

健康檢查回傳 `"status": "ok"` 即表示服務運作中。各 AI 助理重新啟動後即可使用上述 MCP 工具。

### 7. 還原

每次 `--apply` 都會在 `~/.agents/backups/installer-<版本>-<時間戳>/` 留下備份與還原腳本：

```sh
~/.agents/backups/installer-<版本>-<時間戳>/restore.sh
```

```powershell
& "$env:USERPROFILE\.agents\backups\installer-<版本>-<時間戳>\restore.ps1"
```

或使用安裝程式：`./install.sh restore --backup-dir <備份目錄> --apply`。

### 服務形式

| 平台 | 服務形式 |
|---|---|
| macOS | LaunchAgent（`~/Library/LaunchAgents/com.agents.memory-mcp-proxy.plist`） |
| Windows | 排程工作 `AgentsMemoryMcpProxy`（登入時啟動） |
| Linux | systemd 使用者服務（`~/.config/systemd/user/com.agents.memory-mcp-proxy.service`） |

升級時會保留你對服務定義所做的修改，不會重寫。

---

## 多台設備同步

1. **第一台設備**產生群組金鑰：`./install.sh pair --generate-key --group <群組> --apply`。
2. **安全地交付金鑰**：把同一份 `~/.agents/conf/<群組>.key` 用離線或其他可信方式交給其他設備。不要透過聊天或記憶系統傳送。
3. **兩台互相核對並核准**：依下方「[新裝置配對](#新裝置配對)」的步驟核對指紋與 SAS，兩端各自核准。
4. **確認同步**：對任一台的 AI 助理說「記憶同步」，或呼叫 `memory_sync`，確認同步結果。

設備之間需要能在區域網路互通 UDP 49200 與 TCP 49201。

---

## 專案結構

| 目錄 | 內容 |
|---|---|
| `scripts/` | MCP 服務主程式、服務管理腳本、診斷工具與測試 |
| `mesh/` | 點對點同步：探索、加密傳輸、三方合併、排除與刪除標記 |
| `memory/` | 記憶儲存、隱私閘門、日誌重放 |
| `security/` | 設備身分與配對 |
| `installer/` | 安裝引導、payload 建置工具與測試 |

## 開發與測試

```sh
uv run --no-project --python 3.13 --with 'cryptography>=42' python -m unittest discover -s scripts -p 'test_*.py'
(cd installer && uv run --no-project --python 3.13 python -m unittest discover -s tests)
```

測試全部在暫存目錄中隔離執行。跑全套時會先載入 `test_00_port_isolation.py`，把服務連接埠導向空閒的假埠，不會碰到本機正在執行的服務；單獨執行某個測試檔時，請自行設定 `MEMORY_MCP_PROXY_PORT` 為其他連接埠。

---

# 進階說明與已知限制

## Mesh 加密依賴與相容性

SEC-01 需要 Python 3.11 以上及 `cryptography>=42`。每台設備應在獨立虛擬環境安裝，並以該環境的 Python 啟動 Proxy：

```sh
python3 -m venv /path/to/memory-proxy-venv
/path/to/memory-proxy-venv/bin/python -m pip install 'cryptography>=42'
/path/to/memory-proxy-venv/bin/python scripts/memory_mcp_proxy.py --help
```

Windows PowerShell：

```powershell
python -m venv C:\path\to\memory-proxy-venv
C:\path\to\memory-proxy-venv\Scripts\python.exe -m pip install 'cryptography>=42'
C:\path\to\memory-proxy-venv\Scripts\python.exe scripts\memory_mcp_proxy.py --help
```

Proxy 的 `uv run --script` 入口亦宣告此依賴；首次執行需要 uv 能取得套件。若直接以 Python 啟動，必須使用已安裝依賴的環境。缺少依賴時會在標準錯誤明確報告 P2P 無法啟動。

新版預設傳送帶時間戳的 v3 AES-GCM 封包，預設拒絕無時間戳的 v2 與舊版。已部署的 v2 裝置須先全部升級，過渡時各裝置同時設定 `MEMORY_MCP_MESH_SEND_VERSION=2` 與 `MEMORY_MCP_ALLOW_UNTIMED_V2=1`；確認所有裝置已升級後，再在所有裝置移除兩項設定並重新啟動，改用 v3。舊版 v1 另需 `MEMORY_MCP_ALLOW_LEGACY=1`，且有加密及重放弱點，不應啟用。切換時可能短暫無法同步，請確認兩端都已切到 v3。嚴格模式首次接受 v3 後會永久停用該資料庫的無時間戳相容模式，不能靠重新設定啟用回退；若確需回退，須從事先保全的安全資料備份恢復並評估重放風險。

v3 的時間窗以 `MEMORY_MCP_REPLAY_WINDOW_S` 設定，預設 300 秒、範圍 1 至 86400 秒；請讓裝置時鐘保持同步。nonce 記錄在本機 security 目錄的 `mesh_replay_guard.db`，多行程與重啟共用；過期紀錄清理後 SQLite 可重用空間，但檔案未必立即縮小。刪除或還原資料庫會降低重放防護。

## 新裝置配對

正式 Proxy 的背景 UDP 監聽器不會呼叫 `MeshDaemon` 的桌面 SAS 視窗；LaunchAgent 或 Windows 排程工作的可見桌面也取決於登入工作階段。請使用下列終端機配對，不要等待彈窗。先在每台安裝 Python 3.11 以上及 [uv](https://docs.astral.sh/uv/getting-started/installation/)，並依本機維運流程設定 LaunchAgent 或 Windows 排程工作，確認服務啟動與 P2P 健康狀態。啟動服務會建立裝置身分。

1. 以離線或其他可信方式，把同一份 `conf/<群組>.key` 安全交給新裝置；不要透過聊天或記憶系統傳遞金鑰。限制檔案權限，並保留既有設定備份。
2. 在兩台各自執行 `uv run --script scripts/manage_memory_mcp_proxy.py pair-info --group <群組>`。確認兩端 `key_id` 相同，並透過獨立可信管道確認彼此的 `fingerprint`。
3. 在兩端分別執行 `uv run --script scripts/manage_memory_mcp_proxy.py pair-info --group <群組> --peer <對端指紋>`，比較兩端 `sas`。SAS 僅由公開指紋計算，不能代替獨立核實指紋及 key_id。
4. 僅在以上資料均吻合時，兩端各自執行 `uv run --script scripts/manage_memory_mcp_proxy.py pair-approve --peer <對端指紋> --sas '<六位數>' --name '<設備名稱>'`。拒絕時不執行核准；先前已核准的設備須用既有信任管理機制撤銷。加 `--dry-run` 可預覽而不寫入。兩端均須核准，然後檢查同步狀態。

Windows PowerShell 可使用相同 `uv run --script` 命令與路徑分隔符。輸出只包含指紋、key_id 及 SAS，不包含金鑰內容。

## 同步部分失敗

單一可攜檔案因存取權限、檔案系統或其他錯誤未能套用時，其餘檔案仍可完成。新版接收端以相容既有格式的 ACK 選用欄位回報已套用、已一致略過及失敗數；狀態僅包含失敗項目的路徑雜湊、處理階段與錯誤類別，不包含原路徑或內容。`memory_sync` 的對端統計可看到 `outgoing_portable_failed`、`outgoing_access_denied`、`outgoing_portable_deferred`，以及主動接收時的 `incoming_portable_failed`；權限錯誤也會顯示未同步警告。

發送端在本機隱藏的重試狀態中依對端與檔案雜湊記錄失敗，初次等待 60 秒，連續失敗退避逐步增加至最多一小時；檔案內容變更時不沿用舊退避。重新同步後若目標已修復，檔案會在下次到期時重試。對端為舊版、只回覆原本 ACK 時，新版保持互通，但 `outgoing_portable_unverified` 表示無法確認落地的數量，不將其算為已套用。主動端接收失敗時會在本機回報，舊協定未提供把此方向的逐檔結果回傳被動發送端的欄位，因此該端可能在後續同步中重新傳送尚未收斂的檔案。

混合版本過渡時，舊版發送端會忽略新版 ACK 的逐檔結果，仍可能誤報部分失敗為成功；請盡快升級雙端，並在雙端均升級後檢查失敗與重試狀態。

程式不變更 ACL；若權限本身錯誤，仍需由使用者依本機管理流程處理，否則該檔案會持續等待重試。

## 驗證

```sh
python3 -m unittest discover -s scripts -p 'test_memory_mcp_proxy.py'
python3 -m unittest discover -s scripts -p 'test_manage_memory_mcp_proxy.py'
```

程式預設仍使用 ~/.agents 的執行時資料與設定；此專案的建立不會切換正在執行的服務。測試可能輸出 SQLite ResourceWarning。切換正式服務前應先確認部署設定、備份並另行驗證。


PERF-02 的檔案雜湊及合併基準快取有效期為 600 秒，到期後才會重新讀取與檢查機密。Windows 的快取以大小、修改時間及檔案識別碼判定：若原地改寫同長度內容後刻意還原修改時間，TTL 內可能暫時沿用舊值；此限制包含機密偵測與合併基準，並非保證絕不漏同步。檔案系統支援與時鐘精度也會影響偵測。

需要立即重新檢查時，呼叫 `memory_sync` 並設定 `{"full_rescan": true}`；此選項只清除此行程中本機的快取，不會傳送至對端。若要重新檢查被動端，須在該裝置自行執行一次 `memory_sync` 並設定 `full_rescan`。600 秒為快取存活時間，過期後須等下一次同步才會重讀，並非保證變更必在 10 分鐘內完成同步。

## 向量時鐘損毀的復原

當 `memory_sync` 回報 `vector_clock_corrupt`，或 `memory_status` 的 `p2p_error` 顯示此代碼時，該設備的向量時鐘無法安全讀取，程式會停止相關時鐘更新。這個狀態在行程中保留至重新啟動；被動端的狀態需在該設備上檢查。若檔案內容損毀且可寫入備份，會保留同一 `memory` 目錄內的隱藏副本 `.sync_vectors_<key_id>.json.corrupt`（預設群組為 `.sync_vectors_default.json.corrupt`；不同的後續損毀內容會加唯一尾碼），原始時鐘檔不會因損毀而重設。隱藏名稱不會被 mesh 同步。

1. 先在每台依設備既有管理流程停止相關 Proxy 與同步（使用本專案管理腳本時可執行 `uv run --script scripts/manage_memory_mcp_proxy.py stop`），並保全原檔、`.corrupt` 副本、各設備目前檔案及可信備份；不要刪除或以空物件覆寫時鐘。這些檔案可能含本機路徑，請勿貼到聊天或記憶系統。
2. 在本機可信環境檢查備份是否為完整 JSON，並把可解析的 `.corrupt`、備份與同群組對端的每筆檔案記錄及每個裝置的 VC 水位逐一比對。`.corrupt` 可能完全無法解析：此時不能從它證明備份足夠新；對端也可能沒有本機尚未同步的最新水位，不能直接假定對端檔案可覆蓋本機。
3. 僅在確認備份涵蓋本機及對端所有相關檔案的最新水位，或由熟悉資料的管理者完成逐項調查、恢復不低於既有水位的完整記錄後，才以該可信結果還原本機對應 `memory/sync_vectors_<key_id>.json`。若無法驗證完整性與水位，保留副本並暫停同步，先尋求人工資料復原；不要用空檔、舊備份或直接複製對端檔案冒充安全重建。
4. 還原後依原管理流程重新啟動 Proxy（例如 `uv run --script scripts/manage_memory_mcp_proxy.py start`），再執行受控的 `memory_sync`（可先用 `dry_run: true` 檢查）以實際讀取時鐘，確認同步結果及 `memory_status` 的 `p2p_error`。狀態為行程記憶，剛重啟且尚未檢查損毀檔時的空狀態不能證明已修復；最後驗證雙端結果。若錯誤再次出現，停止同步並重新檢查備份與檔案系統權限。

## 已知限制：套用遠端檔案時的外部編輯競態（BUG-14）

同步在套用遠端檔案前會先檢查目標檔是否被本機使用者改過，通過後以原子替換寫入。若使用者**剛好在「檢查完成」到「原子替換」之間的毫秒級視窗內**存檔，該次存檔的內容會被遠端版本覆蓋，且既有備份是在這次編輯之前建立的，不含該內容。這是不與編輯器協調的檔案同步工具共通的競態，單靠多加一次檢查無法消除；完整保護需要「保全被替換版本」（例如比對被替換版本並存成衝突副本）的設計，已登記為 BUG-14，尚未實作。

另有已知限制：Windows 同大小且還原修改時間的檔案最多延遲 600 秒被發現（見 PERF-02）；斷電持久性見下方 DUR-01 說明。快取信任期內，不會為偵測讀取錯誤而重讀未變且對端不需要的檔案；若對端需要該檔，打包失敗時才會記錄不可讀並在本機回報部分未完成。被動端的來源錯誤僅在被動端本機狀態可見。

## 已知限制：直接啟動 `MeshDaemon.start()` 的多連線模式（ARCH-01 已處理，殘留如下）

正式服務（`BackgroundP2PSyncManager`）的手動、自動與被動接收同步都在 `_sync_lock` 之下序列化，被動接收每個連線各建一個新的 daemon，因此不會共用掃描狀態。`MeshDaemon.start()` 自己的 TCP 伺服器路徑（非正式服務使用）會讓多個連線共用同一個 daemon：BUG-13 已把掃描結果與打包略過清單改為每個執行緒各一份，但對外的 `last_sync_stats` 仍是共用字典，並行時讀者可能短暫看到混合的快照，多個掃描的摘要以最後發布者為準（此為 ARCH-01 之前的行為）。

ARCH-01 已讓這條路徑的連線逐一處理（`_server_conn_lock`），不再出現混合快照。殘留：`stop()` 不會取消已接受、正在排隊等鎖的連線執行緒（daemon 執行緒，高連線量下停止可能延後）；`create_http_server` 綁定前即初始化資料庫、以及 sync_base 跨行程協調，仍假設單一實例，未處理。

## 斷電持久性（DUR-01）

同步寫入的核心狀態（內容檔、向量時鐘與其 pending 恢復紀錄、合併基準、重試狀態、衝突副本、損毀時鐘備份）在替換前先 `fsync` 暫存檔，替換、刪除與新建目錄後再 `fsync` 所在目錄；I/O 錯誤會拋出，沿用 BUG-11 的「結果不明即保留 pending」流程。

- **macOS**：一般 `fsync` 不會清空磁碟快取，因此向量時鐘檔改用 `F_FULLFSYNC`。它會清空整顆磁碟快取，同時也是先前內容寫入的屏障，用來維持「磁碟與時鐘不一致時必有 pending 可恢復」。代價是每套用一個檔約多 11 ms（實測 1.0→12.6 ms／檔），只跟實際套用的檔數成正比：日常增量同步影響很小，新裝置第一次全量同步（約 900 檔）會多約 10 秒。
- **Linux**：`fsync` 即落盤，目錄 `fsync` 保證檔名持久。
- **Windows**：`fsync` 會真正寫入磁碟，但無法對目錄 `fsync`。不變條件仰賴 NTFS 依序寫入的中繼資料日誌：pending 時鐘的改名早於內容的改名，日誌依序落盤，因此不會出現「內容已改而 pending 遺失」；斷電時最近幾次改名可能一起退回舊版。這是 NTFS 的實作行為，Windows API 並未正式承諾，屬平台限制。
- **降級情況**：檔案系統不支援 `F_FULLFSYNC` 或目錄 `fsync`（例如部分網路磁碟、FUSE）時，會退回一般 `fsync`／略過目錄屏障，此時不保證上述斷電持久性。`~/.agents` 位於本機 APFS／ext4／NTFS 時不受影響。
- **未涵蓋**：同步前的備份副本（`backups/`，盡力而為）、`memory.db` 與 journals（由 SQLite／既有機制負責）；硬體或韌體不遵守快取清空指令時無法保證。

