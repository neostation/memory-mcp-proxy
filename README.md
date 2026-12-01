# memory_mcp_proxy

從本機 memory-mcp-proxy 1.3.0 擷取的獨立程式碼，包含 MCP 服務、記憶儲存、Hindsight 用戶端、P2P mesh 與管理腳本；未包含舊 memory_v2 專案或既有記憶資料。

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

1. 透過經核准的 SSH 包裝腳本或離線方式，把同一份 `conf/<群組>.key` 安全交給新裝置；不要透過聊天或記憶系統傳遞金鑰。限制檔案權限，並保留既有設定備份。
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
