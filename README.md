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

新版只傳送 v2 AES-GCM 封包；過渡期預設可接收舊版封包，但舊版節點無法讀取 v2 封包。所有裝置升級後設定 `MEMORY_MCP_ALLOW_LEGACY=0` 關閉舊版接收。舊格式具有已知加密弱點且不提供可靠防重放，不應視為安全通道。

v2 的已接收 nonce 摘要記錄在本機 security 目錄的 `mesh_replay_guard.db`，供多行程與重啟後共用。此資料庫會持續成長，刪除或還原成舊版本會降低重放防護；應與其他安全控制資料一起備份並規劃容量。舊格式無 nonce，無此防重放保證。

## 驗證

```sh
python3 -m unittest discover -s scripts -p 'test_memory_mcp_proxy.py'
python3 -m unittest discover -s scripts -p 'test_manage_memory_mcp_proxy.py'
```

程式預設仍使用 ~/.agents 的執行時資料與設定；此專案的建立不會切換正在執行的服務。測試可能輸出 SQLite ResourceWarning。切換正式服務前應先確認部署設定、備份並另行驗證。
