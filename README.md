# memory_mcp_proxy

從本機 memory-mcp-proxy 1.3.0 擷取的獨立程式碼，包含 MCP 服務、記憶儲存、Hindsight 用戶端、P2P mesh 與管理腳本；未包含舊 memory_v2 專案或既有記憶資料。

## 驗證

```sh
python3 -m unittest discover -s scripts -p 'test_memory_mcp_proxy.py'
python3 -m unittest discover -s scripts -p 'test_manage_memory_mcp_proxy.py'
```

程式預設仍使用 ~/.agents 的執行時資料與設定；此專案的建立不會切換正在執行的服務。測試可能輸出 SQLite ResourceWarning。切換正式服務前應先確認部署設定、備份並另行驗證。
