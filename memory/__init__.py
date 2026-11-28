"""
memory - 全域雙層記憶增量同步模組
支援事件溯源 (Event Sourcing)、裝置隔離的 Append-Only 日誌 (journals/)、
水位線追蹤 (checkpoints.json)、本地重播收斂 (Replay Engine) 與月度壓實歸檔。
支援 PEP 723 規格與 uv run 極速跨平台執行。
"""

__version__ = "2.0.0"
