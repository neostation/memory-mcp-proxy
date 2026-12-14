"""memory_installer — memory_mcp_proxy 跨平台安裝／升級／修復引導套件（純標準函式庫）。"""

from __future__ import annotations
from .policy import is_link_or_reparse

import os
from pathlib import Path
from typing import Optional


def _resolve_default_port() -> int:
    """與 manage_memory_mcp_proxy.py 相同規則：MEMORY_MCP_PROXY_PORT 合法時優先，否則 49210。
    測試以此把所有未指定連接埠的呼叫導向假連接埠，避免觸及本機正式服務。"""
    raw = os.environ.get("MEMORY_MCP_PROXY_PORT", "").strip()
    if raw:
        try:
            val = int(raw)
            if 1 <= val <= 65535:
                return val
        except ValueError:
            pass
    return 49210


DEFAULT_PROXY_PORT = _resolve_default_port()
PACKAGE_ROOT = Path(__file__).resolve().parent
INSTALLER_ROOT = PACKAGE_ROOT.parent
ENTRY_SCRIPT_NAME: Optional[str] = None


def read_installer_version() -> str:
    """讀取安裝器版本號（優先 installer/VERSION，部署環境則讀同層或預設 1.3.1）。"""
    for cand in (INSTALLER_ROOT / "VERSION", PACKAGE_ROOT / "VERSION"):
        if cand.is_file() and not is_link_or_reparse(cand):
            text = cand.read_text(encoding="utf-8").strip()
            if text:
                return text
    return "1.3.1"
