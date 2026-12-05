"""memory_installer — memory_mcp_proxy 跨平台安裝／升級／修復引導套件（純標準函式庫）。"""

from __future__ import annotations
from .policy import is_link_or_reparse

from pathlib import Path
from typing import Optional

DEFAULT_PROXY_PORT = 49210
PACKAGE_ROOT = Path(__file__).resolve().parent
INSTALLER_ROOT = PACKAGE_ROOT.parent
ENTRY_SCRIPT_NAME: Optional[str] = None


def read_installer_version() -> str:
    """讀取安裝器版本號（優先 installer/VERSION，部署環境則讀同層或預設 1.3.0）。"""
    for cand in (INSTALLER_ROOT / "VERSION", PACKAGE_ROOT / "VERSION"):
        if cand.is_file() and not is_link_or_reparse(cand):
            text = cand.read_text(encoding="utf-8").strip()
            if text:
                return text
    return "1.3.0"
