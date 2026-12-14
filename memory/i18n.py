"""服務端顯示語言（正體中文／英文）。Display language for the proxy service and its tools.

判斷順序：環境變數 MEMORY_MCP_LANG 或 MEMORY_INSTALLER_LANG > 作業系統介面語言（macOS 偏好語言清單第一項、
Windows 使用者介面語言）> LC_ALL / LC_MESSAGES / LANG（Linux 等）> 預設英文。任何以 zh 開頭的設定都視為中文。
與安裝器 memory_installer/i18n.py 的判斷一致；只影響給人看的訊息，錯誤代碼、JSON 欄位與協定內容不受影響。
程序啟動後第一次判斷即快取。
"""

from __future__ import annotations

import os
import sys
from typing import Optional

ENV_VARS = ("MEMORY_MCP_LANG", "MEMORY_INSTALLER_LANG")
_cached: Optional[str] = None


def _normalize(value: str) -> Optional[str]:
    v = value.strip().lower()
    if not v or v in ("c", "posix"):
        return None
    return "zh" if v.startswith("zh") else "en"


def _macos_first_language() -> Optional[str]:
    try:
        import subprocess

        out = subprocess.run(["defaults", "read", "-g", "AppleLanguages"], capture_output=True, text=True,
                             timeout=3, check=False).stdout
    except Exception:  # noqa: BLE001
        return None
    for token in out.replace("(", " ").replace(")", " ").replace(",", " ").split():
        token = token.strip().strip('"')
        if token:
            return _normalize(token)
    return None


def _windows_ui_is_chinese() -> bool:
    try:
        import ctypes

        lang_id = ctypes.windll.kernel32.GetUserDefaultUILanguage()  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        return False
    return (int(lang_id) & 0x3FF) == 0x04


def detect_language() -> str:
    for key in ENV_VARS:
        forced = _normalize(os.environ.get(key, ""))
        if forced:
            return forced
    if sys.platform == "darwin":
        found = _macos_first_language()
        if found:
            return found
    if sys.platform == "win32":
        return "zh" if _windows_ui_is_chinese() else "en"
    for key in ("LC_ALL", "LC_MESSAGES", "LANG"):
        found = _normalize(os.environ.get(key, "").split(".")[0])
        if found:
            return found
    return "en"


def current_language() -> str:
    global _cached
    if _cached is None:
        _cached = detect_language()
    return _cached


def reset_cache() -> None:
    global _cached
    _cached = None


def tr(zh: str, en: str) -> str:
    """依目前語言回傳對應文字。"""
    return zh if current_language() == "zh" else en
