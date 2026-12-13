"""安裝引導的顯示語言（正體中文／英文）。Display language for the installer (zh-TW / en).

判斷順序：環境變數 MEMORY_INSTALLER_LANG（`--lang` 會設定它）> 作業系統介面語言
（macOS 偏好語言清單第一項、Windows 介面語言）> LC_ALL / LC_MESSAGES / LANG（Linux 等）> 預設英文。
任何以 zh 開頭的設定都視為中文。macOS／Windows 上的 LC_ALL、LANG 常只是為了 UTF-8 編碼而設為 en_US，
不代表使用者的介面語言，所以排在系統語言之後。
只影響給人看的訊息；JSON 欄位名稱、錯誤代碼與檔案內容格式不隨語言改變。
"""

from __future__ import annotations

import os
import sys
from typing import Optional

ENV_VAR = "MEMORY_INSTALLER_LANG"
_cached: Optional[str] = None


def _normalize(value: str) -> Optional[str]:
    v = value.strip().lower()
    if not v or v in ("c", "posix"):
        return None
    if v.startswith("zh"):
        return "zh"
    return "en"


def _windows_ui_is_chinese() -> bool:
    try:
        import ctypes

        lang_id = ctypes.windll.kernel32.GetUserDefaultUILanguage()  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        return False
    return (int(lang_id) & 0x3FF) == 0x04  # LANG_CHINESE（含繁、簡）


def _macos_first_language() -> Optional[str]:
    try:
        import subprocess

        out = subprocess.run(["defaults", "read", "-g", "AppleLanguages"], capture_output=True, text=True, timeout=3, check=False).stdout
    except Exception:  # noqa: BLE001
        return None
    for token in out.replace("(", " ").replace(")", " ").replace(",", " ").split():
        token = token.strip().strip('"')
        if token:
            return _normalize(token)
    return None


def detect_language() -> str:
    """回傳 "zh" 或 "en"。"""
    forced = _normalize(os.environ.get(ENV_VAR, ""))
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


def set_language(value: Optional[str]) -> None:
    """由 `--lang` 呼叫；同時寫入環境變數，讓子行程沿用相同語言。"""
    global _cached
    norm = _normalize(value or "")
    if norm:
        os.environ[ENV_VAR] = "zh-TW" if norm == "zh" else "en"
        _cached = norm


def reset_cache() -> None:
    """測試用：清除快取，下次重新判斷。"""
    global _cached
    _cached = None


def tr(zh: str, en: str) -> str:
    """依目前語言回傳對應文字。"""
    return zh if current_language() == "zh" else en
