"""指令捷徑管理（D30：於 ~/.local/bin 建立／移除固定內容捷徑，不改 shell 設定檔）。"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Dict, Optional

from .fs_ops import atomic_write_bytes, mkdir_safe, read_file_once, resolve_checked_path, unlink_safe
from .policy import PolicyViolationError, assert_no_symlink_components

SHIM_STATE_FILENAME = "installer_shim_state.json"

POSIX_SHIM_CONTENT = (
    "#!/usr/bin/env sh\n"
    "set -eu\n"
    "ENTRY=\"$HOME/.agents/scripts/memory_install.py\"\n"
    "if [ ! -f \"$ENTRY\" ]; then\n"
    "  echo \"找不到已部署的安裝器入口: $ENTRY\" >&2\n"
    "  exit 1\n"
    "fi\n"
    "if command -v uv >/dev/null 2>&1; then\n"
    "  exec uv run --script \"$ENTRY\" \"$@\"\n"
    "fi\n"
    "PY_BIN=\"$(command -v python3 || command -v python || true)\"\n"
    "if [ -z \"$PY_BIN\" ]; then\n"
    "  echo \"找不到 uv 或 python3/python\" >&2\n"
    "  exit 2\n"
    "fi\n"
    "exec \"$PY_BIN\" \"$ENTRY\" \"$@\"\n"
)

WINDOWS_SHIM_CONTENT = (
    "@echo off\r\n"
    "setlocal\r\n"
    "set \"ENTRY=%USERPROFILE%\\.agents\\scripts\\memory_install.py\"\r\n"
    "if not exist \"%ENTRY%\" (\r\n"
    "  echo 找不到已部署的安裝器入口: %ENTRY% 1>&2\r\n"
    "  exit /b 1\r\n"
    ")\r\n"
    "where uv >nul 2>&1\r\n"
    "if %errorlevel%==0 (\r\n"
    "  uv run --script \"%ENTRY%\" %*\r\n"
    "  exit /b %errorlevel%\r\n"
    ")\r\n"
    "where py >nul 2>&1\r\n"
    "if %errorlevel%==0 (\r\n"
    "  py -3 \"%ENTRY%\" %*\r\n"
    "  exit /b %errorlevel%\r\n"
    ")\r\n"
    "python \"%ENTRY%\" %*\r\n"
    "exit /b %errorlevel%\r\n"
)


def _is_windows_target(platform_override: Optional[str]) -> bool:
    if platform_override in ("win32", "windows"):
        return True
    if platform_override in ("posix", "darwin", "linux"):
        return False
    return os.name == "nt"


def _load_shim_state(state_path: Path, *, anchor: Path) -> Dict[str, Any]:
    if not state_path.is_file() or state_path.is_symlink():
        return {}
    try:
        raw, _ = read_file_once(state_path, anchor=anchor)
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def execute_shim(
    *,
    home_dir: Path,
    agents_home: Path,
    remove: bool = False,
    apply: bool = False,
    platform_override: Optional[str] = None,
) -> Dict[str, Any]:
    """D30：建立或移除 ~/.local/bin/memory-installer（或 .cmd）捷徑，預設乾跑。"""
    home_dir = resolve_checked_path(home_dir)
    agents_home = resolve_checked_path(agents_home)
    is_win = _is_windows_target(platform_override)

    bin_dir = home_dir / ".local" / "bin"
    shim_name = "memory-installer.cmd" if is_win else "memory-installer"
    shim_path = bin_dir / shim_name
    content_text = WINDOWS_SHIM_CONTENT if is_win else POSIX_SHIM_CONTENT
    content_bytes = content_text.encode("utf-8")
    expected_sha = hashlib.sha256(content_bytes).hexdigest()
    mode = 0o644 if is_win else 0o755

    state_dir = agents_home / "backups"
    state_path = state_dir / SHIM_STATE_FILENAME

    try:
        assert_no_symlink_components(shim_path, anchor=home_dir)
    except PolicyViolationError as exc:
        return {"ok": False, "mode": "shim", "exit_code": 2, "error": str(exc)}

    path_entries = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    in_path = str(bin_dir) in path_entries
    path_advice = None if in_path else f"建議將 {bin_dir} 加入 PATH 環境變數（本工具不自動修改 shell 設定檔）"

    if remove:
        if not shim_path.exists():
            return {
                "ok": True,
                "mode": "shim",
                "action": "remove",
                "status": "not_found",
                "applied": bool(apply),
                "exit_code": 0,
                "shim_path": str(shim_path),
            }
        if not shim_path.is_file():
            return {"ok": False, "mode": "shim", "exit_code": 2, "error": f"目標非一般檔案，拒絕移除: {shim_path}"}

        state = _load_shim_state(state_path, anchor=home_dir)
        rec = state.get(str(shim_path))
        recorded_sha = rec.get("sha256") if isinstance(rec, dict) else None
        _, cur_sha = read_file_once(shim_path, anchor=home_dir)
        if not recorded_sha or cur_sha != recorded_sha:
            return {
                "ok": False,
                "mode": "shim",
                "action": "remove",
                "applied": False,
                "exit_code": 2,
                "shim_path": str(shim_path),
                "error": "捷徑內容與記錄雜湊不符（可能經使用者修改），已保留未刪除",
            }
        if not apply:
            return {
                "ok": True,
                "mode": "shim",
                "action": "remove",
                "status": "would_remove",
                "applied": False,
                "dry_run": True,
                "exit_code": 0,
                "shim_path": str(shim_path),
            }
        unlink_safe(shim_path, anchor=home_dir)
        if state_path.is_file() and str(shim_path) in state:
            del state[str(shim_path)]
            atomic_write_bytes(
                state_path,
                (json.dumps(state, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
                anchor=home_dir,
                mode=0o644,
            )
        return {
            "ok": True,
            "mode": "shim",
            "action": "remove",
            "status": "removed",
            "applied": True,
            "exit_code": 0,
            "shim_path": str(shim_path),
        }

    # 建立或更新捷徑
    exists = shim_path.is_file()
    if exists:
        _, cur_sha = read_file_once(shim_path, anchor=home_dir)
        status = "unchanged" if cur_sha == expected_sha else "would_update"
    else:
        status = "would_create"

    if not apply:
        return {
            "ok": True,
            "mode": "shim",
            "action": "install",
            "status": status,
            "applied": False,
            "dry_run": True,
            "exit_code": 0,
            "shim_path": str(shim_path),
            "sha256": expected_sha,
            "path_advice": path_advice,
        }

    if status != "unchanged":
        mkdir_safe(bin_dir, anchor=home_dir, mode=0o755)
        atomic_write_bytes(shim_path, content_bytes, anchor=home_dir, mode=mode)
    mkdir_safe(state_dir, anchor=home_dir, mode=0o755)
    state = _load_shim_state(state_path, anchor=home_dir)
    state[str(shim_path)] = {"sha256": expected_sha, "platform": "win32" if is_win else "posix"}
    atomic_write_bytes(
        state_path,
        (json.dumps(state, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
        anchor=home_dir,
        mode=0o644,
    )

    return {
        "ok": True,
        "mode": "shim",
        "action": "install",
        "status": "unchanged" if status == "unchanged" else ("updated" if exists else "created"),
        "applied": True,
        "exit_code": 0,
        "shim_path": str(shim_path),
        "sha256": expected_sha,
        "state_path": str(state_path),
        "path_advice": path_advice,
    }
