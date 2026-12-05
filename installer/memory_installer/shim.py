"""指令捷徑管理（D30/D33：於 ~/.local/bin 建立／取代備份／移除還原，不覆蓋使用者既有檔案）。"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import time
from typing import Any, Dict, List, Optional, Tuple

from .apply import _clear_active_tx, _record_created_file_hash, _write_tx_state
from .fs_ops import atomic_write_bytes, copy_file_atomic, mkdir_safe, read_file_once, resolve_checked_path, unlink_safe
from .policy import PolicyViolationError, assert_no_symlink_components, is_link_or_reparse
from .restore import create_exclusive_backup_dir, restore_from_backup, write_restore_artifacts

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
    if not state_path.is_file() or is_link_or_reparse(state_path):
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
    replace: bool = False,
    apply: bool = False,
    platform_override: Optional[str] = None,
) -> Dict[str, Any]:
    """D30/D33：建立、備份取代或移除捷徑；目標既有檔案非本工具建立者預設拒絕覆蓋，移除時還原備份。"""
    home_dir = resolve_checked_path(home_dir)
    agents_home = resolve_checked_path(agents_home)
    is_win = _is_windows_target(platform_override)

    local_dir = home_dir / ".local"
    bin_dir = local_dir / "bin"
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
                "error": "捷徑內容與記錄雜湊不符（可能經使用者修改或非本工具建立），已保留未刪除",
            }
        backup_raw = rec.get("backup_path") if isinstance(rec, dict) else None
        backup_sha = rec.get("backup_sha256") if isinstance(rec, dict) else None
        backup_mode = rec.get("backup_mode") if isinstance(rec, dict) else None
        has_backup = isinstance(backup_raw, str) and bool(backup_raw) and isinstance(backup_sha, str)
        if not apply:
            return {
                "ok": True,
                "mode": "shim",
                "action": "remove",
                "status": "would_restore_backup" if has_backup else "would_remove",
                "applied": False,
                "dry_run": True,
                "exit_code": 0,
                "shim_path": str(shim_path),
            }
        if has_backup:
            bak_path = Path(backup_raw)
            copy_file_atomic(
                bak_path,
                shim_path,
                src_anchor=agents_home,
                dst_anchor=home_dir,
                expected_sha256=backup_sha,
                mode=int(backup_mode) if isinstance(backup_mode, int) else 0o755,
            )
            unlink_safe(bak_path, anchor=agents_home)
            result_status = "restored_backup"
        else:
            unlink_safe(shim_path, anchor=home_dir)
            result_status = "removed"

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
            "status": result_status,
            "applied": True,
            "exit_code": 0,
            "shim_path": str(shim_path),
        }

    # D33：檢查既有目標是否為非本工具建立或經使用者修改
    exists = shim_path.exists()
    state = _load_shim_state(state_path, anchor=home_dir)
    rec = state.get(str(shim_path))
    recorded_sha = rec.get("sha256") if isinstance(rec, dict) else None
    cur_sha: Optional[str] = None
    cur_mode: int = 0o755
    if exists:
        if not shim_path.is_file():
            return {"ok": False, "mode": "shim", "exit_code": 2, "error": f"目標非一般檔案，拒絕覆蓋: {shim_path}"}
        _, cur_sha = read_file_once(shim_path, anchor=home_dir)
        cur_mode = shim_path.lstat().st_mode & 0o777
        if cur_sha == expected_sha:
            status = "unchanged"
        elif recorded_sha == cur_sha:
            status = "would_update"
        elif replace:
            status = "would_replace"
        else:
            return {
                "ok": False,
                "mode": "shim",
                "action": "install",
                "status": "conflict",
                "applied": False,
                "dry_run": not apply,
                "exit_code": 2,
                "shim_path": str(shim_path),
                "error": "目標位置已有非本工具建立或經使用者修改之檔案，預設拒絕覆蓋（若確定取代請加上 --replace-shim）",
                "path_advice": path_advice,
            }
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
            "will_backup_existing": status == "would_replace",
            "path_advice": path_advice,
        }

    if status == "unchanged":
        mkdir_safe(state_dir, anchor=home_dir, mode=0o755)
        if not isinstance(rec, dict) or rec.get("sha256") != expected_sha:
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
            "status": "unchanged",
            "applied": True,
            "exit_code": 0,
            "shim_path": str(shim_path),
            "sha256": expected_sha,
            "state_path": str(state_path),
            "path_advice": path_advice,
        }

    tx_started_at_ns = time.time_ns()
    backup_dir = create_exclusive_backup_dir(state_dir, "shim", anchor=home_dir)
    backup_pairs: List[Tuple[Path, Path]] = []
    created_files: List[Path] = []
    created_hashes: Dict[Path, str] = {}
    created_dirs: List[Path] = []
    if not local_dir.exists():
        created_dirs.append(local_dir)
    if not bin_dir.exists():
        created_dirs.append(bin_dir)

    orig_bak_path: Optional[Path] = None
    try:
        if exists:
            bak_for_tx = backup_dir / f"shim_{shim_name}"
            copy_file_atomic(shim_path, bak_for_tx, src_anchor=home_dir, dst_anchor=backup_dir)
            backup_pairs.append((bak_for_tx, shim_path))
        else:
            created_files.append(shim_path)
            created_hashes[shim_path] = expected_sha

        write_restore_artifacts(
            backup_dir,
            backup_pairs=backup_pairs,
            created_files=created_files,
            created_expected_hashes=created_hashes,
            created_dirs=created_dirs,
            agents_home=agents_home,
            home_dir=home_dir,
            tx_started_at_ns=tx_started_at_ns,
            tx_kind="shim",
        )
        _write_tx_state(agents_home, backup_dir, state="applying_shim", mode="shim")

        new_entry: Dict[str, Any] = {"sha256": expected_sha, "platform": "win32" if is_win else "posix"}
        if status == "would_replace" and cur_sha is not None:
            ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            orig_bak_path = state_dir / f"shim-orig-{shim_name}-{ts}-{os.getpid()}.bak"
            copy_file_atomic(shim_path, orig_bak_path, src_anchor=home_dir, dst_anchor=agents_home)
            new_entry["backup_path"] = str(orig_bak_path)
            new_entry["backup_sha256"] = cur_sha
            new_entry["backup_mode"] = cur_mode
        elif isinstance(rec, dict) and isinstance(rec.get("backup_path"), str):
            new_entry["backup_path"] = rec["backup_path"]
            new_entry["backup_sha256"] = rec.get("backup_sha256")
            new_entry["backup_mode"] = rec.get("backup_mode")

        mkdir_safe(bin_dir, anchor=home_dir, mode=0o755)
        atomic_write_bytes(shim_path, content_bytes, anchor=home_dir, mode=mode)
        if not exists:
            _record_created_file_hash(backup_dir, shim_path, agents_home=agents_home, home_dir=home_dir)
        state[str(shim_path)] = new_entry
        atomic_write_bytes(
            state_path,
            (json.dumps(state, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
            anchor=home_dir,
            mode=0o644,
        )
        _write_tx_state(agents_home, backup_dir, state="committed", mode="shim")
        _clear_active_tx(agents_home)
    except Exception as exc:
        try:
            restore_from_backup(backup_dir, agents_home=agents_home, home_dir=home_dir, apply=True, restart_service=False)
        except Exception:
            pass
        return {"ok": False, "mode": "shim", "exit_code": 1, "error": str(exc)}

    out_status = "replaced" if status == "would_replace" else ("updated" if exists else "created")
    return {
        "ok": True,
        "mode": "shim",
        "action": "install",
        "status": out_status,
        "applied": True,
        "exit_code": 0,
        "shim_path": str(shim_path),
        "sha256": expected_sha,
        "state_path": str(state_path),
        "backup_path": str(orig_bak_path) if orig_bak_path else new_entry.get("backup_path"),
        "path_advice": path_advice,
    }
