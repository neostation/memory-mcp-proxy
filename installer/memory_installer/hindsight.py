"""INST-03：Hindsight 設定管理（status / init / enable / disable / check）與純本地模式切換。"""

from __future__ import annotations

import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

from .fs_ops import atomic_write_bytes


def _tighten_file_permissions(path: Path) -> None:
    if os.name != "nt":
        os.chmod(path, 0o600)


TEMPLATE_CONFIG: dict[str, Any] = {
    "enabled": False,
    "transport": {
        "api_mode": "mcp",
        "default_bank_url_template": "https://example.com/bank/{bank}",
        "api_key": "",
    },
    "banks": {
        "default": "shared",
    },
}


def _is_valid_url(url: str) -> bool:
    u = url.strip()
    if not u or "example.com" in u.lower():
        return False
    parsed = urlparse(u)
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def validate_hindsight_config(cfg: Any) -> tuple[bool, str]:
    """僅做結構與範本檢查，不主動連線、不回傳任何憑證內容。"""
    if not isinstance(cfg, dict):
        return False, "設定必須為 JSON 物件"
    transport = cfg.get("transport")
    if not isinstance(transport, dict):
        return False, "缺少 transport 設定區塊"
    api_mode = str(transport.get("api_mode") or "").strip().lower()
    if api_mode == "rest":
        base = str(transport.get("api_base_url") or "").strip()
        if not _is_valid_url(base):
            return False, "api_base_url 無效或仍為範本值"
    else:
        tmpl = str(transport.get("default_bank_url_template") or "").strip()
        if not _is_valid_url(tmpl):
            return False, "default_bank_url_template 無效或仍為範本值"
    return True, "ok"


def _count_outbox_pending(agents_home: Path) -> tuple[Optional[int], Optional[str]]:
    db_path = agents_home / "memory" / "memory.db"
    if not db_path.is_file():
        return 0, None
    try:
        with closing(sqlite3.connect(str(db_path), timeout=1.0)) as conn:
            row = conn.execute("SELECT COUNT(*) FROM outbox WHERE status = 'pending';").fetchone()
            return (int(row[0]) if row else 0), None
    except sqlite3.Error as exc:
        if "no such table" in str(exc).lower():
            return 0, None
        return None, str(exc)


def inspect_hindsight_status(agents_home: Path) -> dict[str, Any]:
    """唯讀查詢 Hindsight 模式與狀態，絕不輸出任何憑證內容。"""
    cfg_path = agents_home / "conf" / "hindsight.json"
    pending, outbox_err = _count_outbox_pending(agents_home)
    if not cfg_path.exists():
        return {
            "mode": "local_only",
            "reason": "hindsight_config_missing",
            "config_exists": False,
            "enabled": False,
            "valid_config": False,
            "outbox_pending": pending,
            **({"outbox_error": outbox_err} if outbox_err else {}),
        }
    try:
        raw = cfg_path.read_text(encoding="utf-8")
        cfg = json.loads(raw)
    except OSError as exc:
        return {
            "mode": "error",
            "reason": f"hindsight_config_read_error:{type(exc).__name__}",
            "config_exists": True,
            "enabled": None,
            "valid_config": False,
            "outbox_pending": pending,
            **({"outbox_error": outbox_err} if outbox_err else {}),
        }
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return {
            "mode": "local_only",
            "reason": f"hindsight_config_invalid:{type(exc).__name__}",
            "config_exists": True,
            "enabled": False,
            "valid_config": False,
            "outbox_pending": pending,
            **({"outbox_error": outbox_err} if outbox_err else {}),
        }

    enabled_flag = cfg.get("enabled") is not False if isinstance(cfg, dict) else False
    valid, _ = validate_hindsight_config(cfg)
    if not enabled_flag:
        mode, reason = "local_only", "hindsight_disabled"
    elif not valid:
        mode, reason = "local_only", "hindsight_config_placeholder_or_incomplete"
    else:
        mode, reason = "remote", "ok"
    return {
        "mode": mode,
        "reason": reason,
        "config_exists": True,
        "enabled": enabled_flag,
        "valid_config": valid,
        "outbox_pending": pending,
    }


def init_hindsight_config(agents_home: Path, *, apply: bool = False) -> dict[str, Any]:
    """於 conf/ 建立範本 hindsight.json（enabled=false），已存在時拒絕覆寫。"""
    cfg_path = agents_home / "conf" / "hindsight.json"
    if cfg_path.exists():
        return {
            "ok": False,
            "action": "init",
            "error": "hindsight.json 已存在，拒絕覆寫；請先手動備份或使用 enable/disable",
            "applied": False,
        }
    if not apply:
        return {
            "ok": True,
            "action": "init",
            "dry_run": True,
            "applied": False,
            "target": "conf/hindsight.json",
        }
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(TEMPLATE_CONFIG, ensure_ascii=False, indent=2).encode("utf-8") + b"\n"
    atomic_write_bytes(cfg_path, payload)
    _tighten_file_permissions(cfg_path)
    return {
        "ok": True,
        "action": "init",
        "dry_run": False,
        "applied": True,
        "target": "conf/hindsight.json",
    }


def disable_hindsight(
    agents_home: Path,
    *,
    apply: bool = False,
    backup_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """將 hindsight.json 的 enabled 設為 false，保留其餘內容不動。"""
    cfg_path = agents_home / "conf" / "hindsight.json"
    if not cfg_path.exists():
        return {
            "ok": True,
            "action": "disable",
            "changed": False,
            "applied": False,
            "mode": "local_only",
            "note": "設定檔不存在，本來就是 local_only 模式，無需變更",
        }
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"ok": False, "action": "disable", "error": f"讀取設定檔失敗: {type(exc).__name__}", "applied": False}
    if not isinstance(cfg, dict):
        return {"ok": False, "action": "disable", "error": "設定檔格式無效", "applied": False}
    if cfg.get("enabled") is False:
        return {"ok": True, "action": "disable", "changed": False, "applied": False, "mode": "local_only"}
    if not apply:
        return {"ok": True, "action": "disable", "changed": True, "dry_run": True, "applied": False}

    if backup_dir is not None:
        backup_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(backup_dir / "hindsight.json", cfg_path.read_bytes())
    cfg["enabled"] = False
    atomic_write_bytes(cfg_path, json.dumps(cfg, ensure_ascii=False, indent=2).encode("utf-8") + b"\n")
    _tighten_file_permissions(cfg_path)
    return {"ok": True, "action": "disable", "changed": True, "applied": True, "mode": "local_only"}


def enable_hindsight(
    agents_home: Path,
    *,
    config_file: Optional[Path] = None,
    apply: bool = False,
    backup_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """啟用 Hindsight：可由既有設定檔啟用，或由外部檔案路徑匯入並驗證（不記錄來源路徑內容）。"""
    cfg_path = agents_home / "conf" / "hindsight.json"
    if config_file is not None:
        if not config_file.is_file():
            return {"ok": False, "action": "enable", "error": "指定的設定檔不存在", "applied": False}
        try:
            cfg = json.loads(config_file.read_text(encoding="utf-8"))
        except Exception as exc:
            return {"ok": False, "action": "enable", "error": f"讀取來源設定檔失敗: {type(exc).__name__}", "applied": False}
    else:
        if not cfg_path.exists():
            return {
                "ok": False,
                "action": "enable",
                "error": "本機尚無 hindsight.json，請先執行 hindsight init 或以 --config-file 提供設定檔路徑",
                "applied": False,
            }
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        except Exception as exc:
            return {"ok": False, "action": "enable", "error": f"讀取設定檔失敗: {type(exc).__name__}", "applied": False}

    valid, msg = validate_hindsight_config(cfg)
    if not valid:
        return {"ok": False, "action": "enable", "error": f"設定驗證失敗: {msg}", "applied": False}

    if not apply:
        return {"ok": True, "action": "enable", "dry_run": True, "applied": False, "mode": "remote"}

    if backup_dir is not None and cfg_path.exists():
        backup_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(backup_dir / "hindsight.json", cfg_path.read_bytes())
    cfg["enabled"] = True
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_bytes(cfg_path, json.dumps(cfg, ensure_ascii=False, indent=2).encode("utf-8") + b"\n")
    _tighten_file_permissions(cfg_path)
    out: dict[str, Any] = {"ok": True, "action": "enable", "applied": True, "mode": "remote"}
    if config_file is not None:
        out["note"] = "已套用設定；請留意來源設定檔仍保留於原處"
    return out
