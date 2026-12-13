"""INST-03：Hindsight 設定管理（status / init / enable / disable / check）與純本地模式切換。"""

from __future__ import annotations

import json
import os
import re
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlparse

from .fs_ops import atomic_write_bytes
from .i18n import tr


def _tighten_file_permissions(path: Path) -> None:
    if os.name != "nt":
        os.chmod(path, 0o600)


# 欄位與 Proxy（memory/hindsight_client）實際讀取的一致：transport.default_bank_url_template 以 {bank_id} 為佔位，
# 驗證放在 auth（mcp_bearer_token 或 Cloudflare Access 的 cf_access_client_id／cf_access_client_secret），bank 放在 banks.shared
TEMPLATE_CONFIG: dict[str, Any] = {
    "enabled": False,
    "transport": {
        "api_mode": "mcp",
        "default_bank_url_template": "https://example.com/mcp/{bank_id}/",
    },
    "auth": {
        "mcp_bearer_token": "",
    },
    "banks": {
        "shared": "shared",
    },
}

_SECRET_AUTH_KEYS = ("mcp_bearer_token", "cf_access_client_secret")
_BANK_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def _is_valid_url(url: str) -> bool:
    u = url.strip()
    if not u or "example.com" in u.lower():
        return False
    parsed = urlparse(u)
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


def validate_hindsight_config(cfg: Any) -> tuple[bool, str]:
    """僅做結構與範本檢查，不主動連線、不回傳任何憑證內容。"""
    if not isinstance(cfg, dict):
        return False, tr("設定必須為 JSON 物件", "Config must be a JSON object")
    transport = cfg.get("transport")
    if not isinstance(transport, dict):
        return False, tr("缺少 transport 設定區塊", "Missing transport section")
    api_mode = str(transport.get("api_mode") or "").strip().lower()
    if api_mode == "rest":
        base = str(transport.get("api_base_url") or "").strip()
        if not _is_valid_url(base):
            return False, tr("api_base_url 無效或仍為範本值", "api_base_url is invalid or still the template value")
    else:
        tmpl = str(transport.get("default_bank_url_template") or "").strip()
        if not _is_valid_url(tmpl):
            return False, tr("default_bank_url_template 無效或仍為範本值", "default_bank_url_template is invalid or still the template value")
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
            "error": tr("hindsight.json 已存在，拒絕覆寫；請先手動備份或使用 enable/disable", "hindsight.json already exists; refusing to overwrite. Back it up first or use enable/disable"),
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
            "note": tr("設定檔不存在，本來就是 local_only 模式，無需變更", "No config file; already in local_only mode, nothing to change"),
        }
    try:
        cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    except Exception as exc:
        return {"ok": False, "action": "disable", "error": tr(f"讀取設定檔失敗: {type(exc).__name__}", f"Failed to read config file: {type(exc).__name__}"), "applied": False}
    if not isinstance(cfg, dict):
        return {"ok": False, "action": "disable", "error": tr("設定檔格式無效", "Invalid config file format"), "applied": False}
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
            return {"ok": False, "action": "enable", "error": tr("指定的設定檔不存在", "The specified config file does not exist"), "applied": False}
        try:
            cfg = json.loads(config_file.read_text(encoding="utf-8"))
        except Exception as exc:
            return {"ok": False, "action": "enable", "error": tr(f"讀取來源設定檔失敗: {type(exc).__name__}", f"Failed to read source config file: {type(exc).__name__}"), "applied": False}
    else:
        if not cfg_path.exists():
            return {
                "ok": False,
                "action": "enable",
                "error": tr("本機尚無 hindsight.json，請先執行 hindsight init 或以 --config-file 提供設定檔路徑", "No local hindsight.json; run hindsight init first or pass --config-file"),
                "applied": False,
            }
        try:
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
        except Exception as exc:
            return {"ok": False, "action": "enable", "error": tr(f"讀取設定檔失敗: {type(exc).__name__}", f"Failed to read config file: {type(exc).__name__}"), "applied": False}

    valid, msg = validate_hindsight_config(cfg)
    if not valid:
        return {"ok": False, "action": "enable", "error": tr(f"設定驗證失敗: {msg}", f"Config validation failed: {msg}"), "applied": False}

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
        out["note"] = tr("已套用設定；請留意來源設定檔仍保留於原處", "Config applied; note the source config file is still in its original location")
    return out


def _mask(value: str) -> str:
    """預覽用遮蔽：只顯示是否已設定與長度，不顯示任何字元。"""
    return tr(f"（已設定，{len(value)} 字元）", f"(set, {len(value)} chars)") if value else tr("（未設定）", "(not set)")


def prompt_hindsight_config(
    input_fn: Callable[[str], str],
    secret_fn: Callable[[str], str],
    print_fn: Callable[[str], None],
    existing: Optional[dict[str, Any]] = None,
) -> Optional[dict[str, Any]]:
    """引導式建立 Hindsight 連線設定；金鑰以 secret_fn（不回顯）輸入。回傳設定，使用者取消時回傳 None。
    既有設定中的其他欄位（如 banks.agent_map、project_map、recall 等）會原樣保留。"""
    cfg: dict[str, Any] = json.loads(json.dumps(existing)) if isinstance(existing, dict) else {}
    transport = dict(cfg.get("transport") or {}) if isinstance(cfg.get("transport"), dict) else {}
    auth = dict(cfg.get("auth") or {}) if isinstance(cfg.get("auth"), dict) else {}
    banks = dict(cfg.get("banks") or {}) if isinstance(cfg.get("banks"), dict) else {}

    def ask(prompt: str, default: str = "") -> str:
        suffix = tr(f"［{default}］", f" [{default}]") if default else ""
        raw = input_fn(f"{prompt}{suffix}{tr('：', ': ')}").strip()
        return raw or default

    print_fn(tr("Hindsight 遠端記憶連線設定（直接 Enter 採用［］內的值；輸入 q 取消）", "Hindsight remote memory connection setup (press Enter to accept the value in [ ]; type q to cancel)"))
    while True:
        mode = ask(tr("1) 連線方式：mcp（MCP 端點）或 rest（REST API）", "1) Connection type: mcp (MCP endpoint) or rest (REST API)"), str(transport.get("api_mode") or "mcp")).lower()
        if mode == "q":
            return None
        if mode in ("mcp", "rest"):
            break
        print_fn(tr("  請輸入 mcp 或 rest", "  Please enter mcp or rest"))
    transport["api_mode"] = mode
    if mode == "mcp":
        prompt_url, key, cur = (tr("2) bank 端點網址（以 {bank_id} 代表 bank 名稱，例如 https://hs.example.net/mcp/{bank_id}/）", "2) Bank endpoint URL ({bank_id} stands for the bank name, e.g. https://hs.example.net/mcp/{bank_id}/)"),
                                "default_bank_url_template", str(transport.get("default_bank_url_template") or ""))
    else:
        prompt_url, key, cur = (tr("2) REST API 基底網址（例如 https://hs.example.net/v1）", "2) REST API base URL (e.g. https://hs.example.net/v1)"),
                                "api_base_url", str(transport.get("api_base_url") or ""))
    while True:
        url = ask(prompt_url, "" if "example.com" in cur else cur)
        if url.lower() == "q":
            return None
        if _is_valid_url(url):
            break
        print_fn(tr("  網址須為 http:// 或 https:// 開頭的完整網址，且不可是範本值", "  The URL must be a full http:// or https:// URL and not the template value"))
    transport[key] = url
    while True:
        shared = ask(tr("3) 共用 bank 名稱", "3) Shared bank name"), str(banks.get("shared") or "shared"))
        if shared.lower() == "q":
            return None
        if _BANK_NAME_RE.match(shared):
            break
        print_fn(tr("  bank 名稱只能包含英數字、底線、點與連字號（最多 64 字）", "  Bank names may only contain letters, digits, underscores, dots and hyphens (max 64)"))
    banks["shared"] = shared
    has_cf = bool(auth.get("cf_access_client_id"))
    cur_auth = "cf" if has_cf else ("bearer" if auth.get("mcp_bearer_token") else "none")
    while True:
        kind = ask(tr("4) 驗證方式：none（不需要）／bearer（Bearer token）／cf（Cloudflare Access）", "4) Authentication: none / bearer (Bearer token) / cf (Cloudflare Access)"), cur_auth).lower()
        if kind == "q":
            return None
        if kind in ("none", "bearer", "cf"):
            break
        print_fn(tr("  請輸入 none、bearer 或 cf", "  Please enter none, bearer or cf"))
    if kind == "none":
        auth = {k: v for k, v in auth.items() if k not in ("mcp_bearer_token", "cf_access_client_id", "cf_access_client_secret")}
    elif kind == "bearer":
        token = secret_fn(tr("   Bearer token（輸入不顯示；直接 Enter 沿用既有值）：", "   Bearer token (hidden; press Enter to keep the existing value): ")).strip() or str(auth.get("mcp_bearer_token") or "")
        if not token:
            print_fn(tr("  未輸入 token，已取消", "  No token entered; cancelled"))
            return None
        auth["mcp_bearer_token"] = token
        auth.pop("cf_access_client_id", None)
        auth.pop("cf_access_client_secret", None)
    else:
        cid = ask("   CF-Access-Client-Id", str(auth.get("cf_access_client_id") or ""))
        csec = secret_fn(tr("   CF-Access-Client-Secret（輸入不顯示；直接 Enter 沿用既有值）：", "   CF-Access-Client-Secret (hidden; press Enter to keep the existing value): ")).strip() or str(auth.get("cf_access_client_secret") or "")
        if not cid or not csec:
            print_fn(tr("  Cloudflare Access 需同時提供 Client Id 與 Secret，已取消", "  Cloudflare Access needs both a Client Id and a Secret; cancelled"))
            return None
        auth["cf_access_client_id"] = cid
        auth["cf_access_client_secret"] = csec
        tok = secret_fn(tr("   另需 Bearer token 嗎？（輸入不顯示；直接 Enter 略過）：", "   Also need a Bearer token? (hidden; press Enter to skip): ")).strip()
        if tok:
            auth["mcp_bearer_token"] = tok
    cfg["transport"] = transport
    cfg["auth"] = auth
    cfg["banks"] = banks
    cfg["enabled"] = True

    print_fn(tr("預覽（金鑰已遮蔽）：", "Preview (secrets masked):"))
    print_fn(tr(f"  連線方式：{mode}", f"  Connection type: {mode}"))
    print_fn(tr(f"  網址：{url}", f"  URL: {url}"))
    print_fn(tr(f"  共用 bank：{shared}", f"  Shared bank: {shared}"))
    print_fn(tr(f"  驗證：{kind}", f"  Authentication: {kind}") + "".join(f"{tr('，', ', ')}{k} {_mask(str(auth.get(k) or ''))}" for k in _SECRET_AUTH_KEYS if auth.get(k)))
    confirm = input_fn(tr("寫入並啟用？[y/N]：", "Write and enable? [y/N]: ")).strip().lower()
    if confirm not in ("y", "yes"):
        print_fn(tr("已取消，未寫入任何檔案", "Cancelled; nothing was written"))
        return None
    return cfg


def setup_hindsight(
    agents_home: Path,
    cfg: dict[str, Any],
    *,
    apply: bool = False,
    backup_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """寫入引導產生的設定（驗證、備份既有檔、原子寫入、權限 600）。輸出不含任何憑證。"""
    valid, msg = validate_hindsight_config(cfg)
    if not valid:
        return {"ok": False, "action": "setup", "error": tr(f"設定驗證失敗: {msg}", f"Config validation failed: {msg}"), "applied": False}
    cfg_path = agents_home / "conf" / "hindsight.json"
    if not apply:
        return {"ok": True, "action": "setup", "dry_run": True, "applied": False, "mode": "remote", "target": "conf/hindsight.json"}
    if backup_dir is not None and cfg_path.exists():
        backup_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_bytes(backup_dir / "hindsight.json", cfg_path.read_bytes())
        _tighten_file_permissions(backup_dir / "hindsight.json")
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_bytes(cfg_path, json.dumps(cfg, ensure_ascii=False, indent=2).encode("utf-8") + b"\n")
    _tighten_file_permissions(cfg_path)
    out: dict[str, Any] = {"ok": True, "action": "setup", "applied": True, "mode": "remote", "target": "conf/hindsight.json"}
    if backup_dir is not None:
        out["backup"] = str(backup_dir / "hindsight.json")
    return out
