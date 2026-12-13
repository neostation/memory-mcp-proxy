"""唯讀環境偵測模組（OS、uv、Python、cryptography、Agent、既有狀態分類、health）。"""

from __future__ import annotations
from .policy import detect_custom_config_env_vars, is_isolated_home, is_link_or_reparse

import importlib.util
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import sys
from typing import Any, Callable, Dict, List, Optional, Tuple
import urllib.error
import urllib.request

from . import DEFAULT_PROXY_PORT
from .clients import load_unfixable_acl_paths, probe_clients
from .fs_ops import read_file_once, resolve_checked_path
from .i18n import tr
from .redact import redact_mapping
from .restore import list_incomplete_backups

_PROXY_VERSION_RE = re.compile(r'^PROXY_VERSION\s*=\s*["\']([^"\']+)["\']', re.MULTILINE)


def _parse_version_tuple(ver: str) -> Tuple[int, ...]:
    parts: List[int] = []
    for chunk in ver.strip().split("."):
        num = re.match(r"^(\d+)", chunk)
        parts.append(int(num.group(1)) if num else 0)
    return tuple(parts)


def is_version_older(installed: str, target: str) -> bool:
    """若 installed < target 回傳 True。"""
    return _parse_version_tuple(installed) < _parse_version_tuple(target)


def is_version_newer(installed: str, target: str) -> bool:
    """若 installed > target 回傳 True（疑似降版）。"""
    return _parse_version_tuple(installed) > _parse_version_tuple(target)


def find_uv_binary(home_dir: Path, *, is_windows: Optional[bool] = None) -> Optional[str]:
    """尋找 uv 執行檔路徑，找不到回傳 None。"""
    win = (os.name == "nt") if is_windows is None else is_windows
    exe_name = "uv.exe" if win else "uv"
    found = shutil.which("uv")
    if found:
        return found
    candidates = [
        home_dir / ".local" / "bin" / exe_name,
        home_dir / ".cargo" / "bin" / exe_name,
    ]
    if not win:
        candidates.extend([
            Path("/opt/homebrew/bin/uv"),
            Path("/usr/local/bin/uv"),
        ])
    for cand in candidates:
        if cand.is_file() and (win or os.access(cand, os.X_OK)):
            return str(cand)
    return None


def legacy_autostart_candidates(
    home_dir: Path,
    *,
    platform_name: str,
    appdata_dir: Optional[Path] = None,
) -> List[Path]:
    if platform_name == "win32":
        base = appdata_dir or (home_dir / "AppData" / "Roaming")
        return [base / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup" / "na2a_mesh_autostart.vbs"]
    if platform_name == "darwin":
        return [home_dir / "Library" / "LaunchAgents" / "com.na2a.mesh.plist"]
    return [
        home_dir / ".config" / "systemd" / "user" / "na2a-mesh.service",
        home_dir / ".config" / "autostart" / "na2a-mesh.desktop",
    ]


def evaluate_health_payload(data: Any, *, http_status: int = 200) -> Dict[str, Any]:
    """D36：依真實 /health 契約判定服務是否健康（status=='ok' 且 db_ready 不為 False；缺 status 與 ok 判非健康）。"""
    if http_status != 200:
        out = dict(data) if isinstance(data, dict) else {}
        out["ok"] = False
        out.setdefault("error", f"http_{http_status}")
        return out
    if not isinstance(data, dict):
        return {"ok": False, "error": "invalid_health_payload"}

    out = dict(data)
    has_status = "status" in out
    has_ok = "ok" in out
    status_val = out.get("status")
    db_ready = out.get("db_ready")

    if has_status and str(status_val).lower() != "ok":
        out["ok"] = False
        out.setdefault("error", f"service_status_{status_val}")
        return out
    if "db_ready" in out:
        if not isinstance(db_ready, bool):
            out["ok"] = False
            out.setdefault("error", "invalid_db_ready_type")
            return out
        if not db_ready:
            out["ok"] = False
            out.setdefault("error", "db_not_ready")
            return out
    if not has_status and not has_ok:
        out["ok"] = False
        out.setdefault("error", "indeterminate_health_payload")
        return out
    if has_ok and not bool(out.get("ok")):
        out["ok"] = False
        out.setdefault("error", "service_not_ok")
        return out
    out["ok"] = True
    return out


def default_health_checker(port: int, timeout: float = 1.5) -> Dict[str, Any]:
    """透過 HTTP GET /health 查詢本地 proxy 健康狀態（不使用 token）。"""
    url = f"http://127.0.0.1:{port}/health"
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            data = json.loads(raw)
            return evaluate_health_payload(data, http_status=int(resp.status))
    except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}"}


def read_installed_proxy_version(agents_home: Path) -> Optional[str]:
    proxy_py = agents_home / "scripts" / "memory_mcp_proxy.py"
    if not proxy_py.is_file() or is_link_or_reparse(proxy_py):
        return None
    try:
        text = proxy_py.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    m = _PROXY_VERSION_RE.search(text)
    return m.group(1) if m else None


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def check_installed_files_match_manifest(agents_home: Path, manifest: Optional[Dict[str, Any]]) -> Tuple[bool, List[str]]:
    """檢查已安裝檔案的 SHA256 是否與 manifest 一致。"""
    if not manifest or not isinstance(manifest.get("files"), dict):
        return False, ["manifest_unavailable"]
    mismatches: List[str] = []
    for rel, meta in manifest["files"].items():
        if not isinstance(meta, dict) or not isinstance(meta.get("sha256"), str):
            mismatches.append(f"invalid_meta:{rel}")
            continue
        target = agents_home / Path(*str(rel).split("/"))
        if is_link_or_reparse(target) or not target.is_file():
            mismatches.append(f"missing:{rel}")
            continue
        if _sha256_file(target) != meta["sha256"]:
            mismatches.append(f"hash_mismatch:{rel}")
    return len(mismatches) == 0, mismatches


def probe_environment(
    *,
    home_dir: Optional[Path] = None,
    agents_home: Optional[Path] = None,
    payload_version: Optional[str] = None,
    manifest: Optional[Dict[str, Any]] = None,
    port: int = DEFAULT_PROXY_PORT,
    platform_override: Optional[str] = None,
    appdata_override: Optional[Path] = None,
    health_checker: Optional[Callable[[int], Dict[str, Any]]] = None,
    uv_finder: Optional[Callable[[Path], Optional[str]]] = None,
    selected_clients: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """唯讀偵測目標環境與既有記憶架構，回傳狀態與建議模式（含 D6 ok 嚴格判定）。"""
    home = resolve_checked_path(home_dir or Path.home())
    ahome = resolve_checked_path(agents_home or (home / ".agents"))
    plat = platform_override or sys.platform
    is_windows = plat == "win32"

    uv_bin = uv_finder(home) if uv_finder is not None else find_uv_binary(home, is_windows=is_windows)
    crypto_ok = importlib.util.find_spec("cryptography") is not None

    has_agents_dir = ahome.is_dir() and not is_link_or_reparse(ahome)
    has_memory_db = (ahome / "memory" / "memory.db").is_file()
    has_identity_pub = (ahome / "security" / "identity.pub").is_file()
    has_token = (ahome / "security" / "mcp_proxy.token").is_file()
    conf_dir = ahome / "conf"
    key_groups = sorted(p.stem for p in conf_dir.glob("*.key") if p.is_file()) if conf_dir.is_dir() else []

    has_proxy_script = (ahome / "scripts" / "memory_mcp_proxy.py").is_file()
    has_manage_script = (ahome / "scripts" / "manage_memory_mcp_proxy.py").is_file()
    has_proxy = has_proxy_script and has_manage_script
    installed_proxy_version = read_installed_proxy_version(ahome)

    has_legacy_mesh = (
        (ahome / "mesh" / "daemon.py").is_file()
        or (ahome / "scripts" / "memory_gateway_hub.py").is_file()
    )

    autostart_files = [
        str(p)
        for p in legacy_autostart_candidates(home, platform_name=plat, appdata_dir=appdata_override)
        if p.exists() and not is_link_or_reparse(p)
    ]

    check_health = health_checker or default_health_checker
    proxy_health = check_health(port) if has_proxy else {"ok": False, "status": "not_installed"}
    clients_status = probe_clients(home, ahome, selected_clients=selected_clients, port=port)

    has_any_arch = has_proxy or has_legacy_mesh or has_memory_db or has_identity_pub
    indeterminate_reasons: List[str] = []
    files_match = False
    file_mismatches: List[str] = []
    if has_proxy:
        files_match, file_mismatches = check_installed_files_match_manifest(ahome, manifest)

    running_version = (
        str(proxy_health.get("version"))
        if proxy_health.get("ok") and proxy_health.get("version")
        else None
    )
    drift_status = "not_installed"
    drift_reason: Optional[str] = None
    drift_action: Optional[str] = None
    if has_proxy:
        if running_version is None:
            drift_status = "indeterminate"
            drift_reason = tr("無法取得執行中服務版本，無法判定版本是否一致", "Cannot get the running service version; cannot tell whether versions match")
            drift_action = "inspect_service"
        elif installed_proxy_version is not None and installed_proxy_version != running_version:
            drift_status = "drift"
            drift_action = "update_and_restart"
            if is_version_older(running_version, installed_proxy_version):
                drift_reason = tr(f"磁碟檔案已是新版（{installed_proxy_version}），但服務仍執行舊版（{running_version}）", f"Files on disk are the new version ({installed_proxy_version}) but the service still runs the old version ({running_version})")
            else:
                drift_reason = tr(f"磁碟檔案為舊版（{installed_proxy_version}），但服務執行新版（{running_version}）", f"Files on disk are the old version ({installed_proxy_version}) but the service runs the new version ({running_version})")
        elif manifest is not None and not files_match:
            drift_status = "hash_mismatch"
            drift_reason = tr(f"版本一致但已安裝檔案雜湊與清冊不符（{len(file_mismatches)} 項）", f"Versions match but installed file hashes differ from the manifest ({len(file_mismatches)} items)")
            drift_action = "update_and_restart"
        else:
            drift_status = "consistent"

    acl_warnings: List[str] = list(clients_status.get("permission_warnings", []))
    if not has_agents_dir or not has_any_arch:
        recommended_mode = "new"
    elif not has_proxy:
        recommended_mode = "upgrade"
    elif installed_proxy_version is None:
        recommended_mode = "indeterminate"
        indeterminate_reasons.append(tr("無法解析已安裝的 PROXY_VERSION", "Cannot parse the installed PROXY_VERSION"))
    elif drift_status == "drift":
        recommended_mode = "indeterminate"
        indeterminate_reasons.append(tr(f"版本漂移：{drift_reason}，建議使用 update 模式更新並重啟", f"Version drift: {drift_reason}; use update mode to update and restart"))
    elif payload_version and is_version_older(installed_proxy_version, payload_version):
        recommended_mode = "update"
    elif payload_version and is_version_newer(installed_proxy_version, payload_version):
        recommended_mode = "indeterminate"
        indeterminate_reasons.append(
            tr(f"已安裝版本（{installed_proxy_version}）高於清冊版本（{payload_version}），疑似降版，無法自動判定", f"Installed version ({installed_proxy_version}) is newer than the manifest ({payload_version}); looks like a downgrade, cannot decide automatically")
        )
    elif not proxy_health.get("ok"):
        recommended_mode = "indeterminate"
        indeterminate_reasons.append(tr("Proxy 健康檢查未通過", "Proxy health check failed"))
    elif running_version is None:
        recommended_mode = "indeterminate"
        indeterminate_reasons.append(tr("無法取得執行中服務版本，無法判定版本是否一致", "Cannot get the running service version; cannot tell whether versions match"))
    elif manifest is not None and not files_match:
        recommended_mode = "indeterminate"
        indeterminate_reasons.append(tr(f"已安裝檔案雜湊與清冊不符（{len(file_mismatches)} 項）", f"Installed file hashes differ from the manifest ({len(file_mismatches)} items)"))
    elif clients_status.get("needs_repair"):
        unfixable_paths = load_unfixable_acl_paths(ahome)
        missing_items = clients_status.get("missing_wiring", [])
        all_unfixable_acl = bool(missing_items) and all(
            item.get("reason") == "permission_too_open"
            and str(item.get("path") or "") in unfixable_paths
            for item in missing_items
        )
        all_acl_only = bool(missing_items) and all(
            item.get("reason") == "permission_too_open"
            for item in missing_items
        )
        if all_unfixable_acl:
            recommended_mode = "ok_with_warnings"
            acl_warnings.append(tr("部分設定檔權限過寬且先前自動收緊未通過驗證，請依診斷手動處理（不重複進入自動修復迴圈）", "Some config files have overly broad permissions and an earlier automatic tightening failed verification; fix them manually per the diagnostics (no automatic retry loop)"))
        elif all_acl_only:
            recommended_mode = "ok_with_warnings"
            acl_warnings.append(tr("部分設定檔權限過寬（僅警告，不自動收緊；可加 --strict-permissions 收緊）", "Some config files have overly broad permissions (warning only; add --strict-permissions to tighten)"))
        else:
            recommended_mode = "repair"
    elif clients_status.get("has_indeterminate"):
        recommended_mode = "indeterminate"
        for item in clients_status.get("indeterminate_clients", []):
            indeterminate_reasons.append(tr(f"客戶端 {item.get('client')} 狀態無法判定", f"Cannot determine the state of client {item.get('client')}"))
    elif manifest is None:
        recommended_mode = "indeterminate"
        indeterminate_reasons.append(tr("缺少 payload_manifest.json，無法驗證已安裝檔案雜湊", "payload_manifest.json missing; cannot verify installed file hashes"))
    else:
        recommended_mode = "ok"

    custom_config_locations = {} if is_isolated_home(home) else detect_custom_config_env_vars()
    clients_note = tr("已檢查四個客戶端（Claude Code、Codex、Gemini CLI、Antigravity）MCP 接線與全域政策匯入（預覽不讀取 token）", "Checked MCP wiring and global policy import for four clients (Claude Code, Codex, Gemini CLI, Antigravity) (preview does not read tokens)")
    if custom_config_locations:
        locs_desc = "、".join(f"{k}={v}" for k, v in sorted(custom_config_locations.items()))
        clients_note += tr(f"；偵測到自訂設定位置（將依此位置操作）：{locs_desc}", f"; custom config locations detected (will be used): {locs_desc}")

    result = {
        "os": "Windows" if is_windows else ("macOS" if plat == "darwin" else "Linux"),
        "platform": plat,
        "arch": platform.machine(),
        "python_version": sys.version.split()[0],
        "python_ok": sys.version_info >= (3, 11),
        "uv_bin": uv_bin,
        "uv_ok": bool(uv_bin),
        "cryptography_ok": crypto_ok,
        "home_dir": str(home),
        "agents_home": str(ahome),
        "custom_config_locations": custom_config_locations,
        "detected_agents": clients_status.get("detected", []),
        "clients_status": clients_status,
        "clients_note": clients_note,
        "version_drift": {
            "status": drift_status,
            "disk_version": installed_proxy_version,
            "running_version": running_version,
            "payload_version": payload_version,
            "files_match_manifest": files_match,
            "recommended_action": drift_action,
            "reason": drift_reason,
        },
        "existing_state": {
            "has_agents_dir": has_agents_dir,
            "has_proxy": has_proxy,
            "installed_proxy_version": installed_proxy_version,
            "payload_version": payload_version,
            "files_match_manifest": files_match,
            "file_mismatches": file_mismatches,
            "has_legacy_mesh": has_legacy_mesh,
            "has_memory_db": has_memory_db,
            "has_identity_pub": has_identity_pub,
            "has_token": has_token,
            "existing_key_groups": key_groups,
            "legacy_autostart_files": autostart_files,
            "incomplete_backups": list_incomplete_backups(ahome),
        },
        "proxy_health": proxy_health,
        "recommended_mode": recommended_mode,
        "acl_warnings": acl_warnings,
        "indeterminate_reasons": indeterminate_reasons,
    }
    # N1：預覽／探測路徑絕不讀取本機 token 檔，僅使用通用樣式遮罩
    return redact_mapping(result)
