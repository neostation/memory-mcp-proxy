"""執行計畫建構模組（只讀計算將新增、更新、保留、備份與呼叫的服務指令）。"""

from __future__ import annotations

import datetime as dt
import os
from pathlib import Path
import secrets
from typing import Any, Dict, List, Optional, Sequence

from . import DEFAULT_PROXY_PORT
from . import read_installer_version
from .clients import plan_clients
from .fs_ops import resolve_checked_path
from .i18n import tr

VALID_MODES = ("auto", "new", "upgrade", "update", "repair", "ok", "restore")

PRESERVED_REL_PATHS = (
    "memory/memory.db",
    "conf/",
    "security/",
    "conf/local_paths.json",
    "memory/privacy_policy.json",
    "rules/host_permissions.json",
    "AGENTS.md",
    "agentignore",
)


def build_plan(
    env: Dict[str, Any],
    *,
    mode: str = "auto",
    payload_root: Optional[Path] = None,
    manifest: Optional[Dict[str, Any]] = None,
    agents_home: Optional[Path] = None,
    home_dir: Optional[Path] = None,
    backup_dir: Optional[Path] = None,
    selected_clients: Optional[Sequence[str]] = None,
    port: int = DEFAULT_PROXY_PORT,
    strict_permissions: bool = False,
) -> Dict[str, Any]:
    """依環境偵測結果與指定模式建立執行計畫（預設僅供預覽）。"""
    if mode not in VALID_MODES:
        raise ValueError(tr(f"不支援的模式: {mode}", f"Unsupported mode: {mode}"))

    effective_mode = env["recommended_mode"] if mode == "auto" else mode
    ahome = resolve_checked_path(agents_home or Path(env["agents_home"]))
    hdir = resolve_checked_path(home_dir or Path(env["home_dir"]))
    version = str((manifest or {}).get("version") or read_installer_version())
    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    rand_hex = secrets.token_hex(3)
    resolved_backup_dir = backup_dir or (ahome / "backups" / f"installer-{version}-{ts}-{os.getpid()}-{rand_hex}")

    files_to_create: List[str] = []
    files_to_update: List[str] = []
    service_commands: List[str] = []
    client_actions: List[Dict[str, str]] = []
    autostart_to_disable: List[str] = []

    if effective_mode in ("new", "upgrade", "update"):
        manifest_files = sorted((manifest or {}).get("files", {}).keys())
        for rel in manifest_files:
            dst = ahome / rel
            if dst.exists():
                files_to_update.append(rel)
            else:
                files_to_create.append(rel)
        if not (ahome / "memory" / "privacy_policy.json").exists():
            files_to_create.append("memory/privacy_policy.json")

        if effective_mode in ("upgrade", "update"):
            service_commands.append(f"manage_memory_mcp_proxy.py stop --agents-home {ahome}")
        service_commands.extend([
            f"manage_memory_mcp_proxy.py ensure-token --agents-home {ahome}",
            f"manage_memory_mcp_proxy.py install --agents-home {ahome} --port {port}",
            f"manage_memory_mcp_proxy.py start --agents-home {ahome} --port {port}",
            f"manage_memory_mcp_proxy.py health --port {port}",
        ])
        if effective_mode in ("new", "upgrade"):
            autostart_to_disable = list(env.get("existing_state", {}).get("legacy_autostart_files", []))
            client_actions = plan_clients(hdir, ahome, selected_clients=selected_clients, port=port)

    elif effective_mode == "repair":
        client_actions = plan_clients(hdir, ahome, selected_clients=selected_clients, port=port)

    return {
        "requested_mode": mode,
        "effective_mode": effective_mode,
        "version": version,
        "agents_home": str(ahome),
        "home_dir": str(hdir),
        "payload_root": str(payload_root) if payload_root else None,
        "backup_dir": str(resolved_backup_dir),
        "files_to_create": files_to_create,
        "files_to_update": files_to_update,
        "files_to_preserve": list(PRESERVED_REL_PATHS),
        "autostart_to_disable": autostart_to_disable,
        "service_commands": service_commands,
        "service_definition_action": "preserve" if bool(env.get("existing_state", {}).get("has_proxy")) else "create",
        "service_definition_note": (
            tr("將保留既有任務定義（不改寫執行檔或參數，避免影響防火牆放行規則）", "The existing task definition will be kept (executable and arguments unchanged, so firewall rules still apply)")
            if bool(env.get("existing_state", {}).get("has_proxy"))
            else tr("將建立新的服務任務定義", "A new service task definition will be created")
        ),
        "client_actions": client_actions,
        "indeterminate_reasons": list(env.get("indeterminate_reasons", [])) if effective_mode == "indeterminate" else [],
        "warnings": list(env.get("acl_warnings", [])) if effective_mode == "ok_with_warnings" else [],
        "strict_permissions": bool(strict_permissions),
        "permission_tightening_plan": (
            [
                {
                    "path": item.get("path"),
                    "principals_to_remove": item.get("excess_categories", []),
                    "target_mode": "0600",
                }
                for item in (
                    list(env.get("clients_status", {}).get("permission_issues", []))
                    + [w for w in env.get("acl_warnings", []) if isinstance(w, dict)]
                )
                if isinstance(item, dict) and item.get("path")
            ]
            if strict_permissions
            else []
        ),
        "clients_note": tr("已檢查四個客戶端（Claude Code、Codex、Gemini CLI、Antigravity）MCP 接線與全域政策匯入（預覽不讀取 token）", "Checked MCP wiring and global policy import for four clients (Claude Code, Codex, Gemini CLI, Antigravity) (preview does not read tokens)"),
    }
