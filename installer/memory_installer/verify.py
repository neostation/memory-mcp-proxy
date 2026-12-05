"""安裝後驗證模組（health、memory_status、memory_sync dry_run、權限檢查）。"""

from __future__ import annotations
from .policy import is_link_or_reparse

import os
from pathlib import Path
from typing import Any, Callable, Dict, Optional

from . import DEFAULT_PROXY_PORT
from .probe import default_health_checker
from .redact import redact_mapping


def check_permissions(agents_home: Path) -> Dict[str, Any]:
    """檢查 conf/、security/ 與 mcp_proxy.token 的檔案權限。"""
    if os.name == "nt":
        return {"ok": True, "platform": "windows-acl"}
    issues = []
    for path, expected_max in (
        (agents_home / "conf", 0o700),
        (agents_home / "security", 0o700),
        (agents_home / "security" / "mcp_proxy.token", 0o600),
    ):
        if path.exists() and not is_link_or_reparse(path):
            mode = path.stat().st_mode & 0o777
            if mode & ~expected_max:
                issues.append({"path": str(path), "mode": oct(mode), "expected": oct(expected_max)})
    return {"ok": len(issues) == 0, "issues": issues}


def verify_installation(
    agents_home: Path,
    *,
    port: int = DEFAULT_PROXY_PORT,
    health_checker: Optional[Callable[[int], Dict[str, Any]]] = None,
    mcp_caller: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """驗證安裝成果並遮罩所有機敏輸出。"""
    checker = health_checker or default_health_checker
    health = checker(port)
    perm = check_permissions(agents_home)

    status_res: Dict[str, Any] = {"skipped": True}
    sync_res: Dict[str, Any] = {"skipped": True}
    p2p_ok = True

    if mcp_caller is not None:
        status_res = mcp_caller("memory_status", {})
        p2p_error = status_res.get("p2p_error")
        p2p_ok = not p2p_error
        sync_res = mcp_caller("memory_sync", {"dry_run": True})

    overall_ok = bool(health.get("ok")) and bool(perm.get("ok")) and p2p_ok
    return redact_mapping({
        "ok": overall_ok,
        "health": health,
        "permissions": perm,
        "memory_status": status_res,
        "memory_sync_dry_run": sync_res,
    }, agents_home=agents_home)
