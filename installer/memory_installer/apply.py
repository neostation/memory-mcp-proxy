"""套用執行模組（備份、原子寫入、服務切換、health 等待、失敗自動回滾）。"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .clients import apply_clients
from .payload import load_and_verify_manifest
from .policy import assert_no_symlink_components, validate_managed_rel_path
from .probe import default_health_checker
from .redact import redact_mapping, redact_text
from .restore import find_latest_backup, restore_from_backup, write_restore_artifacts

DEFAULT_PRIVACY_POLICY: Dict[str, Any] = {
    "local_only_projects": ["ssh_key", "agents_db", ".ssh", ".gnupg"],
    "local_only_path_substrings": ["/ssh_key/", "/.ssh/", "/.gnupg/", "/agents_db/"],
    "local_only_keywords": [],
}


def _atomic_write_bytes(target: Path, data: bytes, *, mode: Optional[int] = None) -> None:
    if target.is_symlink():
        raise RuntimeError(f"拒絕寫入符號連結目標: {target}")
    target.parent.mkdir(parents=True, exist_ok=True)
    fd = -1
    tmp_path: Optional[Path] = None
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if mode is not None and os.name != "nt":
            os.chmod(tmp_path, mode)
        os.replace(str(tmp_path), str(target))
        tmp_path = None
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink()


def default_service_runner(action: str, opts: Dict[str, Any]) -> Dict[str, Any]:
    """呼叫 <agents_home>/scripts/manage_memory_mcp_proxy.py 執行服務控制。"""
    agents_home = Path(opts["agents_home"])
    mgr = agents_home / "scripts" / "manage_memory_mcp_proxy.py"
    if not mgr.is_file() or mgr.is_symlink():
        return {"ok": False, "error": f"找不到服務管理腳本: {mgr}"}

    cmd = [sys.executable, str(mgr), action, "--agents-home", str(agents_home)]
    if opts.get("home_dir"):
        cmd.extend(["--home-dir", str(opts["home_dir"])])
    if opts.get("port") and action in ("install", "start", "restart", "status", "health"):
        cmd.extend(["--port", str(opts["port"])])

    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=30.0,
        check=False,
    )
    raw = proc.stdout.strip()
    try:
        parsed = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        parsed = {"raw_output": raw}
    if not isinstance(parsed, dict):
        parsed = {"result": parsed}
    parsed.setdefault("ok", proc.returncode == 0)
    if proc.returncode != 0 and "error" not in parsed:
        parsed["error"] = redact_text(proc.stderr.strip() or f"exit code {proc.returncode}")
    return redact_mapping(parsed)


def wait_for_health(
    port: int,
    *,
    timeout_seconds: float,
    health_checker: Callable[[int], Dict[str, Any]],
    poll_interval: float = 0.25,
) -> Dict[str, Any]:
    """輪詢等待 proxy /health 回傳 ok，逾時則回傳失敗。"""
    deadline = time.monotonic() + max(0.0, timeout_seconds)
    last: Dict[str, Any] = {"ok": False, "error": "health_timeout"}
    while True:
        last = health_checker(port)
        if last.get("ok"):
            return last
        if time.monotonic() >= deadline:
            return {"ok": False, "error": last.get("error") or "health_timeout", "last": last}
        time.sleep(min(poll_interval, max(0.01, deadline - time.monotonic())))


def execute_apply(
    plan: Dict[str, Any],
    *,
    home_dir: Path,
    agents_home: Path,
    payload_root: Optional[Path],
    apply: bool = False,
    backup_override: Optional[Path] = None,
    port: int = 49210,
    wait_health_seconds: float = 10.0,
    selected_clients: Optional[Sequence[str]] = None,
    service_runner: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None,
    health_checker: Optional[Callable[[int], Dict[str, Any]]] = None,
    fault_hook: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """依計畫執行安裝／升級／更新／修復／還原；預設 dry-run，失敗自動回滾。"""
    mode = plan["effective_mode"]
    home_dir = home_dir.expanduser().resolve()
    agents_home = agents_home.expanduser().resolve()
    if not apply:
        return {
            "ok": True,
            "mode": mode,
            "applied": False,
            "dry_run": True,
            "plan": plan,
        }

    runner = service_runner or default_service_runner
    checker = health_checker or default_health_checker

    if mode == "ok":
        return {"ok": True, "mode": "ok", "applied": False, "status": "unchanged"}

    if mode == "restore":
        target_backup = backup_override or find_latest_backup(agents_home)
        if target_backup is None:
            return {"ok": False, "mode": "restore", "error": "找不到可用的備份目錄"}
        return redact_mapping(
            restore_from_backup(
                target_backup,
                agents_home=agents_home,
                home_dir=home_dir,
                apply=True,
                service_runner=runner,
                restart_service=True,
                port=port,
            )
        )

    assert_no_symlink_components(agents_home, anchor=home_dir)

    backup_dir = Path(plan["backup_dir"])
    backup_pairs: List[Tuple[Path, Path]] = []
    created_files: List[Path] = []

    def _backup_if_exists(target: Path, rel_name: str) -> None:
        if target.is_file() and not target.is_symlink():
            bak = backup_dir / rel_name
            bak.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(str(target), str(bak))
            backup_pairs.append((bak, target))

    if mode == "repair":
        agents_home.mkdir(parents=True, exist_ok=True)
        client_res = apply_clients(
            home_dir,
            agents_home,
            apply=True,
            backup_fn=_backup_if_exists,
            selected_clients=selected_clients,
        )
        restore_info = None
        if backup_pairs:
            restore_info = write_restore_artifacts(
                backup_dir,
                backup_pairs=backup_pairs,
                created_files=created_files,
                agents_home=agents_home,
            )
        return redact_mapping({
            "ok": True,
            "mode": "repair",
            "applied": True,
            "clients": client_res,
            "restore": restore_info,
        })

    # mode in ("new", "upgrade", "update")
    if payload_root is None:
        return {"ok": False, "mode": mode, "error": "找不到 payload 目錄，請以 --payload 指定"}

    manifest = load_and_verify_manifest(payload_root)

    # 1. 建立目錄骨架（拒絕 symlink）
    for d in (
        agents_home,
        agents_home / "memory",
        agents_home / "memory" / "journals",
        agents_home / "conf",
        agents_home / "mesh",
        agents_home / "rules",
        agents_home / "scripts",
        agents_home / "security",
        agents_home / "backups",
    ):
        if d.is_symlink():
            raise RuntimeError(f"拒絕符號連結目錄: {d}")
        d.mkdir(parents=True, exist_ok=True)

    if os.name != "nt":
        os.chmod(agents_home / "conf", 0o700)
        os.chmod(agents_home / "security", 0o700)

    # 2. 若為升級或更新，先停止現有服務
    if mode in ("upgrade", "update") and (agents_home / "scripts" / "manage_memory_mcp_proxy.py").is_file():
        runner("stop", {"agents_home": agents_home, "home_dir": home_dir, "port": port})

    # 3. 事前備份所有將覆寫的檔案、舊 gateway hub 與舊自啟動檔
    files_meta: Dict[str, Dict[str, Any]] = manifest["files"]
    for rel in sorted(files_meta.keys()):
        dst = agents_home / rel
        if dst.is_symlink():
            raise RuntimeError(f"拒絕覆寫符號連結目標: {dst}")
        if dst.is_file():
            _backup_if_exists(dst, rel)
        else:
            created_files.append(dst)

    manifest_dst = agents_home / "scripts" / "payload_manifest.json"
    if manifest_dst.is_file():
        _backup_if_exists(manifest_dst, "scripts/payload_manifest.json")
    else:
        created_files.append(manifest_dst)

    legacy_hub = agents_home / "scripts" / "memory_gateway_hub.py"
    if legacy_hub.is_file() and not legacy_hub.is_symlink():
        _backup_if_exists(legacy_hub, "scripts/memory_gateway_hub.py")

    autostart_removed: List[str] = []
    for raw_as in plan.get("autostart_to_disable", []):
        ap = Path(raw_as)
        if ap.is_file() and not ap.is_symlink():
            _backup_if_exists(ap, f"autostart/{ap.name}")

    restore_info = write_restore_artifacts(
        backup_dir,
        backup_pairs=backup_pairs,
        created_files=created_files,
        agents_home=agents_home,
    )

    try:
        if fault_hook:
            fault_hook("before_write")

        # 4. 原子寫入 payload（寫入前再次驗證策略與逐段符號連結）
        for rel, meta in files_meta.items():
            norm_rel = validate_managed_rel_path(rel)
            src = payload_root / Path(*norm_rel.split("/"))
            dst = agents_home / Path(*norm_rel.split("/"))
            assert_no_symlink_components(dst, anchor=home_dir)
            mode_val = int(str(meta.get("mode", "0644")), 8)
            _atomic_write_bytes(dst, src.read_bytes(), mode=mode_val)

        # 寫入 scripts/payload_manifest.json 供日後同步驗證
        _atomic_write_bytes(
            manifest_dst,
            (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
            mode=0o644,
        )

        # 5. 若無 privacy_policy.json 才建立預設檔（既有自訂檔保留）
        policy_path = agents_home / "memory" / "privacy_policy.json"
        if not policy_path.exists():
            _atomic_write_bytes(
                policy_path,
                (json.dumps(DEFAULT_PRIVACY_POLICY, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
                mode=0o644,
            )

        # 6. 移除舊自啟動檔（已備份）
        for raw_as in plan.get("autostart_to_disable", []):
            ap = Path(raw_as)
            if ap.is_file() and not ap.is_symlink():
                ap.unlink()
                autostart_removed.append(str(ap))

        if fault_hook:
            fault_hook("after_write")

        # 7. ensure-token -> install -> start -> health
        svc_opts = {"agents_home": agents_home, "home_dir": home_dir, "port": port}
        for step in ("ensure-token", "install", "start"):
            if fault_hook:
                fault_hook(f"before_{step}")
            res = runner(step, svc_opts)
            if not res.get("ok"):
                raise RuntimeError(f"服務步驟 {step} 失敗: {res.get('error', 'unknown')}")

        if fault_hook:
            fault_hook("before_health")
        health = wait_for_health(
            port,
            timeout_seconds=wait_health_seconds,
            health_checker=checker,
        )
        if not health.get("ok"):
            raise RuntimeError(f"Proxy 健康檢查逾時或失敗: {health.get('error', 'unknown')}")

        # 8. 客戶端接線與政策匯入
        client_res = apply_clients(
            home_dir,
            agents_home,
            apply=True,
            backup_fn=_backup_if_exists,
            selected_clients=selected_clients,
        )

        # 更新 restore artifacts（納入 client 備份）
        restore_info = write_restore_artifacts(
            backup_dir,
            backup_pairs=backup_pairs,
            created_files=created_files,
            agents_home=agents_home,
        )

        return redact_mapping({
            "ok": True,
            "mode": mode,
            "applied": True,
            "version": manifest.get("version"),
            "agents_home": str(agents_home),
            "files_written": len(files_meta),
            "autostart_removed": autostart_removed,
            "health": health,
            "clients": client_res,
            "restore": restore_info,
        })
    except Exception as exc:
        rollback_res = restore_from_backup(
            backup_dir,
            agents_home=agents_home,
            home_dir=home_dir,
            apply=True,
            service_runner=runner,
            restart_service=True,
            port=port,
        )
        return redact_mapping({
            "ok": False,
            "mode": mode,
            "applied": False,
            "rolled_back": True,
            "error": redact_text(str(exc)),
            "rollback": rollback_res,
            "restore": restore_info,
        })
