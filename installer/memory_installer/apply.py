"""套用執行模組（D3 獨佔備份、D4 交易日誌與中斷復原、D5 完整回滾與結束碼）。"""

from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .clients import CLIENT_INSTRUCTION_MAP, KNOWN_CLIENTS, apply_clients
from .payload import load_and_verify_manifest
from .policy import assert_no_symlink_components, validate_managed_rel_path
from .probe import default_health_checker
from .redact import redact_mapping, redact_text
from .restore import (
    create_exclusive_backup_dir,
    find_latest_backup,
    restore_from_backup,
    write_restore_artifacts,
)

DEFAULT_PRIVACY_POLICY: Dict[str, Any] = {
    "local_only_projects": ["ssh_key", "agents_db", ".ssh", ".gnupg"],
    "local_only_path_substrings": ["/ssh_key/", "/.ssh/", "/.gnupg/", "/agents_db/"],
    "local_only_keywords": [],
}

MIN_REQUIRED_FREE_BYTES = 10 * 1024 * 1024  # 10 MiB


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


def active_tx_path(agents_home: Path) -> Path:
    return agents_home / "backups" / "active_transaction.json"


def check_uncommitted_transaction(agents_home: Path) -> Optional[Dict[str, Any]]:
    """檢查是否存在未提交的交易日誌。"""
    tx_file = active_tx_path(agents_home)
    if not tx_file.is_file() or tx_file.is_symlink():
        return None
    try:
        data = json.loads(tx_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"state": "corrupted", "tx_file": str(tx_file)}
    if isinstance(data, dict) and data.get("state") not in ("committed", "rolled_back"):
        return data
    return None


def _write_tx_state(agents_home: Path, backup_dir: Path, *, state: str, mode: str) -> None:
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    record = {
        "state": state,
        "mode": mode,
        "backup_dir": str(backup_dir),
        "updated_at": now,
    }
    _atomic_write_bytes(
        active_tx_path(agents_home),
        (json.dumps(record, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
        mode=0o644,
    )
    log_path = backup_dir / "tx.log"
    prev = log_path.read_text(encoding="utf-8") if log_path.is_file() else ""
    _atomic_write_bytes(
        log_path,
        (prev + f"{now} {state} mode={mode}\n").encode("utf-8"),
        mode=0o644,
    )


def _clear_active_tx(agents_home: Path) -> None:
    tx_file = active_tx_path(agents_home)
    if tx_file.is_file() and not tx_file.is_symlink():
        tx_file.unlink()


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
    runner = service_runner or default_service_runner
    checker = health_checker or default_health_checker

    if not apply:
        if mode == "restore":
            target_backup = backup_override or find_latest_backup(agents_home)
            if target_backup is None:
                return {"ok": True, "mode": "restore", "applied": False, "dry_run": True, "exit_code": 0, "status": "no_backup_found"}
            preview = restore_from_backup(
                target_backup,
                agents_home=agents_home,
                home_dir=home_dir,
                apply=False,
                port=port,
            )
            return redact_mapping({"ok": True, "mode": "restore", "applied": False, "dry_run": True, "exit_code": 0, "restore_preview": preview})
        return {
            "ok": True,
            "mode": mode,
            "applied": False,
            "dry_run": True,
            "exit_code": 0,
            "plan": plan,
        }

    if mode == "indeterminate":
        return redact_mapping({
            "ok": False,
            "mode": "indeterminate",
            "applied": False,
            "exit_code": 2,
            "error": "無法判定環境狀態，請檢視原因並明確指定模式（例如 update、repair 或 restore）",
            "reasons": plan.get("indeterminate_reasons", []),
        })

    if mode == "ok":
        return {
            "ok": True,
            "mode": "ok",
            "applied": False,
            "status": "unchanged",
            "clients_note": "客戶端接線尚未檢查（屬 INST-02 範圍）",
            "exit_code": 0,
        }

    if mode == "restore":
        target_backup = backup_override or find_latest_backup(agents_home)
        if target_backup is None:
            return {"ok": False, "mode": "restore", "exit_code": 2, "error": "找不到可用的備份目錄"}
        res = restore_from_backup(
            target_backup,
            agents_home=agents_home,
            home_dir=home_dir,
            apply=True,
            service_runner=runner,
            health_checker=checker,
            restart_service=True,
            port=port,
        )
        if res.get("ok"):
            _clear_active_tx(agents_home)
        return redact_mapping(res)

    # 任何寫入模式前：檢查是否有未提交的交易日誌（D4）
    uncommitted = check_uncommitted_transaction(agents_home)
    if uncommitted is not None:
        bdir_str = uncommitted.get("backup_dir")
        restore_preview = None
        if isinstance(bdir_str, str) and Path(bdir_str).is_dir():
            try:
                restore_preview = restore_from_backup(
                    Path(bdir_str),
                    agents_home=agents_home,
                    home_dir=home_dir,
                    apply=False,
                    port=port,
                )
            except Exception:
                restore_preview = None
        return redact_mapping({
            "ok": False,
            "mode": mode,
            "applied": False,
            "exit_code": 2,
            "error": "上次安裝被中斷，請先改用 restore 模式還原後再繼續",
            "uncommitted_transaction": uncommitted,
            "restore_preview": restore_preview,
        })

    # 前置檢查（D1、D2、磁碟空間）
    assert_no_symlink_components(agents_home, anchor=home_dir)

    if mode == "repair":
        selected = set(selected_clients) if selected_clients else set(KNOWN_CLIENTS)
        backup_dir = create_exclusive_backup_dir(agents_home / "backups", str(plan.get("version", "1.3.0")), anchor=home_dir)
        backup_pairs: List[Tuple[Path, Path]] = []
        created_files: List[Path] = []

        def _backup_client(target: Path, rel_name: str) -> None:
            if target.is_file() and not target.is_symlink():
                bak = backup_dir / rel_name
                bak.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(str(target), str(bak))
                backup_pairs.append((bak, target))

        for name, dotdir, inst_name in CLIENT_INSTRUCTION_MAP:
            if name not in selected:
                continue
            cdir = home_dir / dotdir
            if cdir.is_dir() and not cdir.is_symlink():
                inst_file = cdir / inst_name
                if inst_file.is_symlink():
                    return redact_mapping({"ok": False, "mode": "repair", "exit_code": 2, "error": f"拒絕符號連結客戶端指令檔: {inst_file}"})
                if inst_file.is_file():
                    _backup_client(inst_file, f"clients/{name}_{inst_name}")
                else:
                    created_files.append(inst_file)

        restore_info = write_restore_artifacts(
            backup_dir,
            backup_pairs=backup_pairs,
            created_files=created_files,
            agents_home=agents_home,
            home_dir=home_dir,
        )
        _write_tx_state(agents_home, backup_dir, state="prepared", mode="repair")
        try:
            _write_tx_state(agents_home, backup_dir, state="applying_clients", mode="repair")
            client_res = apply_clients(
                home_dir,
                agents_home,
                apply=True,
                selected_clients=selected_clients,
            )
            if fault_hook:
                fault_hook("after_clients")
            _write_tx_state(agents_home, backup_dir, state="committed", mode="repair")
            _clear_active_tx(agents_home)
            return redact_mapping({
                "ok": True,
                "mode": "repair",
                "applied": True,
                "exit_code": 0,
                "clients": client_res,
                "clients_note": "客戶端接線尚未檢查（屬 INST-02 範圍）",
                "restore": restore_info,
            })
        except Exception as exc:
            rb = restore_from_backup(
                backup_dir,
                agents_home=agents_home,
                home_dir=home_dir,
                apply=True,
                restart_service=False,
            )
            if rb.get("ok"):
                _write_tx_state(agents_home, backup_dir, state="rolled_back", mode="repair")
                _clear_active_tx(agents_home)
                return redact_mapping({
                    "ok": False,
                    "mode": "repair",
                    "applied": False,
                    "rolled_back": True,
                    "exit_code": 1,
                    "error": redact_text(str(exc)),
                    "rollback": rb,
                    "restore": restore_info,
                })
            return redact_mapping({
                "ok": False,
                "mode": "repair",
                "applied": False,
                "rolled_back": False,
                "rollback_incomplete": True,
                "exit_code": 3,
                "error": redact_text(f"回滾未完成: {exc}"),
                "rollback": rb,
                "restore": restore_info,
            })

    # mode in ("new", "upgrade", "update")
    if payload_root is None:
        return {"ok": False, "mode": mode, "exit_code": 2, "error": "找不到 payload 目錄，請以 --payload 指定"}

    manifest = load_and_verify_manifest(payload_root)

    usage_target = agents_home if agents_home.exists() else home_dir
    if shutil.disk_usage(usage_target).free < MIN_REQUIRED_FREE_BYTES:
        return {"ok": False, "mode": mode, "exit_code": 2, "error": "磁碟可用空間不足（至少需 10 MiB）"}

    # 1. 建立目錄骨架（追蹤本次新建的目錄以便回滾清理）
    skeleton_dirs = (
        agents_home,
        agents_home / "memory",
        agents_home / "memory" / "journals",
        agents_home / "conf",
        agents_home / "mesh",
        agents_home / "rules",
        agents_home / "scripts",
        agents_home / "security",
        agents_home / "backups",
    )
    created_dirs: List[Path] = []
    for d in skeleton_dirs:
        assert_no_symlink_components(d, anchor=home_dir)
        if not d.exists():
            d.mkdir(parents=True, exist_ok=True)
            created_dirs.append(d)

    if os.name != "nt":
        os.chmod(agents_home / "conf", 0o700)
        os.chmod(agents_home / "security", 0o700)

    # 2. 事前備份與還原腳本（在停服務與寫入之前完成！）
    backup_dir = create_exclusive_backup_dir(agents_home / "backups", str(manifest.get("version", "1.3.0")), anchor=home_dir)
    backup_pairs: List[Tuple[Path, Path]] = []
    created_files: List[Path] = []
    service_was_installed = (agents_home / "scripts" / "manage_memory_mcp_proxy.py").is_file()

    def _backup_if_exists(target: Path, rel_name: str) -> None:
        if target.is_file() and not target.is_symlink():
            bak = backup_dir / rel_name
            bak.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(str(target), str(bak))
            backup_pairs.append((bak, target))

    files_meta: Dict[str, Dict[str, Any]] = manifest["files"]
    for rel in sorted(files_meta.keys()):
        norm_rel = validate_managed_rel_path(rel)
        dst = agents_home / Path(*norm_rel.split("/"))
        assert_no_symlink_components(dst, anchor=home_dir)
        if dst.is_file():
            _backup_if_exists(dst, norm_rel)
        else:
            created_files.append(dst)

    manifest_dst = agents_home / "scripts" / "payload_manifest.json"
    if manifest_dst.is_file():
        _backup_if_exists(manifest_dst, "scripts/payload_manifest.json")
    else:
        created_files.append(manifest_dst)

    policy_path = agents_home / "memory" / "privacy_policy.json"
    policy_existed = policy_path.exists()
    if not policy_existed:
        created_files.append(policy_path)

    token_path = agents_home / "security" / "mcp_proxy.token"
    token_existed = token_path.exists()
    if not token_existed:
        created_files.append(token_path)

    legacy_hub = agents_home / "scripts" / "memory_gateway_hub.py"
    if legacy_hub.is_file() and not legacy_hub.is_symlink():
        _backup_if_exists(legacy_hub, "scripts/memory_gateway_hub.py")

    for raw_as in plan.get("autostart_to_disable", []):
        ap = Path(raw_as)
        if ap.is_file() and not ap.is_symlink():
            _backup_if_exists(ap, f"autostart/{ap.name}")

    restore_info = write_restore_artifacts(
        backup_dir,
        backup_pairs=backup_pairs,
        created_files=created_files,
        created_dirs=created_dirs,
        agents_home=agents_home,
        home_dir=home_dir,
        service_was_installed=service_was_installed,
        service_installed_by_tx=False,
    )

    # 3. 寫入第一筆交易日誌（僅在備份與還原腳本都同步完成後）
    _write_tx_state(agents_home, backup_dir, state="prepared", mode=mode)

    svc_opts = {"agents_home": agents_home, "home_dir": home_dir, "port": port}
    autostart_removed: List[str] = []

    try:
        # 4. 停服務（在備份與日誌完成之後；失敗立即中止不做任何寫入）
        if mode in ("upgrade", "update") and service_was_installed:
            _write_tx_state(agents_home, backup_dir, state="stopping_service", mode=mode)
            stop_res = runner("stop", svc_opts)
            if not stop_res.get("ok"):
                raise RuntimeError(f"停止現有服務失敗: {stop_res.get('error', 'unknown')}")

        if fault_hook:
            fault_hook("before_write")

        # 5. 原子寫入 payload（寫入前再次驗證策略與逐段符號連結）
        _write_tx_state(agents_home, backup_dir, state="applying_files", mode=mode)
        for rel, meta in files_meta.items():
            norm_rel = validate_managed_rel_path(rel)
            src = payload_root / Path(*norm_rel.split("/"))
            dst = agents_home / Path(*norm_rel.split("/"))
            assert_no_symlink_components(dst, anchor=home_dir)
            mode_val = int(str(meta.get("mode", "0644")), 8)
            _atomic_write_bytes(dst, src.read_bytes(), mode=mode_val)

        _atomic_write_bytes(
            manifest_dst,
            (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
            mode=0o644,
        )

        if not policy_existed:
            _atomic_write_bytes(
                policy_path,
                (json.dumps(DEFAULT_PRIVACY_POLICY, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
                mode=0o644,
            )

        for raw_as in plan.get("autostart_to_disable", []):
            ap = Path(raw_as)
            if ap.is_file() and not ap.is_symlink():
                ap.unlink()
                autostart_removed.append(str(ap))

        if fault_hook:
            fault_hook("after_write")

        # 6. ensure-token -> install -> start -> health
        _write_tx_state(agents_home, backup_dir, state="installing_service", mode=mode)
        tok_res = runner("ensure-token", svc_opts)
        if not tok_res.get("ok"):
            raise RuntimeError(f"服務步驟 ensure-token 失敗: {tok_res.get('error', 'unknown')}")

        restore_info = write_restore_artifacts(
            backup_dir,
            backup_pairs=backup_pairs,
            created_files=created_files,
            created_dirs=created_dirs,
            agents_home=agents_home,
            home_dir=home_dir,
            service_was_installed=service_was_installed,
            service_installed_by_tx=True,
        )
        inst_res = runner("install", svc_opts)
        if not inst_res.get("ok"):
            raise RuntimeError(f"服務步驟 install 失敗: {inst_res.get('error', 'unknown')}")

        _write_tx_state(agents_home, backup_dir, state="starting_service", mode=mode)
        if fault_hook:
            fault_hook("before_start")
        start_res = runner("start", svc_opts)
        if not start_res.get("ok"):
            raise RuntimeError(f"服務步驟 start 失敗: {start_res.get('error', 'unknown')}")

        _write_tx_state(agents_home, backup_dir, state="verifying", mode=mode)
        if fault_hook:
            fault_hook("before_health")
        health = wait_for_health(
            port,
            timeout_seconds=wait_health_seconds,
            health_checker=checker,
        )
        if not health.get("ok"):
            raise RuntimeError(f"Proxy 健康檢查逾時或失敗: {health.get('error', 'unknown')}")

        client_res = apply_clients(
            home_dir,
            agents_home,
            apply=True,
            backup_fn=_backup_if_exists,
            created_fn=lambda p: created_files.append(p),
            selected_clients=selected_clients,
        )

        restore_info = write_restore_artifacts(
            backup_dir,
            backup_pairs=backup_pairs,
            created_files=created_files,
            created_dirs=created_dirs,
            agents_home=agents_home,
            home_dir=home_dir,
            service_was_installed=service_was_installed,
            service_installed_by_tx=True,
        )
        _write_tx_state(agents_home, backup_dir, state="committed", mode=mode)
        _clear_active_tx(agents_home)

        return redact_mapping({
            "ok": True,
            "mode": mode,
            "applied": True,
            "exit_code": 0,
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
            health_checker=checker,
            restart_service=True,
            port=port,
        )
        if rollback_res.get("ok"):
            _write_tx_state(agents_home, backup_dir, state="rolled_back", mode=mode)
            _clear_active_tx(agents_home)
            return redact_mapping({
                "ok": False,
                "mode": mode,
                "applied": False,
                "rolled_back": True,
                "rollback_incomplete": False,
                "exit_code": 1,
                "error": redact_text(str(exc)),
                "rollback": rollback_res,
                "restore": restore_info,
            })
        return redact_mapping({
            "ok": False,
            "mode": mode,
            "applied": False,
            "rolled_back": False,
            "rollback_incomplete": True,
            "exit_code": 3,
            "error": redact_text(f"回滾未完成: {exc}"),
            "rollback": rollback_res,
            "restore": restore_info,
        })
