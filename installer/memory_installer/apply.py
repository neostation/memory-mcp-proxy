"""套用執行模組（D11 信任模型、D12 完整狀態快照、D13 交易範圍與回滾）。"""

from __future__ import annotations

import datetime as dt
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import DEFAULT_PROXY_PORT
from .clients import (
    CLIENT_INSTRUCTION_MAP,
    KNOWN_CLIENTS,
    apply_clients,
    collect_client_write_targets,
    collect_permission_restore_snapshots,
    probe_clients,
    validate_local_token,
)
from .fs_ops import (
    atomic_write_bytes,
    chmod_safe,
    copy_file_atomic,
    mkdir_safe,
    read_file_once,
    resolve_checked_path,
    rmdir_safe,
    unlink_safe,
)
from .payload import load_and_verify_payload_buffers
from .policy import assert_no_symlink_components, normalize_rel_path, validate_managed_rel_path, is_link_or_reparse
from .probe import default_health_checker, evaluate_health_payload, find_uv_binary
from .i18n import tr
from .redact import redact_external_output, redact_mapping, redact_text
from .restore import (
    BackupManifestError,
    _resolve_scope_rel,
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


def active_tx_path(agents_home: Path) -> Path:
    return agents_home / "backups" / "active_transaction.json"


def check_uncommitted_transaction(agents_home: Path) -> Optional[Dict[str, Any]]:
    """檢查是否存在未提交的交易日誌（僅讀取日誌，不讀取 token）。"""
    tx_file = active_tx_path(agents_home)
    if not tx_file.is_file() or is_link_or_reparse(tx_file):
        return None
    try:
        raw, _ = read_file_once(tx_file, anchor=agents_home)
        data = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, Exception):
        return {"state": "corrupted", "tx_file": str(tx_file)}
    if isinstance(data, dict) and data.get("state") not in ("committed", "rolled_back"):
        return data
    return None


def _write_tx_state(agents_home: Path, backup_dir: Path, *, state: str, mode: str) -> None:
    """D19：寫入交易日誌只做樣式遮罩，不讀取本機 token 檔。"""
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    record = {
        "state": state,
        "mode": mode,
        "backup_dir": str(backup_dir),
        "updated_at": now,
    }
    atomic_write_bytes(
        active_tx_path(agents_home),
        (json.dumps(redact_mapping(record), ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
        anchor=agents_home,
        mode=0o644,
    )
    log_path = backup_dir / "tx.log"
    prev = read_file_once(log_path, anchor=backup_dir)[0].decode("utf-8") if log_path.is_file() else ""
    line = redact_text(f"{now} {state} mode={mode}\n")
    atomic_write_bytes(
        log_path,
        (prev + line).encode("utf-8"),
        anchor=backup_dir,
        mode=0o644,
    )


def _record_created_file_hash(
    backup_dir: Path,
    target: Path,
    *,
    agents_home: Path,
    home_dir: Path,
) -> None:
    """D20/D25：非 payload 新建檔建立後立即於記憶體計算雜湊並寫入 tx.log（不輸出檔案內容）。"""
    if not target.is_file() or is_link_or_reparse(target):
        return
    _, sha = read_file_once(target, anchor=home_dir)
    scope, rel = _resolve_scope_rel(target, agents_home=agents_home, home_dir=home_dir)
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    log_path = backup_dir / "tx.log"
    prev = read_file_once(log_path, anchor=backup_dir)[0].decode("utf-8") if log_path.is_file() else ""
    line = f"{now} created_file_hash {scope} {rel} {sha}\n"
    atomic_write_bytes(log_path, (prev + line).encode("utf-8"), anchor=backup_dir, mode=0o644)


def _clear_active_tx(agents_home: Path) -> None:
    tx_file = active_tx_path(agents_home)
    if tx_file.is_file() and not is_link_or_reparse(tx_file):
        unlink_safe(tx_file, anchor=agents_home)


def default_service_runner(action: str, opts: Dict[str, Any]) -> Dict[str, Any]:
    """D18：依序以「指定 --python > uv run --script > 具 cryptography 的當前直譯器」呼叫 manage_memory_mcp_proxy.py。"""
    import importlib.util

    agents_home = Path(opts["agents_home"])
    home_dir = Path(opts["home_dir"]) if opts.get("home_dir") else agents_home.parent
    mgr = agents_home / "scripts" / "manage_memory_mcp_proxy.py"
    if not mgr.is_file() or is_link_or_reparse(mgr):
        return {"ok": False, "error": tr(f"找不到服務管理腳本: {mgr}", f"Service management script not found: {mgr}")}

    explicit_py = opts.get("python_exe")
    uv_bin = find_uv_binary(home_dir)
    if explicit_py:
        prefix = [str(explicit_py)]
    elif uv_bin:
        prefix = [uv_bin, "run", "--script"]
    elif importlib.util.find_spec("cryptography") is not None:
        prefix = [sys.executable]
    else:
        return {"ok": False, "exit_code": 2, "error": tr("缺少 uv 且目前 Python 無 cryptography>=42，無法執行服務管理", "uv is missing and the current Python lacks cryptography>=42; cannot manage the service")}

    cmd = [*prefix, str(mgr), action, "--agents-home", str(agents_home)]
    if opts.get("home_dir"):
        cmd.extend(["--home-dir", str(opts["home_dir"])])
    if opts.get("port") and action in ("install", "start", "stop", "restart", "status", "health"):
        cmd.extend(["--port", str(opts["port"])])
    if explicit_py and action in ("install", "start", "restart"):
        cmd.extend(["--python", str(explicit_py)])
    if action == "install" and opts.get("preserve_existing_definition"):
        cmd.append("--preserve-existing")
    if action == "pair-info":
        cmd.extend(["--group", str(opts["group"])])
        if opts.get("peer"):
            cmd.extend(["--peer", str(opts["peer"])])
    elif action == "pair-approve":
        cmd.extend([
            "--peer", str(opts["peer"]),
            "--sas", str(opts["sas"]),
            "--name", str(opts["name"]),
        ])
        if opts.get("dry_run"):
            cmd.append("--dry-run")

    proc = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30.0,
        check=False,
    )
    raw = redact_external_output(proc.stdout.strip(), agents_home=agents_home)
    try:
        parsed = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        parsed = {"raw_output": raw}
    if not isinstance(parsed, dict):
        parsed = {"result": parsed}
    parsed.setdefault("ok", proc.returncode == 0)
    if proc.returncode != 0 and "error" not in parsed:
        parsed["error"] = redact_external_output(
            proc.stderr.strip() or f"exit code {proc.returncode}",
            agents_home=agents_home,
        )
    return redact_mapping(parsed, agents_home=agents_home)


def _wait_port_released(port: int, *, timeout_seconds: float = 3.0) -> bool:
    """確認停止服務後本機連接埠已實際釋放，避免舊行程占埠導致誤判。"""
    import socket

    deadline = time.monotonic() + max(0.2, timeout_seconds)
    while True:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                pass
        except OSError:
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.1)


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
        last = evaluate_health_payload(health_checker(port))
        if last.get("ok"):
            return last
        if time.monotonic() >= deadline:
            return {"ok": False, "error": last.get("error") or "health_timeout", "last": last}
        time.sleep(min(poll_interval, max(0.01, deadline - time.monotonic())))


def _detect_service_registered(
    home_dir: Path,
    agents_home: Path,
    svc_opts: Dict[str, Any],
    runner: Callable[[str, Dict[str, Any]], Dict[str, Any]],
) -> Tuple[bool, Optional[Path]]:
    """D18：使用 manage_memory_mcp_proxy.py status 實際回傳的 'installed' 欄位與平台啟動檔判定服務是否已註冊。"""
    plist = home_dir / "Library" / "LaunchAgents" / "com.agents.memory-mcp-proxy.plist"
    if plist.is_file() and not is_link_or_reparse(plist):
        return True, plist
    if (agents_home / "scripts" / "manage_memory_mcp_proxy.py").is_file():
        try:
            st = runner("status", svc_opts)
        except Exception as exc:
            raise RuntimeError(tr(f"服務狀態查詢失敗，無法判定是否已安裝: {exc}", f"Service status query failed; cannot tell whether it is installed: {exc}")) from exc
        if isinstance(st, dict) and st.get("ok") is False:
            raise RuntimeError(tr(f"服務狀態查詢失敗，無法判定是否已安裝: {st.get('error', 'unknown')}", f"Service status query failed; cannot tell whether it is installed: {st.get('error', 'unknown')}"))
        if isinstance(st, dict) and bool(st.get("installed")):
            # macOS 回報 plist_path，Linux 回報 systemd unit_path（INST-06）
            p_raw = st.get("plist_path") or st.get("unit_path")
            p_obj = Path(p_raw) if isinstance(p_raw, str) and p_raw else None
            return True, (p_obj if p_obj and p_obj.is_file() and not is_link_or_reparse(p_obj) else None)
    return False, None


def execute_apply(
    plan: Dict[str, Any],
    *,
    home_dir: Path,
    agents_home: Path,
    payload_root: Optional[Path],
    apply: bool = False,
    strict_permissions: bool = False,
    powershell_runner: Optional[Callable[[str], Tuple[int, str, str]]] = None,
    win32_override: Optional[bool] = None,
    backup_override: Optional[Path] = None,
    port: int = DEFAULT_PROXY_PORT,
    wait_health_seconds: float = 10.0,
    python_exe: Optional[Path] = None,
    selected_clients: Optional[Sequence[str]] = None,
    service_runner: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None,
    health_checker: Optional[Callable[[int], Dict[str, Any]]] = None,
    claude_cli_finder: Optional[Callable[[], Optional[str]]] = None,
    claude_runner: Optional[Callable[[Sequence[str]], Any]] = None,
    fault_hook: Optional[Callable[[str], None]] = None,
    default_agents_md: Optional[str] = None,
) -> Dict[str, Any]:
    """依計畫執行安裝／升級／更新／修復／還原；預設 dry-run，失敗自動回滾。
    default_agents_md：新安裝用的預設全域 AGENTS.md 全文；僅在 mode 為 new 且 ~/.agents/AGENTS.md 不存在時寫入，
    其他模式（升級、更新、修復）一律忽略，不觸碰既有 AGENTS.md。"""
    mode = plan["effective_mode"]
    home_dir = resolve_checked_path(home_dir)
    agents_home = resolve_checked_path(agents_home)
    runner = service_runner or default_service_runner
    checker = health_checker or default_health_checker

    if not apply:
        if mode == "restore":
            uncommitted = check_uncommitted_transaction(agents_home)
            target_backup = backup_override
            if target_backup is None and uncommitted and isinstance(uncommitted.get("backup_dir"), str):
                cand = Path(uncommitted["backup_dir"])
                if cand.is_dir():
                    target_backup = cand
            if target_backup is None:
                target_backup = find_latest_backup(agents_home)
            if target_backup is None:
                return {"ok": True, "mode": "restore", "applied": False, "dry_run": True, "exit_code": 0, "status": "no_backup_found"}
            preview = restore_from_backup(
                target_backup,
                agents_home=agents_home,
                home_dir=home_dir,
                apply=False,
                port=port,
            )
            return {"ok": True, "mode": "restore", "applied": False, "dry_run": True, "exit_code": 0, "restore_preview": preview}
        return {
            "ok": True,
            "mode": mode,
            "applied": False,
            "dry_run": True,
            "exit_code": 0,
            "plan": plan,
        }

    if mode == "indeterminate":
        return {
            "ok": False,
            "mode": "indeterminate",
            "applied": False,
            "exit_code": 2,
            "error": tr("無法判定環境狀態，請檢視原因並明確指定模式（例如 update、repair 或 restore）", "Cannot determine the environment state; review the reasons and specify a mode explicitly (e.g. update, repair or restore)"),
            "reasons": plan.get("indeterminate_reasons", []),
        }

    if mode == "ok":
        return {
            "ok": True,
            "mode": "ok",
            "applied": False,
            "status": "unchanged",
            "clients_note": tr("客戶端接線尚未檢查（屬 INST-02 範圍）", "Client wiring not checked yet"),
            "exit_code": 0,
        }

    if mode == "ok_with_warnings":
        return redact_mapping({
            "ok": True,
            "mode": "ok_with_warnings",
            "applied": False,
            "status": "ok_with_warnings",
            "warnings": list(plan.get("warnings", [])),
            "clients_note": tr("部分設定檔權限過寬且先前自動收緊未通過驗證，請依診斷手動處理（不重複進入自動修復迴圈）", "Some config files have overly broad permissions and an earlier automatic tightening failed verification; fix them manually per the diagnostics (no automatic retry loop)"),
            "exit_code": 0,
        }, agents_home=agents_home)

    if mode == "restore":
        uncommitted = check_uncommitted_transaction(agents_home)
        target_backup = backup_override
        if uncommitted is not None:
            bdir_raw = uncommitted.get("backup_dir")
            if not isinstance(bdir_raw, str) or not Path(bdir_raw).is_dir():
                return redact_mapping({
                    "ok": False,
                    "mode": "restore",
                    "exit_code": 3,
                    "error": tr("未提交交易日誌指向的備份目錄遺失或無效，請人工檢查", "The backup directory referenced by the uncommitted transaction log is missing or invalid; please check manually"),
                    "uncommitted_transaction": uncommitted,
                }, agents_home=agents_home)
            tx_bdir = resolve_checked_path(Path(bdir_raw))
            if target_backup is not None:
                if resolve_checked_path(target_backup) != tx_bdir:
                    return redact_mapping({
                        "ok": False,
                        "mode": "restore",
                        "exit_code": 2,
                        "error": tr("未提交交易日誌指定的備份與手動指定的 --backup-dir 不符，拒絕覆蓋", "The backup in the uncommitted transaction log does not match --backup-dir; refusing to overwrite"),
                        "uncommitted_backup_dir": str(tx_bdir),
                        "requested_backup_dir": str(target_backup),
                    }, agents_home=agents_home)
            target_backup = tx_bdir
        if target_backup is None:
            target_backup = find_latest_backup(agents_home)
        if target_backup is None:
            return {"ok": False, "mode": "restore", "exit_code": 2, "error": tr("找不到可用的備份目錄", "No usable backup directory found")}
        try:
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
        except BackupManifestError as exc:
            return redact_mapping({
                "ok": False,
                "mode": "restore",
                "applied": False,
                "rollback_incomplete": True,
                "exit_code": 3,
                "error": tr(f"回滾未完成（備份清冊驗證失敗）: {exc}", f"Rollback incomplete (backup manifest verification failed): {exc}"),
            }, agents_home=agents_home)
        except Exception as exc:
            return redact_mapping({
                "ok": False,
                "mode": "restore",
                "applied": False,
                "rollback_incomplete": True,
                "exit_code": 3,
                "error": tr(f"回滾未完成: {exc}", f"Rollback incomplete: {exc}"),
            }, agents_home=agents_home)
        if res.get("ok"):
            _clear_active_tx(agents_home)
        return redact_mapping(res, agents_home=agents_home)

    # 任何寫入模式前：檢查是否有未提交的交易日誌（D13）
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
            "error": tr("上次安裝被中斷，請先改用 restore 模式還原後再繼續", "The previous install was interrupted; run restore mode first, then continue"),
            "uncommitted_transaction": uncommitted,
            "restore_preview": restore_preview,
        }, agents_home=agents_home)

    assert_no_symlink_components(agents_home, anchor=home_dir)

    if mode == "repair":
        _, tok_err = validate_local_token(agents_home)
        if tok_err is not None:
            return redact_mapping({"ok": False, "mode": "repair", "applied": False, "exit_code": 2, "error": tok_err})
        selected = set(selected_clients) if selected_clients else set(KNOWN_CLIENTS)
        for name, dotdir, inst_name in CLIENT_INSTRUCTION_MAP:
            if name not in selected:
                continue
            cdir = home_dir / dotdir
            if cdir.is_dir() and not is_link_or_reparse(cdir):
                inst_file = cdir / inst_name
                if is_link_or_reparse(inst_file):
                    try:
                        rel_target = inst_file.resolve().relative_to(home_dir.resolve())
                        _ = rel_target
                    except ValueError:
                        return redact_mapping({"ok": False, "mode": "repair", "exit_code": 2, "error": tr(f"拒絕符號連結客戶端指令檔: {inst_file}", f"Refusing a symlinked client instruction file: {inst_file}")}, agents_home=agents_home)

        tx_started_at_ns = time.time_ns()
        backup_dir = create_exclusive_backup_dir(agents_home / "backups", str(plan.get("version", "1.3.0")), anchor=home_dir)
        backup_pairs: List[Tuple[Path, Path]] = []
        created_files: List[Path] = []
        created_dirs: List[Path] = []
        if "claude" in selected and not (home_dir / ".claude").exists() and (home_dir / ".claude.json").is_file():
            created_dirs.append(home_dir / ".claude")
        destructive_started = False
        try:
            c_probe = probe_clients(
                home_dir,
                agents_home,
                selected_clients=selected_clients,
                port=port,
                claude_cli_finder=claude_cli_finder,
                claude_runner=claude_runner,
            )
            for target_p, rel_bak in collect_client_write_targets(
                home_dir, agents_home, selected_clients=selected_clients, probe_status=c_probe
            ):
                if target_p.is_file() and not is_link_or_reparse(target_p):
                    bak = backup_dir / rel_bak
                    copy_file_atomic(target_p, bak, src_anchor=home_dir, dst_anchor=backup_dir)
                    backup_pairs.append((bak, target_p))
                elif not target_p.exists() and not is_link_or_reparse(target_p):
                    created_files.append(target_p)

            file_perm_restores = collect_permission_restore_snapshots(
                home_dir, selected_clients=selected_clients
            )
            restore_info = write_restore_artifacts(
                backup_dir,
                backup_pairs=backup_pairs,
                created_files=created_files,
                created_dirs=created_dirs,
                file_perm_restores=file_perm_restores,
                agents_home=agents_home,
                home_dir=home_dir,
                tx_started_at_ns=tx_started_at_ns,
            )
            _write_tx_state(agents_home, backup_dir, state="prepared", mode="repair")
            destructive_started = True
            _write_tx_state(agents_home, backup_dir, state="applying_clients", mode="repair")
            client_res = apply_clients(
                home_dir,
                agents_home,
                apply=True,
                port=port,
                backup_dir=backup_dir,
                on_created_written=lambda cf: _record_created_file_hash(
                    backup_dir, cf, agents_home=agents_home, home_dir=home_dir
                ),
                selected_clients=selected_clients,
                claude_cli_finder=claude_cli_finder,
                claude_runner=claude_runner,
                strict_permissions=strict_permissions,
            )
            if client_res.get("acl_unknown") or client_res.get("exit_code") == 3:
                _write_tx_state(agents_home, backup_dir, state="acl_unknown", mode=mode)
                return redact_mapping({
                    "ok": False,
                    "mode": mode,
                    "status": "acl_unknown",
                    "acl_unknown": True,
                    "applied": False,
                    "rolled_back": False,
                    "rollback_incomplete": True,
                    "exit_code": 3,
                    "error": client_res.get("error") or tr("存取控制處於未知狀態，需人工處理", "Access control is in an unknown state; manual action needed"),
                    "clients": client_res,
                    "restore": restore_info,
                }, agents_home=agents_home)
            if fault_hook:
                fault_hook("after_clients")
            _write_tx_state(agents_home, backup_dir, state="committed", mode="repair")
            _clear_active_tx(agents_home)
            return redact_mapping({
                "ok": True,
                "mode": mode,
                "status": "ok_with_warnings" if client_res.get("ok_with_warnings") else "repaired",
                "applied": True,
                "exit_code": 0,
                "clients": client_res,
                "warnings": client_res.get("warnings", []),
                "attention_needed": client_res.get("attention_needed", []),
                "clients_note": tr("已套用四個客戶端（Claude Code、Codex、Gemini CLI、Antigravity）MCP 接線與全域政策匯入", "Applied MCP wiring and global policy import for four clients (Claude Code, Codex, Gemini CLI, Antigravity)"),
                "restore": restore_info,
            }, agents_home=agents_home)
        except Exception as exc:
            if not destructive_started:
                shutil.rmtree(backup_dir, ignore_errors=True)
                return redact_mapping({
                    "ok": False,
                    "mode": "repair",
                    "applied": False,
                    "rolled_back": False,
                    "rollback_incomplete": False,
                    "no_changes": True,
                    "exit_code": 1,
                    "error": redact_text(tr(f"事前備份失敗（未做任何變更）: {exc}", f"Pre-change backup failed (nothing changed): {exc}"), agents_home=agents_home),
                }, agents_home=agents_home)
            try:
                rb = restore_from_backup(
                    backup_dir,
                    agents_home=agents_home,
                    home_dir=home_dir,
                    apply=True,
                    restart_service=False,
                    claude_cli_finder=claude_cli_finder,
                    claude_runner=claude_runner,
                )
            except Exception as rb_exc:
                rb = {"ok": False, "rollback_incomplete": True, "error": str(rb_exc)}
            if rb.get("ok"):
                _write_tx_state(agents_home, backup_dir, state="rolled_back", mode="repair")
                _clear_active_tx(agents_home)
                return redact_mapping({
                    "ok": False,
                    "mode": "repair",
                    "applied": False,
                    "rolled_back": True,
                    "exit_code": 1,
                    "error": redact_text(str(exc), agents_home=agents_home),
                    "rollback": rb,
                }, agents_home=agents_home)
            return redact_mapping({
                "ok": False,
                "mode": "repair",
                "applied": False,
                "rolled_back": False,
                "rollback_incomplete": True,
                "exit_code": 3,
                "error": redact_text(tr(f"回滾未完成: {exc}", f"Rollback incomplete: {exc}"), agents_home=agents_home),
                "rollback": rb,
            }, agents_home=agents_home)

    # mode in ("new", "upgrade", "update")
    if payload_root is None:
        return {"ok": False, "mode": mode, "exit_code": 2, "error": tr("找不到 payload 目錄，請以 --payload 指定", "Payload directory not found; specify it with --payload")}

    manifest, verified_buffers = load_and_verify_payload_buffers(payload_root)

    usage_target = agents_home if agents_home.exists() else home_dir
    if shutil.disk_usage(usage_target).free < MIN_REQUIRED_FREE_BYTES:
        return {"ok": False, "mode": mode, "exit_code": 2, "error": tr("磁碟可用空間不足（至少需 10 MiB）", "Not enough free disk space (at least 10 MiB needed)")}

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
    for d in skeleton_dirs:
        assert_no_symlink_components(d, anchor=home_dir)

    # D13：唯一允許在交易日誌之前的副作用就是建立備份目錄本身
    agents_existed_before = agents_home.exists()
    backups_root_existed_before = (agents_home / "backups").exists()
    dir_modes_before: List[Tuple[Path, int]] = []
    if os.name != "nt":
        for d in skeleton_dirs:
            if d.is_dir() and not is_link_or_reparse(d):
                dir_modes_before.append((d, d.lstat().st_mode & 0o777))

    tx_started_at_ns = time.time_ns()
    backup_dir = create_exclusive_backup_dir(agents_home / "backups", str(manifest.get("version", "1.3.0")), anchor=home_dir)
    # 注意：agents_home 與 backups 上層目錄因承載 backup_dir 本身，不列入還原時須移除的 created_dirs；
    # 其餘尚未存在的骨架目錄在寫入不可變快照前預先記入 created_dirs，確保硬中斷還原時可完整清理
    created_dirs: List[Path] = [
        d for d in skeleton_dirs
        if d not in (agents_home, agents_home / "backups") and not d.exists()
    ]

    backup_pairs: List[Tuple[Path, Path]] = []
    created_files: List[Path] = []
    svc_opts: Dict[str, Any] = {"agents_home": agents_home, "home_dir": home_dir, "port": port}
    if python_exe is not None:
        svc_opts["python_exe"] = str(python_exe)

    destructive_started = False
    # D12/D13：擷取安裝前狀態快照並建立備份與還原腳本，全部同步到磁碟後才寫第一筆交易日誌
    try:
        service_was_installed, plist_path = _detect_service_registered(home_dir, agents_home, svc_opts, runner)
        service_was_running = bool(checker(port).get("ok")) if service_was_installed else False

        def _backup_if_exists(target: Path, rel_name: str, *, src_anchor: Path = home_dir) -> None:
            if target.is_file() and not is_link_or_reparse(target):
                bak = backup_dir / rel_name
                copy_file_atomic(target, bak, src_anchor=src_anchor, dst_anchor=backup_dir)
                backup_pairs.append((bak, target))

        if plist_path is not None:
            _backup_if_exists(plist_path, f"service/{plist_path.name}")

        created_expected_hashes: Dict[Path, str] = {}
        files_meta: Dict[str, Dict[str, Any]] = manifest["files"]
        for rel in sorted(files_meta.keys()):
            norm_rel = validate_managed_rel_path(rel)
            dst = agents_home / Path(*norm_rel.split("/"))
            assert_no_symlink_components(dst, anchor=home_dir)
            if dst.is_file():
                _backup_if_exists(dst, norm_rel)
            else:
                created_files.append(dst)
                created_expected_hashes[dst] = str(files_meta[rel]["sha256"])

        manifest_dst = agents_home / "scripts" / "payload_manifest.json"
        manifest_out_bytes = (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        if manifest_dst.is_file():
            _backup_if_exists(manifest_dst, "scripts/payload_manifest.json")
        else:
            created_files.append(manifest_dst)
            import hashlib as _hl
            created_expected_hashes[manifest_dst] = _hl.sha256(manifest_out_bytes).hexdigest()

        policy_path = agents_home / "memory" / "privacy_policy.json"
        policy_existed = policy_path.exists()
        policy_out_bytes = (json.dumps(DEFAULT_PRIVACY_POLICY, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        if not policy_existed:
            created_files.append(policy_path)
            import hashlib as _hl2
            created_expected_hashes[policy_path] = _hl2.sha256(policy_out_bytes).hexdigest()

        # 新安裝的預設 AGENTS.md：只在 new 模式且檔案不存在時建立，納入交易（失敗回滾會刪除）
        agents_md_path = agents_home / "AGENTS.md"
        agents_md_bytes: Optional[bytes] = None
        if mode == "new" and default_agents_md is not None and not agents_md_path.exists() and not is_link_or_reparse(agents_md_path):
            assert_no_symlink_components(agents_md_path, anchor=home_dir)
            agents_md_bytes = default_agents_md.encode("utf-8")
            created_files.append(agents_md_path)
            import hashlib as _hl3
            created_expected_hashes[agents_md_path] = _hl3.sha256(agents_md_bytes).hexdigest()

        # nmem 快捷指令（引導式選單）：new／upgrade／update 時建立或更新，納入交易（回滾會移除或還原）
        nmem_path: Optional[Path] = None
        nmem_bytes: Optional[bytes] = None
        if mode in ("new", "upgrade", "update"):
            from .nmem import nmem_paths as _nmem_paths
            _np, _nt = _nmem_paths(home_dir)
            _want = _nt.encode("utf-8")
            if not is_link_or_reparse(_np) and not (_np.exists() and not _np.is_file()):
                _cur = _np.read_bytes() if _np.is_file() else None
                if _cur != _want and (_cur is None or (b"nmem" in _cur and b"memory-mcp-proxy" in _cur)):
                    assert_no_symlink_components(_np, anchor=home_dir)
                    nmem_path, nmem_bytes = _np, _want
                    if _cur is None:
                        for _d in (home_dir / ".local", home_dir / ".local" / "bin"):
                            if not _d.exists() and _d not in created_dirs:
                                created_dirs.append(_d)
                        created_files.append(_np)
                        import hashlib as _hl4
                        created_expected_hashes[_np] = _hl4.sha256(_want).hexdigest()
                    else:
                        _backup_if_exists(_np, f"nmem/{_np.name}")

        token_path = agents_home / "security" / "mcp_proxy.token"
        token_existed = token_path.exists()
        if not token_existed:
            created_files.append(token_path)

        legacy_hub = agents_home / "scripts" / "memory_gateway_hub.py"
        if legacy_hub.is_file() and not is_link_or_reparse(legacy_hub):
            _backup_if_exists(legacy_hub, "scripts/memory_gateway_hub.py")

        for raw_as in plan.get("autostart_to_disable", []):
            ap = Path(raw_as)
            if ap.is_file() and not is_link_or_reparse(ap):
                _backup_if_exists(ap, f"autostart/{ap.name}")

        c_probe = probe_clients(
            home_dir,
            agents_home,
            selected_clients=selected_clients,
            port=port,
            claude_cli_finder=claude_cli_finder,
            claude_runner=claude_runner,
        )
        for target_p, rel_bak in collect_client_write_targets(
            home_dir, agents_home, selected_clients=selected_clients, probe_status=c_probe
        ):
            if target_p.is_file() and not is_link_or_reparse(target_p):
                _backup_if_exists(target_p, rel_bak)
            elif not target_p.exists() and not is_link_or_reparse(target_p):
                created_files.append(target_p)
        selected_set = set(selected_clients) if selected_clients else set(KNOWN_CLIENTS)
        if "claude" in selected_set and not (home_dir / ".claude").exists() and (home_dir / ".claude.json").is_file():
            created_dirs.append(home_dir / ".claude")

        restore_info = write_restore_artifacts(
            backup_dir,
            backup_pairs=backup_pairs,
            created_files=created_files,
            created_expected_hashes=created_expected_hashes,
            created_dirs=created_dirs,
            dir_modes=dir_modes_before,
            agents_home=agents_home,
            home_dir=home_dir,
            service_was_installed=service_was_installed,
            service_was_running=service_was_running,
            tx_started_at_ns=tx_started_at_ns,
        )
        _write_tx_state(agents_home, backup_dir, state="prepared", mode=mode)
        destructive_started = True

        # 全部副作用皆在交易日誌之後執行：建目錄、改權限、停服務、套用、服務、健康檢查、客戶端
        # 注意：快照（backup_manifest.json 與 SNAPSHOT_COMPLETE）一旦寫入即保持不可變，避免中途更新造成不一致
        _write_tx_state(agents_home, backup_dir, state="creating_dirs", mode=mode)
        for d in skeleton_dirs:
            if d not in created_dirs and mkdir_safe(d, anchor=home_dir):
                created_dirs.append(d)
        chmod_safe(agents_home / "conf", 0o700, anchor=home_dir)
        chmod_safe(agents_home / "security", 0o700, anchor=home_dir)
        _write_tx_state(agents_home, backup_dir, state="prepared", mode=mode)

        old_stopped_pid: Optional[int] = None
        if service_was_installed and service_was_running:
            _write_tx_state(agents_home, backup_dir, state="stopping_service", mode=mode)
            stop_res = runner("stop", svc_opts)
            if not stop_res.get("ok"):
                raise RuntimeError(tr(f"停止現有服務失敗: {stop_res.get('error', 'unknown')}", f"Failed to stop the existing service: {stop_res.get('error', 'unknown')}"))
            old_stopped_pid = stop_res.get("stopped_pid") or stop_res.get("pid")
            if service_runner is None and old_stopped_pid is not None and not _wait_port_released(port, timeout_seconds=3.0):
                raise RuntimeError(tr(f"停止服務後連接埠 {port} 仍被舊行程占用，中止更新並回滾", f"Port {port} is still held by the old process after stopping; aborting and rolling back"))

        if fault_hook:
            fault_hook("before_write")

        _write_tx_state(agents_home, backup_dir, state="applying_files", mode=mode)
        for rel, meta in files_meta.items():
            norm_rel = validate_managed_rel_path(rel)
            dst = agents_home / Path(*norm_rel.split("/"))
            mode_val = int(str(meta.get("mode", "0644")), 8)
            atomic_write_bytes(dst, verified_buffers[norm_rel], anchor=home_dir, mode=mode_val)

        atomic_write_bytes(
            manifest_dst,
            (json.dumps(manifest, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
            anchor=home_dir,
            mode=0o644,
        )

        if not policy_existed:
            atomic_write_bytes(
                policy_path,
                (json.dumps(DEFAULT_PRIVACY_POLICY, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
                anchor=home_dir,
                mode=0o644,
            )
            _record_created_file_hash(backup_dir, policy_path, agents_home=agents_home, home_dir=home_dir)

        if agents_md_bytes is not None:
            atomic_write_bytes(agents_md_path, agents_md_bytes, anchor=home_dir, mode=0o644)
            _record_created_file_hash(backup_dir, agents_md_path, agents_home=agents_home, home_dir=home_dir)

        if nmem_path is not None and nmem_bytes is not None:
            nmem_path.parent.mkdir(parents=True, exist_ok=True)
            atomic_write_bytes(nmem_path, nmem_bytes, anchor=home_dir, mode=0o644 if nmem_path.suffix == ".cmd" else 0o755)
            _record_created_file_hash(backup_dir, nmem_path, agents_home=agents_home, home_dir=home_dir)

        autostart_removed: List[str] = []
        for raw_as in plan.get("autostart_to_disable", []):
            ap = Path(raw_as)
            if ap.is_file() and not is_link_or_reparse(ap):
                unlink_safe(ap, anchor=home_dir)
                autostart_removed.append(str(ap))

        if fault_hook:
            fault_hook("after_write")

        _write_tx_state(agents_home, backup_dir, state="installing_service", mode=mode)
        tok_res = runner("ensure-token", svc_opts)
        if not token_existed and token_path.is_file() and not is_link_or_reparse(token_path):
            _record_created_file_hash(backup_dir, token_path, agents_home=agents_home, home_dir=home_dir)
        if not tok_res.get("ok"):
            raise RuntimeError(tr(f"服務步驟 ensure-token 失敗: {tok_res.get('error', 'unknown')}", f"Service step ensure-token failed: {tok_res.get('error', 'unknown')}"))

        inst_opts = {**svc_opts, "preserve_existing_definition": bool(service_was_installed)}
        inst_res = runner("install", inst_opts)
        if not inst_res.get("ok"):
            raise RuntimeError(tr(f"服務步驟 install 失敗: {inst_res.get('error', 'unknown')}", f"Service step install failed: {inst_res.get('error', 'unknown')}"))

        _write_tx_state(agents_home, backup_dir, state="starting_service", mode=mode)
        if fault_hook:
            fault_hook("before_start")
        start_res = runner("start", svc_opts)
        if not start_res.get("ok"):
            raise RuntimeError(tr(f"服務步驟 start 失敗: {start_res.get('error', 'unknown')}", f"Service step start failed: {start_res.get('error', 'unknown')}"))

        _write_tx_state(agents_home, backup_dir, state="verifying", mode=mode)
        if fault_hook:
            fault_hook("before_health")
        health = wait_for_health(
            port,
            timeout_seconds=wait_health_seconds,
            health_checker=checker,
        )
        if not health.get("ok"):
            raise RuntimeError(tr(f"Proxy 健康檢查逾時或失敗: {health.get('error', 'unknown')}", f"Proxy health check timed out or failed: {health.get('error', 'unknown')}"))
        if old_stopped_pid is not None and start_res.get("pid") is not None:
            try:
                if int(start_res["pid"]) == int(old_stopped_pid):
                    raise RuntimeError(tr("新行程 PID 與停止前相同，疑似仍為舊行程", "The new process PID equals the old one; the old process may still be running"))
            except (TypeError, ValueError):
                pass
        expected_ver = manifest.get("version")
        running_ver = health.get("version")
        if expected_ver and running_ver and str(running_ver) != str(expected_ver):
            raise RuntimeError(tr(f"健康檢查回報版本 ({running_ver}) 與套用版本 ({expected_ver}) 不符，疑似仍為舊行程", f"Health check reports version ({running_ver}) but ({expected_ver}) was applied; the old process may still be running"))
        expected_code_sha = (
            (manifest.get("files") or {}).get("scripts/memory_mcp_proxy.py", {}).get("sha256")
            if isinstance(manifest, dict)
            else None
        )
        # 與上方版本比對一致：健康回應完全沒有身分資訊（無 version）時無從判定，略過；
        # 有 version 卻無指紋者即 INST-07 之前的舊版行程，判定失敗。
        if expected_code_sha and (running_ver or health.get("code_sha256")):
            running_code_sha = health.get("code_sha256")
            if not running_code_sha:
                raise RuntimeError(tr("健康檢查未回傳程式碼指紋 (code_sha256)，疑似仍為舊版行程", "Health check returned no code fingerprint (code_sha256); an old version may still be running"))
            if str(running_code_sha).lower() != str(expected_code_sha).lower():
                raise RuntimeError(tr("健康檢查程式碼指紋與套用清冊不符，疑似仍為舊行程", "Health check code fingerprint does not match the applied manifest; the old process may still be running"))

        client_res = apply_clients(
            home_dir,
            agents_home,
            apply=True,
            port=port,
            backup_dir=backup_dir,
            on_created_written=lambda cf: _record_created_file_hash(
                backup_dir, cf, agents_home=agents_home, home_dir=home_dir
            ),
            selected_clients=selected_clients,
            claude_cli_finder=claude_cli_finder,
            claude_runner=claude_runner,
            strict_permissions=strict_permissions,
        )
        if not client_res.get("ok"):
            raise RuntimeError(str(client_res.get("error") or tr("客戶端接線失敗", "Client wiring failed")))

        if strict_permissions and plan.get("permission_tightening_plan"):
            import stat as _stat

            acl_records = []
            for item in plan.get("permission_tightening_plan", []):
                raw_p = item.get("path")
                if not raw_p:
                    continue
                tp = Path(str(raw_p))
                if not tp.is_file() or is_link_or_reparse(tp):
                    continue
                is_win = win32_override if win32_override is not None else (os.name == "nt")
                if not is_win:
                    orig_mode = _stat.S_IMODE(tp.stat().st_mode)
                    acl_records.append({"path": str(tp), "posix_mode": orig_mode})
                    (backup_dir / "acl_backup.json").write_text(
                        json.dumps(acl_records, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
                    )
                    os.chmod(tp, 0o600)
                    if _stat.S_IMODE(tp.stat().st_mode) & 0o077 != 0:
                        raise RuntimeError(tr(f"嚴格權限收緊驗證失敗: {tp}", f"Strict permission tightening failed verification: {tp}"))
                else:
                    from .script_builders import (
                        build_acl_remove_sid_script,
                        build_acl_restore_sddl_script,
                        build_acl_save_sddl_script,
                        build_acl_sid_query_script,
                    )

                    def _run_ps(script: str) -> Tuple[int, str, str]:
                        if powershell_runner is not None:
                            return powershell_runner(script)
                        p = subprocess.run(
                            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
                            capture_output=True,
                            text=True,
                            check=False,
                        )
                        return p.returncode, p.stdout, p.stderr

                    rc_s, out_s, err_s = _run_ps(build_acl_save_sddl_script(str(tp)))
                    if rc_s != 0 or not (out_s or "").strip():
                        raise RuntimeError(tr(f"保存 Windows SDDL 失敗: {err_s.strip()}", f"Failed to save Windows SDDL: {err_s.strip()}"))
                    orig_sddl = out_s.strip()
                    acl_records.append({"path": str(tp), "sddl": orig_sddl})
                    (backup_dir / "acl_backup.json").write_text(
                        json.dumps(acl_records, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
                    )
                    from .clients import _extract_excess_allow_sids

                    rc_inh, _, err_inh = _run_ps(f'icacls "{str(tp)}" /inheritance:d')
                    if rc_inh != 0:
                        raise RuntimeError(tr(f"停用 Windows ACL 繼承失敗: {err_inh.strip()}", f"Failed to disable Windows ACL inheritance: {err_inh.strip()}"))
                    rc_q, out_q, err_q = _run_ps(build_acl_sid_query_script(str(tp)))
                    if rc_q != 0:
                        raise RuntimeError(tr(f"查詢 Windows ACL SID 失敗: {err_q.strip()}", f"Failed to query Windows ACL SIDs: {err_q.strip()}"))
                    excess_sids = _extract_excess_allow_sids(out_q)
                    for sid in excess_sids:
                        rc_r, _, err_r = _run_ps(build_acl_remove_sid_script(str(tp), sid))
                        if rc_r != 0:
                            raise RuntimeError(tr(f"移除 Windows ACL SID ({sid}) 失敗: {err_r.strip()}", f"Failed to remove Windows ACL SID ({sid}): {err_r.strip()}"))
                    rc_v, out_v, err_v = _run_ps(build_acl_sid_query_script(str(tp)))
                    if rc_v != 0:
                        raise RuntimeError(tr(f"驗證 Windows ACL 失敗: {err_v.strip()}", f"Failed to verify Windows ACL: {err_v.strip()}"))
                    rem = _extract_excess_allow_sids(out_v)
                    if rem:
                        raise RuntimeError(tr(f"嚴格權限收緊驗證失敗，仍含過寬 SID: {rem}", f"Strict permission tightening failed verification; overly broad SIDs remain: {rem}"))

        _write_tx_state(agents_home, backup_dir, state="committed", mode=mode)
        _clear_active_tx(agents_home)

        return redact_mapping({
            "ok": True,
            "mode": mode,
            "status": "ok_with_warnings" if client_res.get("ok_with_warnings") else "applied",
            "applied": True,
            "exit_code": 0,
            "version": manifest.get("version"),
            "agents_home": str(agents_home),
            "files_written": len(files_meta),
            "agents_md_created": agents_md_bytes is not None,
            "autostart_removed": autostart_removed,
            "health": health,
            "clients": client_res,
            "warnings": client_res.get("warnings", []),
            "attention_needed": client_res.get("attention_needed", []),
            "restore": restore_info,
        }, agents_home=agents_home)
    except Exception as exc:
        if not destructive_started:
            shutil.rmtree(backup_dir, ignore_errors=True)
            return redact_mapping({
                "ok": False,
                "mode": mode,
                "applied": False,
                "rolled_back": False,
                "rollback_incomplete": False,
                "no_changes": True,
                "exit_code": 1,
                "error": redact_text(tr(f"事前備份失敗（未做任何變更）: {exc}", f"Pre-change backup failed (nothing changed): {exc}"), agents_home=agents_home),
            }, agents_home=agents_home)
        acl_rollback_errors: List[str] = []
        acl_bk = backup_dir / "acl_backup.json"
        if acl_bk.is_file():
            try:
                for rec in json.loads(acl_bk.read_text(encoding="utf-8")):
                    rp = Path(str(rec.get("path", "")))
                    if not rp.is_file():
                        continue
                    is_win_rb = win32_override if win32_override is not None else (os.name == "nt")
                    if not is_win_rb and rec.get("posix_mode") is not None:
                        os.chmod(rp, int(rec["posix_mode"]))
                    elif is_win_rb and rec.get("sddl"):
                        from .script_builders import build_acl_restore_sddl_script

                        rst_script = build_acl_restore_sddl_script(str(rp), str(rec["sddl"]))
                        if powershell_runner is not None:
                            rc_rb, _, err_rb = powershell_runner(rst_script)
                        else:
                            prb = subprocess.run(
                                ["powershell", "-NoProfile", "-NonInteractive", "-Command", rst_script],
                                capture_output=True,
                                text=True,
                                check=False,
                            )
                            rc_rb, err_rb = prb.returncode, prb.stderr
                        if rc_rb != 0:
                            acl_rollback_errors.append(tr(f"Windows SDDL 還原失敗 ({rp}): {err_rb.strip()}", f"Failed to restore Windows SDDL ({rp}): {err_rb.strip()}"))
            except OSError as acl_exc:
                acl_rollback_errors.append(tr(f"ACL 還原失敗: {acl_exc}", f"ACL restore failed: {acl_exc}"))
        try:
            rollback_res = restore_from_backup(
                backup_dir,
                agents_home=agents_home,
                home_dir=home_dir,
                apply=True,
                service_runner=runner,
                health_checker=checker,
                restart_service=True,
                port=port,
                claude_cli_finder=claude_cli_finder,
                claude_runner=claude_runner,
            )
            if acl_rollback_errors and isinstance(rollback_res, dict):
                rollback_res["acl_rollback_errors"] = acl_rollback_errors
                rollback_res["ok"] = False
                rollback_res["rollback_incomplete"] = True
        except Exception as rb_exc:
            rollback_res = {"ok": False, "rollback_incomplete": True, "error": str(rb_exc)}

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
                "error": redact_text(str(exc), agents_home=agents_home),
                "rollback": rollback_res,
                "restore": restore_info if "restore_info" in locals() else None,
            }, agents_home=agents_home)
        return redact_mapping({
            "ok": False,
            "mode": mode,
            "applied": False,
            "rolled_back": False,
            "rollback_incomplete": True,
            "exit_code": 3,
            "error": redact_text(tr(f"回滾未完成: {exc}", f"Rollback incomplete: {exc}"), agents_home=agents_home),
            "rollback": rollback_res,
            "restore": restore_info if "restore_info" in locals() else None,
        }, agents_home=agents_home)
