"""備份、交易清冊驗證與還原模組（含 D3 獨佔備份目錄、D5 誠實回滾與可獨立執行的 .sh / .ps1）。"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import secrets
import shlex
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .fs_ops import atomic_write_bytes, chmod_safe, copy_file_atomic, mkdir_safe, read_file_once, rmdir_safe, unlink_safe
from .policy import (
    PolicyViolationError,
    assert_no_symlink_components,
    is_protected_rel_path,
    is_whitelisted_rel_path,
    normalize_rel_path,
)

ALLOWED_CREATED_PROTECTED_EXCEPTIONS = frozenset({
    "memory/privacy_policy.json",
    "security/mcp_proxy.token",
})
ALLOWED_HOME_CREATED_TARGETS = frozenset({
    ".claude/claude.md",
    ".codex/agents.md",
    ".gemini/gemini.md",
    "library/launchagents/com.agents.memory-mcp-proxy.plist",
})


class BackupManifestError(RuntimeError):
    """備份清冊遺失、遭竄改或包含非法路徑時拋出。"""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def create_exclusive_backup_dir(backups_root: Path, version: str, *, anchor: Path) -> Path:
    """D3：建立含版本、微秒時間、PID 與隨機片段的獨佔備份目錄，絕不覆蓋既有備份。"""
    mkdir_safe(backups_root, anchor=anchor)
    for _ in range(16):
        ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        rand_hex = secrets.token_hex(4)
        cand = backups_root / f"installer-{version}-{ts}-{os.getpid()}-{rand_hex}"
        try:
            assert_no_symlink_components(cand, anchor=anchor)
            cand.mkdir(parents=False, exist_ok=False)
            return cand
        except FileExistsError:
            continue
    raise RuntimeError("無法建立獨佔備份目錄（重試次數已達上限）")


def _resolve_scope_rel(target: Path, *, agents_home: Path, home_dir: Path) -> Tuple[str, str]:
    if target != agents_home:
        try:
            rel = target.relative_to(agents_home)
            return "agents_home", normalize_rel_path(rel.as_posix())
        except ValueError:
            pass
    rel = target.relative_to(home_dir)
    return "home_dir", normalize_rel_path(rel.as_posix())


def write_restore_artifacts(
    backup_dir: Path,
    *,
    backup_pairs: Sequence[Tuple[Path, Path]],
    created_files: Sequence[Path] = (),
    created_dirs: Sequence[Path] = (),
    dir_modes: Optional[Sequence[Tuple[Path, int]]] = None,
    agents_home: Path,
    home_dir: Optional[Path] = None,
    service_was_installed: bool = False,
    service_was_running: bool = False,
    service_installed_by_tx: bool = False,
) -> Dict[str, str]:
    """寫入純相對路徑的 backup_manifest.json、backup_manifest.sha256 與 restore.sh / restore.ps1。"""
    resolved_home = home_dir or agents_home.parent
    mkdir_safe(backup_dir, anchor=agents_home)

    restores: List[Dict[str, str]] = []
    sh_lines = ["#!/usr/bin/env bash", "set -euo pipefail"]
    ps_lines = ["$ErrorActionPreference = 'Stop'"]

    for bak_path, orig_path in backup_pairs:
        rel_bak = normalize_rel_path(bak_path.relative_to(backup_dir).as_posix())
        scope, target_rel = _resolve_scope_rel(orig_path, agents_home=agents_home, home_dir=resolved_home)
        bak_bytes, bak_sha = read_file_once(bak_path, anchor=backup_dir)
        restores.append({
            "backup": rel_bak,
            "scope": scope,
            "target": target_rel,
            "sha256": bak_sha,
        })

        q_bak = shlex.quote(str(bak_path))
        q_orig = shlex.quote(str(orig_path))
        q_parent = shlex.quote(str(orig_path.parent))
        sh_lines.append(f"mkdir -p {q_parent}")
        sh_lines.append(f"cp -p {q_bak} {q_orig}")

        ps_parent = str(orig_path.parent).replace("'", "''")
        ps_bak = str(bak_path).replace("'", "''")
        ps_orig = str(orig_path).replace("'", "''")
        ps_lines.append(f"New-Item -ItemType Directory -Force -Path '{ps_parent}' | Out-Null")
        ps_lines.append(f"Copy-Item -LiteralPath '{ps_bak}' -Destination '{ps_orig}' -Force")

    created_entries: List[Dict[str, Any]] = []
    for created in created_files:
        scope, target_rel = _resolve_scope_rel(created, agents_home=agents_home, home_dir=resolved_home)
        entry: Dict[str, Any] = {"scope": scope, "target": target_rel}
        if created.is_file() and not created.is_symlink():
            try:
                _, c_sha = read_file_once(created, anchor=resolved_home)
                entry["created_sha256"] = c_sha
            except Exception:
                pass
        created_entries.append(entry)
        q_created = shlex.quote(str(created))
        sh_lines.append(f"rm -f {q_created}")
        ps_created = str(created).replace("'", "''")
        ps_lines.append(f"if (Test-Path -LiteralPath '{ps_created}') {{ Remove-Item -LiteralPath '{ps_created}' -Force }}")

    created_dir_entries: List[Dict[str, str]] = []
    for cdir in created_dirs:
        scope, target_rel = _resolve_scope_rel(cdir, agents_home=agents_home, home_dir=resolved_home)
        created_dir_entries.append({"scope": scope, "target": target_rel})
        sh_lines.append(f"rmdir {shlex.quote(str(cdir))} 2>/dev/null || true")

    dir_mode_entries: List[Dict[str, Any]] = []
    for dpath, dmode in (dir_modes or ()):
        scope, target_rel = _resolve_scope_rel(dpath, agents_home=agents_home, home_dir=resolved_home)
        dir_mode_entries.append({"scope": scope, "target": target_rel, "mode": dmode})
        sh_lines.append(f"if [ -d {shlex.quote(str(dpath))} ]; then chmod {oct(dmode)[2:]} {shlex.quote(str(dpath))}; fi")

    sh_lines.append('echo "已從備份還原"')
    ps_lines.append("Write-Output 'Restore completed.'")

    manifest_data = {
        "version": 2,
        "service_was_installed": service_was_installed,
        "service_was_running": service_was_running,
        "service_installed_by_tx": service_installed_by_tx,
        "restores": restores,
        "created_files": created_entries,
        "created_dirs": created_dir_entries,
        "dir_modes": dir_mode_entries,
    }
    manifest_bytes = (json.dumps(manifest_data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    manifest_sha = _sha256_bytes(manifest_bytes)

    manifest_path = backup_dir / "backup_manifest.json"
    sha_path = backup_dir / "backup_manifest.sha256"
    sh_path = backup_dir / "restore.sh"
    ps_path = backup_dir / "restore.ps1"

    atomic_write_bytes(manifest_path, manifest_bytes, anchor=backup_dir, mode=0o644)
    atomic_write_bytes(sha_path, (manifest_sha + "\n").encode("utf-8"), anchor=backup_dir, mode=0o644)
    atomic_write_bytes(sh_path, ("\n".join(sh_lines) + "\n").encode("utf-8"), anchor=backup_dir, mode=0o755)
    atomic_write_bytes(ps_path, ("\n".join(ps_lines) + "\n").encode("utf-8"), anchor=backup_dir, mode=0o644)

    return {
        "manifest": str(manifest_path),
        "manifest_sha256": manifest_sha,
        "restore_sh": str(sh_path),
        "restore_ps1": str(ps_path),
    }


def find_latest_backup(agents_home: Path) -> Optional[Path]:
    """尋找最近一次的備份目錄（<agents_home>/backups/installer-*）。"""
    backups_root = agents_home / "backups"
    if not backups_root.is_dir() or backups_root.is_symlink():
        return None
    candidates = [
        p for p in backups_root.iterdir()
        if p.is_dir() and not p.is_symlink() and p.name.startswith("installer-") and (p / "backup_manifest.json").is_file()
    ]
    if not candidates:
        return None
    candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    return candidates[0]


def _validate_manifest_entry_target(
    scope: str,
    target_rel: str,
    *,
    agents_home: Path,
    home_dir: Path,
    is_created_file: bool = False,
    is_created_dir: bool = False,
) -> Tuple[Path, str]:
    if scope not in ("agents_home", "home_dir"):
        raise BackupManifestError(f"備份清冊含無效 scope: {scope!r}")
    norm_rel = normalize_rel_path(target_rel)
    low = norm_rel.lower()

    if scope == "agents_home":
        if is_created_file:
            if low not in ALLOWED_CREATED_PROTECTED_EXCEPTIONS and not is_whitelisted_rel_path(norm_rel):
                raise BackupManifestError(f"新建清單含不允許的路徑: {norm_rel!r}")
        elif not is_created_dir:
            if is_protected_rel_path(norm_rel):
                raise BackupManifestError(f"備份清冊試圖還原或修改受保護路徑: {norm_rel!r}")
    else:
        # home_dir 範圍同樣套用保護清單檢查，禁止藉 home_dir 繞過對 .agents 受保護檔的保護
        if low.startswith(".agents/"):
            sub_rel = norm_rel[len(".agents/"):]
            if is_protected_rel_path(sub_rel):
                raise BackupManifestError(f"備份清冊試圖透過家目錄範圍存取受保護路徑: {norm_rel!r}")
        if is_created_file and low not in ALLOWED_HOME_CREATED_TARGETS:
            raise BackupManifestError(f"家目錄範圍新建清單含不允許的路徑: {norm_rel!r}")

    base = agents_home if scope == "agents_home" else home_dir
    target = base / Path(*norm_rel.split("/"))
    assert_no_symlink_components(target, anchor=base)
    return target, low


def load_and_validate_backup_manifest(
    backup_dir: Path,
    *,
    agents_home: Path,
    home_dir: Path,
) -> Dict[str, Any]:
    """載入並驗證 backup_manifest.json 的雜湊、備份檔雜湊與每一筆相對路徑安全邊界。"""
    assert_no_symlink_components(backup_dir, anchor=agents_home)
    manifest_path = backup_dir / "backup_manifest.json"
    sha_path = backup_dir / "backup_manifest.sha256"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise BackupManifestError(f"找不到備份清冊: {manifest_path}")
    if sha_path.is_symlink() or not sha_path.is_file():
        raise BackupManifestError(f"找不到備份清冊雜湊檔: {sha_path}")

    manifest_bytes, _ = read_file_once(manifest_path, anchor=backup_dir)
    expected_sha = read_file_once(sha_path, anchor=backup_dir)[0].decode("utf-8").strip()
    if _sha256_bytes(manifest_bytes) != expected_sha:
        raise BackupManifestError("備份清冊雜湊驗證失敗（檔案可能遭竄改），拒絕還原")

    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupManifestError(f"無法解析備份清冊: {exc}") from exc

    if not isinstance(manifest, dict):
        raise BackupManifestError("備份清冊結構無效")

    validated_restores: List[Tuple[Path, Path, Optional[str]]] = []
    for item in manifest.get("restores", []):
        if not isinstance(item, dict):
            raise BackupManifestError("備份清冊 restores 項目格式錯誤")
        bak_rel = normalize_rel_path(str(item.get("backup", "")))
        bak_path = backup_dir / Path(*bak_rel.split("/"))
        assert_no_symlink_components(bak_path, anchor=backup_dir)
        if not bak_path.is_file():
            raise BackupManifestError(f"備份檔遺失: {bak_rel}")
        expected_bak_sha = item.get("sha256")
        if not isinstance(expected_bak_sha, str) or len(expected_bak_sha) != 64:
            raise BackupManifestError(f"備份項目缺少有效 sha256: {bak_rel}")
        try:
            read_file_once(bak_path, anchor=backup_dir, expected_sha256=expected_bak_sha)
        except PolicyViolationError as exc:
            raise BackupManifestError(f"備份檔雜湊驗證失敗（{bak_rel}）: {exc}") from exc

        target, _ = _validate_manifest_entry_target(
            str(item.get("scope", "")),
            str(item.get("target", "")),
            agents_home=agents_home,
            home_dir=home_dir,
        )
        validated_restores.append((bak_path, target, expected_bak_sha))

    validated_created_files: List[Tuple[Path, Optional[str], bool]] = []
    for item in manifest.get("created_files", []):
        if not isinstance(item, dict):
            raise BackupManifestError("備份清冊 created_files 項目格式錯誤")
        target, low = _validate_manifest_entry_target(
            str(item.get("scope", "")),
            str(item.get("target", "")),
            agents_home=agents_home,
            home_dir=home_dir,
            is_created_file=True,
        )
        require_hash_match = (
            str(item.get("scope", "")) == "agents_home" and low in ALLOWED_CREATED_PROTECTED_EXCEPTIONS
        )
        created_sha = item.get("created_sha256") if isinstance(item.get("created_sha256"), str) else None
        validated_created_files.append((target, created_sha, require_hash_match))

    validated_created_dirs: List[Path] = []
    for item in manifest.get("created_dirs", []):
        if not isinstance(item, dict):
            raise BackupManifestError("備份清冊 created_dirs 項目格式錯誤")
        target, _ = _validate_manifest_entry_target(
            str(item.get("scope", "")),
            str(item.get("target", "")),
            agents_home=agents_home,
            home_dir=home_dir,
            is_created_dir=True,
        )
        validated_created_dirs.append(target)

    validated_dir_modes: List[Tuple[Path, int]] = []
    for item in manifest.get("dir_modes", []):
        if not isinstance(item, dict) or not isinstance(item.get("mode"), int):
            raise BackupManifestError("備份清冊 dir_modes 項目格式錯誤")
        target, _ = _validate_manifest_entry_target(
            str(item.get("scope", "")),
            str(item.get("target", "")),
            agents_home=agents_home,
            home_dir=home_dir,
            is_created_dir=True,
        )
        validated_dir_modes.append((target, int(item["mode"])))

    return {
        "service_was_installed": bool(manifest.get("service_was_installed", False)),
        "service_was_running": bool(manifest.get("service_was_running", False)),
        "service_installed_by_tx": bool(manifest.get("service_installed_by_tx", False)),
        "restores": validated_restores,
        "created_files": validated_created_files,
        "created_dirs": validated_created_dirs,
        "dir_modes": validated_dir_modes,
    }


def restore_from_backup(
    backup_dir: Path,
    *,
    agents_home: Path,
    home_dir: Optional[Path] = None,
    apply: bool = False,
    service_runner: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None,
    health_checker: Optional[Callable[[int], Dict[str, Any]]] = None,
    restart_service: bool = True,
    port: int = 49210,
) -> Dict[str, Any]:
    """D11/D12：依備份目錄驗證並完整還原檔案、目錄權限、新建資源與服務原狀；任一步失敗即誠實回報未完成（exit_code 3）。"""
    resolved_home = home_dir or agents_home.parent
    validated = load_and_validate_backup_manifest(backup_dir, agents_home=agents_home, home_dir=resolved_home)
    restores: List[Tuple[Path, Path, Optional[str]]] = validated["restores"]
    created_files: List[Tuple[Path, Optional[str], bool]] = validated["created_files"]
    created_dirs: List[Path] = validated["created_dirs"]
    dir_modes: List[Tuple[Path, int]] = validated["dir_modes"]
    service_was_installed: bool = validated["service_was_installed"]
    service_was_running: bool = validated["service_was_running"]
    service_installed_by_tx: bool = validated["service_installed_by_tx"]

    if not apply:
        return {
            "ok": True,
            "mode": "restore",
            "applied": False,
            "backup_dir": str(backup_dir),
            "files_to_restore": [str(target) for _, target, _ in restores],
            "files_to_remove": [str(p) for p, _, _ in created_files],
            "dirs_to_remove": [str(p) for p in created_dirs],
            "will_restore_service": service_was_installed,
            "will_restart_service": service_was_installed and service_was_running,
            "will_uninstall_new_service": service_installed_by_tx and not service_was_installed,
        }

    completed_steps: List[str] = []
    failed_steps: List[str] = []
    svc_opts = {"agents_home": agents_home, "home_dir": resolved_home, "port": port}
    restored_paths: List[str] = []
    removed_paths: List[str] = []
    restarted = False

    try:
        # 1. 停止新服務（若存在管理腳本）
        if service_runner is not None and (agents_home / "scripts" / "manage_memory_mcp_proxy.py").is_file():
            try:
                stop_res = service_runner("stop", svc_opts)
                if stop_res.get("ok"):
                    completed_steps.append("stop_service")
                else:
                    failed_steps.append(f"stop_service: {stop_res.get('error', 'failed')}")
            except Exception as exc:
                failed_steps.append(f"stop_service: {exc}")

        # 2. 若原本未註冊服務但本次交易曾註冊，解除新服務註冊
        if service_runner is not None and service_installed_by_tx and not service_was_installed:
            if (agents_home / "scripts" / "manage_memory_mcp_proxy.py").is_file():
                try:
                    un_res = service_runner("uninstall", svc_opts)
                    if un_res.get("ok"):
                        completed_steps.append("uninstall_new_service")
                    else:
                        failed_steps.append(f"uninstall_new_service: {un_res.get('error', 'failed')}")
                except Exception as exc:
                    failed_steps.append(f"uninstall_new_service: {exc}")

        # 3. 還原被覆寫的檔案（經由 fs_ops 單一出口＋備份 SHA256 驗證）
        for bak, target, expected_bak_sha in restores:
            try:
                copy_file_atomic(
                    bak,
                    target,
                    src_anchor=backup_dir,
                    dst_anchor=resolved_home,
                    expected_sha256=expected_bak_sha,
                )
                restored_paths.append(str(target))
            except Exception as exc:
                failed_steps.append(f"restore_file({target}): {exc}")
        if restores and not any(s.startswith("restore_file(") for s in failed_steps):
            completed_steps.append("restore_files")

        # 4. 刪除本次新建的檔案（token/policy 須雜湊相符才刪，避免誤刪使用者後續修改）
        for cpath, created_sha, require_hash_match in created_files:
            try:
                if not cpath.exists():
                    continue
                if require_hash_match:
                    if not created_sha:
                        continue
                    _, cur_sha = read_file_once(cpath, anchor=resolved_home)
                    if cur_sha != created_sha:
                        continue
                if unlink_safe(cpath, anchor=resolved_home):
                    removed_paths.append(str(cpath))
            except Exception as exc:
                failed_steps.append(f"remove_created_file({cpath}): {exc}")
        if created_files and not any(s.startswith("remove_created_file(") for s in failed_steps):
            completed_steps.append("remove_created_files")

        # 5. 還原目錄權限與移除本次新建的空目錄
        for dpath, dmode in dir_modes:
            try:
                chmod_safe(dpath, dmode, anchor=resolved_home)
            except Exception as exc:
                failed_steps.append(f"restore_dir_mode({dpath}): {exc}")
        if dir_modes and not any(s.startswith("restore_dir_mode(") for s in failed_steps):
            completed_steps.append("restore_dir_modes")

        for cdir in sorted(created_dirs, key=lambda p: len(p.parts), reverse=True):
            rmdir_safe(cdir, anchor=resolved_home)

        # 6. 依安裝前快照還原服務註冊與執行狀態
        if service_was_installed and service_runner is not None:
            if (agents_home / "scripts" / "manage_memory_mcp_proxy.py").is_file():
                try:
                    inst_res = service_runner("install", svc_opts)
                    if not inst_res.get("ok"):
                        failed_steps.append(f"reinstall_old_service: {inst_res.get('error', 'failed')}")
                    else:
                        completed_steps.append("reinstall_old_service")
                        if restart_service and service_was_running:
                            start_res = service_runner("start", svc_opts)
                            if not start_res.get("ok"):
                                failed_steps.append(f"restart_old_service: {start_res.get('error', 'failed')}")
                            else:
                                completed_steps.append("restart_old_service")
                                if health_checker is not None:
                                    h_res = health_checker(port)
                                    if h_res.get("ok"):
                                        restarted = True
                                        completed_steps.append("verify_old_health")
                                    else:
                                        failed_steps.append(f"verify_old_health: {h_res.get('error', 'unhealthy')}")
                                else:
                                    restarted = True
                except Exception as exc:
                    failed_steps.append(f"restore_old_service: {exc}")
            else:
                failed_steps.append("restore_old_service: manage_memory_mcp_proxy.py missing after restore")
    except Exception as exc:
        failed_steps.append(f"unexpected_restore_error: {exc}")

    if failed_steps:
        return {
            "ok": False,
            "mode": "restore",
            "applied": True,
            "rollback_incomplete": True,
            "exit_code": 3,
            "backup_dir": str(backup_dir),
            "completed_steps": completed_steps,
            "failed_steps": failed_steps,
            "restored_files": restored_paths,
            "removed_files": removed_paths,
            "service_restarted": restarted,
            "error": "回滾未完成，請依備份位置人工處理",
        }

    return {
        "ok": True,
        "mode": "restore",
        "applied": True,
        "rollback_incomplete": False,
        "exit_code": 0,
        "backup_dir": str(backup_dir),
        "completed_steps": completed_steps,
        "restored_files": restored_paths,
        "removed_files": removed_paths,
        "service_restarted": restarted,
    }
