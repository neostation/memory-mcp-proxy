"""備份與還原模組（備份清冊僅存相對路徑＋雜湊驗證，並產出可獨立執行的 .sh / .ps1 還原腳本）。"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shlex
import tempfile
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .policy import (
    PolicyViolationError,
    assert_no_symlink_components,
    is_protected_rel_path,
    normalize_rel_path,
)


class BackupManifestError(RuntimeError):
    """備份清冊遺失、遭竄改或包含非法路徑時拋出。"""


def _atomic_write_bytes(target: Path, data: bytes, *, mode: Optional[int] = None) -> None:
    if target.is_symlink():
        raise PolicyViolationError(f"拒絕寫入符號連結目標: {target}")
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


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _resolve_scope_rel(target: Path, *, agents_home: Path, home_dir: Path) -> Tuple[str, str]:
    try:
        rel = target.relative_to(agents_home)
        return "agents_home", normalize_rel_path(rel.as_posix())
    except ValueError:
        rel = target.relative_to(home_dir)
        return "home_dir", normalize_rel_path(rel.as_posix())


def write_restore_artifacts(
    backup_dir: Path,
    *,
    backup_pairs: Sequence[Tuple[Path, Path]],
    created_files: Sequence[Path] = (),
    created_dirs: Sequence[Path] = (),
    agents_home: Path,
    home_dir: Optional[Path] = None,
) -> Dict[str, str]:
    """寫入純相對路徑的 backup_manifest.json、backup_manifest.sha256 與 restore.sh / restore.ps1。"""
    resolved_home = home_dir or agents_home.parent
    assert_no_symlink_components(backup_dir, anchor=backup_dir.parent)
    backup_dir.mkdir(parents=True, exist_ok=True)

    restores: List[Dict[str, str]] = []
    sh_lines = ["#!/usr/bin/env bash", "set -euo pipefail"]
    ps_lines = ["$ErrorActionPreference = 'Stop'"]

    for bak_path, orig_path in backup_pairs:
        rel_bak = normalize_rel_path(bak_path.relative_to(backup_dir).as_posix())
        scope, target_rel = _resolve_scope_rel(orig_path, agents_home=agents_home, home_dir=resolved_home)
        restores.append({"backup": rel_bak, "scope": scope, "target": target_rel})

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

    created_entries: List[Dict[str, str]] = []
    for created in created_files:
        scope, target_rel = _resolve_scope_rel(created, agents_home=agents_home, home_dir=resolved_home)
        created_entries.append({"scope": scope, "target": target_rel})
        q_created = shlex.quote(str(created))
        sh_lines.append(f"rm -f {q_created}")
        ps_created = str(created).replace("'", "''")
        ps_lines.append(f"if (Test-Path -LiteralPath '{ps_created}') {{ Remove-Item -LiteralPath '{ps_created}' -Force }}")

    created_dir_entries: List[Dict[str, str]] = []
    for cdir in created_dirs:
        scope, target_rel = _resolve_scope_rel(cdir, agents_home=agents_home, home_dir=resolved_home)
        created_dir_entries.append({"scope": scope, "target": target_rel})

    sh_lines.append('echo "已從備份還原"')
    ps_lines.append("Write-Output 'Restore completed.'")

    manifest_data = {
        "version": 2,
        "restores": restores,
        "created_files": created_entries,
        "created_dirs": created_dir_entries,
    }
    manifest_bytes = (json.dumps(manifest_data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    manifest_sha = _sha256_bytes(manifest_bytes)

    manifest_path = backup_dir / "backup_manifest.json"
    sha_path = backup_dir / "backup_manifest.sha256"
    sh_path = backup_dir / "restore.sh"
    ps_path = backup_dir / "restore.ps1"

    _atomic_write_bytes(manifest_path, manifest_bytes, mode=0o644)
    _atomic_write_bytes(sha_path, (manifest_sha + "\n").encode("utf-8"), mode=0o644)
    _atomic_write_bytes(sh_path, ("\n".join(sh_lines) + "\n").encode("utf-8"), mode=0o755)
    _atomic_write_bytes(ps_path, ("\n".join(ps_lines) + "\n").encode("utf-8"), mode=0o644)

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
    allow_protected: bool = False,
) -> Path:
    if scope not in ("agents_home", "home_dir"):
        raise BackupManifestError(f"備份清冊含無效 scope: {scope!r}")
    norm_rel = normalize_rel_path(target_rel)
    if scope == "agents_home" and not allow_protected and is_protected_rel_path(norm_rel):
        raise BackupManifestError(f"備份清冊試圖還原或刪除受保護路徑: {norm_rel!r}")
    base = agents_home if scope == "agents_home" else home_dir
    target = base / Path(*norm_rel.split("/"))
    assert_no_symlink_components(target, anchor=base)
    return target


def load_and_validate_backup_manifest(
    backup_dir: Path,
    *,
    agents_home: Path,
    home_dir: Path,
) -> Dict[str, Any]:
    """載入並驗證 backup_manifest.json 的雜湊與每一筆相對路徑安全邊界。"""
    assert_no_symlink_components(backup_dir, anchor=agents_home)
    manifest_path = backup_dir / "backup_manifest.json"
    sha_path = backup_dir / "backup_manifest.sha256"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise BackupManifestError(f"找不到備份清冊: {manifest_path}")
    if sha_path.is_symlink() or not sha_path.is_file():
        raise BackupManifestError(f"找不到備份清冊雜湊檔: {sha_path}")

    manifest_bytes = manifest_path.read_bytes()
    expected_sha = sha_path.read_text(encoding="utf-8").strip()
    if _sha256_bytes(manifest_bytes) != expected_sha:
        raise BackupManifestError("備份清冊雜湊驗證失敗（檔案可能遭竄改），拒絕還原")

    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupManifestError(f"無法解析備份清冊: {exc}") from exc

    if not isinstance(manifest, dict):
        raise BackupManifestError("備份清冊結構無效")

    validated_restores: List[Tuple[Path, Path]] = []
    for item in manifest.get("restores", []):
        if not isinstance(item, dict):
            raise BackupManifestError("備份清冊 restores 項目格式錯誤")
        bak_rel = normalize_rel_path(str(item.get("backup", "")))
        bak_path = backup_dir / Path(*bak_rel.split("/"))
        assert_no_symlink_components(bak_path, anchor=backup_dir)
        if not bak_path.is_file():
            raise BackupManifestError(f"備份檔遺失: {bak_rel}")
        target = _validate_manifest_entry_target(
            str(item.get("scope", "")),
            str(item.get("target", "")),
            agents_home=agents_home,
            home_dir=home_dir,
        )
        validated_restores.append((bak_path, target))

    validated_created_files: List[Path] = []
    for item in manifest.get("created_files", []):
        if not isinstance(item, dict):
            raise BackupManifestError("備份清冊 created_files 項目格式錯誤")
        target = _validate_manifest_entry_target(
            str(item.get("scope", "")),
            str(item.get("target", "")),
            agents_home=agents_home,
            home_dir=home_dir,
            allow_protected=True,  # 只允許刪除本次新建的 policy/token（若有記錄）
        )
        validated_created_files.append(target)

    validated_created_dirs: List[Path] = []
    for item in manifest.get("created_dirs", []):
        if not isinstance(item, dict):
            raise BackupManifestError("備份清冊 created_dirs 項目格式錯誤")
        target = _validate_manifest_entry_target(
            str(item.get("scope", "")),
            str(item.get("target", "")),
            agents_home=agents_home,
            home_dir=home_dir,
        )
        validated_created_dirs.append(target)

    return {
        "restores": validated_restores,
        "created_files": validated_created_files,
        "created_dirs": validated_created_dirs,
    }


def restore_from_backup(
    backup_dir: Path,
    *,
    agents_home: Path,
    home_dir: Optional[Path] = None,
    apply: bool = False,
    service_runner: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None,
    restart_service: bool = True,
    port: int = 49210,
) -> Dict[str, Any]:
    """依備份目錄驗證並還原檔案，並在舊版支援服務管理時重啟舊版。"""
    resolved_home = home_dir or agents_home.parent
    validated = load_and_validate_backup_manifest(backup_dir, agents_home=agents_home, home_dir=resolved_home)
    restores: List[Tuple[Path, Path]] = validated["restores"]
    created_files: List[Path] = validated["created_files"]
    created_dirs: List[Path] = validated["created_dirs"]

    if not apply:
        return {
            "ok": True,
            "mode": "restore",
            "applied": False,
            "backup_dir": str(backup_dir),
            "files_to_restore": [str(target) for _, target in restores],
            "files_to_remove": [str(p) for p in created_files],
            "dirs_to_remove": [str(p) for p in created_dirs],
        }

    if service_runner is not None and (agents_home / "scripts" / "manage_memory_mcp_proxy.py").is_file():
        stop_res = service_runner("stop", {"agents_home": agents_home, "home_dir": resolved_home, "port": port})
        if not stop_res.get("ok"):
            return {
                "ok": False,
                "mode": "restore",
                "applied": False,
                "error": f"停止現有服務失敗: {stop_res.get('error', 'unknown')}",
            }

    restored_paths: List[str] = []
    for bak, target in restores:
        assert_no_symlink_components(target, anchor=resolved_home)
        _atomic_write_bytes(target, bak.read_bytes(), mode=bak.stat().st_mode & 0o777 if os.name != "nt" else None)
        restored_paths.append(str(target))

    removed_paths: List[str] = []
    for cpath in created_files:
        assert_no_symlink_components(cpath, anchor=resolved_home)
        if cpath.is_file():
            cpath.unlink()
            removed_paths.append(str(cpath))

    for cdir in sorted(created_dirs, key=lambda p: len(p.parts), reverse=True):
        if cdir.is_dir() and not cdir.is_symlink():
            try:
                cdir.rmdir()
            except OSError:
                pass

    restarted = False
    if restart_service and service_runner is not None and (agents_home / "scripts" / "manage_memory_mcp_proxy.py").is_file():
        start_res = service_runner("start", {"agents_home": agents_home, "home_dir": resolved_home, "port": port})
        restarted = bool(start_res.get("ok"))
        if not restarted:
            return {
                "ok": False,
                "mode": "restore",
                "applied": True,
                "backup_dir": str(backup_dir),
                "restored_files": restored_paths,
                "removed_files": removed_paths,
                "service_restarted": False,
                "error": f"還原後重啟舊版服務失敗: {start_res.get('error', 'unknown')}",
            }

    return {
        "ok": True,
        "mode": "restore",
        "applied": True,
        "backup_dir": str(backup_dir),
        "restored_files": restored_paths,
        "removed_files": removed_paths,
        "service_restarted": restarted,
    }
