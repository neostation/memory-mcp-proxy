"""備份與還原模組（產出可獨立執行的 .sh / .ps1 還原腳本並支援自動回滾）。"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import shutil
import tempfile
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple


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


def write_restore_artifacts(
    backup_dir: Path,
    *,
    backup_pairs: Sequence[Tuple[Path, Path]],
    created_files: Sequence[Path] = (),
    agents_home: Path,
) -> Dict[str, str]:
    """寫入 backup_manifest.json 與可獨立執行的 restore.sh / restore.ps1。"""
    if backup_dir.is_symlink():
        raise RuntimeError(f"拒絕符號連結備份目錄: {backup_dir}")
    backup_dir.mkdir(parents=True, exist_ok=True)

    restores = []
    sh_lines = ["#!/usr/bin/env bash", "set -euo pipefail"]
    ps_lines = ["$ErrorActionPreference = 'Stop'"]

    for bak_path, orig_path in backup_pairs:
        rel_bak = bak_path.relative_to(backup_dir).as_posix()
        restores.append({"backup": rel_bak, "target": str(orig_path)})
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

    created_list = [str(p) for p in created_files]
    for created in created_files:
        q_created = shlex.quote(str(created))
        sh_lines.append(f"rm -f {q_created}")
        ps_created = str(created).replace("'", "''")
        ps_lines.append(f"if (Test-Path -LiteralPath '{ps_created}') {{ Remove-Item -LiteralPath '{ps_created}' -Force }}")

    sh_lines.append('echo "已從備份還原"')
    ps_lines.append("Write-Output 'Restore completed.'")

    manifest_data = {
        "agents_home": str(agents_home),
        "restores": restores,
        "created_files": created_list,
    }

    manifest_path = backup_dir / "backup_manifest.json"
    sh_path = backup_dir / "restore.sh"
    ps_path = backup_dir / "restore.ps1"

    _atomic_write_bytes(manifest_path, (json.dumps(manifest_data, ensure_ascii=False, indent=2) + "\n").encode("utf-8"), mode=0o644)
    _atomic_write_bytes(sh_path, ("\n".join(sh_lines) + "\n").encode("utf-8"), mode=0o755)
    _atomic_write_bytes(ps_path, ("\n".join(ps_lines) + "\n").encode("utf-8"), mode=0o644)

    return {
        "manifest": str(manifest_path),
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


def restore_from_backup(
    backup_dir: Path,
    *,
    apply: bool = False,
    service_runner: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None,
    restart_service: bool = True,
    home_dir: Optional[Path] = None,
    port: int = 49210,
) -> Dict[str, Any]:
    """依備份目錄還原檔案，並在舊版支援服務管理時重啟舊版。"""
    manifest_path = backup_dir / "backup_manifest.json"
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise FileNotFoundError(f"找不到備份清冊: {manifest_path}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    restores = manifest.get("restores", [])
    created_files = manifest.get("created_files", [])
    agents_home = Path(manifest["agents_home"])

    if not apply:
        return {
            "ok": True,
            "mode": "restore",
            "applied": False,
            "backup_dir": str(backup_dir),
            "files_to_restore": [r["target"] for r in restores],
            "files_to_remove": created_files,
        }

    if service_runner is not None and (agents_home / "scripts" / "manage_memory_mcp_proxy.py").is_file():
        try:
            service_runner("stop", {"agents_home": agents_home, "home_dir": home_dir, "port": port})
        except Exception:
            pass

    restored_paths: List[str] = []
    for item in restores:
        bak = backup_dir / item["backup"]
        target = Path(item["target"])
        if target.is_symlink():
            raise RuntimeError(f"拒絕還原至符號連結目標: {target}")
        _atomic_write_bytes(target, bak.read_bytes(), mode=bak.stat().st_mode & 0o777 if os.name != "nt" else None)
        restored_paths.append(str(target))

    removed_paths: List[str] = []
    for created in created_files:
        cpath = Path(created)
        if cpath.is_file() and not cpath.is_symlink():
            cpath.unlink()
            removed_paths.append(str(cpath))

    restarted = False
    if restart_service and service_runner is not None and (agents_home / "scripts" / "manage_memory_mcp_proxy.py").is_file():
        start_res = service_runner("start", {"agents_home": agents_home, "home_dir": home_dir, "port": port})
        restarted = bool(start_res.get("ok"))

    return {
        "ok": True,
        "mode": "restore",
        "applied": True,
        "backup_dir": str(backup_dir),
        "restored_files": restored_paths,
        "removed_files": removed_paths,
        "service_restarted": restarted,
    }
