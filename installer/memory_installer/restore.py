"""備份、單一檔案清冊驗證、快照完成標記與先驗後執薄殼還原腳本（D14–D16、D20–D24）。"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import secrets
import shlex
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import memory_installer as _pkg
from . import DEFAULT_PROXY_PORT
from . import INSTALLER_ROOT
from .i18n import tr
from .fs_ops import (
    atomic_write_bytes,
    chmod_safe,
    copy_file_atomic,
    mkdir_exclusive,
    mkdir_safe,
    read_file_once,
    rmdir_safe,
    unlink_safe,
)
from .policy import (
    PolicyViolationError,
    assert_no_symlink_components,
    is_allowed_pair_key_rel_path,
    is_protected_rel_path,
    is_whitelisted_rel_path,
    normalize_rel_path,
    is_link_or_reparse,
)

SNAPSHOT_COMPLETE_MARKER = "SNAPSHOT_COMPLETE"

ALLOWED_CREATED_PROTECTED_EXCEPTIONS = frozenset({
    "memory/privacy_policy.json",
    "agents.md",  # 新安裝建立的預設 AGENTS.md（僅 new 模式建立；回滾時可移除）
    "security/mcp_proxy.token",
})
ALLOWED_HOME_CREATED_TARGETS = frozenset({
    ".local/bin/nmem",
    ".local/bin/nmem.cmd",
    ".claude.json",
    ".claude/claude.md",
    ".codex/agents.md",
    ".codex/config.toml",
    ".gemini/gemini.md",
    ".gemini/settings.json",
    ".gemini/config/mcp_config.json",
    ".gemini/antigravity/mcp_config.json",
    "library/launchagents/com.agents.memory-mcp-proxy.plist",
    ".config/systemd/user/com.agents.memory-mcp-proxy.service",
})


class BackupManifestError(RuntimeError):
    """備份清冊遺失、未完成、遭竄改或包含非法路徑時拋出。"""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_manifest_bytes(payload: Dict[str, Any]) -> bytes:
    clean = {k: v for k, v in payload.items() if k != "self_sha256"}
    return json.dumps(clean, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def create_exclusive_backup_dir(backups_root: Path, version: str, *, anchor: Path) -> Path:
    """D3：建立含版本、微秒時間、PID 與隨機片段的獨佔備份目錄，絕不覆蓋既有備份。"""
    mkdir_safe(backups_root, anchor=anchor)
    for _ in range(16):
        ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        rand_hex = secrets.token_hex(4)
        cand = backups_root / f"installer-{version}-{ts}-{os.getpid()}-{rand_hex}"
        try:
            mkdir_exclusive(cand, anchor=anchor)
            return cand
        except FileExistsError:
            continue
    raise RuntimeError(tr("無法建立獨佔備份目錄（重試次數已達上限）", "Could not create an exclusive backup directory (retry limit reached)"))


def _resolve_scope_rel(target: Path, *, agents_home: Path, home_dir: Path) -> Tuple[str, str]:
    if target != agents_home:
        try:
            rel = target.relative_to(agents_home)
            return "agents_home", normalize_rel_path(rel.as_posix())
        except ValueError:
            pass
    rel = target.relative_to(home_dir)
    return "home_dir", normalize_rel_path(rel.as_posix())


def _resolve_entry_file() -> Path:
    """D21：取得實際執行中的入口檔（支援 install.py 與部署更名後的 memory_install.py）。"""
    if _pkg.ENTRY_SCRIPT_NAME:
        cand = INSTALLER_ROOT / _pkg.ENTRY_SCRIPT_NAME
        if cand.is_file() and not is_link_or_reparse(cand):
            return cand
    for name in ("install.py", "memory_install.py"):
        cand = INSTALLER_ROOT / name
        if cand.is_file() and not is_link_or_reparse(cand):
            return cand
    raise FileNotFoundError(tr(f"找不到安裝器入口檔（搜尋目錄: {INSTALLER_ROOT}）", f"Installer entry file not found (searched: {INSTALLER_ROOT})"))


def _copy_installer_snapshot(backup_dir: Path) -> Tuple[str, Dict[str, str]]:
    """D14/D21：將當次使用的安裝器入口（保留實際名稱）與套件完整複製進 backup_dir/installer_copy。"""
    copy_root = backup_dir / "installer_copy"
    hashes: Dict[str, str] = {}
    entry_src = _resolve_entry_file()
    entry_name = entry_src.name
    _, entry_sha = copy_file_atomic(entry_src, copy_root / entry_name, dst_anchor=backup_dir, mode=0o755)
    hashes[entry_name] = entry_sha

    pkg_dir = INSTALLER_ROOT / "memory_installer"
    if pkg_dir.is_dir() and not is_link_or_reparse(pkg_dir):
        for src in sorted(pkg_dir.rglob("*.py")):
            if is_link_or_reparse(src) or "__pycache__" in src.parts:
                continue
            rel = src.relative_to(INSTALLER_ROOT).as_posix()
            _, sha = copy_file_atomic(src, copy_root / Path(*rel.split("/")), dst_anchor=backup_dir, mode=0o644)
            hashes[rel] = sha
    return entry_name, hashes


def write_restore_artifacts(
    backup_dir: Path,
    *,
    backup_pairs: Sequence[Tuple[Path, Path]],
    created_files: Sequence[Path] = (),
    created_expected_hashes: Optional[Dict[Path, str]] = None,
    created_dirs: Sequence[Path] = (),
    dir_modes: Optional[Sequence[Tuple[Path, int]]] = None,
    file_perm_restores: Optional[Sequence[Tuple[Path, Optional[int], Optional[str]]]] = None,
    agents_home: Path,
    home_dir: Optional[Path] = None,
    service_was_installed: bool = False,
    service_was_running: bool = False,
    windows_task_xml: Optional[str] = None,
    tx_started_at_ns: Optional[int] = None,
    tx_kind: str = "default",
    mark_complete: bool = True,
) -> Dict[str, str]:
    """D14/D16/D20–D23：寫入單一自校驗清冊、安裝器副本、先驗後執薄殼腳本，最後才寫入 SNAPSHOT_COMPLETE。"""
    resolved_home = home_dir or agents_home.parent
    mkdir_safe(backup_dir, anchor=agents_home)

    entry_name, installer_hashes = _copy_installer_snapshot(backup_dir)
    expected_map = created_expected_hashes or {}

    restores: List[Dict[str, str]] = []
    for bak_path, orig_path in backup_pairs:
        rel_bak = normalize_rel_path(bak_path.relative_to(backup_dir).as_posix())
        scope, target_rel = _resolve_scope_rel(orig_path, agents_home=agents_home, home_dir=resolved_home)
        _, bak_sha = read_file_once(bak_path, anchor=backup_dir)
        restores.append({
            "backup": rel_bak,
            "scope": scope,
            "target": target_rel,
            "sha256": bak_sha,
        })

    created_entries: List[Dict[str, Any]] = []
    for created in created_files:
        scope, target_rel = _resolve_scope_rel(created, agents_home=agents_home, home_dir=resolved_home)
        entry: Dict[str, Any] = {"scope": scope, "target": target_rel}
        if created in expected_map:
            entry["created_sha256"] = expected_map[created]
        elif created.is_file() and not is_link_or_reparse(created):
            try:
                _, c_sha = read_file_once(created, anchor=resolved_home)
                entry["created_sha256"] = c_sha
            except Exception:
                pass
        created_entries.append(entry)

    created_dir_entries: List[Dict[str, str]] = []
    for cdir in created_dirs:
        scope, target_rel = _resolve_scope_rel(cdir, agents_home=agents_home, home_dir=resolved_home)
        created_dir_entries.append({"scope": scope, "target": target_rel})

    dir_mode_entries: List[Dict[str, Any]] = []
    for dpath, dmode in (dir_modes or ()):
        scope, target_rel = _resolve_scope_rel(dpath, agents_home=agents_home, home_dir=resolved_home)
        dir_mode_entries.append({"scope": scope, "target": target_rel, "mode": dmode})

    file_perm_entries: List[Dict[str, Any]] = []
    for fpath, fmode, fsddl in (file_perm_restores or ()):
        scope, target_rel = _resolve_scope_rel(fpath, agents_home=agents_home, home_dir=resolved_home)
        file_perm_entries.append({"scope": scope, "target": target_rel, "mode": fmode, "sddl": fsddl})

    manifest_data: Dict[str, Any] = {
        "version": 4,
        "tx_kind": tx_kind,
        "tx_started_at_ns": int(tx_started_at_ns if tx_started_at_ns is not None else time.time_ns()),
        "service_was_installed": service_was_installed,
        "service_was_running": service_was_running,
        "windows_task_xml": windows_task_xml,
        "installer_entry_name": entry_name,
        "installer_copy_files": installer_hashes,
        "restores": restores,
        "created_files": created_entries,
        "created_dirs": created_dir_entries,
        "dir_modes": dir_mode_entries,
        "file_perm_restores": file_perm_entries,
    }
    manifest_sha = _sha256_bytes(_canonical_manifest_bytes(manifest_data))
    manifest_data["self_sha256"] = manifest_sha
    manifest_bytes = (json.dumps(manifest_data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

    # D22/D28：薄殼腳本清除匯入/啟動環境變數，在載入副本任何模組前先驗證所有檔案雜湊與清冊自校驗，並一律以 -I 隔離啟動
    q_bdir = shlex.quote(str(backup_dir))
    q_home = shlex.quote(str(resolved_home))
    q_ahome = shlex.quote(str(agents_home))
    copy_entry_sh = shlex.quote(str(backup_dir / "installer_copy" / entry_name))
    verify_py = (
        "import hashlib,json,os,sys;"
        "b=sys.argv[1];"
        "m=json.load(open(os.path.join(b,'backup_manifest.json'),'r',encoding='utf-8'));"
        "s=m.get('self_sha256');"
        "c=json.dumps({k:v for k,v in m.items() if k!='self_sha256'},sort_keys=True,ensure_ascii=False,separators=(',',':')).encode('utf-8');"
        "assert isinstance(s,str) and hashlib.sha256(c).hexdigest()==s,'manifest mismatch';"
        "assert open(os.path.join(b,'SNAPSHOT_COMPLETE'),'r',encoding='utf-8').read().strip()==s,'marker mismatch';"
        "ic=m.get('installer_copy_files') or {};"
        "en=m.get('installer_entry_name');"
        "assert isinstance(en,str) and en in ic,'missing entry';"
        "[(_ for _ in ()).throw(AssertionError(k)) for k,h in ic.items() if hashlib.sha256(open(os.path.join(b,'installer_copy',k),'rb').read()).hexdigest()!=h]"
    )
    sh_script = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "unset PYTHONPATH PYTHONSTARTUP PYTHONHOME PYTHONUSERBASE PYTHONINSPECT PYTHONEXECUTABLE\n"
        "export PYTHONNOUSERSITE=1\n"
        f"BACKUP_DIR={q_bdir}\n"
        f"ENTRY_PY={copy_entry_sh}\n"
        "PY_BIN=\"$(command -v python3 || command -v python || true)\"\n"
        "if [ -n \"$PY_BIN\" ]; then\n"
        f"  \"$PY_BIN\" -I -c {shlex.quote(verify_py)} \"$BACKUP_DIR\" || {{ echo \"備份內安裝器副本或清冊驗證失敗，拒絕執行\" >&2; exit 3; }}\n"
        "elif command -v uv >/dev/null 2>&1; then\n"
        f"  uv run --no-project python -I -c {shlex.quote(verify_py)} \"$BACKUP_DIR\" || {{ echo \"備份內安裝器副本或清冊驗證失敗，拒絕執行\" >&2; exit 3; }}\n"
        "else\n"
        "  echo \"找不到 python3 或 uv 進行驗證，拒絕執行\" >&2\n"
        "  exit 3\n"
        "fi\n"
        "if command -v uv >/dev/null 2>&1; then\n"
        f"  exec uv run --no-project python -I \"$ENTRY_PY\" restore --apply --home-dir {q_home} --agents-home {q_ahome} --backup-dir \"$BACKUP_DIR\"\n"
        "fi\n"
        f"exec \"$PY_BIN\" -I \"$ENTRY_PY\" restore --apply --home-dir {q_home} --agents-home {q_ahome} --backup-dir \"$BACKUP_DIR\"\n"
    )

    ps_bdir = str(backup_dir).replace("'", "''")
    ps_entry = str(backup_dir / "installer_copy" / entry_name).replace("'", "''")
    ps_home = str(resolved_home).replace("'", "''")
    ps_ahome = str(agents_home).replace("'", "''")
    ps_verify = verify_py.replace("'", "''")
    ps_script = (
        "$ErrorActionPreference = 'Stop'\n"
        "Remove-Item Env:PYTHONPATH, Env:PYTHONSTARTUP, Env:PYTHONHOME, Env:PYTHONUSERBASE, Env:PYTHONINSPECT, Env:PYTHONEXECUTABLE -ErrorAction SilentlyContinue\n"
        "$env:PYTHONNOUSERSITE = '1'\n"
        f"$BackupDir = '{ps_bdir}'\n"
        f"$EntryPy = '{ps_entry}'\n"
        "$py = (Get-Command python -ErrorAction SilentlyContinue)\n"
        "if (-not $py) { $py = (Get-Command python3 -ErrorAction SilentlyContinue) }\n"
        "$uv = Get-Command uv -ErrorAction SilentlyContinue\n"
        "if ($py) {\n"
        f"    & $py.Source -I -c '{ps_verify}' $BackupDir\n"
        "    if ($LASTEXITCODE -ne 0) { throw 'Backup installer verification failed' }\n"
        "} elseif ($uv) {\n"
        f"    & $uv.Source run --no-project python -I -c '{ps_verify}' $BackupDir\n"
        "    if ($LASTEXITCODE -ne 0) { throw 'Backup installer verification failed' }\n"
        "} else {\n"
        "    throw 'Neither uv nor python found'\n"
        "}\n"
        "if ($uv) {\n"
        f"    & $uv.Source run --no-project python -I $EntryPy restore --apply --home-dir '{ps_home}' --agents-home '{ps_ahome}' --backup-dir $BackupDir\n"
        "} elseif ($py) {\n"
        f"    & $py.Source -I $EntryPy restore --apply --home-dir '{ps_home}' --agents-home '{ps_ahome}' --backup-dir $BackupDir\n"
        "} else {\n"
        "    throw 'Neither uv nor python found'\n"
        "}\n"
        "exit $LASTEXITCODE\n"
    )

    manifest_path = backup_dir / "backup_manifest.json"
    sh_path = backup_dir / "restore.sh"
    ps_path = backup_dir / "restore.ps1"

    atomic_write_bytes(manifest_path, manifest_bytes, anchor=backup_dir, mode=0o644)
    atomic_write_bytes(sh_path, sh_script.encode("utf-8"), anchor=backup_dir, mode=0o755)
    atomic_write_bytes(ps_path, ps_script.encode("utf-8"), anchor=backup_dir, mode=0o644)

    if mark_complete:
        marker_path = backup_dir / SNAPSHOT_COMPLETE_MARKER
        atomic_write_bytes(marker_path, (manifest_sha + "\n").encode("utf-8"), anchor=backup_dir, mode=0o644)

    return {
        "manifest": str(manifest_path),
        "manifest_sha256": manifest_sha,
        "restore_sh": str(sh_path),
        "restore_ps1": str(ps_path),
    }


def is_snapshot_complete(backup_dir: Path) -> bool:
    marker = backup_dir / SNAPSHOT_COMPLETE_MARKER
    return marker.is_file() and not is_link_or_reparse(marker)


def list_incomplete_backups(agents_home: Path) -> List[str]:
    """D24：列出尚未完成（缺少 SNAPSHOT_COMPLETE）的惰性備份目錄，不自動刪除。"""
    backups_root = agents_home / "backups"
    if not backups_root.is_dir() or is_link_or_reparse(backups_root):
        return []
    incomplete: List[str] = []
    for p in sorted(backups_root.iterdir()):
        if p.is_dir() and not is_link_or_reparse(p) and p.name.startswith("installer-") and not is_snapshot_complete(p):
            incomplete.append(str(p))
    return incomplete


def find_latest_backup(agents_home: Path) -> Optional[Path]:
    """尋找最近一次「已完成快照標記」的備份目錄。"""
    backups_root = agents_home / "backups"
    if not backups_root.is_dir() or is_link_or_reparse(backups_root):
        return None
    candidates = [
        p for p in backups_root.iterdir()
        if p.is_dir()
        and not is_link_or_reparse(p)
        and p.name.startswith("installer-")
        and is_snapshot_complete(p)
        and (p / "backup_manifest.json").is_file()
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
    allow_pair_key: bool = False,
    allow_trigger_agents_md: bool = False,
    allow_shim_targets: bool = False,
) -> Tuple[Path, str]:
    if scope not in ("agents_home", "home_dir"):
        raise BackupManifestError(tr(f"備份清冊含無效 scope: {scope!r}", f"Backup manifest has an invalid scope: {scope!r}"))
    norm_rel = normalize_rel_path(target_rel)
    low = norm_rel.lower()
    base = agents_home if scope == "agents_home" else home_dir
    target = base / Path(*norm_rel.split("/"))
    assert_no_symlink_components(target, anchor=base)

    in_agents_scope = False
    sub_agents_rel = norm_rel
    if scope == "agents_home":
        in_agents_scope = True
    elif target == agents_home:
        in_agents_scope = True
        sub_agents_rel = ""
    else:
        try:
            sub_rel = target.relative_to(agents_home)
            in_agents_scope = True
            sub_agents_rel = normalize_rel_path(sub_rel.as_posix())
        except ValueError:
            in_agents_scope = False

    if in_agents_scope:
        sub_low = sub_agents_rel.lower()
        pair_key_ok = allow_pair_key and is_allowed_pair_key_rel_path(sub_agents_rel)
        trigger_md_ok = allow_trigger_agents_md and sub_low == "agents.md"
        if is_created_file:
            if not pair_key_ok and not trigger_md_ok and sub_low not in ALLOWED_CREATED_PROTECTED_EXCEPTIONS and not is_whitelisted_rel_path(sub_agents_rel):
                raise BackupManifestError(tr(f"新建清單含不允許的路徑: {sub_agents_rel!r}", f"Created-files list contains a disallowed path: {sub_agents_rel!r}"))
        elif not is_created_dir:
            if not pair_key_ok and not trigger_md_ok and is_protected_rel_path(sub_agents_rel):
                raise BackupManifestError(tr(f"備份清冊試圖還原或修改受保護路徑: {sub_agents_rel!r}", f"Backup manifest tries to restore or modify a protected path: {sub_agents_rel!r}"))
            if not pair_key_ok and not trigger_md_ok and not is_whitelisted_rel_path(sub_agents_rel) and sub_low not in ("scripts/memory_gateway_hub.py",):
                raise BackupManifestError(tr(f"備份清冊還原路徑不在白名單內: {sub_agents_rel!r}", f"Backup manifest restore path is not allowlisted: {sub_agents_rel!r}"))
    else:
        shim_ok = allow_shim_targets and low in (".local/bin/memory-installer", ".local/bin/memory-installer.cmd")
        if is_created_file and not shim_ok and low not in ALLOWED_HOME_CREATED_TARGETS:
            raise BackupManifestError(tr(f"家目錄範圍新建清單含不允許的路徑: {norm_rel!r}", f"Home-scope created-files list contains a disallowed path: {norm_rel!r}"))
        if not is_created_file and not is_created_dir:
            if not (shim_ok or low.startswith("clients/") or low in ALLOWED_HOME_CREATED_TARGETS or low.startswith(".claude/") or low.startswith(".codex/") or low.startswith(".gemini/") or low.startswith("library/launchagents/") or low == ".config/systemd/user/com.agents.memory-mcp-proxy.service"):
                raise BackupManifestError(tr(f"家目錄範圍還原路徑不在白名單內: {norm_rel!r}", f"Home-scope restore path is not allowlisted: {norm_rel!r}"))

    return target, low


def _load_tx_created_hashes(backup_dir: Path) -> Dict[Tuple[str, str], str]:
    """D20：從 tx.log 讀取非 payload 新建檔建立當下記錄的雜湊。"""
    hashes: Dict[Tuple[str, str], str] = {}
    log_path = backup_dir / "tx.log"
    if not log_path.is_file() or is_link_or_reparse(log_path):
        return hashes
    try:
        raw, _ = read_file_once(log_path, anchor=backup_dir)
        for line in raw.decode("utf-8", errors="ignore").splitlines():
            parts = line.strip().split()
            if len(parts) == 5 and parts[1] == "created_file_hash":
                _, _, scope, rel, sha = parts
                hashes[(scope, rel)] = sha
    except Exception:
        pass
    return hashes


def load_and_validate_backup_manifest(
    backup_dir: Path,
    *,
    agents_home: Path,
    home_dir: Path,
) -> Dict[str, Any]:
    """D16/D21/D22：確認 SNAPSHOT_COMPLETE、清冊自校驗、安裝器入口與所有模組雜湊、備份檔雜湊。"""
    assert_no_symlink_components(backup_dir, anchor=agents_home)
    if not is_snapshot_complete(backup_dir):
        raise BackupManifestError(tr(f"備份快照尚未完成（缺少 {SNAPSHOT_COMPLETE_MARKER}），拒絕使用: {backup_dir}", f"Backup snapshot incomplete (missing {SNAPSHOT_COMPLETE_MARKER}); refusing to use: {backup_dir}"))

    manifest_path = backup_dir / "backup_manifest.json"
    if is_link_or_reparse(manifest_path) or not manifest_path.is_file():
        raise BackupManifestError(tr(f"找不到備份清冊: {manifest_path}", f"Backup manifest not found: {manifest_path}"))

    manifest_bytes, _ = read_file_once(manifest_path, anchor=backup_dir)
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupManifestError(tr(f"無法解析備份清冊: {exc}", f"Cannot parse backup manifest: {exc}")) from exc

    if not isinstance(manifest, dict) or not isinstance(manifest.get("self_sha256"), str):
        raise BackupManifestError(tr("備份清冊結構無效或缺少 self_sha256", "Backup manifest is malformed or missing self_sha256"))

    actual_self_sha = _sha256_bytes(_canonical_manifest_bytes(manifest))
    if actual_self_sha != manifest["self_sha256"]:
        raise BackupManifestError(tr("備份清冊自校驗雜湊驗證失敗（檔案可能遭竄改），拒絕還原", "Backup manifest self-check hash failed (file may have been tampered with); refusing to restore"))

    marker_sha = read_file_once(backup_dir / SNAPSHOT_COMPLETE_MARKER, anchor=backup_dir)[0].decode("utf-8").strip()
    if marker_sha != manifest["self_sha256"]:
        raise BackupManifestError(tr("快照完成標記與清冊雜湊不一致，拒絕還原", "Snapshot completion marker does not match the manifest hash; refusing to restore"))

    copy_files = manifest.get("installer_copy_files") or {}
    entry_name = manifest.get("installer_entry_name")
    if not isinstance(entry_name, str) or not entry_name or entry_name not in copy_files:
        raise BackupManifestError(tr("備份清冊缺少有效的 installer_entry_name", "Backup manifest has no valid installer_entry_name"))

    for copy_rel, copy_sha in copy_files.items():
        norm_copy = normalize_rel_path(str(copy_rel))
        cpath = backup_dir / "installer_copy" / Path(*norm_copy.split("/"))
        try:
            read_file_once(cpath, anchor=backup_dir, expected_sha256=str(copy_sha))
        except (PolicyViolationError, OSError) as exc:
            raise BackupManifestError(tr(f"備份內安裝器副本驗證失敗（{norm_copy}）: {exc}", f"Installer copy in the backup failed verification ({norm_copy}): {exc}")) from exc

    allow_pair_key = manifest.get("tx_kind") == "pair"
    allow_trigger_agents_md = manifest.get("tx_kind") == "trigger"
    allow_shim_targets = manifest.get("tx_kind") == "shim"
    validated_restores: List[Tuple[Path, Path, str]] = []
    for item in manifest.get("restores", []):
        if not isinstance(item, dict):
            raise BackupManifestError(tr("備份清冊 restores 項目格式錯誤", "Backup manifest restores entry is malformed"))
        bak_rel = normalize_rel_path(str(item.get("backup", "")))
        bak_path = backup_dir / Path(*bak_rel.split("/"))
        assert_no_symlink_components(bak_path, anchor=backup_dir)
        if not bak_path.is_file():
            raise BackupManifestError(tr(f"備份檔遺失: {bak_rel}", f"Backup file missing: {bak_rel}"))
        expected_bak_sha = item.get("sha256")
        if not isinstance(expected_bak_sha, str) or len(expected_bak_sha) != 64:
            raise BackupManifestError(tr(f"備份項目缺少有效 sha256: {bak_rel}", f"Backup entry has no valid sha256: {bak_rel}"))
        try:
            read_file_once(bak_path, anchor=backup_dir, expected_sha256=expected_bak_sha)
        except PolicyViolationError as exc:
            raise BackupManifestError(tr(f"備份檔雜湊驗證失敗（{bak_rel}）: {exc}", f"Backup file hash verification failed ({bak_rel}): {exc}")) from exc

        target, _ = _validate_manifest_entry_target(
            str(item.get("scope", "")),
            str(item.get("target", "")),
            agents_home=agents_home,
            home_dir=home_dir,
            allow_pair_key=allow_pair_key,
            allow_trigger_agents_md=allow_trigger_agents_md,
            allow_shim_targets=allow_shim_targets,
        )
        validated_restores.append((bak_path, target, expected_bak_sha))

    tx_hashes = _load_tx_created_hashes(backup_dir)
    validated_created_files: List[Tuple[Path, Optional[str]]] = []
    for item in manifest.get("created_files", []):
        if not isinstance(item, dict):
            raise BackupManifestError(tr("備份清冊 created_files 項目格式錯誤", "Backup manifest created_files entry is malformed"))
        scope = str(item.get("scope", ""))
        t_rel = str(item.get("target", ""))
        target, _ = _validate_manifest_entry_target(
            scope,
            t_rel,
            agents_home=agents_home,
            home_dir=home_dir,
            is_created_file=True,
            allow_pair_key=allow_pair_key,
            allow_trigger_agents_md=allow_trigger_agents_md,
            allow_shim_targets=allow_shim_targets,
        )
        created_sha = item.get("created_sha256") if isinstance(item.get("created_sha256"), str) else None
        if created_sha is None:
            created_sha = tx_hashes.get((scope, normalize_rel_path(t_rel)))
        validated_created_files.append((target, created_sha))

    validated_created_dirs: List[Path] = []
    for item in manifest.get("created_dirs", []):
        if not isinstance(item, dict):
            raise BackupManifestError(tr("備份清冊 created_dirs 項目格式錯誤", "Backup manifest created_dirs entry is malformed"))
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
            raise BackupManifestError(tr("備份清冊 dir_modes 項目格式錯誤", "Backup manifest dir_modes entry is malformed"))
        target, _ = _validate_manifest_entry_target(
            str(item.get("scope", "")),
            str(item.get("target", "")),
            agents_home=agents_home,
            home_dir=home_dir,
            is_created_dir=True,
        )
        validated_dir_modes.append((target, int(item["mode"])))

    validated_file_perm_restores: List[Tuple[Path, Optional[int], Optional[str]]] = []
    for item in manifest.get("file_perm_restores", []):
        if not isinstance(item, dict):
            raise BackupManifestError(tr("備份清冊 file_perm_restores 項目格式錯誤", "Backup manifest file_perm_restores entry is malformed"))
        fmode = item.get("mode")
        fsddl = item.get("sddl")
        if fmode is not None and not isinstance(fmode, int):
            raise BackupManifestError(tr("備份清冊 file_perm_restores.mode 格式錯誤", "Backup manifest file_perm_restores.mode is malformed"))
        if fsddl is not None and not isinstance(fsddl, str):
            raise BackupManifestError(tr("備份清冊 file_perm_restores.sddl 格式錯誤", "Backup manifest file_perm_restores.sddl is malformed"))
        target, _ = _validate_manifest_entry_target(
            str(item.get("scope", "")),
            str(item.get("target", "")),
            agents_home=agents_home,
            home_dir=home_dir,
        )
        validated_file_perm_restores.append((target, int(fmode) if fmode is not None else None, fsddl))

    raw_tx_started_at_ns = manifest.get("tx_started_at_ns")
    if isinstance(raw_tx_started_at_ns, int):
        tx_started_at_ns: Optional[int] = raw_tx_started_at_ns
    else:
        tx_started_at_ns = manifest_path.lstat().st_mtime_ns

    return {
        "tx_started_at_ns": tx_started_at_ns,
        "service_was_installed": bool(manifest.get("service_was_installed", False)),
        "service_was_running": bool(manifest.get("service_was_running", False)),
        "windows_task_xml": manifest.get("windows_task_xml"),
        "restores": validated_restores,
        "created_files": validated_created_files,
        "created_dirs": validated_created_dirs,
        "dir_modes": validated_dir_modes,
        "file_perm_restores": validated_file_perm_restores,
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
    port: int = DEFAULT_PROXY_PORT,
    claude_cli_finder: Optional[Callable[[], Optional[str]]] = None,
    claude_runner: Optional[Callable[[Sequence[str]], Any]] = None,
    acl_runner: Optional[Callable[[Sequence[str]], Any]] = None,
) -> Dict[str, Any]:
    """D14/D15/D20/D23：單一還原實作（完全依不可變快照還原檔案、服務原狀、新建檔與目錄權限）。"""
    resolved_home = home_dir or agents_home.parent
    validated = load_and_validate_backup_manifest(backup_dir, agents_home=agents_home, home_dir=resolved_home)
    restores: List[Tuple[Path, Path, str]] = validated["restores"]
    created_files: List[Tuple[Path, Optional[str]]] = validated["created_files"]
    created_dirs: List[Path] = validated["created_dirs"]
    dir_modes: List[Tuple[Path, int]] = validated["dir_modes"]
    file_perm_restores: List[Tuple[Path, Optional[int], Optional[str]]] = validated.get("file_perm_restores", [])
    service_was_installed: bool = validated["service_was_installed"]
    service_was_running: bool = validated["service_was_running"]
    tx_started_at_ns: Optional[int] = validated.get("tx_started_at_ns")

    if not apply:
        return {
            "ok": True,
            "mode": "restore",
            "applied": False,
            "backup_dir": str(backup_dir),
            "files_to_restore": [str(target) for _, target, _ in restores],
            "files_to_remove": [str(p) for p, _ in created_files],
            "dirs_to_remove": [str(p) for p in created_dirs],
            "will_restore_service": service_was_installed,
            "will_restart_service": service_was_installed and service_was_running,
            "will_uninstall_new_service": not service_was_installed,
        }

    completed_steps: List[str] = []
    failed_steps: List[str] = []
    attention_needed: List[Dict[str, str]] = []
    svc_opts = {"agents_home": agents_home, "home_dir": resolved_home, "port": port}
    restored_paths: List[str] = []
    removed_paths: List[str] = []
    kept_modified_paths: set[Path] = set()
    restarted = False

    try:
        # 1. 停止服務（若存在管理腳本）
        if service_runner is not None and (agents_home / "scripts" / "manage_memory_mcp_proxy.py").is_file():
            try:
                stop_res = service_runner("stop", svc_opts)
                if stop_res.get("ok"):
                    completed_steps.append("stop_service")
                else:
                    failed_steps.append(f"stop_service: {stop_res.get('error', 'failed')}")
            except Exception as exc:
                failed_steps.append(f"stop_service: {exc}")

        # 2. D23：若快照記錄安裝前未註冊服務，只要存在管理腳本即解除註冊（不依賴交易日誌）
        if service_runner is not None and not service_was_installed:
            if (agents_home / "scripts" / "manage_memory_mcp_proxy.py").is_file():
                try:
                    un_res = service_runner("uninstall", svc_opts)
                    if un_res.get("ok"):
                        completed_steps.append("uninstall_new_service")
                    else:
                        failed_steps.append(f"uninstall_new_service: {un_res.get('error', 'failed')}")
                except Exception as exc:
                    failed_steps.append(f"uninstall_new_service: {exc}")

        # 2.5 D43：若此次交易曾透過 Claude CLI 變更 MCP，執行補償動作
        from .clients import compensate_claude_mcp

        comp_err = compensate_claude_mcp(
            backup_dir,
            home_dir=resolved_home,
            claude_cli_finder=claude_cli_finder,
            claude_runner=claude_runner,
        )
        if comp_err is not None:
            failed_steps.append(f"compensate_claude_mcp: {comp_err}")
        elif (backup_dir / "claude_mcp_snapshot.json").is_file():
            completed_steps.append("compensate_claude_mcp")

        # 3. 還原被覆寫的檔案（含既有的 LaunchAgent plist 等服務定義原始位元組）
        for bak, target, expected_bak_sha in restores:
            try:
                if target.is_file() and not is_link_or_reparse(target):
                    try:
                        _, cur_sha = read_file_once(target, anchor=resolved_home)
                        if cur_sha == expected_bak_sha:
                            # D58：內容與備份完全相同（從未被改動）則略過寫入；POSIX 若僅權限不同則只還原權限
                            if os.name != "nt":
                                bak_mode = bak.lstat().st_mode & 0o777
                                if (target.lstat().st_mode & 0o777) != bak_mode:
                                    chmod_safe(target, bak_mode, anchor=resolved_home)
                            continue
                    except (OSError, PolicyViolationError):
                        pass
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

        # 4. D20/D27：刪除本次新建的檔案（雜湊相符則刪除；雜湊不符證實使用者修改則保留並列需人工留意；
        #    缺少雜湊時，若修改時間不早於交易開始時間視為本次建立並刪除，否則保留且判定回滾未完成）
        for cpath, expected_sha in created_files:
            try:
                if not cpath.exists() and not is_link_or_reparse(cpath):
                    continue
                if is_link_or_reparse(cpath):
                    kept_modified_paths.add(cpath)
                    attention_needed.append({"path": str(cpath), "reason": tr("目標為符號連結，保留並標記回滾未完成", "Target is a symlink; kept and marked as rollback incomplete")})
                    failed_steps.append(tr(f"unverified_created_symlink({cpath}): 目標為符號連結", f"unverified_created_symlink({cpath}): target is a symlink"))
                    continue
                if not expected_sha:
                    st = cpath.lstat()
                    if tx_started_at_ns is not None and (st.st_mtime_ns + 50_000_000) >= int(tx_started_at_ns):
                        if unlink_safe(cpath, anchor=resolved_home):
                            removed_paths.append(str(cpath))
                    else:
                        kept_modified_paths.add(cpath)
                        attention_needed.append({"path": str(cpath), "reason": tr("缺少建立時雜湊紀錄且無法確認為本次交易建立，保留供人工確認", "No creation hash recorded and cannot confirm it was created by this transaction; kept for manual review")})
                        failed_steps.append(tr(f"unverified_created_file_retained({cpath}): 缺少建立時雜湊紀錄且修改時間早於交易開始", f"unverified_created_file_retained({cpath}): no creation hash recorded and modified before the transaction started"))
                    continue
                _, cur_sha = read_file_once(cpath, anchor=resolved_home)
                if cur_sha != expected_sha:
                    kept_modified_paths.add(cpath)
                    attention_needed.append({"path": str(cpath), "reason": tr("建立後曾被修改，已保留供人工留意", "Modified after creation; kept for manual review")})
                    continue
                if unlink_safe(cpath, anchor=resolved_home):
                    removed_paths.append(str(cpath))
            except Exception as exc:
                failed_steps.append(f"remove_created_file({cpath}): {exc}")
        if created_files and not any(s.startswith("remove_created_file(") for s in failed_steps):
            completed_steps.append("remove_created_files")

        # 4.5 清理因硬中斷殘留的原子寫入暫存檔（.<name>.*.tmp）
        for parent_target in [t for _, t, _ in restores] + [p for p, _ in created_files]:
            if parent_target.parent.is_dir() and not is_link_or_reparse(parent_target.parent):
                for cand in parent_target.parent.glob(f".{parent_target.name}.*.tmp"):
                    if cand.is_file() and not is_link_or_reparse(cand):
                        try:
                            unlink_safe(cand, anchor=resolved_home)
                        except Exception:
                            pass

        # 5. 還原目錄與檔案權限及移除本次新建的空目錄
        acl_bk = backup_dir / "acl_backup.json"
        if acl_bk.is_file():
            acl_ok = True
            try:
                # 已從備份還原內容的檔案本身就帶著交易前的原始權限；acl_backup.json 記錄的是
                # 嚴格模式收緊當下的權限，可能已被同一交易較早的步驟改過，不得覆蓋。
                restored_set = {str(Path(p)) for p in restored_paths}
                for rec in json.loads(acl_bk.read_text(encoding="utf-8")):
                    rp = Path(str(rec.get("path", "")))
                    if not rp.is_file() or str(rp) in restored_set:
                        continue
                    if os.name != "nt" and rec.get("posix_mode") is not None:
                        os.chmod(rp, int(rec["posix_mode"]))
                    elif rec.get("sddl"):
                        from .clients import _default_acl_runner, restore_windows_acl_sddl as _restore_win_sddl

                        if not _restore_win_sddl(
                            rp, str(rec["sddl"]), acl_runner=acl_runner or _default_acl_runner
                        ):
                            failed_steps.append(f"restore_acl:{rp}")
                            acl_ok = False
                if acl_ok:
                    completed_steps.append("restore_acl")
            except Exception as exc:
                failed_steps.append(f"restore_acl:{exc}")

        if file_perm_restores:
            from .clients import _default_acl_runner, restore_windows_acl_sddl

            run_acl = acl_runner or _default_acl_runner
            for fpath, fmode, fsddl in file_perm_restores:
                try:
                    if fsddl is not None:
                        if not restore_windows_acl_sddl(fpath, fsddl, acl_runner=run_acl):
                            failed_steps.append(tr(f"restore_file_acl({fpath}): 還原 Windows ACL 失敗", f"restore_file_acl({fpath}): failed to restore Windows ACL"))
                    elif fmode is not None and os.name != "nt":
                        chmod_safe(fpath, fmode, anchor=resolved_home)
                except Exception as exc:
                    failed_steps.append(f"restore_file_perm({fpath}): {exc}")

        for dpath, dmode in dir_modes:
            try:
                chmod_safe(dpath, dmode, anchor=resolved_home)
            except Exception as exc:
                failed_steps.append(f"restore_dir_mode({dpath}): {exc}")
        if dir_modes and not any(s.startswith("restore_dir_mode(") for s in failed_steps):
            completed_steps.append("restore_dir_modes")

        for cdir in sorted(created_dirs, key=lambda p: len(p.parts), reverse=True):
            if not cdir.exists():
                continue
            if not rmdir_safe(cdir, anchor=resolved_home):
                has_kept_inside = any(
                    kp == cdir or cdir in kp.parents for kp in kept_modified_paths
                )
                if not has_kept_inside:
                    failed_steps.append(tr(f"remove_created_dir({cdir}): 目錄非空或無法移除", f"remove_created_dir({cdir}): directory not empty or cannot be removed"))

        # 6. D18：依安裝前快照還原服務狀態
        if service_was_installed and service_runner is not None:
            if restart_service and service_was_running:
                if (agents_home / "scripts" / "manage_memory_mcp_proxy.py").is_file():
                    try:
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
            "attention_needed": attention_needed,
            "service_restarted": restarted,
            "error": tr("回滾未完成，請依備份位置人工處理", "Rollback incomplete; handle it manually using the backup location"),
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
        "attention_needed": attention_needed,
        "service_restarted": restarted,
    }
