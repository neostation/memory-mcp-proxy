"""備份、單一檔案清冊驗證、快照完成標記與薄殼還原腳本（D14、D15、D16）。"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import secrets
import shlex
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import INSTALLER_ROOT
from .fs_ops import (
    atomic_write_bytes,
    chmod_safe,
    copy_file_atomic,
    mkdir_safe,
    read_file_once,
    rmdir_safe,
    unlink_safe,
)
from .policy import (
    PolicyViolationError,
    assert_no_symlink_components,
    is_protected_rel_path,
    is_whitelisted_rel_path,
    normalize_rel_path,
)

SNAPSHOT_COMPLETE_MARKER = "SNAPSHOT_COMPLETE"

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


def _copy_installer_snapshot(backup_dir: Path) -> Dict[str, str]:
    """D14：將當次使用的安裝器入口與套件完整複製進 backup_dir/installer_copy 並回傳雜湊表。"""
    copy_root = backup_dir / "installer_copy"
    hashes: Dict[str, str] = {}
    install_py = INSTALLER_ROOT / "install.py"
    if install_py.is_file() and not install_py.is_symlink():
        _, sha = copy_file_atomic(install_py, copy_root / "install.py", dst_anchor=backup_dir, mode=0o755)
        hashes["install.py"] = sha
    pkg_dir = INSTALLER_ROOT / "memory_installer"
    if pkg_dir.is_dir() and not pkg_dir.is_symlink():
        for src in sorted(pkg_dir.rglob("*.py")):
            if src.is_symlink() or "__pycache__" in src.parts:
                continue
            rel = src.relative_to(INSTALLER_ROOT).as_posix()
            _, sha = copy_file_atomic(src, copy_root / Path(*rel.split("/")), dst_anchor=backup_dir, mode=0o644)
            hashes[rel] = sha
    return hashes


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
    windows_task_xml: Optional[str] = None,
    mark_complete: bool = True,
) -> Dict[str, str]:
    """D14/D16：寫入單一自校驗清冊、安裝器副本、薄殼還原腳本，最後才寫入 SNAPSHOT_COMPLETE 標記。"""
    resolved_home = home_dir or agents_home.parent
    mkdir_safe(backup_dir, anchor=agents_home)

    installer_hashes = _copy_installer_snapshot(backup_dir)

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
        if created.is_file() and not created.is_symlink():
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

    manifest_data: Dict[str, Any] = {
        "version": 3,
        "service_was_installed": service_was_installed,
        "service_was_running": service_was_running,
        "service_installed_by_tx": service_installed_by_tx,
        "windows_task_xml": windows_task_xml,
        "installer_copy_files": installer_hashes,
        "restores": restores,
        "created_files": created_entries,
        "created_dirs": created_dir_entries,
        "dir_modes": dir_mode_entries,
    }
    manifest_sha = _sha256_bytes(_canonical_manifest_bytes(manifest_data))
    manifest_data["self_sha256"] = manifest_sha
    manifest_bytes = (json.dumps(manifest_data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")

    # D14：薄殼還原腳本（不含任何複製/刪除/權限邏輯，只驗證副本雜湊並呼叫安裝器副本）
    copy_entry_sh = shlex.quote(str(backup_dir / "installer_copy" / "install.py"))
    q_bdir = shlex.quote(str(backup_dir))
    q_home = shlex.quote(str(resolved_home))
    q_ahome = shlex.quote(str(agents_home))
    entry_sha = installer_hashes.get("install.py", "")
    sh_script = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f'EXPECTED_SHA="{entry_sha}"\n'
        f"ENTRY_PY={copy_entry_sh}\n"
        'if command -v shasum >/dev/null 2>&1; then\n'
        '  ACTUAL_SHA="$(shasum -a 256 "$ENTRY_PY" | awk \'{print $1}\')"\n'
        'elif command -v sha256sum >/dev/null 2>&1; then\n'
        '  ACTUAL_SHA="$(sha256sum "$ENTRY_PY" | awk \'{print $1}\')"\n'
        'else\n'
        '  ACTUAL_SHA="$(python3 -c \'import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())\' "$ENTRY_PY")"\n'
        'fi\n'
        'if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then\n'
        '  echo "備份內安裝器副本雜湊不符，拒絕還原" >&2\n'
        '  exit 3\n'
        'fi\n'
        'if command -v uv >/dev/null 2>&1; then\n'
        f'  exec uv run --no-project "$ENTRY_PY" restore --apply --home-dir {q_home} --agents-home {q_ahome} --backup-dir {q_bdir}\n'
        'fi\n'
        f'exec python3 "$ENTRY_PY" restore --apply --home-dir {q_home} --agents-home {q_ahome} --backup-dir {q_bdir}\n'
    )

    ps_entry = str(backup_dir / "installer_copy" / "install.py").replace("'", "''")
    ps_bdir = str(backup_dir).replace("'", "''")
    ps_home = str(resolved_home).replace("'", "''")
    ps_ahome = str(agents_home).replace("'", "''")
    ps_script = (
        "$ErrorActionPreference = 'Stop'\n"
        f"$ExpectedSha = '{entry_sha}'\n"
        f"$EntryPy = '{ps_entry}'\n"
        "$ActualSha = (Get-FileHash -LiteralPath $EntryPy -Algorithm SHA256).Hash.ToLowerInvariant()\n"
        "if ($ActualSha -ne $ExpectedSha) { throw 'Backup installer copy hash mismatch' }\n"
        "$uv = Get-Command uv -ErrorAction SilentlyContinue\n"
        "if ($uv) {\n"
        f"    & $uv.Source run --no-project $EntryPy restore --apply --home-dir '{ps_home}' --agents-home '{ps_ahome}' --backup-dir '{ps_bdir}'\n"
        "} else {\n"
        f"    & python $EntryPy restore --apply --home-dir '{ps_home}' --agents-home '{ps_ahome}' --backup-dir '{ps_bdir}'\n"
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
    return marker.is_file() and not marker.is_symlink()


def find_latest_backup(agents_home: Path) -> Optional[Path]:
    """尋找最近一次「已完成快照標記」的備份目錄。"""
    backups_root = agents_home / "backups"
    if not backups_root.is_dir() or backups_root.is_symlink():
        return None
    candidates = [
        p for p in backups_root.iterdir()
        if p.is_dir()
        and not p.is_symlink()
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
) -> Tuple[Path, str]:
    if scope not in ("agents_home", "home_dir"):
        raise BackupManifestError(f"備份清冊含無效 scope: {scope!r}")
    norm_rel = normalize_rel_path(target_rel)
    low = norm_rel.lower()
    base = agents_home if scope == "agents_home" else home_dir
    target = base / Path(*norm_rel.split("/"))
    assert_no_symlink_components(target, anchor=base)

    # C.2：以實際解析出的 agents_home 與 home_dir 範圍判定，不再依賴字面的 '.agents' 字串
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
        if is_created_file:
            if sub_low not in ALLOWED_CREATED_PROTECTED_EXCEPTIONS and not is_whitelisted_rel_path(sub_agents_rel):
                raise BackupManifestError(f"新建清單含不允許的路徑: {sub_agents_rel!r}")
        elif not is_created_dir:
            if is_protected_rel_path(sub_agents_rel):
                raise BackupManifestError(f"備份清冊試圖還原或修改受保護路徑: {sub_agents_rel!r}")
            # 允許還原既有的舊架構檔或白名單檔；但禁止非白名單且受保護的路徑
            if not is_whitelisted_rel_path(sub_agents_rel) and sub_low not in ("scripts/memory_gateway_hub.py",):
                raise BackupManifestError(f"備份清冊還原路徑不在白名單內: {sub_agents_rel!r}")
    else:
        if is_created_file and low not in ALLOWED_HOME_CREATED_TARGETS:
            raise BackupManifestError(f"家目錄範圍新建清單含不允許的路徑: {norm_rel!r}")
        if not is_created_file and not is_created_dir:
            if not (low.startswith("clients/") or low in ALLOWED_HOME_CREATED_TARGETS or low.startswith(".claude/") or low.startswith(".codex/") or low.startswith(".gemini/") or low.startswith("library/launchagents/")):
                raise BackupManifestError(f"家目錄範圍還原路徑不在白名單內: {norm_rel!r}")

    return target, low


def load_and_validate_backup_manifest(
    backup_dir: Path,
    *,
    agents_home: Path,
    home_dir: Path,
) -> Dict[str, Any]:
    """D16：確認 SNAPSHOT_COMPLETE 標記、單一檔案清冊自校驗、安裝器副本與備份檔逐檔 SHA256。"""
    assert_no_symlink_components(backup_dir, anchor=agents_home)
    if not is_snapshot_complete(backup_dir):
        raise BackupManifestError(f"備份快照尚未完成（缺少 {SNAPSHOT_COMPLETE_MARKER}），拒絕使用: {backup_dir}")

    manifest_path = backup_dir / "backup_manifest.json"
    if manifest_path.is_symlink() or not manifest_path.is_file():
        raise BackupManifestError(f"找不到備份清冊: {manifest_path}")

    manifest_bytes, _ = read_file_once(manifest_path, anchor=backup_dir)
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise BackupManifestError(f"無法解析備份清冊: {exc}") from exc

    if not isinstance(manifest, dict) or not isinstance(manifest.get("self_sha256"), str):
        raise BackupManifestError("備份清冊結構無效或缺少 self_sha256")

    actual_self_sha = _sha256_bytes(_canonical_manifest_bytes(manifest))
    if actual_self_sha != manifest["self_sha256"]:
        raise BackupManifestError("備份清冊自校驗雜湊驗證失敗（檔案可能遭竄改），拒絕還原")

    marker_sha = read_file_once(backup_dir / SNAPSHOT_COMPLETE_MARKER, anchor=backup_dir)[0].decode("utf-8").strip()
    if marker_sha != manifest["self_sha256"]:
        raise BackupManifestError("快照完成標記與清冊雜湊不一致，拒絕還原")

    for copy_rel, copy_sha in (manifest.get("installer_copy_files") or {}).items():
        norm_copy = normalize_rel_path(str(copy_rel))
        cpath = backup_dir / "installer_copy" / Path(*norm_copy.split("/"))
        try:
            read_file_once(cpath, anchor=backup_dir, expected_sha256=str(copy_sha))
        except (PolicyViolationError, OSError) as exc:
            raise BackupManifestError(f"備份內安裝器副本驗證失敗（{norm_copy}）: {exc}") from exc

    validated_restores: List[Tuple[Path, Path, str]] = []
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

    validated_created_files: List[Tuple[Path, Optional[str]]] = []
    for item in manifest.get("created_files", []):
        if not isinstance(item, dict):
            raise BackupManifestError("備份清冊 created_files 項目格式錯誤")
        target, _ = _validate_manifest_entry_target(
            str(item.get("scope", "")),
            str(item.get("target", "")),
            agents_home=agents_home,
            home_dir=home_dir,
            is_created_file=True,
        )
        created_sha = item.get("created_sha256") if isinstance(item.get("created_sha256"), str) else None
        validated_created_files.append((target, created_sha))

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
        "windows_task_xml": manifest.get("windows_task_xml"),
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
    """D14/D15/D18：單一還原實作（驗證快照→停新服務→還原檔案與原始服務定義→依雜湊清理新建檔→還原目錄權限→依原狀決定啟動或停止）。"""
    resolved_home = home_dir or agents_home.parent
    validated = load_and_validate_backup_manifest(backup_dir, agents_home=agents_home, home_dir=resolved_home)
    restores: List[Tuple[Path, Path, str]] = validated["restores"]
    created_files: List[Tuple[Path, Optional[str]]] = validated["created_files"]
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
            "files_to_remove": [str(p) for p, _ in created_files],
            "dirs_to_remove": [str(p) for p in created_dirs],
            "will_restore_service": service_was_installed,
            "will_restart_service": service_was_installed and service_was_running,
            "will_uninstall_new_service": service_installed_by_tx and not service_was_installed,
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

        # 2. 若原本未註冊服務但本次交易曾進入安裝服務階段，解除新服務註冊
        tx_file = agents_home / "backups" / "active_transaction.json"
        tx_installed = False
        if tx_file.is_file() and not tx_file.is_symlink():
            try:
                tx_data = json.loads(read_file_once(tx_file, anchor=agents_home)[0].decode("utf-8"))
                tx_installed = tx_data.get("state") in ("installing_service", "starting_service", "verifying")
            except Exception:
                pass
        if service_runner is not None and (service_installed_by_tx or tx_installed) and not service_was_installed:
            if (agents_home / "scripts" / "manage_memory_mcp_proxy.py").is_file():
                try:
                    un_res = service_runner("uninstall", svc_opts)
                    if un_res.get("ok"):
                        completed_steps.append("uninstall_new_service")
                    else:
                        failed_steps.append(f"uninstall_new_service: {un_res.get('error', 'failed')}")
                except Exception as exc:
                    failed_steps.append(f"uninstall_new_service: {exc}")

        # 3. 還原被覆寫的檔案（含既有的 LaunchAgent plist 等服務定義原始位元組）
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

        # 4. D15：刪除本次新建的檔案（只有在目前內容雜湊等於建立當下記錄的雜湊時才刪除；不一致則保留並列入需人工留意）
        for cpath, created_sha in created_files:
            try:
                if not cpath.exists():
                    continue
                if not created_sha:
                    kept_modified_paths.add(cpath)
                    attention_needed.append({"path": str(cpath), "reason": "缺少建立時雜湊紀錄，保留供人工確認"})
                    continue
                _, cur_sha = read_file_once(cpath, anchor=resolved_home)
                if cur_sha != created_sha:
                    kept_modified_paths.add(cpath)
                    attention_needed.append({"path": str(cpath), "reason": "建立後曾被修改，已保留供人工留意"})
                    continue
                if unlink_safe(cpath, anchor=resolved_home):
                    removed_paths.append(str(cpath))
            except Exception as exc:
                failed_steps.append(f"remove_created_file({cpath}): {exc}")
        if created_files and not any(s.startswith("remove_created_file(") for s in failed_steps):
            completed_steps.append("remove_created_files")

        # 5. 還原目錄權限與移除本次新建的空目錄（D15：非空目錄刪除失敗除非內含故意保留的檔案，否則算回滾未完成）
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
                # 若目錄內含有故意保留的需人工留意檔案則略過，否則視為回滾未完成
                has_kept_inside = any(
                    kp == cdir or cdir in kp.parents for kp in kept_modified_paths
                )
                if not has_kept_inside:
                    failed_steps.append(f"remove_created_dir({cdir}): 目錄非空或無法移除")

        # 6. D18：依安裝前快照還原服務狀態（已註冊者已由 restores 還原原始定義，不得再呼叫 install 覆蓋）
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
        "attention_needed": attention_needed,
        "service_restarted": restarted,
    }
