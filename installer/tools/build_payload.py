#!/usr/bin/env python3
"""由指定 git commit 以白名單匯出 memory_mcp_proxy 安裝 payload 與 payload_manifest.json。"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tarfile
from typing import Dict, List, Optional

INSTALLER_DIR = Path(__file__).resolve().parents[1]
if str(INSTALLER_DIR) not in sys.path:
    sys.path.insert(0, str(INSTALLER_DIR))

from memory_installer.policy import (  # noqa: E402
    PolicyViolationError,
    is_link_or_reparse,
    is_protected_rel_path,
    is_whitelisted_rel_path,
    normalize_rel_path,
)

INSTALLER_SYNC_MAP = {
    "installer/install.py": "scripts/memory_install.py",
    "installer/install.ps1": "scripts/memory_install.ps1",
}


def map_whitelist_path(rel_posix: str, *, include_installer: bool = True) -> Optional[str]:
    """若來源路徑符合單一來源白名單策略，回傳目標 payload 相對路徑；否則回傳 None。"""
    raw = rel_posix.lstrip("./")
    if not raw:
        return None
    try:
        norm = normalize_rel_path(raw)
    except PolicyViolationError:
        return None

    target_rel = norm
    if include_installer:
        if norm in INSTALLER_SYNC_MAP:
            target_rel = INSTALLER_SYNC_MAP[norm]
        elif norm.startswith("installer/memory_installer/") and norm.endswith(".py"):
            suffix = norm[len("installer/memory_installer/"):]
            target_rel = f"scripts/memory_installer/{suffix}"

    if is_protected_rel_path(target_rel):
        return None
    if not is_whitelisted_rel_path(target_rel):
        return None
    return target_rel


def _resolve_commit(repo_root: Path, commit_ref: str) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--verify", f"{commit_ref}^{{commit}}"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"無法解析 git commit '{commit_ref}': {res.stderr.strip()}")
    return res.stdout.strip()


def _read_version(version_file: Path, override: Optional[str]) -> str:
    if override:
        return override.strip()
    if version_file.is_file():
        return version_file.read_text(encoding="utf-8").strip()
    return "0.0.0"


def build_payload(
    *,
    repo_root: Path,
    commit_ref: str,
    output_dir: Path,
    version: Optional[str] = None,
    include_installer: bool = True,
) -> Dict[str, object]:
    """從指定 git commit 匯出白名單檔案至 output_dir，並產生 payload_manifest.json。"""
    repo = repo_root.resolve()
    commit_sha = _resolve_commit(repo, commit_ref)
    resolved_version = _read_version(repo / "installer" / "VERSION", version)

    archive = subprocess.run(
        ["git", "-C", str(repo), "archive", "--format=tar", commit_sha],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if archive.returncode != 0:
        raise RuntimeError(f"git archive 失敗: {archive.stderr.decode('utf-8', errors='replace').strip()}")

    if is_link_or_reparse(output_dir):
        raise RuntimeError(f"拒絕寫入符號連結目錄: {output_dir}")

    stage_dir = output_dir.parent / f".{output_dir.name}.staging.{os.getpid()}"
    if stage_dir.exists():
        shutil.rmtree(stage_dir)
    stage_dir.mkdir(parents=True, exist_ok=True)

    files_meta: Dict[str, Dict[str, object]] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(archive.stdout), mode="r:") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                target_rel = map_whitelist_path(member.name, include_installer=include_installer)
                if not target_rel:
                    continue
                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                data = extracted.read()
                dst = stage_dir / target_rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(data)
                mode_val = 0o755 if (member.mode & 0o111) else 0o644
                if os.name != "nt":
                    os.chmod(dst, mode_val)
                files_meta[target_rel] = {
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "size": len(data),
                    "mode": f"{mode_val:04o}",
                }

        if "scripts/memory_mcp_proxy.py" not in files_meta or "scripts/manage_memory_mcp_proxy.py" not in files_meta:
            raise RuntimeError("白名單匯出結果缺少核心 proxy 腳本，請確認來源 commit")

        manifest = {
            "version": resolved_version,
            "source_commit": commit_sha,
            "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "files": dict(sorted(files_meta.items())),
        }
        manifest_path = stage_dir / "payload_manifest.json"
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

        from memory_installer.leak_scanner import scan_tree

        leak_findings = scan_tree(stage_dir)
        if leak_findings:
            first = leak_findings[0]
            raise RuntimeError(
                f"打包前外洩掃描失敗，共 {len(leak_findings)} 項風險（首項：{first.get('rule')} @ {first.get('path')}）"
            )

        if output_dir.exists():
            shutil.rmtree(output_dir)
        stage_dir.rename(output_dir)
    finally:
        if stage_dir.exists():
            shutil.rmtree(stage_dir, ignore_errors=True)

    return manifest


def main(argv: Optional[List[str]] = None) -> int:
    default_repo = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description="從 git commit 以白名單建置安裝 payload 與 manifest")
    parser.add_argument("commit", nargs="?", default="HEAD", help="來源 git commit / 分支（預設 HEAD）")
    parser.add_argument("--repo", type=Path, default=default_repo, help="git 儲存庫根目錄")
    parser.add_argument("--output", type=Path, default=None, help="輸出 payload 目錄（預設 <repo>/installer/payload）")
    parser.add_argument("--version", type=str, default=None, help="覆寫版本字串（預設讀取 installer/VERSION）")
    parser.add_argument("--no-installer", action="store_true", help="不包含安裝器自身於 payload")
    args = parser.parse_args(argv)

    out_dir = args.output or (args.repo.resolve() / "installer" / "payload")
    try:
        manifest = build_payload(
            repo_root=args.repo,
            commit_ref=args.commit,
            output_dir=out_dir,
            version=args.version,
            include_installer=not args.no_installer,
        )
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2), file=sys.stderr)
        return 1

    print(
        json.dumps(
            {
                "ok": True,
                "output_dir": str(out_dir),
                "version": manifest["version"],
                "source_commit": manifest["source_commit"],
                "file_count": len(manifest["files"]),  # type: ignore[arg-type]
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
