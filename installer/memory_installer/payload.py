"""Payload manifest 載入與 SHA256 完整性驗證。"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Optional


class PayloadVerificationError(RuntimeError):
    """Payload 遺失、格式錯誤或雜湊不符時拋出。"""


def resolve_payload_root(
    *,
    payload_override: Optional[Path] = None,
    installer_root: Optional[Path] = None,
    agents_home: Optional[Path] = None,
) -> Optional[Path]:
    """依序尋找可用 payload 目錄（明確指定 > 安裝包 payload/ > 已同步之 agents_home）。"""
    candidates = []
    if payload_override is not None:
        candidates.append(payload_override.expanduser().resolve())
    if installer_root is not None:
        candidates.append(installer_root / "payload")
    if agents_home is not None and (agents_home / "scripts" / "payload_manifest.json").is_file():
        candidates.append(agents_home)

    for cand in candidates:
        if cand.is_dir() and not cand.is_symlink():
            if (cand / "payload_manifest.json").is_file() or (cand / "scripts" / "payload_manifest.json").is_file():
                return cand
    return None


def _find_manifest_file(payload_root: Path) -> Path:
    direct = payload_root / "payload_manifest.json"
    if direct.is_file() and not direct.is_symlink():
        return direct
    synced = payload_root / "scripts" / "payload_manifest.json"
    if synced.is_file() and not synced.is_symlink():
        return synced
    raise PayloadVerificationError(f"找不到 payload_manifest.json（搜尋路徑: {payload_root}）")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def load_and_verify_manifest(payload_root: Path) -> Dict[str, Any]:
    """載入 payload_manifest.json 並驗證所有白名單檔案存在且 SHA256 相符。"""
    if not payload_root.is_dir() or payload_root.is_symlink():
        raise PayloadVerificationError(f"無效的 payload 目錄: {payload_root}")

    manifest_path = _find_manifest_file(payload_root)
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PayloadVerificationError(f"無法解析 payload_manifest.json: {exc}") from exc

    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
        raise PayloadVerificationError("payload_manifest.json 結構無效（缺少 files 欄位）")

    files: Dict[str, Any] = manifest["files"]
    if not files:
        raise PayloadVerificationError("payload_manifest.json 的 files 為空")

    for rel_path, meta in files.items():
        if not isinstance(rel_path, str) or ".." in Path(rel_path).parts or Path(rel_path).is_absolute():
            raise PayloadVerificationError(f"manifest 含非法路徑: {rel_path!r}")
        if not isinstance(meta, dict) or not isinstance(meta.get("sha256"), str):
            raise PayloadVerificationError(f"manifest 項目格式錯誤: {rel_path}")
        target = payload_root / rel_path
        if target.is_symlink():
            raise PayloadVerificationError(f"拒絕符號連結 payload 檔案: {rel_path}")
        if not target.is_file():
            raise PayloadVerificationError(f"payload 缺少檔案: {rel_path}")
        actual_hash = _sha256_file(target)
        if actual_hash != meta["sha256"]:
            raise PayloadVerificationError(
                f"payload 檔案雜湊驗證失敗: {rel_path}（預期 {meta['sha256'][:12]}...，實際 {actual_hash[:12]}...）"
            )

    return manifest
