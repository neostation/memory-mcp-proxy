"""Payload manifest 載入與單次讀取 SHA256 完整性驗證（D9、D10）。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from .fs_ops import read_file_once, resolve_checked_path
from .i18n import tr
from .policy import (
    PolicyViolationError,
    assert_no_symlink_components,
    validate_managed_rel_path,
    is_link_or_reparse,
)


class PayloadVerificationError(RuntimeError):
    """Payload 遺失、格式錯誤、違反策略或雜湊不符時拋出。"""


def resolve_payload_root(
    *,
    payload_override: Optional[Path] = None,
    installer_root: Optional[Path] = None,
    agents_home: Optional[Path] = None,
) -> Optional[Path]:
    """依序尋找可用 payload 目錄（先檢查符號連結再正規化，絕不先 resolve）。"""
    candidates = []
    if payload_override is not None:
        try:
            candidates.append(resolve_checked_path(payload_override))
        except PolicyViolationError as exc:
            raise PayloadVerificationError(str(exc)) from exc
    if installer_root is not None:
        candidates.append(installer_root / "payload")
    if agents_home is not None and (agents_home / "scripts" / "payload_manifest.json").is_file():
        candidates.append(agents_home)

    for cand in candidates:
        try:
            assert_no_symlink_components(cand)
        except PolicyViolationError as exc:
            raise PayloadVerificationError(str(exc)) from exc
        if cand.is_dir():
            if (cand / "payload_manifest.json").is_file() or (cand / "scripts" / "payload_manifest.json").is_file():
                return cand
    return None


def _find_manifest_file(payload_root: Path) -> Path:
    direct = payload_root / "payload_manifest.json"
    if is_link_or_reparse(direct):
        raise PayloadVerificationError(tr(f"拒絕符號連結 manifest: {direct}", f"Refusing a symlinked manifest: {direct}"))
    if direct.is_file():
        return direct
    synced = payload_root / "scripts" / "payload_manifest.json"
    if is_link_or_reparse(synced):
        raise PayloadVerificationError(tr(f"拒絕符號連結 manifest: {synced}", f"Refusing a symlinked manifest: {synced}"))
    if synced.is_file():
        assert_no_symlink_components(synced, anchor=payload_root)
        return synced
    raise PayloadVerificationError(tr(f"找不到 payload_manifest.json（搜尋路徑: {payload_root}）", f"payload_manifest.json not found (searched: {payload_root})"))


def load_and_verify_payload_buffers(payload_root: Path) -> Tuple[Dict[str, Any], Dict[str, bytes]]:
    """單次讀入所有 payload 檔案並驗證策略與 SHA256，回傳 (manifest, {rel: bytes})。"""
    try:
        assert_no_symlink_components(payload_root)
    except PolicyViolationError as exc:
        raise PayloadVerificationError(str(exc)) from exc

    if not payload_root.is_dir():
        raise PayloadVerificationError(tr(f"無效的 payload 目錄: {payload_root}", f"Invalid payload directory: {payload_root}"))

    manifest_path = _find_manifest_file(payload_root)
    try:
        manifest_raw, _ = read_file_once(manifest_path, anchor=payload_root)
        manifest = json.loads(manifest_raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, PolicyViolationError) as exc:
        raise PayloadVerificationError(tr(f"無法解析 payload_manifest.json: {exc}", f"Cannot parse payload_manifest.json: {exc}")) from exc

    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
        raise PayloadVerificationError(tr("payload_manifest.json 結構無效（缺少 files 欄位）", "payload_manifest.json is malformed (missing files)"))

    files: Dict[str, Any] = manifest["files"]
    if not files:
        raise PayloadVerificationError(tr("payload_manifest.json 的 files 為空", "payload_manifest.json has no files"))

    buffers: Dict[str, bytes] = {}
    for rel_path, meta in files.items():
        try:
            norm_rel = validate_managed_rel_path(rel_path)
        except PolicyViolationError as exc:
            raise PayloadVerificationError(tr(f"manifest 項目違反安全策略: {exc}", f"Manifest entry violates the security policy: {exc}")) from exc

        if not isinstance(meta, dict) or not isinstance(meta.get("sha256"), str):
            raise PayloadVerificationError(tr(f"manifest 項目格式錯誤: {norm_rel}", f"Malformed manifest entry: {norm_rel}"))

        target = payload_root / Path(*norm_rel.split("/"))
        if not target.is_file() and not is_link_or_reparse(target):
            raise PayloadVerificationError(tr(f"payload 缺少檔案: {norm_rel}", f"Payload is missing a file: {norm_rel}"))
        try:
            data, _ = read_file_once(target, anchor=payload_root, expected_sha256=meta["sha256"])
        except PolicyViolationError as exc:
            raise PayloadVerificationError(tr(f"payload 來源驗證失敗: {exc}", f"Payload source verification failed: {exc}")) from exc
        buffers[norm_rel] = data

    return manifest, buffers


def load_and_verify_manifest(payload_root: Path) -> Dict[str, Any]:
    """載入並驗證 payload_manifest.json（僅回傳 manifest）。"""
    manifest, _ = load_and_verify_payload_buffers(payload_root)
    return manifest
