"""~/.agents/conf/*.key 純文字群組金鑰與主機對應設定管理模組。
English: plain-text group key files and host mapping in ~/.agents/conf/*.key.

格式規則（極簡純文字，無 JSON 語法錯誤風險）：
- 檔名（不含 .key）即為群組名稱，例如 home.key -> 群組 "home"。
- 以 '#' 開頭的行視為註解、空白行自動略過。
- 第 1 個有效非空行 = 固定群組密鑰 (secret_key)。
- 第 2 個有效非空行起（選填）= 此群組額外直連的主機 IP / Hostname 清單。
"""

from __future__ import annotations

try:
    from memory.i18n import tr
except Exception:  # noqa: BLE001  語言模組缺席時維持中文
    def tr(zh: str, en: str) -> str:  # type: ignore[misc]
        return zh

import hashlib
import os
import re
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Tuple


_GROUP_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_MAX_KEY_FILE_BYTES = 16 * 1024


@dataclass(frozen=True)
class KeyGroup:
    """從單一 .key 檔解析出的同步群組設定。"""

    name: str
    secret_key: str
    key_id: str
    cluster_token: bytes
    hosts: Tuple[str, ...]
    source_path: Path


def derive_key_material(secret_key: str) -> Tuple[str, bytes]:
    """從固定密鑰衍生公開 key_id（前 12 碼 hash）與 32-byte cluster_token。"""
    encoded = secret_key.encode("utf-8")
    key_id = hashlib.sha256(b"agent_mesh_key_id:" + encoded).hexdigest()[:12]
    cluster_token = hashlib.sha256(b"agent_mesh_cluster:" + encoded).digest()
    return key_id, cluster_token


def parse_key_file(path: Path) -> Optional[KeyGroup]:
    """安全解析單一 .key 純文字檔案；若為符號連結或無效內容則回傳 None。"""
    if not path.is_file() or path.is_symlink():
        return None
    if not _GROUP_NAME_RE.fullmatch(path.stem):
        return None
    try:
        if path.stat().st_size > _MAX_KEY_FILE_BYTES:
            return None
        lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return None

    effective: List[str] = []
    for raw in lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        effective.append(stripped)

    if not effective:
        return None

    secret_key = effective[0]
    hosts = tuple(dict.fromkeys(h for h in effective[1:] if h and " " not in h))
    key_id, cluster_token = derive_key_material(secret_key)
    return KeyGroup(
        name=path.stem,
        secret_key=secret_key,
        key_id=key_id,
        cluster_token=cluster_token,
        hosts=hosts,
        source_path=path,
    )


def load_key_groups(conf_dir: Path, *, only_group: Optional[str] = None) -> List[KeyGroup]:
    """載入 conf_dir 下所有合法 .key 群組（若指定 only_group 則只回傳該群組）。"""
    if not conf_dir.is_dir() or conf_dir.is_symlink():
        return []
    groups: List[KeyGroup] = []
    for path in sorted(conf_dir.iterdir(), key=lambda p: p.name):
        if path.suffix.lower() != ".key":
            continue
        if only_group and path.stem != only_group:
            continue
        parsed = parse_key_file(path)
        if parsed is not None:
            groups.append(parsed)
    return groups


def create_key_file(
    conf_dir: Path,
    group_name: str,
    *,
    secret_key: Optional[str] = None,
    hosts: Iterable[str] = (),
) -> Path:
    """建立純文字 .key 檔（預設自動產生高強度隨機 Key，並設為 0600 權限）。"""
    if not _GROUP_NAME_RE.fullmatch(group_name):
        raise ValueError(tr(f"群組名稱格式無效: {group_name}", f"Invalid group name: {group_name}"))
    if conf_dir.is_symlink():
        raise RuntimeError(f"refuse symlink conf_dir: {conf_dir}")
    conf_dir.mkdir(parents=True, exist_ok=True)
    target = conf_dir / f"{group_name}.key"
    if target.is_symlink():
        raise RuntimeError(f"refuse symlink key file: {target}")

    key_val = (secret_key or secrets.token_urlsafe(24)).strip()
    if not key_val:
        raise ValueError(tr("secret_key 不可為空", "secret_key cannot be empty"))

    lines = [
        f"# Agent memory-sync 群組金鑰 ({group_name})",
        "# 第 1 行為固定 Key（同群組設備填寫相同字串即可自動加入）；第 2 行起可選填指定 IP",
        key_val,
    ]
    for h in hosts:
        cleaned = h.strip()
        if cleaned and not cleaned.startswith("#"):
            lines.append(cleaned)

    target.write_text("\n".join(lines) + "\n", encoding="utf-8")
    if os.name != "nt":
        os.chmod(target, 0o600)
    return target
