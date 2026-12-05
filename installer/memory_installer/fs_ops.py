"""共用原子寫入與目錄持久性同步工具（write -> fsync file -> replace -> fsync parent dir）。"""

from __future__ import annotations

import os
from pathlib import Path
import tempfile
from typing import Optional

from .policy import PolicyViolationError


def fsync_directory(dir_path: Path) -> None:
    """在 POSIX 系統同步父目錄中繼資料；Windows 無法對目錄做 fsync（平台限制，維持略過）。"""
    if os.name == "nt":
        return
    dfd = os.open(str(dir_path), os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def atomic_write_bytes(target: Path, data: bytes, *, mode: Optional[int] = None) -> None:
    """原子寫入位元組並同步檔案與父目錄。"""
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
        fsync_directory(target.parent)
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink()


def atomic_write_text(target: Path, content: str, *, mode: Optional[int] = None) -> None:
    """以 UTF-8 LF 原子寫入文字檔並同步檔案與父目錄。"""
    atomic_write_bytes(target, content.encode("utf-8"), mode=mode)
