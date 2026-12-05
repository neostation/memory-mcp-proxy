"""單一檔案操作層（D9、D10）：單次讀取驗雜湊寫入、POSIX O_NOFOLLOW 逐段開啟、原子寫入與目錄同步。"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import tempfile
from typing import Optional, Tuple

from .policy import PolicyViolationError, assert_no_symlink_components


def resolve_checked_path(raw_path: Path, *, anchor: Optional[Path] = None) -> Path:
    """先對原始路徑逐段檢查符號連結，再正規化為絕對路徑（不得先 resolve 再檢查）。"""
    expanded = raw_path.expanduser()
    assert_no_symlink_components(expanded, anchor=anchor)
    return Path(os.path.abspath(str(expanded)))


def fsync_directory(dir_path: Path) -> None:
    """在 POSIX 系統同步父目錄中繼資料；Windows 無法對目錄做 fsync（平台限制，維持略過）。"""
    if os.name == "nt":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    dfd = os.open(str(dir_path), flags)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _open_nofollow_posix(path: Path, *, anchor: Optional[Path] = None) -> int:
    """在 POSIX 以 O_NOFOLLOW 逐段開啟檔案描述元，避免檢查與開啟之間被替換為符號連結。"""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_dir = getattr(os, "O_DIRECTORY", 0)
    if anchor is None:
        assert_no_symlink_components(path)
        return os.open(str(path), os.O_RDONLY | o_nofollow)

    assert_no_symlink_components(path, anchor=anchor)
    rel = path.relative_to(anchor)
    parts = rel.parts
    if not parts:
        raise PolicyViolationError(f"無效的檔案路徑: {path}")

    cur_fd = os.open(str(anchor), os.O_RDONLY | o_dir | o_nofollow)
    try:
        for seg in parts[:-1]:
            next_fd = os.open(seg, os.O_RDONLY | o_dir | o_nofollow, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
        file_fd = os.open(parts[-1], os.O_RDONLY | o_nofollow, dir_fd=cur_fd)
        return file_fd
    finally:
        try:
            os.close(cur_fd)
        except OSError:
            pass


def read_file_once(
    path: Path,
    *,
    anchor: Optional[Path] = None,
    expected_sha256: Optional[str] = None,
) -> Tuple[bytes, str]:
    """將檔案內容一次讀入記憶體並計算 SHA256；若指定 expected_sha256 不符則拋出例外。"""
    assert_no_symlink_components(path, anchor=anchor)
    if os.name != "nt":
        fd = _open_nofollow_posix(path, anchor=anchor)
        with os.fdopen(fd, "rb") as fh:
            data = fh.read()
    else:
        if path.is_symlink():
            raise PolicyViolationError(f"拒絕讀取符號連結檔案: {path}")
        data = path.read_bytes()

    digest = hashlib.sha256(data).hexdigest()
    if expected_sha256 is not None and digest != expected_sha256:
        raise PolicyViolationError(
            f"檔案雜湊驗證失敗: {path}（預期 {expected_sha256[:12]}...，實際 {digest[:12]}...）"
        )
    return data, digest


def atomic_write_bytes(
    target: Path,
    data: bytes,
    *,
    anchor: Optional[Path] = None,
    mode: Optional[int] = None,
) -> None:
    """原子寫入記憶體中的位元組至 target，並同步檔案與父目錄。"""
    assert_no_symlink_components(target, anchor=anchor)
    if not target.parent.exists():
        mkdir_safe(target.parent, anchor=anchor)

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
        if target.is_symlink():
            raise PolicyViolationError(f"寫入前偵測到符號連結目標: {target}")
        os.replace(str(tmp_path), str(target))
        tmp_path = None
        if os.name == "nt" and target.is_symlink():
            raise PolicyViolationError(f"寫入後驗證偵測到符號連結目標: {target}")
        fsync_directory(target.parent)
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink()


def atomic_write_text(
    target: Path,
    content: str,
    *,
    anchor: Optional[Path] = None,
    mode: Optional[int] = None,
) -> None:
    """以 UTF-8 LF 原子寫入文字檔並同步檔案與父目錄。"""
    atomic_write_bytes(target, content.encode("utf-8"), anchor=anchor, mode=mode)


def copy_file_atomic(
    src: Path,
    dst: Path,
    *,
    src_anchor: Optional[Path] = None,
    dst_anchor: Optional[Path] = None,
    mode: Optional[int] = None,
    expected_sha256: Optional[str] = None,
) -> Tuple[int, str]:
    """單次讀取 src 並原子寫入 dst（備份與套用共用），回傳 (位元組數, sha256)。"""
    data, digest = read_file_once(src, anchor=src_anchor, expected_sha256=expected_sha256)
    effective_mode = mode
    if effective_mode is None and os.name != "nt":
        effective_mode = src.lstat().st_mode & 0o777
    atomic_write_bytes(dst, data, anchor=dst_anchor, mode=effective_mode)
    return len(data), digest


def mkdir_safe(target: Path, *, anchor: Optional[Path] = None, mode: Optional[int] = None) -> bool:
    """逐段檢查符號連結後建立目錄並同步父目錄；回傳是否為新建目錄。"""
    assert_no_symlink_components(target, anchor=anchor)
    if target.exists():
        if not target.is_dir():
            raise PolicyViolationError(f"目標已存在但非目錄: {target}")
        return False
    if anchor is not None:
        rel = target.relative_to(anchor)
        cur = anchor
        created_any = False
        for seg in rel.parts:
            cur = cur / seg
            assert_no_symlink_components(cur, anchor=anchor)
            if not cur.exists():
                cur.mkdir(exist_ok=False)
                if mode is not None and os.name != "nt" and cur == target:
                    os.chmod(cur, mode)
                fsync_directory(cur.parent)
                created_any = True
        return created_any
    target.mkdir(parents=True, exist_ok=True)
    if mode is not None and os.name != "nt":
        os.chmod(target, mode)
    fsync_directory(target.parent)
    return True


def chmod_safe(target: Path, mode: int, *, anchor: Optional[Path] = None) -> None:
    """逐段檢查符號連結後設定權限（Windows 略過）。"""
    assert_no_symlink_components(target, anchor=anchor)
    if os.name != "nt" and target.exists():
        os.chmod(target, mode)


def unlink_safe(target: Path, *, anchor: Optional[Path] = None) -> bool:
    """逐段檢查符號連結後安全刪除一般檔案並同步父目錄。"""
    assert_no_symlink_components(target, anchor=anchor)
    if not target.exists():
        return False
    if not target.is_file():
        raise PolicyViolationError(f"拒絕刪除非一般檔案: {target}")
    target.unlink()
    fsync_directory(target.parent)
    return True


def rmdir_safe(target: Path, *, anchor: Optional[Path] = None) -> bool:
    """逐段檢查符號連結後安全移除空目錄並同步父目錄。"""
    assert_no_symlink_components(target, anchor=anchor)
    if not target.exists():
        return False
    if not target.is_dir():
        return False
    try:
        target.rmdir()
        fsync_directory(target.parent)
        return True
    except OSError:
        return False
