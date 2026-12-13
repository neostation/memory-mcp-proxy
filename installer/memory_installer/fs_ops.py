"""單一檔案操作層（D9、D10）：POSIX 全操作經逐段 O_NOFOLLOW dir_fd、單次讀取驗雜湊寫入與目錄同步。"""

from __future__ import annotations

import errno
import hashlib
import os
from pathlib import Path
import secrets
import tempfile
from typing import Optional, Tuple

from .i18n import tr
from .policy import PolicyViolationError, assert_no_symlink_components, is_link_or_reparse, is_stat_link_or_reparse


def _translate_windows_os_error(exc: OSError, target: Path) -> OSError:
    """D47/D48：將 Windows 佔用、唯讀與長路徑系統錯誤轉為明確的結構化訊息。"""
    winerr = getattr(exc, "winerror", None)
    if winerr == 32:
        return PermissionError(exc.errno, tr(f"檔案正被其他程序佔用（共用違規）: {target}", f"File is in use by another process (sharing violation): {target}"))
    if winerr == 5 or isinstance(exc, PermissionError):
        return PermissionError(
            exc.errno,
            tr(f"拒絕存取目標檔案（可能為唯讀屬性或被其他程序佔用，安裝器不靜默移除唯讀）: {target}", f"Access to the target file was denied (it may be read-only or in use; the installer does not silently clear read-only): {target}"),
        )
    if winerr in (3, 206) or exc.errno == errno.ENAMETOOLONG or (os.name == "nt" and len(str(target)) >= 260):
        return OSError(
            exc.errno,
            tr(f"路徑超過系統預設長度上限（請縮短路徑或啟用系統長路徑支援）: {target}", f"Path exceeds the system length limit (shorten it or enable long path support): {target}"),
        )
    return exc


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


def _open_dir_chain_nofollow(dir_path: Path, *, anchor: Optional[Path] = None) -> int:
    """在 POSIX 以 O_RDONLY | O_DIRECTORY | O_NOFOLLOW 逐段開啟目錄描述元。"""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    o_dir = getattr(os, "O_DIRECTORY", 0)
    flags = os.O_RDONLY | o_dir | o_nofollow

    if anchor is None:
        assert_no_symlink_components(dir_path)
        return os.open(str(dir_path), flags)

    assert_no_symlink_components(dir_path, anchor=anchor)
    rel = dir_path.relative_to(anchor)
    cur_fd = os.open(str(anchor), flags)
    try:
        for seg in rel.parts:
            next_fd = os.open(seg, flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd
    except Exception:
        os.close(cur_fd)
        raise


def _open_nofollow_posix(path: Path, *, anchor: Optional[Path] = None) -> int:
    """在 POSIX 以 O_NOFOLLOW 逐段開啟唯讀檔案描述元。"""
    o_nofollow = getattr(os, "O_NOFOLLOW", 0)
    if anchor is None:
        assert_no_symlink_components(path)
        return os.open(str(path), os.O_RDONLY | o_nofollow)
    parent_fd = _open_dir_chain_nofollow(path.parent, anchor=anchor)
    try:
        return os.open(path.name, os.O_RDONLY | o_nofollow, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)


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
        if is_link_or_reparse(path):
            raise PolicyViolationError(tr(f"拒絕讀取符號連結檔案: {path}", f"Refusing to read a symlinked file: {path}"))
        data = path.read_bytes()

    digest = hashlib.sha256(data).hexdigest()
    if expected_sha256 is not None and digest != expected_sha256:
        raise PolicyViolationError(
            tr(f"檔案雜湊驗證失敗: {path}（預期 {expected_sha256[:12]}...，實際 {digest[:12]}...）", f"File hash verification failed: {path} (expected {expected_sha256[:12]}..., got {digest[:12]}...)")
        )
    return data, digest


def atomic_write_bytes(
    target: Path,
    data: bytes,
    *,
    anchor: Optional[Path] = None,
    mode: Optional[int] = None,
) -> None:
    """原子寫入記憶體中的位元組至 target（POSIX 經 dir_fd 取代並同步檔案與父目錄）。"""
    assert_no_symlink_components(target, anchor=anchor)
    if not target.parent.exists():
        mkdir_safe(target.parent, anchor=anchor)

    if os.name != "nt":
        parent_fd = _open_dir_chain_nofollow(target.parent, anchor=anchor)
        tmp_name = f".{target.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
        fd = -1
        created_tmp = False
        try:
            o_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(tmp_name, o_flags, 0o600, dir_fd=parent_fd)
            created_tmp = True
            with os.fdopen(fd, "wb") as fh:
                fd = -1
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            if mode is not None:
                os.chmod(tmp_name, mode, dir_fd=parent_fd)
            # 最後確認目標不是符號連結再於 dir_fd 內取代
            try:
                st = os.lstat(target.name, dir_fd=parent_fd)
                if is_stat_link_or_reparse(st):
                    raise PolicyViolationError(tr(f"寫入前偵測到符號連結目標: {target}", f"Symlinked target detected before writing: {target}"))
            except FileNotFoundError:
                pass
            os.replace(tmp_name, target.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            created_tmp = False
            os.fsync(parent_fd)
        finally:
            if fd >= 0:
                os.close(fd)
            if created_tmp:
                try:
                    os.unlink(tmp_name, dir_fd=parent_fd)
                except OSError:
                    pass
            os.close(parent_fd)
        return

    # Windows 平台：無 dir_fd / O_NOFOLLOW，採寫入前最後逐段檢查＋寫入後逐段驗證
    fd = -1
    tmp_path: Optional[Path] = None
    try:
        try:
            fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
        except OSError as exc:
            raise _translate_windows_os_error(exc, target) from exc
        tmp_path = Path(tmp_name)
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        assert_no_symlink_components(target, anchor=anchor)
        try:
            os.replace(str(tmp_path), str(target))
        except OSError as exc:
            raise _translate_windows_os_error(exc, target) from exc
        tmp_path = None
        assert_no_symlink_components(target, anchor=anchor)
    finally:
        if fd >= 0:
            os.close(fd)
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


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
    """逐段以 O_NOFOLLOW dir_fd 檢查並建立目錄，建立後同步父目錄；回傳是否為新建目錄。"""
    assert_no_symlink_components(target, anchor=anchor)
    if target.exists():
        if not target.is_dir():
            raise PolicyViolationError(tr(f"目標已存在但非目錄: {target}", f"Target exists but is not a directory: {target}"))
        return False

    if os.name != "nt" and anchor is not None:
        o_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        rel = target.relative_to(anchor)
        cur_fd = os.open(str(anchor), o_flags)
        created_any = False
        try:
            for idx, seg in enumerate(rel.parts):
                try:
                    next_fd = os.open(seg, o_flags, dir_fd=cur_fd)
                except FileNotFoundError:
                    os.mkdir(seg, dir_fd=cur_fd)
                    if mode is not None and idx == len(rel.parts) - 1:
                        os.chmod(seg, mode, dir_fd=cur_fd)
                    os.fsync(cur_fd)
                    created_any = True
                    next_fd = os.open(seg, o_flags, dir_fd=cur_fd)
                os.close(cur_fd)
                cur_fd = next_fd
            return created_any
        finally:
            os.close(cur_fd)

    try:
        target.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise _translate_windows_os_error(exc, target) from exc
    if mode is not None and os.name != "nt":
        os.chmod(target, mode)
    fsync_directory(target.parent)
    return True


def mkdir_exclusive(target: Path, *, anchor: Optional[Path] = None) -> None:
    """以 O_NOFOLLOW dir_fd 獨佔建立新目錄（已存在即拋出 FileExistsError）並同步父目錄。"""
    assert_no_symlink_components(target, anchor=anchor)
    if os.name != "nt":
        parent_fd = _open_dir_chain_nofollow(target.parent, anchor=anchor)
        try:
            os.mkdir(target.name, dir_fd=parent_fd)
            os.fsync(parent_fd)
        finally:
            os.close(parent_fd)
        return
    target.mkdir(parents=False, exist_ok=False)


def chmod_safe(target: Path, mode: int, *, anchor: Optional[Path] = None) -> None:
    """逐段檢查符號連結並經由 dir_fd 設定權限（Windows 略過）。"""
    assert_no_symlink_components(target, anchor=anchor)
    if os.name == "nt" or not target.exists():
        return
    parent_fd = _open_dir_chain_nofollow(target.parent, anchor=anchor)
    try:
        st = os.lstat(target.name, dir_fd=parent_fd)
        if is_stat_link_or_reparse(st):
            raise PolicyViolationError(tr(f"拒絕變更符號連結權限: {target}", f"Refusing to change permissions of a symlink: {target}"))
        os.chmod(target.name, mode, dir_fd=parent_fd)
    finally:
        os.close(parent_fd)


def unlink_safe(target: Path, *, anchor: Optional[Path] = None) -> bool:
    """逐段檢查符號連結並經由 dir_fd 刪除一般檔案與同步父目錄。"""
    assert_no_symlink_components(target, anchor=anchor)
    if not target.exists():
        return False
    if not target.is_file():
        raise PolicyViolationError(tr(f"拒絕刪除非一般檔案: {target}", f"Refusing to delete a non-regular file: {target}"))
    if os.name != "nt":
        parent_fd = _open_dir_chain_nofollow(target.parent, anchor=anchor)
        try:
            st = os.lstat(target.name, dir_fd=parent_fd)
            if is_stat_link_or_reparse(st):
                raise PolicyViolationError(tr(f"拒絕刪除符號連結: {target}", f"Refusing to delete a symlink: {target}"))
            os.unlink(target.name, dir_fd=parent_fd)
            os.fsync(parent_fd)
            return True
        finally:
            os.close(parent_fd)
    target.unlink()
    return True


def rmdir_safe(target: Path, *, anchor: Optional[Path] = None) -> bool:
    """逐段檢查符號連結並經由 dir_fd 移除空目錄與同步父目錄。"""
    assert_no_symlink_components(target, anchor=anchor)
    if not target.exists() or not target.is_dir():
        return False
    if os.name != "nt":
        parent_fd = _open_dir_chain_nofollow(target.parent, anchor=anchor)
        try:
            os.rmdir(target.name, dir_fd=parent_fd)
            os.fsync(parent_fd)
            return True
        except OSError:
            return False
        finally:
            os.close(parent_fd)
    try:
        target.rmdir()
        return True
    except OSError:
        return False


def stdin_is_interactive() -> bool:
    """標準輸入是否為真正的互動終端機。
    Windows 上導向 NUL 時 isatty() 仍回傳 True（NUL 是字元裝置），需再以 GetConsoleMode 確認確實連著主控台；
    否則無人值守執行時會誤入問答並因讀不到輸入而失敗。"""
    import sys as _sys
    stream = _sys.stdin
    try:
        if stream is None or not stream.isatty():
            return False
    except (AttributeError, OSError, ValueError):
        return False
    if os.name != "nt":
        return True
    try:
        import ctypes
        import msvcrt
        handle = msvcrt.get_osfhandle(stream.fileno())
        mode = ctypes.c_uint32()
        return bool(ctypes.windll.kernel32.GetConsoleMode(handle, ctypes.byref(mode)))  # type: ignore[attr-defined]
    except (AttributeError, OSError, ValueError, ImportError):
        return False
