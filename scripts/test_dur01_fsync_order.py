#!/usr/bin/env python3
"""DUR-01 持久性測試：fsync 先於 replace、目錄 fsync、F_FULLFSYNC/退回與 _mkdir_durable。"""

from __future__ import annotations

import errno
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import mesh.daemon as mesh_daemon


class TestDur01FsyncOrder(unittest.TestCase):
    def test_atomic_write_fsync_before_replace_and_dir_fsync_after(self) -> None:
        events: list[str] = []
        orig_fsync = os.fsync
        orig_replace = os.replace

        def rec_fsync(fd: int):
            events.append("fsync")
            return orig_fsync(fd)

        def rec_replace(src, dst):
            events.append("replace")
            return orig_replace(src, dst)

        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "sub" / "item.md"
            with (
                mock.patch.object(mesh_daemon.os, "fsync", side_effect=rec_fsync),
                mock.patch.object(mesh_daemon.os, "replace", side_effect=rec_replace),
                mock.patch.object(mesh_daemon, "_fsync_fd", side_effect=lambda fd, **kw: events.append("fsync_fd")),
                mock.patch.object(mesh_daemon, "_fsync_dir", side_effect=lambda p: events.append("fsync_dir")),
            ):
                mesh_daemon._atomic_write_bytes(target, b"hello\n")

        self.assertIn("replace", events)
        rep_idx = events.index("replace")
        self.assertIn("fsync_fd", events[:rep_idx], f"replace 前必須先 fsync 暫存檔: {events}")
        self.assertIn("fsync_dir", events[rep_idx + 1 :], f"replace 後必須 fsync 目錄: {events}")

    def test_darwin_clock_uses_fullfsync_and_content_uses_fsync(self) -> None:
        if sys.platform != "darwin":
            self.skipTest("F_FULLFSYNC 僅適用於 darwin")
        import fcntl

        calls: list[tuple[str, bool]] = []
        orig_fcntl = fcntl.fcntl
        orig_fsync = os.fsync

        def spy_fcntl(fd, cmd, *args):
            if cmd == getattr(fcntl, "F_FULLFSYNC", 51):
                calls.append(("fullfsync", True))
            return orig_fcntl(fd, cmd, *args)

        def spy_fsync(fd):
            calls.append(("fsync", False))
            return orig_fsync(fd)

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "x.bin"
            p.write_bytes(b"123")
            with open(p, "rb") as f:
                with (
                    mock.patch.object(fcntl, "fcntl", side_effect=spy_fcntl),
                    mock.patch.object(mesh_daemon.os, "fsync", side_effect=spy_fsync),
                ):
                    mesh_daemon._fsync_fd(f.fileno(), full=True)
                    mesh_daemon._fsync_fd(f.fileno(), full=False)

        self.assertIn(("fullfsync", True), calls)
        self.assertIn(("fsync", False), calls)

    def test_fullfsync_eio_raises_and_enotsup_falls_back(self) -> None:
        if sys.platform != "darwin":
            self.skipTest("F_FULLFSYNC 僅適用於 darwin")
        import fcntl

        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "x.bin"
            p.write_bytes(b"123")
            with open(p, "rb") as f:
                with mock.patch.object(fcntl, "fcntl", side_effect=OSError(errno.EIO, "io error")):
                    with self.assertRaises(OSError):
                        mesh_daemon._fsync_fd(f.fileno(), full=True)

                fsync_called = [False]
                orig_fsync = os.fsync

                def spy_fsync(fd):
                    fsync_called[0] = True
                    return orig_fsync(fd)

                with (
                    mock.patch.object(fcntl, "fcntl", side_effect=OSError(errno.ENOTSUP, "not sup")),
                    mock.patch.object(mesh_daemon.os, "fsync", side_effect=spy_fsync),
                ):
                    mesh_daemon._fsync_fd(f.fileno(), full=True)
                self.assertTrue(fsync_called[0], "ENOTSUP 應退回 os.fsync")

    def test_mkdir_durable_retries_parent_fsync_on_eio_and_rechecks_recreated_dir(self) -> None:
        if os.name == "nt":
            self.skipTest("Windows 依設計不做目錄 fsync（_mkdir_durable 只建目錄），見 test_mkdir_durable_windows_creates_without_dir_fsync")
        with tempfile.TemporaryDirectory() as td:
            mesh_daemon._durable_dirs.clear()
            target = Path(td) / "a" / "b"
            orig_fsync_dir = mesh_daemon._fsync_dir
            fail_once = [True]
            fsync_calls = [0]

            def flaky_fsync_dir(p: Path) -> None:
                fsync_calls[0] += 1
                if fail_once[0] and p == target.parent:
                    fail_once[0] = False
                    raise OSError(errno.EIO, "parent fsync failed")
                return orig_fsync_dir(p)

            with mock.patch.object(mesh_daemon, "_fsync_dir", side_effect=flaky_fsync_dir):
                with self.assertRaises(OSError):
                    mesh_daemon._mkdir_durable(target)
                before_retry = fsync_calls[0]
                mesh_daemon._mkdir_durable(target)
                self.assertGreater(fsync_calls[0], before_retry, "上層 fsync EIO 後重試必須再 fsync")

                # 刪除後同路徑重建必須重新確認（需要建立時間辨識；Linux 已知限制見 _dir_identity）
                if not hasattr(os.stat(target), "st_birthtime"):
                    self.skipTest("此平台 os.stat 無建立時間，同 inode 重建無法辨識（LINUX-01 已知限制）")
                target.rmdir()
                before_recreate = fsync_calls[0]
                mesh_daemon._mkdir_durable(target)
                self.assertGreater(fsync_calls[0], before_recreate, "同路徑重建必須重新 fsync")

    def test_mkdir_durable_windows_creates_without_dir_fsync(self) -> None:
        """Windows：_mkdir_durable 建立多層目錄，且依設計不呼叫 _fsync_dir（平台無目錄 fsync）。"""
        if os.name != "nt":
            self.skipTest("僅 Windows 驗證；POSIX 行為由上一項測試涵蓋")
        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "x" / "y" / "z"
            with mock.patch.object(mesh_daemon, "_fsync_dir") as fsync_dir:
                mesh_daemon._mkdir_durable(target)
            self.assertTrue(target.is_dir())
            fsync_dir.assert_not_called()


if __name__ == "__main__":
    unittest.main()
