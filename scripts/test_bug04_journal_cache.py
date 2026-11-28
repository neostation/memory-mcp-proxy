#!/usr/bin/env python3
"""BUG-04 測試：journal 行數快取必須偵測「檔案被替換或原地改寫成較大內容」，不可沿用舊行數。

全部在 tempfile 隔離目錄執行，並把 HOME 指到暫存目錄，不碰 ~/.agents 的實際資料。
"""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mesh.daemon import MeshDaemon


class TestBug04JournalCache(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        env = mock.patch.dict(os.environ, {"HOME": self._td.name})
        env.start()
        self.addCleanup(env.stop)
        self.root = Path(self._td.name).resolve()
        for d in ("security", "memory", "skills"):
            (self.root / d).mkdir(parents=True, exist_ok=True)
        self.daemon = MeshDaemon(
            cluster_token="test_bug04_cluster_token",
            security_root=self.root / "security",
            memory_root=self.root / "memory",
            skills_root=self.root / "skills",
            agents_root=self.root,
            local_fingerprint="BUG04TEST",
        )
        self.j_dir = self.root / "memory" / "journals"
        self.j_dir.mkdir(parents=True, exist_ok=True)
        self.j_file = self.j_dir / "BUG04TEST.jsonl"

    def _count(self) -> int:
        return self.daemon._get_local_journal_checkpoints()[self.j_file.name]

    def _bump_mtime(self) -> None:
        # 確保 mtime 一定改變，排除檔案系統時間解析度造成的巧合
        st = self.j_file.stat()
        os.utime(self.j_file, ns=(st.st_atime_ns, st.st_mtime_ns + 10_000_000))

    def test_replaced_by_larger_file_is_recounted(self) -> None:
        """journal 被較大的新檔（不同 inode）以 os.replace 取代：須重新計數。"""
        self.j_file.write_text('{"id":1}\n{"id":2}\n{"id":3}\n', encoding="utf-8")
        self.assertEqual(self._count(), 3)
        tmp = self.j_dir / ".replacement.tmp"
        # 新檔較大、行數較少：只看「變大 + 前次以換行結尾」會誤判為追加
        tmp.write_text('{"id":"a_much_longer_single_record_xxxxxxxxxxxxxxxx"}\n{"id":2}\n', encoding="utf-8")
        os.replace(tmp, self.j_file)
        self._bump_mtime()
        self.assertEqual(self._count(), 2)

    def test_rewritten_in_place_with_larger_content_is_recounted(self) -> None:
        """同一個 inode 原地截斷改寫成較大內容：須重新計數。"""
        self.j_file.write_text("a\nb\nc\n", encoding="utf-8")
        self.assertEqual(self._count(), 3)
        with open(self.j_file, "w", encoding="utf-8") as f:
            f.write("LONGLINE_WITHOUT_BREAKS\nz\n")
        self._bump_mtime()
        self.assertEqual(self._count(), 2)

    def test_plain_append_still_counted_incrementally(self) -> None:
        """一般追加仍走增量計數：讀取量只有「結尾比對窗口 + 新增部分」，不從檔頭重讀整個 journal。"""
        initial = "".join(f'{{"id":{i}}}\n' for i in range(200))
        self.j_file.write_text(initial, encoding="utf-8")
        self.assertEqual(self._count(), 200)
        appended = '{"id":"new1"}\n{"id":"new2"}\n'
        with open(self.j_file, "a", encoding="utf-8") as f:
            f.write(appended)
        self._bump_mtime()

        real_open = open
        bytes_read: list[int] = []

        class _Spy:
            def __init__(self, fh):
                self._fh = fh

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self._fh.close()

            def seek(self, *a):
                return self._fh.seek(*a)

            def read(self, *a):
                data = self._fh.read(*a)
                bytes_read.append(len(data))
                return data

        def spy_open(file, *args, **kwargs):
            fh = real_open(file, *args, **kwargs)
            return _Spy(fh) if str(file) == str(self.j_file) else fh

        with mock.patch("builtins.open", side_effect=spy_open):
            self.assertEqual(self._count(), 202)
        limit = MeshDaemon._JOURNAL_TAIL_BYTES + len(appended.encode("utf-8"))
        self.assertLessEqual(sum(bytes_read), limit, "一般追加不應從檔頭重新讀取整個 journal")
        self.assertLess(sum(bytes_read), len(initial.encode("utf-8")))


if __name__ == "__main__":
    unittest.main()
