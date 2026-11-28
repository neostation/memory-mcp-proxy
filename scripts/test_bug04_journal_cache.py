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

    def test_in_place_rewrite_keeping_old_tail_is_recounted(self) -> None:
        """Codex 反例：同一 inode 原地改寫舊結尾以外的內容（保留結尾 64 bytes），再追加一行。"""
        old = b"a\n" * 40 + b"z" * 63 + b"\n"
        self.j_file.write_bytes(old)
        self.assertEqual(self._count(), 41)
        self.j_file.write_bytes(b"a" * 80 + old[80:] + b"new\n")
        self._bump_mtime()
        self.assertEqual(self._count(), 2)

    def test_append_and_partial_line_counts(self) -> None:
        """一般追加、殘行（無結尾換行）後追加、截短後追加：行數皆須正確。"""
        self.j_file.write_text('{"id":1}\n{"id":2}\n', encoding="utf-8")
        self.assertEqual(self._count(), 2)
        with open(self.j_file, "a", encoding="utf-8") as f:
            f.write('{"id":3}\npartial')
        self._bump_mtime()
        self.assertEqual(self._count(), 4)
        with open(self.j_file, "a", encoding="utf-8") as f:
            f.write(' rest\n{"id":5}\n')
        self._bump_mtime()
        self.assertEqual(self._count(), 5)
        self.j_file.write_text("x\n", encoding="utf-8")
        with open(self.j_file, "a", encoding="utf-8") as f:
            f.write("y\nz\n")
        self._bump_mtime()
        self.assertEqual(self._count(), 3)

    def test_unchanged_journal_is_not_reread(self) -> None:
        """檔案未變動（大小、mtime、inode 皆同）時直接使用快取，不開檔。"""
        self.j_file.write_text("a\nb\n", encoding="utf-8")
        self.assertEqual(self._count(), 2)
        real_open = open
        opened: list[str] = []

        def spy_open(file, *args, **kwargs):
            if str(file) == str(self.j_file):
                opened.append(str(file))
            return real_open(file, *args, **kwargs)

        with mock.patch("builtins.open", side_effect=spy_open):
            self.assertEqual(self._count(), 2)
        self.assertEqual(opened, [])

    def _open_mutating(self, mutate, times: int):
        """回傳會在讀到 EOF 時改寫 journal 的 open 替身；前 times 次開檔生效（模擬讀寫競態）。"""
        real_open = open
        state = {"left": times}
        target = str(self.j_file)

        class _Wrapper:
            def __init__(self, fh, active):
                self._fh, self._active = fh, active

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self._fh.close()

            def read(self, *a):
                data = self._fh.read(*a)
                if not data and self._active:
                    self._active = False
                    mutate()
                return data

        def fake_open(file, *args, **kwargs):
            fh = real_open(file, *args, **kwargs)
            if str(file) == target and args and args[0] == "rb" and state["left"] > 0:
                state["left"] -= 1
                return _Wrapper(fh, True)
            return fh

        return fake_open

    def _rewrite_shorter(self) -> None:
        with open(self.j_file, "wb") as f:
            f.write(b"only\n")
        self._bump_mtime()

    def test_rewrite_during_read_is_retried_not_overcounted(self) -> None:
        """Codex 反例：讀到 EOF 後、第二次 stat 前檔案被改寫。須重試取得一致快照，不可回報舊的較大行數。"""
        self.j_file.write_bytes(b"a\n" * 50)
        with mock.patch("builtins.open", side_effect=self._open_mutating(self._rewrite_shorter, times=1)):
            got = self._count()
        self.assertEqual(got, 1)
        self.assertEqual(self._count(), 1)

    def test_journal_that_keeps_changing_reports_zero(self) -> None:
        """每次讀取都遇到變動、取不到一致快照：保守回報 0（對端重送、接收端去重），且不寫入快取。"""
        self.j_file.write_bytes(b"a\n" * 50)
        counter = {"n": 0}

        def grow():
            counter["n"] += 1
            with open(self.j_file, "ab") as f:
                f.write(b"more\n")
            self._bump_mtime()

        attempts = MeshDaemon._JOURNAL_COUNT_ATTEMPTS
        with mock.patch("builtins.open", side_effect=self._open_mutating(grow, times=attempts)):
            got = self._count()
        self.assertEqual(got, 0)
        self.assertEqual(counter["n"], attempts)
        self.assertEqual(self.daemon._journal_line_cache, {})
        self.assertEqual(self._count(), 50 + attempts)

    def test_cache_hit_returns_snapshot_at_stat_time(self) -> None:
        """快照一致性邊界：快取命中時回傳的是 stat 當下的正確行數；之後的變動於下一次呼叫反映。
        （Codex 的「stat 後立即截短」案例：回傳 2 符合「呼叫期間某一時刻的實際行數」，下一次呼叫須為 1。）"""
        self.j_file.write_bytes(b"a\nb\n")
        self.assertEqual(self._count(), 2)
        real_meta = self.daemon._journal_meta
        snapshots: list[int] = []

        def meta_then_truncate(path):
            meta = real_meta(path)
            snapshots.append(path.read_bytes().count(b"\n"))  # stat 當下的實際行數
            path.write_bytes(b"one\n")
            self._bump_mtime()
            return meta

        with mock.patch.object(self.daemon, "_journal_meta", side_effect=meta_then_truncate):
            got = self._count()
        self.assertEqual(got, snapshots[0])
        self.assertEqual(self._count(), 1)

if __name__ == "__main__":
    unittest.main()
