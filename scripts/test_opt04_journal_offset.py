#!/usr/bin/env python3
"""OPT-04 測試：journal 依 byte offset 增量讀取。

- checkpoint 新增 last_byte_offset，last_processed_line 保留並持續更新（mesh 協定以行號交換）。
- offset 有效時從該位置讀取；檔案被截短、替換或壓實時退回以行號重讀。
- 舊格式 checkpoint（無 offset）第一次重播後補上。
全部在 tempfile 隔離目錄執行，並把 HOME 與 USERPROFILE 指到暫存目錄。
"""

from __future__ import annotations

from contextlib import closing
import builtins
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from memory.journal import JournalManager
from memory.replay import ReplayEngine


class _Isolated(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        env = mock.patch.dict(os.environ, {"HOME": self._td.name, "USERPROFILE": self._td.name})
        env.start()
        self.addCleanup(env.stop)
        self.root = Path(self._td.name).resolve() / "memory"
        self.engine = ReplayEngine(memory_root=self.root)
        self.jm = JournalManager(memory_root=self.root, device_id="off")

    def _append(self, n: int, start: int = 0) -> None:
        for i in range(start, start + n):
            self.jm.append_event(project_namespace="p", action="memory_retain", payload={"content": f"e{i}", "tags": []})

    @property
    def journal(self) -> Path:
        return self.jm.get_current_journal_path()

    def _cp(self) -> dict:
        return self.engine.load_checkpoints()[self.journal.name]

    def _db_count(self) -> int:
        with closing(sqlite3.connect(str(self.engine.db_path))) as conn:
            return conn.execute("SELECT COUNT(*) FROM memory_events;").fetchone()[0]


class TestOffsetIncremental(_Isolated):
    def test_checkpoint_records_offset_and_line(self) -> None:
        self._append(5)
        self.assertEqual(self.engine.replay_journal(self.journal), 5)
        cp = self._cp()
        self.assertEqual(cp["last_processed_line"], 4)
        self.assertEqual(cp["last_byte_offset"], self.journal.stat().st_size)

    def test_incremental_read_only_touches_new_bytes(self) -> None:
        self._append(300)
        self.engine.replay_journal(self.journal)
        old_size = self.journal.stat().st_size
        self._append(3, start=300)
        new_bytes = self.journal.stat().st_size - old_size

        real_open = builtins.open
        read_total = {"n": 0}
        target = str(self.journal)

        class _Spy:
            def __init__(self, fh):
                self._fh = fh

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self._fh.close()

            def __getattr__(self, name):
                return getattr(self._fh, name)

            def read(self, *a):
                data = self._fh.read(*a)
                read_total["n"] += len(data)
                return data

            def readline(self, *a):
                data = self._fh.readline(*a)
                read_total["n"] += len(data)
                return data

            def __iter__(self):
                for line in self._fh:
                    read_total["n"] += len(line)
                    yield line

        def spy_open(file, *args, **kwargs):
            fh = real_open(file, *args, **kwargs)
            return _Spy(fh) if str(file) == target else fh

        with mock.patch("builtins.open", side_effect=spy_open):
            self.assertEqual(self.engine.replay_journal(self.journal), 3)
        # 只讀新增部分加上驗證用的前一行，遠小於整份檔案
        # 新增部分 + 往回驗證前一行（每次 4 KB）+ 1 byte 的換行檢查
        self.assertLessEqual(read_total["n"], new_bytes + 4096 + 1)
        self.assertLess(read_total["n"], old_size // 4)
        self.assertEqual(self._cp()["last_processed_line"], 302)
        self.assertEqual(self._db_count(), 303)


class TestLineNumberCompatibility(_Isolated):
    def test_line_indexes_match_line_based_reader(self) -> None:
        """空行、無法解析的行與 CRLF 下，offset 模式的行號須與原本逐行讀取一致。"""
        lines = [
            json.dumps({"event_id": "a", "action": "memory_retain", "payload": {"content": "1"}}) + "\n",
            "\n",
            "{not json}\n",
            json.dumps({"event_id": "b", "action": "memory_retain", "payload": {"content": "2"}}) + "\r\n",
            json.dumps({"event_id": "c", "action": "memory_retain", "payload": {"content": "3"}}) + "\n",
        ]
        self.journal.parent.mkdir(parents=True, exist_ok=True)
        with open(self.journal, "wb") as fh:
            fh.write("".join(lines).encode("utf-8"))
        expected = [(i, e["event_id"]) for i, e in self.jm.read_events(self.journal, start_line=0)]
        self.engine.replay_journal(self.journal)
        self.assertEqual(self._cp()["last_processed_line"], expected[-1][0])
        with open(self.journal, "ab") as fh:
            fh.write((json.dumps({"event_id": "d", "action": "memory_retain", "payload": {"content": "4"}}) + "\n").encode())
        self.engine.replay_journal(self.journal)
        self.assertEqual(self._cp()["last_processed_line"], 5)
        with closing(sqlite3.connect(str(self.engine.db_path))) as conn:
            ids = sorted(r[0] for r in conn.execute("SELECT event_id FROM memory_events;"))
        self.assertEqual(ids, ["a", "b", "c", "d"])


class TestFallback(_Isolated):
    def test_truncated_file_falls_back_to_line_based(self) -> None:
        self._append(10)
        self.engine.replay_journal(self.journal)
        # 截短成只剩 3 行，再追加 2 行：offset 超出或對不上，須退回以行號重讀，不可漏讀
        data = self.journal.read_bytes().split(b"\n")
        with open(self.journal, "wb") as fh:
            fh.write(b"\n".join(data[:3]) + b"\n")
        self._append(2, start=100)
        self.engine.replay_journal(self.journal)
        cp = self._cp()
        self.assertEqual(cp["last_byte_offset"], self.journal.stat().st_size)
        self.assertEqual(self._db_count(), 12)

    def test_replaced_file_with_newline_at_offset_falls_back(self) -> None:
        """檔案被替換，offset 前一個字元剛好是換行但內容不同：須以 last_event_id 驗證並退回以行號重讀。"""
        self._append(4)
        self.engine.replay_journal(self.journal)
        offset = self._cp()["last_byte_offset"]
        z_lines = b"".join(
            (json.dumps({"event_id": f"z{i}", "action": "memory_retain", "payload": {"content": f"z{i}"}}) + "\n").encode()
            for i in range(8)
        )
        # 第 0 行是長度恰為 offset 的空白行，使 offset 前一個位元組為換行；其後為 z0..z7（第 1～8 行）
        tmp = self.journal.with_name(".replace.tmp")
        tmp.write_bytes(b" " * (offset - 1) + b"\n" + z_lines)
        os.replace(tmp, self.journal)
        self.engine.replay_journal(self.journal)
        cp = self._cp()
        # offset 不可信代表檔案已被替換：須從第 0 行重讀，新檔中的每一筆事件都不可漏（Codex 反例）
        self.assertEqual(cp["last_processed_line"], 8)
        self.assertEqual(cp["last_byte_offset"], self.journal.stat().st_size)
        with closing(sqlite3.connect(str(self.engine.db_path))) as conn:
            z = sorted(r[0] for r in conn.execute("SELECT event_id FROM memory_events WHERE event_id LIKE 'z%';"))
        self.assertEqual(z, [f"z{i}" for i in range(8)])

    def test_replaced_by_longer_and_same_length_files_lose_nothing(self) -> None:
        """Codex 反例：替換成較長的新檔、或行數恰與舊水位相同的新檔，所有新事件都要重播。"""
        for n_new in (8, 4):
            with self.subTest(n_new=n_new):
                self.engine = ReplayEngine(memory_root=self.root)
                self.engine.save_checkpoints({})
                self.journal.unlink(missing_ok=True)
                self._append(4, start=1000 * n_new)
                self.engine.replay_journal(self.journal)
                lines = b"".join(
                    (json.dumps({"event_id": f"n{n_new}_{i}", "action": "memory_retain", "payload": {"content": "x"}}) + "\n").encode()
                    for i in range(n_new)
                )
                tmp = self.journal.with_name(".rep.tmp")
                tmp.write_bytes(lines)
                os.replace(tmp, self.journal)
                self.engine.replay_journal(self.journal)
                with closing(sqlite3.connect(str(self.engine.db_path))) as conn:
                    got = conn.execute("SELECT COUNT(*) FROM memory_events WHERE event_id LIKE ?;", (f"n{n_new}_%",)).fetchone()[0]
                self.assertEqual(got, n_new)

    def test_stale_reset_does_not_overwrite_newer_watermark(self) -> None:
        """Codex 反例：從頭重讀而允許回退時，若期間已有其他行程推進水位，不可蓋回較舊的值。"""
        self._append(10)
        self.engine.replay_journal(self.journal)
        stale = dict(self._cp())
        newer = dict(stale, last_processed_line=stale["last_processed_line"] + 5)
        self.engine.save_checkpoints({self.journal.name: newer})
        self.engine._advance_checkpoint(self.journal.name, {"last_processed_line": 2}, regress_from=stale)
        self.assertEqual(self._cp()["last_processed_line"], newer["last_processed_line"])
        # 磁碟上仍是當初讀到的項目時，才允許回退
        self.engine._advance_checkpoint(self.journal.name, {"last_processed_line": 2}, regress_from=newer)
        self.assertEqual(self._cp()["last_processed_line"], 2)

    def test_replacement_keeping_last_line_at_same_offset_detected_by_identity(self) -> None:
        """Codex 反例的「替換檔案」版本：新檔前段不同、但保留最後一行與其結尾位置，以 os.replace 換入。
        offset 前一行驗證會通過，須以檔案身分（inode）發現並從頭重讀。"""
        self._append(4)
        self.engine.replay_journal(self.journal)
        old_lines = self.journal.read_bytes().split(b"\n")[:-1]
        keep_last = old_lines[-1] + b"\n"
        prefix_len = len(self.journal.read_bytes()) - len(keep_last)
        new_prefix = b""
        i = 0
        while len(new_prefix) < prefix_len:
            line = (json.dumps({"event_id": f"r{i}", "action": "memory_retain", "payload": {"content": "r"}}) + "\n").encode()
            if len(new_prefix) + len(line) > prefix_len:
                line = b" " * (prefix_len - len(new_prefix) - 1) + b"\n"
            new_prefix += line
            i += 1
        tmp = self.journal.with_name(".same-tail.tmp")
        tmp.write_bytes(new_prefix + keep_last)
        os.replace(tmp, self.journal)
        self.engine.replay_journal(self.journal)
        with closing(sqlite3.connect(str(self.engine.db_path))) as conn:
            got = conn.execute("SELECT COUNT(*) FROM memory_events WHERE event_id LIKE 'r%';").fetchone()[0]
        self.assertEqual(got, len([l for l in new_prefix.split(b"\n") if l.strip().startswith(b"{")]))
        self.assertGreater(got, 0)

    def test_old_format_checkpoint_is_upgraded(self) -> None:
        self._append(6)
        self.engine.save_checkpoints({self.journal.name: {"last_processed_line": 2, "last_event_id": None}})
        self.engine.replay_journal(self.journal)
        cp = self._cp()
        self.assertEqual(cp["last_processed_line"], 5)
        self.assertEqual(cp["last_byte_offset"], self.journal.stat().st_size)

    def test_partial_last_line_not_consumed_until_complete(self) -> None:
        self._append(2)
        self.engine.replay_journal(self.journal)
        line = json.dumps({"event_id": "late", "action": "memory_retain", "payload": {"content": "late"}})
        with open(self.journal, "ab") as fh:
            fh.write(line[:20].encode())
        self.engine.replay_journal(self.journal)
        self.assertEqual(self._cp()["last_processed_line"], 1)
        with open(self.journal, "ab") as fh:
            fh.write((line[20:] + "\n").encode())
        self.engine.replay_journal(self.journal)
        self.assertEqual(self._cp()["last_processed_line"], 2)
        self.assertEqual(self._db_count(), 3)


if __name__ == "__main__":
    unittest.main()
