#!/usr/bin/env python3
"""BUG-02 測試：多個 ReplayEngine 並行寫入 checkpoints.json 時不得互相搬走暫存檔。

全部在 tempfile 隔離目錄執行，並把 HOME 指到暫存目錄，不碰 ~/.agents 的實際資料。
"""

from __future__ import annotations

from contextlib import closing, contextmanager
import gc
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import unittest
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from memory.journal import JournalManager
from memory.replay import ReplayEngine


@contextmanager
def _isolated_home():
    """建立暫存目錄並把 HOME 指過去；離開前先回收物件，再清掉目錄。"""
    td = tempfile.TemporaryDirectory()
    try:
        with mock.patch.dict(os.environ, {"HOME": td.name}):
            yield Path(td.name)
    finally:
        gc.collect()
        gc.collect()
        td.cleanup()


def _run_threads(target, count: int) -> list[str]:
    errors: list[str] = []
    barrier = threading.Barrier(count)

    def _wrapped(idx: int) -> None:
        barrier.wait()
        try:
            target(idx)
        except Exception as exc:  # noqa: BLE001 - 測試需記錄所有例外
            errors.append(f"thread {idx}: {exc!r}")

    threads = [threading.Thread(target=_wrapped, args=(i,)) for i in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    if any(t.is_alive() for t in threads):
        errors.append("有執行緒逾時未結束")
    return errors


class TestCheckpointRace(unittest.TestCase):
    def test_concurrent_save_checkpoints_never_raises(self) -> None:
        """多個寫入者同時 save_checkpoints：不得出現 FileNotFoundError，結果須是完整 JSON。"""
        with _isolated_home() as home:
            root = home / "memory"
            ReplayEngine(memory_root=root)

            def _save(idx: int) -> None:
                engine = ReplayEngine(memory_root=root)
                for n in range(200):
                    engine.save_checkpoints({"journal.jsonl": {"last_processed_line": n, "writer": idx}})

            errors = _run_threads(_save, 6)
            self.assertEqual(errors, [])
            data = json.loads((root / "checkpoints.json").read_text(encoding="utf-8"))
            self.assertIn("journal.jsonl", data)
            # 不得殘留暫存檔
            self.assertEqual(sorted(p.name for p in root.iterdir() if p.name.endswith(".tmp")), [])

    def test_concurrent_replay_engines_replay_every_event(self) -> None:
        """多個 ReplayEngine 同時 append + replay：不得出錯，且每筆事件都要進入 memory.db。"""
        with _isolated_home() as home:
            root = home / "memory"
            ReplayEngine(memory_root=root)
            jm = JournalManager(memory_root=root)
            writers, per_writer = 4, 20

            def _work(idx: int) -> None:
                for n in range(per_writer):
                    jm.append_event(
                        project_namespace="proj_race",
                        action="memory_retain",
                        payload={"content": f"race {idx}-{n}", "tags": []},
                    )
                    ReplayEngine(memory_root=root).replay_all_journals()

            errors = _run_threads(_work, writers)
            self.assertEqual(errors, [])

            # 最後補一次 replay，確認冪等收斂後筆數完整
            ReplayEngine(memory_root=root).replay_all_journals()
            with closing(sqlite3.connect(str(root / "memory.db"))) as conn:
                count = conn.execute(
                    "SELECT COUNT(*) FROM memory_events WHERE project_namespace = 'proj_race';"
                ).fetchone()[0]
            self.assertEqual(count, writers * per_writer)

    def test_save_checkpoints_file_mode_follows_umask(self) -> None:
        """回歸防護：改用唯一暫存檔後，checkpoints.json 權限須與一般 write_text 相同（依 umask），
        不可被收緊成 mkstemp 的 0600，以免其他工具讀不到。修改前後都應通過。"""
        with _isolated_home() as home:
            root = home / "memory"
            engine = ReplayEngine(memory_root=root)
            reference = root / "reference.txt"
            reference.write_text("x", encoding="utf-8")
            engine.save_checkpoints({"a": {"last_processed_line": 1}})
            engine.save_checkpoints({"a": {"last_processed_line": 2}})
            self.assertEqual(
                engine.checkpoints_path.stat().st_mode & 0o777,
                reference.stat().st_mode & 0o777,
            )
            self.assertEqual(engine.load_checkpoints()["a"]["last_processed_line"], 2)


if __name__ == "__main__":
    unittest.main()
