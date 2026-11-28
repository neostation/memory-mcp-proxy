#!/usr/bin/env python3
"""BUG-06 測試：Windows 上 checkpoints.json 正被開啟時，os.replace 與讀取會暫時拋出 PermissionError。

- 取代失敗須退避重試，不可讓 retain / replay 失敗。
- 讀取遇到暫時性 PermissionError 時，不可靜默回傳 {}；否則 _advance_checkpoint 會以空內容寫回，
  抹除其他 journal 的水位（等同 BUG-03 的 lost update）。
macOS/Linux 不會自然發生，以注入 PermissionError 模擬；Windows 另以實機並行測試驗證。
全部在 tempfile 隔離目錄執行，並把 HOME 與 USERPROFILE 指到暫存目錄。
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest import mock

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import memory.replay as replay_mod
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
        # 測試不需真的等待退避
        sleep = mock.patch.object(replay_mod.time, "sleep", lambda _s: None)
        sleep.start()
        self.addCleanup(sleep.stop)


def _flaky(real, failures: int, exc: BaseException):
    """前 failures 次呼叫拋出 exc，之後呼叫真正的函式。"""
    state = {"left": failures}

    def wrapper(*args, **kwargs):
        if state["left"] > 0:
            state["left"] -= 1
            raise exc
        return real(*args, **kwargs)

    return wrapper, state


class TestReplaceRetry(_Isolated):
    def test_save_retries_transient_permission_error(self) -> None:
        wrapper, state = _flaky(os.replace, 3, PermissionError(13, "存取被拒。"))
        with mock.patch.object(replay_mod.os, "replace", side_effect=wrapper):
            self.engine.save_checkpoints({"a.jsonl": {"last_processed_line": 7}})
        self.assertEqual(state["left"], 0)
        self.assertEqual(self.engine.load_checkpoints()["a.jsonl"]["last_processed_line"], 7)
        self.assertEqual([p.name for p in self.root.iterdir() if p.name.endswith(".tmp")], [])

    def test_save_gives_up_after_persistent_permission_error(self) -> None:
        """一直取代失敗：最終拋出 PermissionError，且清除自己的暫存檔。"""
        with mock.patch.object(replay_mod.os, "replace", side_effect=PermissionError(13, "存取被拒。")):
            with self.assertRaises(PermissionError):
                self.engine.save_checkpoints({"a.jsonl": {"last_processed_line": 1}})
        self.assertEqual([p.name for p in self.root.iterdir() if p.name.endswith(".tmp")], [])


class TestLoadDoesNotSilentlyReturnEmpty(_Isolated):
    def _seed(self) -> None:
        self.engine.save_checkpoints({
            "other.jsonl": {"last_processed_line": 41, "last_event_id": "x"},
        })

    def test_load_retries_transient_permission_error(self) -> None:
        self._seed()
        wrapper, state = _flaky(Path.read_text, 2, PermissionError(13, "存取被拒。"))
        with mock.patch.object(Path, "read_text", autospec=True, side_effect=wrapper):
            data = self.engine.load_checkpoints()
        self.assertEqual(state["left"], 0)
        self.assertEqual(data["other.jsonl"]["last_processed_line"], 41)

    def test_advance_does_not_erase_other_entries_on_transient_read_error(self) -> None:
        """鎖內重讀遇到暫時性 PermissionError：不可以 {} 為基礎寫回而抹除其他 journal 的水位。"""
        self._seed()
        wrapper, _ = _flaky(Path.read_text, 1, PermissionError(13, "存取被拒。"))
        with mock.patch.object(Path, "read_text", autospec=True, side_effect=wrapper):
            try:
                self.engine._advance_checkpoint("mine.jsonl", {"last_processed_line": 3})
            except PermissionError:
                pass  # 拋出也可接受；重點是不可抹除
        data = json.loads(self.engine.checkpoints_path.read_text(encoding="utf-8"))
        self.assertEqual(data.get("other.jsonl", {}).get("last_processed_line"), 41, "其他 journal 的水位被抹除")

    def test_persistent_read_error_raises_instead_of_empty(self) -> None:
        self._seed()
        with mock.patch.object(Path, "read_text", autospec=True, side_effect=PermissionError(13, "存取被拒。")):
            with self.assertRaises(PermissionError):
                self.engine.load_checkpoints()

    def test_missing_or_corrupt_file_still_returns_empty(self) -> None:
        """原有行為不變：檔案不存在或內容損毀時回傳 {}。"""
        self.assertEqual(self.engine.load_checkpoints(), {})
        self.engine.checkpoints_path.write_text("{bad", encoding="utf-8")
        self.assertEqual(self.engine.load_checkpoints(), {})


class TestReplayStartReadUnderLock(_Isolated):
    def test_replay_journal_reads_start_watermark_under_lock(self) -> None:
        """replay_journal 開頭讀取水位也須在 checkpoints 鎖內，避免與其他行程的取代交錯。"""
        jm = JournalManager(memory_root=self.root, device_id="lockcheck")
        jm.append_event(project_namespace="p", action="memory_retain", payload={"content": "x", "tags": []})
        journal = jm.get_current_journal_path()

        held = threading.local()
        real_lock = ReplayEngine._checkpoints_lock
        loads_outside_lock: list[int] = []
        real_load = ReplayEngine.load_checkpoints

        def tracking_lock(self_):
            cm = real_lock(self_)

            class _Wrap:
                def __enter__(s):
                    cm.__enter__()
                    held.on = True

                def __exit__(s, *exc):
                    held.on = False
                    return cm.__exit__(*exc)

            return _Wrap()

        def tracking_load(self_):
            if not getattr(held, "on", False):
                loads_outside_lock.append(1)
            return real_load(self_)

        with mock.patch.object(ReplayEngine, "_checkpoints_lock", tracking_lock), \
             mock.patch.object(ReplayEngine, "load_checkpoints", tracking_load):
            self.engine.replay_journal(journal)
        self.assertEqual(loads_outside_lock, [], "replay_journal 在鎖外讀取 checkpoints")


if __name__ == "__main__":
    unittest.main()
