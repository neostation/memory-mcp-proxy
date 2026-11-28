#!/usr/bin/env python3
"""BUG-03 測試：checkpoint 讀取→合併→寫入在並行時不得互相覆蓋或使水位回退；
重播不得在 observations_fts 留下重複列。

全部在 tempfile 隔離目錄執行，並把 HOME 指到暫存目錄，不碰 ~/.agents 的實際資料。
"""

from __future__ import annotations

from contextlib import closing
import multiprocessing as mp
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


def _proc_worker(root: str, device: str, rounds: int) -> None:
    """子行程：寫自己的 journal，並反覆重播全部 journal（模擬多個 agent 並行）。"""
    os.environ["HOME"] = str(Path(root).parent)
    jm = JournalManager(memory_root=Path(root), device_id=device)
    for n in range(rounds):
        jm.append_event(
            project_namespace="proj_mp",
            action="observation_upsert",
            payload={"observation_id": f"{device}_{n}", "project_id": "proj_mp", "title": f"t {device} {n}"},
        )
        ReplayEngine(memory_root=Path(root)).replay_all_journals()


class _IsolatedHome(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        env = mock.patch.dict(os.environ, {"HOME": self._td.name})
        env.start()
        self.addCleanup(env.stop)
        self.root = Path(self._td.name).resolve() / "memory"
        ReplayEngine(memory_root=self.root)

    def _journal(self, device: str, lines: int) -> Path:
        jm = JournalManager(memory_root=self.root, device_id=device)
        for n in range(lines):
            jm.append_event(project_namespace="proj", action="memory_retain", payload={"content": f"{device} {n}", "tags": []})
        paths = [p for p in jm.list_all_journals() if device in p.name]
        self.assertEqual(len(paths), 1)
        return paths[0]


class TestCheckpointLostUpdate(_IsolatedHome):
    def test_stale_snapshot_does_not_erase_other_journal_checkpoint(self) -> None:
        """A 以舊快照重播 journal Y，寫回時不得抹掉 B 剛寫入的 journal X 水位。"""
        jx = self._journal("devX", 5)
        jy = self._journal("devY", 3)
        ReplayEngine(memory_root=self.root).replay_journal(jx)
        self.assertEqual(ReplayEngine(memory_root=self.root).load_checkpoints()[jx.name]["last_processed_line"], 4)

        engine = ReplayEngine(memory_root=self.root)
        real_load = engine.load_checkpoints
        calls = {"n": 0}

        def stale_first_load():
            calls["n"] += 1
            return {} if calls["n"] == 1 else real_load()  # 第一次讀到的是 X 尚未寫入前的舊快照

        with mock.patch.object(engine, "load_checkpoints", side_effect=stale_first_load):
            engine.replay_journal(jy)

        cps = ReplayEngine(memory_root=self.root).load_checkpoints()
        self.assertIn(jx.name, cps, "journal X 的水位被舊快照覆蓋而遺失")
        self.assertEqual(cps[jx.name]["last_processed_line"], 4)
        self.assertEqual(cps[jy.name]["last_processed_line"], 2)

    def test_stale_writer_does_not_regress_same_journal_watermark(self) -> None:
        """A 讀到舊水位且只看到較少事件，B 已處理到更後面；A 寫回不得讓水位回退。"""
        jx = self._journal("devX", 20)
        ReplayEngine(memory_root=self.root).replay_journal(jx)  # B：處理到第 19 行
        engine = ReplayEngine(memory_root=self.root)
        real_load = engine.load_checkpoints
        real_read = engine.journal_manager.read_events
        calls = {"n": 0}

        def stale_first_load():
            calls["n"] += 1
            if calls["n"] == 1:
                return {jx.name: {"last_processed_line": 4, "last_event_id": None}}
            return real_load()

        def short_read(path, start_line=0):
            return [(i, e) for i, e in real_read(path, start_line=start_line) if i <= 9]  # A 當時只看到前 10 行

        with mock.patch.object(engine, "load_checkpoints", side_effect=stale_first_load), \
             mock.patch.object(engine.journal_manager, "read_events", side_effect=short_read):
            engine.replay_journal(jx)

        cps = ReplayEngine(memory_root=self.root).load_checkpoints()
        self.assertEqual(cps[jx.name]["last_processed_line"], 19, "水位由 19 回退")


class TestCheckpointLockRelease(_IsolatedHome):
    def test_lock_released_when_body_raises(self) -> None:
        """鎖內發生例外時必須釋放鎖，原例外不得被遮蔽；之後可再次取得鎖。"""
        engine = ReplayEngine(memory_root=self.root)
        with self.assertRaises(RuntimeError):
            with engine._checkpoints_lock():
                raise RuntimeError("boom")
        with engine._checkpoints_lock():
            pass

    def test_lock_acquire_failure_propagates_original_error(self) -> None:
        """取得鎖失敗時回報原本的錯誤，不嘗試解鎖、且描述符被關閉。"""
        import memory.replay as replay_mod
        if replay_mod.fcntl is None:
            self.skipTest("僅適用 fcntl 平台")
        engine = ReplayEngine(memory_root=self.root)
        closed: list[int] = []
        real_close = os.close
        with mock.patch.object(replay_mod.fcntl, "flock", side_effect=OSError("acquire failed")), \
             mock.patch.object(replay_mod.os, "close", side_effect=lambda fd: (closed.append(fd), real_close(fd))):
            with self.assertRaisesRegex(OSError, "acquire failed"):
                with engine._checkpoints_lock():
                    self.fail("不應進入鎖內")
        self.assertEqual(len(closed), 1)

class TestObservationFtsIdempotent(_IsolatedHome):
    def test_replaying_observation_twice_keeps_single_fts_row(self) -> None:
        jm = JournalManager(memory_root=self.root, device_id="devO")
        jm.append_event(
            project_namespace="proj",
            action="observation_upsert",
            payload={"observation_id": "obs_1", "project_id": "proj", "title": "唯一標題 quartz"},
        )
        ReplayEngine(memory_root=self.root).replay_all_journals()
        # 模擬水位回退或遺失後重播（BUG-03 的後果）
        (self.root / "checkpoints.json").unlink()
        ReplayEngine(memory_root=self.root).replay_all_journals()
        with closing(sqlite3.connect(str(self.root / "memory.db"))) as conn:
            fts = conn.execute("SELECT COUNT(*) FROM observations_fts WHERE observation_id = 'obs_1';").fetchone()[0]
            obs = conn.execute("SELECT COUNT(*) FROM observations WHERE observation_id = 'obs_1';").fetchone()[0]
        self.assertEqual(obs, 1)
        self.assertEqual(fts, 1, "重播後 observations_fts 出現重複列")


class TestMultiProcessReplay(_IsolatedHome):
    def test_processes_replaying_concurrently_converge(self) -> None:
        """多個行程同時寫 journal 並重播：最終每個 journal 的水位等於其行數 - 1，資料完整且 FTS 無重複。"""
        devices, rounds = ["devA", "devB", "devC", "devD"], 15
        ctx = mp.get_context("spawn")
        procs = [ctx.Process(target=_proc_worker, args=(str(self.root), d, rounds)) for d in devices]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=120)
        self.assertTrue(all(p.exitcode == 0 for p in procs), [p.exitcode for p in procs])

        # 不再補重播：直接檢查並行結束後的水位
        cps = ReplayEngine.__new__(ReplayEngine)
        cps.checkpoints_path = self.root / "checkpoints.json"
        checkpoints = ReplayEngine.load_checkpoints(cps)
        jm = JournalManager(memory_root=self.root)
        for j in jm.list_all_journals():
            with open(j, "r", encoding="utf-8") as fh:
                lines = sum(1 for _ in fh)
            if any(d in j.name for d in devices):
                self.assertEqual(checkpoints.get(j.name, {}).get("last_processed_line"), lines - 1, j.name)

        with closing(sqlite3.connect(str(self.root / "memory.db"))) as conn:
            obs = conn.execute("SELECT COUNT(*) FROM observations WHERE project_id = 'proj_mp';").fetchone()[0]
            dup = conn.execute(
                "SELECT COUNT(*) FROM (SELECT observation_id FROM observations_fts GROUP BY observation_id HAVING COUNT(*) > 1);"
            ).fetchone()[0]
        self.assertEqual(obs, len(devices) * rounds)
        self.assertEqual(dup, 0, "observations_fts 出現重複列")


if __name__ == "__main__":
    unittest.main()
