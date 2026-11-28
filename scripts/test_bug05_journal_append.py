#!/usr/bin/env python3
"""BUG-05 測試：journal 追加必須以跨行程鎖序列化。

- Windows 的 C 執行階段以「先移到檔尾再寫入」模擬 append，非原子；多個寫入者同時追加會互相覆蓋
  （實測 4 執行緒 × 50 次只剩 184 行）。macOS/Linux 的 O_APPEND 本身是原子的，此類測試在這兩個平台修改前後都會通過，
  需在 Windows 上驗證。
- mesh 寫入對端事件與匯出 observations 都是「先讀已有 ID、再追加」，兩個寫入者同時執行會重複寫入；
  這類競態在任何平台都能重現。

全部在 tempfile 隔離目錄執行，並把 HOME 與 USERPROFILE 指到暫存目錄，不碰 ~/.agents 的實際資料。
"""

from __future__ import annotations

from contextlib import closing
import json
import multiprocessing as mp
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


def _proc_append(root: str, rounds: int) -> None:
    """子行程：以同一個 device_id 追加到同一個 journal。"""
    os.environ["HOME"] = os.environ["USERPROFILE"] = str(Path(root).parent)
    jm = JournalManager(memory_root=Path(root), device_id="shared")
    for n in range(rounds):
        jm.append_event(project_namespace="p", action="memory_retain", payload={"content": f"{os.getpid()}-{n}", "tags": []})


class _Isolated(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        env = mock.patch.dict(os.environ, {"HOME": self._td.name, "USERPROFILE": self._td.name})
        env.start()
        self.addCleanup(env.stop)
        self.root = Path(self._td.name).resolve() / "memory"

    def _lines(self, path: Path) -> list[dict]:
        with open(path, "rb") as fh:
            raw = [l for l in fh.read().split(b"\n") if l.strip()]
        return [json.loads(l) for l in raw]

    def _run_threads(self, target, count: int) -> list[str]:
        errors: list[str] = []
        barrier = threading.Barrier(count)

        def wrapped(i: int) -> None:
            barrier.wait()
            try:
                target(i)
            except Exception as exc:  # noqa: BLE001 - 測試需記錄所有例外
                errors.append(f"{i}: {exc!r}")

        ts = [threading.Thread(target=wrapped, args=(i,)) for i in range(count)]
        for t in ts:
            t.start()
        for t in ts:
            t.join(timeout=60)
        return errors


class TestAppendEventSerialized(_Isolated):
    def test_append_event_holds_journal_lock(self) -> None:
        """append_event 必須在 journal_append_lock 內寫入（Windows 上避免互相覆蓋）。"""
        import memory.journal as journal_mod

        locked_paths: list[str] = []
        real_lock = journal_mod.journal_append_lock

        def spy(path):
            locked_paths.append(Path(path).name)
            return real_lock(path)

        jm = JournalManager(memory_root=self.root, device_id="spy")
        with mock.patch.object(journal_mod, "journal_append_lock", side_effect=spy):
            jm.append_event(project_namespace="p", action="memory_retain", payload={"content": "x", "tags": []})
        self.assertEqual(locked_paths, [jm.get_current_journal_path().name])

    def test_threads_appending_same_journal_lose_nothing(self) -> None:
        jm = JournalManager(memory_root=self.root, device_id="shared")

        def work(i: int) -> None:
            for n in range(50):
                jm.append_event(project_namespace="p", action="memory_retain", payload={"content": f"{i}-{n}", "tags": []})

        self.assertEqual(self._run_threads(work, 4), [])
        events = self._lines(jm.get_current_journal_path())
        self.assertEqual(len(events), 200)
        self.assertEqual(len({e["event_id"] for e in events}), 200)

    def test_processes_appending_same_journal_lose_nothing(self) -> None:
        ReplayEngine(memory_root=self.root)
        ctx = mp.get_context("spawn")
        procs = [ctx.Process(target=_proc_append, args=(str(self.root), 50)) for _ in range(4)]
        for p in procs:
            p.start()
        for p in procs:
            p.join(timeout=120)
        self.assertTrue(all(p.exitcode == 0 for p in procs), [p.exitcode for p in procs])
        jm = JournalManager(memory_root=self.root, device_id="shared")
        self.assertEqual(len(self._lines(jm.get_current_journal_path())), 200)


class TestCheckThenAppendRaces(_Isolated):
    def test_concurrent_mesh_append_of_same_peer_lines_has_no_duplicates(self) -> None:
        """兩個同步執行緒同時寫入同一批對端事件：event_id 不得重複（先讀已有 ID 再追加須在同一把鎖內）。"""
        from mesh.daemon import MeshDaemon

        for d in ("security", "skills"):
            (self.root.parent / d).mkdir(parents=True, exist_ok=True)
        self.root.mkdir(parents=True, exist_ok=True)
        daemon = MeshDaemon(
            cluster_token="test_bug05_cluster_token",
            security_root=self.root.parent / "security",
            memory_root=self.root,
            skills_root=self.root.parent / "skills",
            agents_root=self.root.parent,
            local_fingerprint="BUG05TEST",
        )
        daemon.journal_mgr.journals_dir.mkdir(parents=True, exist_ok=True)
        peer_lines = [
            json.dumps({"event_id": f"peer_evt_{i}", "origin_device": "peer", "project_namespace": "p",
                        "action": "memory_retain", "timestamp": "2026-11-29T00:00:00Z",
                        "payload": {"content": f"peer {i}"}, "signature": "s"}) + "\n"
            for i in range(300)
        ]
        errors = self._run_threads(lambda _i: daemon._append_journal_lines("dev_peer_2026_11.jsonl", peer_lines), 4)
        self.assertEqual(errors, [])
        events = self._lines(daemon.journal_mgr.journals_dir / "dev_peer_2026_11.jsonl")
        ids = [e["event_id"] for e in events]
        self.assertEqual(len(ids), len(set(ids)), f"重複 {len(ids) - len(set(ids))} 筆")
        self.assertEqual(len(set(ids)), 300)

    def test_concurrent_observation_export_has_no_duplicates(self) -> None:
        """兩個執行緒同時匯出 observations：observations_master.jsonl 不得重複。"""
        engine = ReplayEngine(memory_root=self.root)
        with closing(sqlite3.connect(str(engine.db_path))) as conn, conn:
            for i in range(200):
                conn.execute(
                    "INSERT INTO observations (observation_id, project_id, session_id, created_at, kind, title, summary,"
                    " decision, importance, tags_json, evidence_json, supersedes_json, fingerprint, hindsight_status, last_error)"
                    " VALUES (?, 'p', 's', '2026-11-29T00:00:00Z', 'note', ?, '', '', 1, '[]', '[]', '[]', ?, 'synced', NULL);",
                    (f"obs_{i}", f"t{i}", f"fp{i}"),
                )
        jm = JournalManager(memory_root=self.root, device_id="exp")
        errors = self._run_threads(lambda _i: jm.export_observations_to_journal(engine.db_path), 4)
        self.assertEqual(errors, [])
        events = self._lines(jm.journals_dir / "observations_master.jsonl")
        ids = [e["payload"]["observation_id"] for e in events]
        self.assertEqual(len(ids), len(set(ids)), f"重複 {len(ids) - len(set(ids))} 筆")
        self.assertEqual(len(ids), 200)


if __name__ == "__main__":
    unittest.main()
