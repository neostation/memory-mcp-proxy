#!/usr/bin/env python3
"""OPT-02 測試：memory.db 啟用 WAL、所有 SQLite 連線用完即關閉、並行讀寫不出現 database is locked。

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
import warnings

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR.parent
for p in (SCRIPT_DIR, PROJECT_ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import memory_mcp_proxy as proxy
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


@contextmanager
def _collect_unclosed_db_warnings():
    """收集區塊內產生的「unclosed database」ResourceWarning。"""
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        found: list[str] = []
        try:
            yield found
        finally:
            gc.collect()
            gc.collect()
            found.extend(
                str(w.message)
                for w in caught
                if issubclass(w.category, ResourceWarning) and "unclosed database" in str(w.message)
            )


def _journal_mode(db_path: Path) -> str:
    with closing(sqlite3.connect(str(db_path))) as conn:
        return str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()


class TestReplayEngineSqlite(unittest.TestCase):
    def test_memory_db_uses_wal_after_schema_init(self) -> None:
        with _isolated_home() as home:
            engine = ReplayEngine(memory_root=home / "memory")
            self.assertEqual(_journal_mode(engine.db_path), "wal")

    def test_replay_query_and_export_close_every_connection(self) -> None:
        with _isolated_home() as home:
            root = home / "memory"
            with _collect_unclosed_db_warnings() as leaked:
                engine = ReplayEngine(memory_root=root)
                jm = JournalManager(memory_root=root)
                for i in range(3):
                    jm.append_event(
                        project_namespace="proj_wal",
                        action="memory_retain",
                        payload={"content": f"wal event {i}", "tags": []},
                    )
                engine.replay_all_journals()
                rows = engine.query_project_memories("proj_wal")
                jm.export_observations_to_journal(engine.db_path)
                del engine, jm
            self.assertEqual(len(rows), 3)
            self.assertEqual(leaked, [], f"有 {len(leaked)} 個 SQLite 連線沒有關閉")


class TestConcurrentRetainRecall(unittest.TestCase):
    def test_concurrent_retain_recall_and_replay_never_locked(self) -> None:
        """WAL 模式下，retain、recall 與外部直接寫入同時進行，不得出現 database is locked。"""
        with _isolated_home() as home:
            svc = proxy.MemoryProxyService(home, start_worker=False)
            errors: list[str] = []
            barrier = threading.Barrier(9)

            def _retain(idx: int) -> None:
                barrier.wait()
                for n in range(8):
                    try:
                        res = svc._tool_memory_retain(
                            {"content": f"並行記憶 wal_marker_{idx}_{n}", "project_id": "proj_wal", "local_only": True}
                        )
                        if res.get("isError"):
                            errors.append(f"retain {idx}/{n}: {res}")
                    except Exception as exc:  # noqa: BLE001 - 測試需記錄所有例外
                        errors.append(f"retain {idx}/{n}: {exc!r}")

            def _recall(idx: int) -> None:
                barrier.wait()
                for n in range(8):
                    try:
                        rec = svc.handle_jsonrpc_message(
                            {
                                "jsonrpc": "2.0",
                                "id": idx * 100 + n,
                                "method": "tools/call",
                                "params": {"name": "memory_recall", "arguments": {"query": "wal_marker", "project_id": "proj_wal"}},
                            }
                        )
                        result = (rec or {}).get("result") or {}
                        if result.get("isError") or "error" in (rec or {}):
                            errors.append(f"recall {idx}/{n}: {rec}")
                    except Exception as exc:  # noqa: BLE001
                        errors.append(f"recall {idx}/{n}: {exc!r}")

            def _raw_writer(idx: int) -> None:
                # 模擬其他行程直接寫 memory.db（不經過 _layer1_lock），每筆一個寫入交易。
                # 不走 ReplayEngine：checkpoints.tmp 固定檔名的並行競爭屬另一個問題（BUG-02）。
                barrier.wait()
                for n in range(8):
                    try:
                        with closing(sqlite3.connect(str(svc.memory_db_path), timeout=5.0)) as conn, conn:
                            conn.execute(
                                "INSERT INTO memory_events (event_id, origin_device, project_namespace, action,"
                                " timestamp, payload_json, signature, replayed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
                                (f"raw_{idx}_{n}", "test", "proj_raw", "memory_retain",
                                 "2026-11-29T00:00:00Z", "{}", "", "2026-11-29T00:00:00Z"),
                            )
                    except Exception as exc:  # noqa: BLE001
                        errors.append(f"raw writer {idx}/{n}: {exc!r}")

            try:
                threads = (
                    [threading.Thread(target=_retain, args=(i,)) for i in range(3)]
                    + [threading.Thread(target=_recall, args=(i,)) for i in range(3)]
                    + [threading.Thread(target=_raw_writer, args=(i,)) for i in range(3)]
                )
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=60)
                self.assertFalse(any(t.is_alive() for t in threads), "有執行緒逾時未結束")
                self.assertEqual([e for e in errors if "locked" in e], [], "出現 database is locked")
                self.assertEqual(errors, [])
                self.assertEqual(_journal_mode(svc.memory_db_path), "wal")

                rec = svc.handle_jsonrpc_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 9999,
                        "method": "tools/call",
                        "params": {"name": "memory_recall", "arguments": {"query": "wal_marker", "project_id": "proj_wal", "limit": 50}},
                    }
                )
                data = json.loads(rec["result"]["content"][0]["text"])
                self.assertEqual(data["total_local"], 24)
            finally:
                svc.close()
                del svc


if __name__ == "__main__":
    unittest.main()
