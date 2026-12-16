"""FEAT-170 / FIX-170A 日誌壓縮（journal compaction）單元與雙機同步測試。"""

from __future__ import annotations

import io
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from memory import compaction
from memory.compaction import (
    BACKUP_DIR_NAME,
    BACKUP_NOTICE,
    COMPACTED_SET_NAME,
    COMPACTION_LEDGER_NAME,
    MAX_COMPACTED_HASHES,
    RULE_TURN_CHECKPOINT,
    WAL_BUSY_WARNING,
    CompactedSet,
    CompactedSetError,
    _rewrite_journal,
    event_id_hash,
)
from memory.journal import JournalManager, journal_append_lock
from memory.replay import ReplayEngine
from mesh.daemon import MeshDaemon, recv_framed_msg, send_framed_msg
from mesh.discovery import (
    MIN_PROTO_VERSION,
    PROTO_VERSION,
    create_discovery_packet,
    verify_discovery_packet,
)
from scripts import journal_compact
from scripts.memory_mcp_proxy import MemoryProxyService
from security.pairing import DevicePairingManager


class _FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now


def _init_agents_home(root: Path) -> Path:
    for sub in ("memory", "security", "skills", "conf"):
        (root / sub).mkdir(parents=True, exist_ok=True)
    return root


def _make_daemon(home: Path, fp: str, peer_fp: str) -> MeshDaemon:
    mgr = DevicePairingManager(home / "security", local_fingerprint=fp)
    mgr.approve_device(peer_fp, "peer")
    return MeshDaemon(
        security_root=home / "security",
        memory_root=home / "memory",
        skills_root=home / "skills",
        agents_root=home,
        cluster_token=b"test-token-0123456789abcdef01234",
        pairing_mgr=mgr,
        exclude_clock=_FakeClock(),
    )


def _run_sync_round(client: MeshDaemon, server: MeshDaemon, server_fp: str) -> bool:
    """在 127.0.0.1 執行一輪真實雙機同步。"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]

        def serve() -> None:
            conn, addr = srv.accept()
            with conn:
                server._handle_sync_client(conn, addr)

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        ok = client.sync_with_peer("127.0.0.1", port, server_fp)
        t.join(timeout=15)
        return ok


def _read_all_events(memory_root: Path) -> list[dict]:
    events: list[dict] = []
    jdir = memory_root / "journals"
    if not jdir.is_dir():
        return events
    for p in sorted(jdir.glob("*.jsonl")):
        for raw in p.read_text(encoding="utf-8").splitlines():
            s = raw.strip()
            if not s:
                continue
            events.append(json.loads(s))
    return events


class TestJournalCompaction(unittest.TestCase):
    """涵蓋 FEAT-170 與 FIX-170A 所有規格與回歸測試。"""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.fake_home = self.root / "home"
        self.fake_home.mkdir(parents=True, exist_ok=True)
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.fake_home),
                "USERPROFILE": str(self.fake_home),
            },
        )
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

    def _seed_memory(self, memory_root: Path, device_id: str = "dev-a") -> dict[str, list[str]]:
        jm = JournalManager(memory_root, device_id=device_id)
        cp_ids = [
            jm.append_event("proj-1", "turn_checkpoint", {"summary": f"cp-{i}"})["event_id"]
            for i in range(3)
        ]
        keep_ids = [
            jm.append_event("proj-1", "memory_retain", {"content": f"keep-{i}"})["event_id"]
            for i in range(2)
        ]
        ReplayEngine(memory_root).replay_all_journals()
        return {"turn_checkpoint": cp_ids, "memory_retain": keep_ids}

    # 1. 規則比對與乾跑不寫入；未 confirm 拒絕
    def test_plan_dry_run_and_confirm_guard(self) -> None:
        mem = self.root / "mem_plan"
        seeded = self._seed_memory(mem)
        jfile = next((mem / "journals").glob("*.jsonl"))
        before_text = jfile.read_text(encoding="utf-8")

        with self.assertRaises(ValueError):
            compaction.plan(mem, rule="memory_retain")

        planned = compaction.plan(mem, RULE_TURN_CHECKPOINT)
        self.assertTrue(planned["dry_run"])
        self.assertEqual(planned["total_events"], 3)
        self.assertGreater(planned["total_bytes"], 0)
        self.assertEqual(
            sorted(planned["journals"][jfile.name]["event_ids"]),
            sorted(seeded["turn_checkpoint"]),
        )
        self.assertEqual(jfile.read_text(encoding="utf-8"), before_text)
        self.assertFalse((mem / COMPACTED_SET_NAME).exists())
        self.assertFalse((mem / compaction.BACKUP_DIR_NAME).exists())

        with self.assertRaises(PermissionError):
            compaction.apply(mem, RULE_TURN_CHECKPOINT, confirm=False)
        self.assertEqual(jfile.read_text(encoding="utf-8"), before_text)
        self.assertFalse((mem / COMPACTED_SET_NAME).exists())

        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            rc = journal_compact.main(["--memory-root", str(mem)])
        self.assertEqual(rc, 0)
        cli_plan = json.loads(out_buf.getvalue())
        self.assertTrue(cli_plan["dry_run"])
        self.assertEqual(cli_plan["total_events"], 3)
        for info in cli_plan["journals"].values():
            self.assertNotIn("event_ids", info)

        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc_reject = journal_compact.main(["--memory-root", str(mem), "--apply"])
        self.assertEqual(rc_reject, 2)
        self.assertFalse((mem / COMPACTED_SET_NAME).exists())

        out_apply = io.StringIO()
        with redirect_stdout(out_apply):
            rc_apply = journal_compact.main(
                ["--memory-root", str(mem), "--apply", "--confirm", RULE_TURN_CHECKPOINT]
            )
        self.assertEqual(rc_apply, 0)
        applied = json.loads(out_apply.getvalue())
        self.assertFalse(applied["dry_run"])
        self.assertEqual(applied["removed_lines"], 3)
        self.assertEqual(applied["deleted_rows"], 3)
        self.assertEqual(applied["added_hashes"], 3)
        self.assertEqual(applied["notice"], BACKUP_NOTICE)

        with closing(sqlite3.connect(str(mem / "memory.db"))) as conn:
            ev_ids = {r[0] for r in conn.execute("SELECT event_id FROM memory_events").fetchall()}
            fts_ids = {r[0] for r in conn.execute("SELECT event_id FROM memory_events_fts").fetchall()}
        self.assertEqual(ev_ids, set(seeded["memory_retain"]))
        self.assertEqual(fts_ids, set(seeded["memory_retain"]))
        self.assertEqual(compaction.plan(mem)["total_events"], 0)

    # 2. 原子重寫：重寫中途例外時原檔不變、無殘留暫存檔；空行與非 JSON 行保留行為
    def test_atomic_rewrite_failure_cleanup_and_non_json_blank_lines(self) -> None:
        jdir = self.root / "mem_atomic" / "journals"
        jdir.mkdir(parents=True, exist_ok=True)
        jpath = jdir / "journal_test.jsonl"
        original_lines = [
            json.dumps({"event_id": "evt_cp_1", "action": "turn_checkpoint"}),
            "",
            "   ",
            "NOT A VALID JSON LINE",
            json.dumps({"event_id": "evt_keep_1", "action": "memory_retain", "payload": {"content": "ok"}}),
            "42",
        ]
        original_text = "\n".join(original_lines) + "\n"
        jpath.write_text(original_text, encoding="utf-8")

        with mock.patch("memory.compaction.os.replace", side_effect=OSError("simulated crash")):
            with self.assertRaises(OSError):
                _rewrite_journal(jpath, {"evt_cp_1"})

        self.assertEqual(jpath.read_text(encoding="utf-8"), original_text)
        leftovers = [p.name for p in jdir.iterdir() if p.name.endswith(".compact")]
        self.assertEqual(leftovers, [], f"不應殘留暫存檔: {leftovers}")

        removed = _rewrite_journal(jpath, {"evt_cp_1"})
        self.assertEqual(removed, 1)
        rewritten = jpath.read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            rewritten,
            [
                "NOT A VALID JSON LINE",
                json.dumps({"event_id": "evt_keep_1", "action": "memory_retain", "payload": {"content": "ok"}}),
                "42",
            ],
        )

    # 3. 備份目錄內容（含 checkpoints.json）與 restore.py 合併還原保留新事件
    def test_backup_contents_and_merge_restore_preserves_new_events(self) -> None:
        mem = self.root / "mem_restore"
        seeded = self._seed_memory(mem)
        jfile = next((mem / "journals").glob("*.jsonl"))

        result = compaction.apply(mem, RULE_TURN_CHECKPOINT, confirm=True)
        backup_dir = Path(result["backup_dir"])
        self.assertTrue(backup_dir.is_dir())
        self.assertTrue((backup_dir / "journals" / jfile.name).is_file())
        self.assertTrue((backup_dir / "memory.db").is_file())
        self.assertTrue((backup_dir / "checkpoints.json").is_file())
        self.assertTrue((backup_dir / "restore.py").is_file())
        self.assertTrue((mem / ".compaction.lock").exists())

        # 壓縮備份之後，新增一筆新事件（合併還原不得覆蓋這筆新事件）
        jm = JournalManager(mem, device_id="dev-a")
        new_evt_id = jm.append_event("proj-1", "memory_retain", {"content": "after-backup-new"})["event_id"]
        ReplayEngine(mem).replay_all_journals()
        before_restore_journal = jfile.read_text(encoding="utf-8")

        # restore.py 乾跑不改動任何檔案
        dry = subprocess.run(
            [sys.executable, str(backup_dir / "restore.py")],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(dry.returncode, 0, dry.stderr)
        self.assertIn("乾跑完成", dry.stdout)
        self.assertEqual(jfile.read_text(encoding="utf-8"), before_restore_journal)

        # restore.py --apply 合併還原：補回舊事件、保留新事件、從已壓縮集合移除雜湊、補回 DB 並重設水位
        applied = subprocess.run(
            [sys.executable, str(backup_dir / "restore.py"), "--apply"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(applied.returncode, 0, applied.stderr)
        self.assertIn("合併還原完成", applied.stdout)

        all_ids = {ev["event_id"] for ev in _read_all_events(mem)}
        expected_ids = set(seeded["turn_checkpoint"] + seeded["memory_retain"] + [new_evt_id])
        self.assertEqual(all_ids, expected_ids)

        # 被還原事件的雜湊應已從已壓縮集合移除
        cset = CompactedSet(mem)
        for cp_id in seeded["turn_checkpoint"]:
            self.assertFalse(cset.contains_event_id(cp_id))

        # 還原後 DB 應已同時包含補回的舊事件與原本的新事件（且重播冪等）
        with closing(sqlite3.connect(str(mem / "memory.db"))) as conn:
            db_ids = {r[0] for r in conn.execute("SELECT event_id FROM memory_events").fetchall()}
            fts_ids = {r[0] for r in conn.execute("SELECT event_id FROM memory_events_fts").fetchall()}
        self.assertEqual(db_ids, expected_ids)
        self.assertEqual(fts_ids, expected_ids)
        ReplayEngine(mem).replay_all_journals()
        with closing(sqlite3.connect(str(mem / "memory.db"))) as conn:
            db_ids_after = {r[0] for r in conn.execute("SELECT event_id FROM memory_events").fetchall()}
        self.assertEqual(db_ids_after, expected_ids)

    # 4. 已壓縮集合：失敗即封閉、損毀檔拋錯且拒絕覆寫、stat 暫時失敗保留快取、add 去重
    def test_compacted_set_fail_closed_and_add_dedup(self) -> None:
        mem = self.root / "mem_cset"
        mem.mkdir(parents=True, exist_ok=True)
        cset = CompactedSet(mem)

        # FileNotFoundError 視為空集合
        self.assertEqual(cset.load(), frozenset())

        h1 = event_id_hash("evt_1")
        h2 = event_id_hash("evt_2")
        added1 = cset.add([h1, h1, "short", h2])
        self.assertEqual(added1, 2)
        added2 = cset.add([h1, h2])
        self.assertEqual(added2, 0)
        self.assertEqual(cset.load(), frozenset({h1, h2}))

        disk_data = json.loads((mem / COMPACTED_SET_NAME).read_text(encoding="utf-8"))
        self.assertEqual(disk_data["hashes"], sorted([h1, h2]))

        # FIX-170B/I/K：讀取失敗（非 FileNotFoundError）一律嚴格 fail-closed，不得沿用舊快取
        orig_open = os.open

        def flaky_open(path, *args, **kwargs):
            if Path(path).name in (COMPACTED_SET_NAME, COMPACTION_LEDGER_NAME):
                raise PermissionError("transient open/stat error")
            return orig_open(path, *args, **kwargs)

        with mock.patch("memory.compaction.os.open", side_effect=flaky_open):
            with self.assertRaises(CompactedSetError):
                cset.load()

        # FIX-170B：load() 遇筆數超過 MAX_COMPACTED_HASHES 也拋出 CompactedSetError
        with mock.patch("memory.compaction.MAX_COMPACTED_HASHES", 1):
            cset._meta = None
            with self.assertRaises(CompactedSetError):
                cset.load()

        # 檔案損毀：load() 必須拋出 CompactedSetError，不得回傳空集合；add() 必須拒絕覆寫
        corrupt_text = "{corrupt-json!!!"
        (mem / COMPACTED_SET_NAME).write_text(corrupt_text, encoding="utf-8")
        with self.assertRaises(CompactedSetError):
            cset.load()
        with self.assertRaises(CompactedSetError):
            cset.add([event_id_hash("evt_3")])
        self.assertEqual((mem / COMPACTED_SET_NAME).read_text(encoding="utf-8"), corrupt_text)

    # 5. FIX-170A #2：重寫後、刪 DB 前崩潰，重試 apply 仍清 DB；replay 略過已壓縮事件
    def test_retry_cleans_db_after_crash_and_replay_skips_compacted(self) -> None:
        mem = self.root / "mem_retry_db"
        seeded = self._seed_memory(mem)

        # 第一次 apply 在重寫 journal 後、刪 DB 前注入例外
        with mock.patch(
            "memory.compaction._delete_db_rows_by_ids",
            side_effect=RuntimeError("crash before db delete"),
        ):
            with self.assertRaises(RuntimeError):
                compaction.apply(mem, RULE_TURN_CHECKPOINT, confirm=True)

        # journal 已無 turn_checkpoint，但 DB 仍有 3 筆殘留
        self.assertEqual(compaction.plan(mem)["total_events"], 0)
        with closing(sqlite3.connect(str(mem / "memory.db"))) as conn:
            leftover = conn.execute(
                "SELECT count(*) FROM memory_events WHERE action = ?", (RULE_TURN_CHECKPOINT,)
            ).fetchone()[0]
        self.assertEqual(leftover, 3)

        # 第二次重試 apply：即使 journal 已 0 筆，仍先備份 memory.db 再依規則清掉 DB 與 FTS
        retry_res = compaction.apply(mem, RULE_TURN_CHECKPOINT, confirm=True)
        self.assertEqual(retry_res["removed_lines"], 0)
        self.assertEqual(retry_res["deleted_rows"], 3)
        self.assertIsNotNone(retry_res["backup_dir"], "DB 刪除前必須先備份 memory.db")
        retry_backup = Path(retry_res["backup_dir"])
        self.assertTrue((retry_backup / "memory.db").is_file())
        self.assertTrue((retry_backup / "restore.py").is_file())
        with closing(sqlite3.connect(str(mem / "memory.db"))) as conn:
            cp_cnt = conn.execute(
                "SELECT count(*) FROM memory_events WHERE action = ?", (RULE_TURN_CHECKPOINT,)
            ).fetchone()[0]
            fts_ids = {r[0] for r in conn.execute("SELECT event_id FROM memory_events_fts").fetchall()}
        self.assertEqual(cp_cnt, 0)
        self.assertEqual(fts_ids, set(seeded["memory_retain"]))

        # replay 遇到已壓縮集合內的事件一律略過不寫入 DB
        re_cp_id = seeded["turn_checkpoint"][0]
        jfile = next((mem / "journals").glob("*.jsonl"))
        with open(jfile, "a", encoding="utf-8", newline="\n") as f:
            f.write(
                json.dumps(
                    {
                        "event_id": re_cp_id,
                        "origin_device": "dev-a",
                        "project_namespace": "proj-1",
                        "action": "turn_checkpoint",
                        "timestamp": "2026-12-15T00:00:00Z",
                        "payload": {"summary": "zombie"},
                        "signature": "",
                    }
                )
                + "\n"
            )
        ReplayEngine(mem).replay_all_journals()
        with closing(sqlite3.connect(str(mem / "memory.db"))) as conn:
            found = conn.execute(
                "SELECT 1 FROM memory_events WHERE event_id = ?", (re_cp_id,)
            ).fetchone()
        self.assertIsNone(found, "replay 不得將已壓縮集合內的事件寫回 DB")

    # 6. FIX-170A #3：集合損毀時 daemon 同步中止，不送也不收 journal
    def test_corrupt_compacted_set_aborts_daemon_sync(self) -> None:
        a_home = _init_agents_home(self.root / "corrupt_a")
        b_home = _init_agents_home(self.root / "corrupt_b")
        daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222")
        daemon_b = _make_daemon(b_home, "BBBB2222", "AAAA1111")

        daemon_a.journal_mgr.append_event("p", "memory_retain", {"content": "only-a"})
        daemon_b.journal_mgr.append_event("p", "memory_retain", {"content": "only-b"})
        # 讓 A 端的已壓縮集合損毀
        (a_home / "memory" / COMPACTED_SET_NAME).write_text("NOT-JSON", encoding="utf-8")

        # 客戶端為 A（集合損毀）：建立連線後讀集合失敗即中止，不送也不收
        self.assertFalse(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))
        self.assertEqual(len(_read_all_events(a_home / "memory")), 1)
        self.assertEqual(len(_read_all_events(b_home / "memory")), 1)

        # 服務端為 A（集合損毀）、客戶端為 B：A 中止連線，雙方都不應有新事件寫入
        self.assertFalse(_run_sync_round(daemon_b, daemon_a, "AAAA1111"))
        self.assertEqual(len(_read_all_events(a_home / "memory")), 1)
        self.assertEqual(len(_read_all_events(b_home / "memory")), 1)

    # 7. FIX-170A #4：TCP 同步 proto=4 被拒、列入 outdated、無資料寫入
    def test_tcp_sync_rejects_proto_4_and_marks_outdated(self) -> None:
        a_home = _init_agents_home(self.root / "proto_a")
        b_home = _init_agents_home(self.root / "proto_b")
        daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222")
        daemon_b = _make_daemon(b_home, "BBBB2222", "AAAA1111")
        daemon_b.journal_mgr.append_event("p", "memory_retain", {"content": "secret-b"})

        # 測試 A 送 proto=4 query 給 B（server）：B 必須拒絕、列入 outdated、不回傳資料
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(4)
            port = srv.getsockname()[1]

            def serve() -> None:
                conn, addr = srv.accept()
                with conn:
                    daemon_b._handle_sync_client(conn, addr)

            t = threading.Thread(target=serve, daemon=True)
            t.start()
            with socket.create_connection(("127.0.0.1", port), timeout=5.0) as cli:
                old_query = {
                    "type": "watermark_query",
                    "proto": 4,
                    "key_id": daemon_a.key_id,
                    "checkpoints": {},
                    "journal_event_ids": {},
                    "compacted_event_hashes": [],
                    "skills_manifest": {},
                    "portable_manifest": {},
                }
                send_framed_msg(cli, daemon_a.transport.encrypt_payload("BBBB2222", old_query))
                resp = recv_framed_msg(cli, timeout=3.0)
                self.assertIsNone(resp, "server 拒絕 proto=4 時不得送出 sync_response")
            t.join(timeout=10)

        self.assertIn("127.0.0.1", daemon_b.outdated_peers)
        self.assertEqual(_read_all_events(a_home / "memory"), [])

        # 測試假 server 回傳 proto=4 的 sync_response 給 A（client）：A 必須拒絕、列入 outdated、不寫入任何事件
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(4)
            port = srv.getsockname()[1]

            def fake_old_server() -> None:
                conn, _addr = srv.accept()
                with conn:
                    raw = recv_framed_msg(conn, timeout=5.0)
                    if not raw:
                        return
                    sender_fp, _q = daemon_b.transport.decrypt_payload(raw)
                    old_resp = {
                        "type": "sync_response",
                        "proto": 4,
                        "key_id": daemon_b.key_id,
                        "deltas": [
                            {
                                "journal": "journal_BBBB2222.jsonl",
                                "lines": [
                                    json.dumps(
                                        {
                                            "event_id": "evt_from_old_proto",
                                            "action": "memory_retain",
                                            "project_namespace": "p",
                                            "payload": {"content": "should-not-write"},
                                        }
                                    )
                                    + "\n"
                                ],
                            }
                        ],
                        "my_checkpoints": {},
                        "my_journal_event_ids": {},
                        "compacted_event_hashes": [],
                        "skills_packages": {},
                        "skills_requested": [],
                        "portable_manifest": {},
                        "portable_packages": {},
                    }
                    send_framed_msg(conn, daemon_b.transport.encrypt_payload(sender_fp, old_resp))

            t = threading.Thread(target=fake_old_server, daemon=True)
            t.start()
            ok = daemon_a.sync_with_peer("127.0.0.1", port, "BBBB2222")
            t.join(timeout=10)

        self.assertFalse(ok)
        self.assertIn("127.0.0.1", daemon_a.outdated_peers)
        self.assertEqual(_read_all_events(a_home / "memory"), [])

    # 8. FIX-170A #6：CLI --vacuum 與備份提醒訊息
    def test_cli_vacuum_and_backup_notice(self) -> None:
        mem = self.root / "mem_vacuum"
        self._seed_memory(mem)

        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            rc = journal_compact.main(
                ["--memory-root", str(mem), "--apply", "--confirm", RULE_TURN_CHECKPOINT, "--vacuum"]
            )
        self.assertEqual(rc, 0)
        res = json.loads(out_buf.getvalue())
        self.assertTrue(res["vacuumed"])
        self.assertEqual(res["notice"], BACKUP_NOTICE)
        self.assertEqual(res["deleted_rows"], 3)

    # 9. FIX-170A #7：已壓縮集合上限檢查（100,000 筆；測試中縮放常數驗證邏輯）
    def test_compacted_set_limit_enforced(self) -> None:
        mem = self.root / "mem_limit"
        self._seed_memory(mem)  # 3 筆 turn_checkpoint
        jfile = next((mem / "journals").glob("*.jsonl"))
        before_text = jfile.read_text(encoding="utf-8")

        with mock.patch("memory.compaction.MAX_COMPACTED_HASHES", 2):
            with self.assertRaises(ValueError) as ctx:
                compaction.apply(mem, RULE_TURN_CHECKPOINT, confirm=True)
            self.assertIn("上限", str(ctx.exception))

            # 必須在備份與重寫前就拒絕：原檔與備份目錄皆未動
            self.assertEqual(jfile.read_text(encoding="utf-8"), before_text)
            self.assertFalse((mem / compaction.BACKUP_DIR_NAME).exists())

            cset = CompactedSet(mem)
            with self.assertRaises(ValueError):
                cset.add([event_id_hash(f"e_{i}") for i in range(3)])

    # 10. 雙向攔截：送出端（行號路徑與事件 ID 路徑）與接收端
    def test_bidirectional_interception_send_and_receive(self) -> None:
        a_home = _init_agents_home(self.root / "intercept_a")
        daemon = _make_daemon(a_home, "AAAA1111", "BBBB2222")

        e_local_compacted = daemon.journal_mgr.append_event("p", "turn_checkpoint", {"n": 1})["event_id"]
        e_peer_compacted = daemon.journal_mgr.append_event("p", "turn_checkpoint", {"n": 2})["event_id"]
        e_normal = daemon.journal_mgr.append_event("p", "memory_retain", {"content": "alive"})["event_id"]
        jname = daemon.journal_mgr.get_current_journal_path().name

        daemon.compacted.add([event_id_hash(e_local_compacted)])
        peer_compacted = {event_id_hash(e_peer_compacted)}

        sent_by_line = daemon._read_journal_lines_for_peer(
            jname, from_line=0, peer_event_ids=None, peer_compacted=peer_compacted
        )
        sent_line_ids = [json.loads(ln)["event_id"] for ln in sent_by_line]
        self.assertEqual(sent_line_ids, [e_normal])

        sent_by_ids = daemon._read_journal_lines_for_peer(
            jname, from_line=0, peer_event_ids=set(), peer_compacted=peer_compacted
        )
        sent_id_list = [json.loads(ln)["event_id"] for ln in sent_by_ids]
        self.assertEqual(sent_id_list, [e_normal])

        e_blocked_recv = "evt_blocked_incoming_1"
        e_ok_recv = "evt_allowed_incoming_1"
        daemon.compacted.add([event_id_hash(e_blocked_recv)])
        incoming = [
            json.dumps({"event_id": e_blocked_recv, "action": "turn_checkpoint", "project_namespace": "p", "payload": {}}),
            json.dumps({"event_id": e_ok_recv, "action": "memory_retain", "project_namespace": "p", "payload": {"content": "new"}}),
        ]
        added = daemon._append_journal_lines(jname, incoming)
        self.assertEqual(added, 1)
        stored_ids = {ev["event_id"] for ev in _read_all_events(a_home / "memory")}
        self.assertNotIn(e_blocked_recv, stored_ids)
        self.assertIn(e_ok_recv, stored_ids)

    # 11. 雙機模擬：兩個 MeshDaemon 一端壓縮後同步兩輪不回填、其餘事件數一致
    def test_two_daemons_compaction_sync_two_rounds_no_backfill(self) -> None:
        a_home = _init_agents_home(self.root / "mesh_a")
        b_home = _init_agents_home(self.root / "mesh_b")
        daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222")
        daemon_b = _make_daemon(b_home, "BBBB2222", "AAAA1111")

        cp_a = daemon_a.journal_mgr.append_event("p", "turn_checkpoint", {"step": 1})["event_id"]
        keep_a = daemon_a.journal_mgr.append_event("p", "memory_retain", {"content": "from-a"})["event_id"]
        cp_b = daemon_b.journal_mgr.append_event("p", "turn_checkpoint", {"step": 2})["event_id"]
        keep_b = daemon_b.journal_mgr.append_event("p", "memory_retain", {"content": "from-b"})["event_id"]

        self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))
        self.assertEqual(
            {ev["event_id"] for ev in _read_all_events(a_home / "memory")},
            {cp_a, keep_a, cp_b, keep_b},
        )
        self.assertEqual(
            {ev["event_id"] for ev in _read_all_events(b_home / "memory")},
            {cp_a, keep_a, cp_b, keep_b},
        )

        res = compaction.apply(a_home / "memory", RULE_TURN_CHECKPOINT, confirm=True)
        self.assertEqual(res["removed_lines"], 2)

        keep_b2 = daemon_b.journal_mgr.append_event("p", "memory_retain", {"content": "after-compact"})["event_id"]

        self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))
        self.assertTrue(_run_sync_round(daemon_b, daemon_a, "AAAA1111"))

        events_a = _read_all_events(a_home / "memory")
        events_b = _read_all_events(b_home / "memory")

        self.assertEqual(
            [ev for ev in events_a if ev.get("action") == RULE_TURN_CHECKPOINT],
            [],
        )
        non_cp_a = {ev["event_id"] for ev in events_a if ev.get("action") != RULE_TURN_CHECKPOINT}
        non_cp_b = {ev["event_id"] for ev in events_b if ev.get("action") != RULE_TURN_CHECKPOINT}
        self.assertEqual(non_cp_a, {keep_a, keep_b, keep_b2})
        self.assertEqual(non_cp_a, non_cp_b)

    # 12. 協定版本：proto 4 探索封包被判 outdated_protocol
    def test_discovery_protocol_version_4_rejected_as_outdated(self) -> None:
        self.assertEqual(PROTO_VERSION, 5)
        self.assertEqual(MIN_PROTO_VERSION, 5)

        token = b"test-cluster-token-32bytes-padding!"
        raw = create_discovery_packet(
            device_id="AAAA1111BBBB2222",
            token=token,
            sync_port=49299,
            state="0123456789abcdef",
        )
        ok_v5, pkt_v5, err_v5 = verify_discovery_packet(raw, token)
        self.assertTrue(ok_v5, err_v5)
        self.assertEqual(pkt_v5["proto"], 5)

        pkt_v4 = json.loads(raw.decode("utf-8"))
        pkt_v4["proto"] = 4
        ok_v4, parsed_v4, err_v4 = verify_discovery_packet(
            json.dumps(pkt_v4).encode("utf-8"), token
        )
        self.assertFalse(ok_v4)
        self.assertEqual(err_v4, "outdated_protocol")
        self.assertIsNotNone(parsed_v4)
        self.assertEqual(parsed_v4["proto"], 4)

    # 13. FIX-170B #2：replay 在 BEGIN IMMEDIATE 之後讀已壓縮集合，競態下不得寫回已壓縮事件
    def test_replay_race_reads_compacted_set_inside_immediate_tx(self) -> None:
        mem = self.root / "mem_replay_race"
        jm = JournalManager(mem, device_id="dev-race")
        cp_id = jm.append_event("proj-1", "turn_checkpoint", {"summary": "race-cp"})["event_id"]
        keep_id = jm.append_event("proj-1", "memory_retain", {"content": "race-keep"})["event_id"]
        engine = ReplayEngine(mem)
        jfile = jm.get_current_journal_path()

        # 在 replay 已讀取 journal 之後、開啟 DB 交易（_connect）前，模擬 apply 執行完畢
        orig_connect = engine._connect
        triggered = {"done": False}

        def racing_connect():
            if not triggered["done"]:
                triggered["done"] = True
                compaction.apply(mem, RULE_TURN_CHECKPOINT, confirm=True)
            return orig_connect()

        with mock.patch.object(engine, "_connect", side_effect=racing_connect):
            engine.replay_journal(jfile)

        with closing(sqlite3.connect(str(mem / "memory.db"))) as conn:
            db_ids = {r[0] for r in conn.execute("SELECT event_id FROM memory_events").fetchall()}
        self.assertNotIn(cp_id, db_ids, "replay 競態下不得將已壓縮事件寫回 DB")
        self.assertIn(keep_id, db_ids)

    # 14. FIX-170B #4 / FIX-170C #2：水位已推進時，restore.py 自動重設水位並補回 DB（不手動刪 checkpoint）
    def test_restore_retry_after_interruption_clears_hashes_and_replays(self) -> None:
        mem = self.root / "mem_restore_retry"
        seeded = self._seed_memory(mem)
        jfile = next((mem / "journals").glob("*.jsonl"))

        res = compaction.apply(mem, RULE_TURN_CHECKPOINT, confirm=True)
        backup_dir = Path(res["backup_dir"])
        backup_jfile = backup_dir / "journals" / jfile.name

        # 模擬中斷情境：事件已補回 journal，但 hash 仍在集合中，且重播已略過並推進 checkpoints.json 水位
        jfile.write_text(backup_jfile.read_text(encoding="utf-8"), encoding="utf-8")
        ReplayEngine(mem).replay_all_journals()
        cp_before = json.loads((mem / "checkpoints.json").read_text(encoding="utf-8"))
        self.assertIn(jfile.name, cp_before)
        with closing(sqlite3.connect(str(mem / "memory.db"))) as conn:
            before_cnt = conn.execute(
                "SELECT count(*) FROM memory_events WHERE action = ?", (RULE_TURN_CHECKPOINT,)
            ).fetchone()[0]
        self.assertEqual(before_cnt, 0)

        # 重跑 restore.py --apply（不手動刪 checkpoint，連續兩次驗證冪等）
        for _ in range(2):
            run = subprocess.run(
                [sys.executable, str(backup_dir / "restore.py"), "--apply"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(run.returncode, 0, run.stderr)

        cset = CompactedSet(mem)
        for cp_id in seeded["turn_checkpoint"]:
            self.assertFalse(cset.contains_event_id(cp_id))

        # checkpoints.json 對應 journal 水位已被 restore.py 自動移除
        cp_after = json.loads((mem / "checkpoints.json").read_text(encoding="utf-8"))
        self.assertNotIn(jfile.name, cp_after)

        # 不手動刪 checkpoint，直接重播並確認 DB 與 FTS 已完整恢復
        ReplayEngine(mem).replay_all_journals()
        with closing(sqlite3.connect(str(mem / "memory.db"))) as conn:
            after_cnt = conn.execute(
                "SELECT count(*) FROM memory_events WHERE action = ?", (RULE_TURN_CHECKPOINT,)
            ).fetchone()[0]
            fts_ids = {r[0] for r in conn.execute("SELECT event_id FROM memory_events_fts").fetchall()}
        self.assertEqual(after_cnt, 3)
        self.assertTrue(set(seeded["turn_checkpoint"]).issubset(fts_ids))

    # 15. FIX-170B #5：WAL checkpoint busy 檢查與非物理抹除提醒
    def test_wal_checkpoint_busy_reported_with_warning(self) -> None:
        mem = self.root / "mem_wal_busy"
        self._seed_memory(mem)

        # 開啟另一條讀取交易鎖住 WAL，迫使 wal_checkpoint(TRUNCATE) 回傳 busy=1
        with closing(sqlite3.connect(str(mem / "memory.db"))) as reader:
            reader.execute("BEGIN")
            reader.execute("SELECT count(*) FROM memory_events").fetchone()
            res = compaction.apply(mem, RULE_TURN_CHECKPOINT, confirm=True)

        self.assertTrue(res["wal_checkpoint_busy"])
        self.assertEqual(res.get("wal_checkpoint_warning"), WAL_BUSY_WARNING)
        self.assertIn("邏輯刪除", res["notice"])
        self.assertIn("不保證 SSD", res["notice"])

    # 16. FIX-170B #6：memory_status 新增 compaction 欄位（正常與損毀復原提示）
    def test_memory_status_compaction_field_normal_and_corrupt(self) -> None:
        svc_root = self.root / "svc_status"
        svc = MemoryProxyService(svc_root, start_worker=False)
        self.addCleanup(svc.close)

        # 正常狀態（含 ledger_entries / ledger_valid）
        ok_res = svc._tool_memory_status({})
        ok_data = json.loads(ok_res["content"][0]["text"])
        self.assertIn("compaction", ok_data)
        self.assertEqual(ok_data["compaction"]["count"], 0)
        self.assertEqual(ok_data["compaction"]["limit"], MAX_COMPACTED_HASHES)
        self.assertIsNone(ok_data["compaction"]["error"])
        self.assertIsNone(ok_data["compaction"]["recovery_hint"])
        self.assertEqual(ok_data["compaction"]["ledger_entries"], 0)
        self.assertTrue(ok_data["compaction"]["ledger_valid"])

        # 集合損毀狀態：應顯示錯誤訊息與復原提示
        cset_path = svc.memory_db_path.parent / COMPACTED_SET_NAME
        cset_path.write_text("{corrupt!", encoding="utf-8")
        bad_res = svc._tool_memory_status({})
        bad_data = json.loads(bad_res["content"][0]["text"])
        self.assertIsNone(bad_data["compaction"]["count"])
        self.assertEqual(bad_data["compaction"]["limit"], MAX_COMPACTED_HASHES)
        self.assertTrue(bad_data["compaction"]["error"])
        self.assertIn("--repair-set", bad_data["compaction"]["recovery_hint"])

    # 17. FIX-170C #1：DB-only 備份（無 journal）執行 restore.py --apply 後 DB 筆數與 FTS 恢復，且保留新資料
    def test_db_only_backup_restore_recovers_db_rows(self) -> None:
        mem = self.root / "mem_db_only_restore"
        seeded = self._seed_memory(mem)
        jfile = next((mem / "journals").glob("*.jsonl"))

        # 先將 journal 中的 turn_checkpoint 移除，留下 DB-only 殘留資料列
        _rewrite_journal(jfile, set(seeded["turn_checkpoint"]))
        self.assertEqual(compaction.plan(mem)["total_events"], 0)

        res = compaction.apply(mem, RULE_TURN_CHECKPOINT, confirm=True)
        self.assertEqual(res["deleted_rows"], 3)
        backup_dir = Path(res["backup_dir"])
        self.assertEqual(list((backup_dir / "journals").glob("*.jsonl")), [])
        self.assertTrue((backup_dir / "memory.db").is_file())

        # 刪除後新增一筆一般事件進 DB，確認還原不會覆蓋新資料
        jm = JournalManager(mem, device_id="dev-a")
        new_id = jm.append_event("proj-1", "memory_retain", {"content": "post-db-only"})["event_id"]
        ReplayEngine(mem).replay_all_journals()

        run = subprocess.run(
            [sys.executable, str(backup_dir / "restore.py"), "--apply"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(run.returncode, 0, run.stderr)

        expected_all = set(seeded["turn_checkpoint"] + seeded["memory_retain"] + [new_id])
        with closing(sqlite3.connect(str(mem / "memory.db"))) as conn:
            db_ids = {r[0] for r in conn.execute("SELECT event_id FROM memory_events").fetchall()}
            fts_ids = {r[0] for r in conn.execute("SELECT event_id FROM memory_events_fts").fetchall()}
        self.assertEqual(db_ids, expected_all)
        self.assertEqual(fts_ids, expected_all)

    # 18. FIX-170C #3：集合損毀→restore 提示改用 --repair-set→repair-set 重建集合→同步與重播恢復
    def test_repair_compacted_set_recovers_corrupt_set_sync_and_replay(self) -> None:
        a_home = _init_agents_home(self.root / "repair_a")
        b_home = _init_agents_home(self.root / "repair_b")
        daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222")
        daemon_b = _make_daemon(b_home, "BBBB2222", "AAAA1111")
        mem_a = a_home / "memory"

        # 第一次壓縮（批次 1）
        cp1 = daemon_a.journal_mgr.append_event("p", "turn_checkpoint", {"step": 1})["event_id"]
        keep1 = daemon_a.journal_mgr.append_event("p", "memory_retain", {"content": "k1"})["event_id"]
        ReplayEngine(mem_a).replay_all_journals()
        res1 = compaction.apply(mem_a, RULE_TURN_CHECKPOINT, confirm=True)

        # 第二次壓縮（批次 2）
        cp2 = daemon_a.journal_mgr.append_event("p", "turn_checkpoint", {"step": 2})["event_id"]
        ReplayEngine(mem_a).replay_all_journals()
        res2 = compaction.apply(mem_a, RULE_TURN_CHECKPOINT, confirm=True)
        backup2 = Path(res2["backup_dir"])

        # 讓集合檔損毀
        cset_path = mem_a / COMPACTED_SET_NAME
        cset_path.write_text("{corrupt-set!", encoding="utf-8")

        # restore.py 遇損毀集合應中止並提示 --repair-set
        bad_restore = subprocess.run(
            [sys.executable, str(backup2 / "restore.py"), "--apply"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad_restore.returncode, 0)
        self.assertIn("--repair-set", bad_restore.stderr)

        # CLI --repair-set 未給 --confirm repair-set 應拒絕（結束碼 2）
        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            rc_reject = journal_compact.main(["--memory-root", str(mem_a), "--repair-set"])
        self.assertEqual(rc_reject, 2)

        # CLI --repair-set --confirm repair-set 重建集合並保留原損毀檔
        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            rc_ok = journal_compact.main(
                ["--memory-root", str(mem_a), "--repair-set", "--confirm", "repair-set"]
            )
        self.assertEqual(rc_ok, 0)
        repaired = json.loads(out_buf.getvalue())
        self.assertTrue(repaired["repaired"])
        self.assertGreaterEqual(repaired["count"], 2)
        self.assertTrue(Path(repaired["preserved_corrupt_path"]).is_file())

        # 重建後的集合必須包含兩批曾壓縮的所有雜湊
        cset = CompactedSet(mem_a)
        self.assertTrue(cset.contains_event_id(cp1))
        self.assertTrue(cset.contains_event_id(cp2))
        self.assertFalse(cset.contains_event_id(keep1))

        # 重播與雙機同步皆已恢復正常
        keep2 = daemon_a.journal_mgr.append_event("p", "memory_retain", {"content": "after-repair"})["event_id"]
        ReplayEngine(mem_a).replay_all_journals()
        with closing(sqlite3.connect(str(mem_a / "memory.db"))) as conn:
            db_ids = {r[0] for r in conn.execute("SELECT event_id FROM memory_events").fetchall()}
        self.assertIn(keep2, db_ids)

        daemon_b.journal_mgr.append_event("p", "memory_retain", {"content": "from-b-after-repair"})
        self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))
        self.assertIsNotNone(res1["backup_dir"])

    # 19. FIX-170D/E：紀錄缺失、紀錄某行被竄改、修復超限或寫入失敗時，拒絕修復且正式集合維持原損毀檔
    def test_repair_compacted_set_fail_closed_on_missing_corrupt_or_mid_failure(self) -> None:
        # (a) 找不到壓縮紀錄 -> 拒絕修復並說明無法證明完整，原損毀檔仍在
        mem_noldg = self.root / "repair_no_ledger"
        mem_noldg.mkdir(parents=True, exist_ok=True)
        cset_noldg = mem_noldg / COMPACTED_SET_NAME
        cset_noldg.write_text("{broken-noldg", encoding="utf-8")
        # 即使存在空的或假備份目錄也不得放行修復
        (mem_noldg / BACKUP_DIR_NAME / "empty_backup").mkdir(parents=True, exist_ok=True)
        with self.assertRaises(CompactedSetError) as ctx_noldg:
            compaction.repair_compacted_set(mem_noldg, confirm=True)
        self.assertIn("無法證明", str(ctx_noldg.exception))
        self.assertEqual(cset_noldg.read_text(encoding="utf-8"), "{broken-noldg")
        with self.assertRaises(CompactedSetError):
            CompactedSet(mem_noldg).load()

        # (b) 壓縮紀錄某行被竄改（digest 不符）-> 拒絕修復、原損毀檔不變、memory_status 回報 ledger_valid=False
        svc_root = self.root / "repair_tampered_ledger"
        svc = MemoryProxyService(svc_root, start_worker=False)
        self.addCleanup(svc.close)
        mem_tamper = svc.memory_db_path.parent
        self._seed_memory(mem_tamper)
        compaction.apply(mem_tamper, RULE_TURN_CHECKPOINT, confirm=True)
        cset_tamper = mem_tamper / COMPACTED_SET_NAME
        cset_tamper.write_text("{broken-tamper", encoding="utf-8")
        ledger_path = mem_tamper / COMPACTION_LEDGER_NAME
        line_obj = json.loads(ledger_path.read_text(encoding="utf-8").splitlines()[0])
        line_obj["hashes"] = []  # 竄改 hashes 但不更新 digest
        ledger_path.write_text(json.dumps(line_obj) + "\n", encoding="utf-8")

        with self.assertRaises(CompactedSetError) as ctx_tamper:
            compaction.repair_compacted_set(mem_tamper, confirm=True)
        self.assertIn("digest", str(ctx_tamper.exception))
        self.assertEqual(cset_tamper.read_text(encoding="utf-8"), "{broken-tamper")
        st_data = json.loads(svc._tool_memory_status({})["content"][0]["text"])
        self.assertFalse(st_data["compaction"]["ledger_valid"])
        self.assertIsNone(st_data["compaction"]["ledger_entries"])

        # (c) 修復超限或原子寫入中途失敗 -> 原損毀檔絕不消失（新實例仍拋 CompactedSetError，非空集合）
        mem_fail = self.root / "repair_mid_fail"
        self._seed_memory(mem_fail)
        compaction.apply(mem_fail, RULE_TURN_CHECKPOINT, confirm=True)
        cset_fail = mem_fail / COMPACTED_SET_NAME
        cset_fail.write_text("{broken-mid", encoding="utf-8")

        with mock.patch("memory.compaction.MAX_COMPACTED_HASHES", 1):
            with self.assertRaises((CompactedSetError, ValueError)):
                compaction.repair_compacted_set(mem_fail, confirm=True)
        self.assertTrue(cset_fail.is_file())
        self.assertEqual(cset_fail.read_text(encoding="utf-8"), "{broken-mid")
        with self.assertRaises(CompactedSetError):
            CompactedSet(mem_fail).load()

        with mock.patch("memory.compaction._atomic_write_text", side_effect=OSError("disk full")):
            with self.assertRaises(OSError):
                compaction.repair_compacted_set(mem_fail, confirm=True)
        self.assertTrue(cset_fail.is_file())
        self.assertEqual(cset_fail.read_text(encoding="utf-8"), "{broken-mid")
        with self.assertRaises(CompactedSetError):
            CompactedSet(mem_fail).load()

    # 20. FIX-170E：刪除全部備份後集合遺失→仍拋 CompactedSetError 不當空集合；集合損毀→依紀錄可完整修復
    def test_ledger_repair_and_missing_set_after_deleting_all_backups(self) -> None:
        svc_root = self.root / "svc_no_backups_ledger"
        svc = MemoryProxyService(svc_root, start_worker=False)
        self.addCleanup(svc.close)
        mem = svc.memory_db_path.parent

        seeded = self._seed_memory(mem)
        res = compaction.apply(mem, RULE_TURN_CHECKPOINT, confirm=True)
        self.assertIn("compaction_ledger.jsonl", res["notice"])
        self.assertIn("切勿刪除", res["notice"])

        # 刪除全部含原文的備份目錄，並刻意放入一個空／缺檔備份目錄驗證不影響結果
        shutil.rmtree(mem / BACKUP_DIR_NAME)
        (mem / BACKUP_DIR_NAME / "empty_dir").mkdir(parents=True, exist_ok=True)

        # (a) 刪除全部備份後快取檔遺失 -> 紀錄為唯一依據，載入直接重播紀錄維持封鎖（絕不當空集合）
        (mem / COMPACTED_SET_NAME).unlink()
        reloaded = CompactedSet(mem).load()
        self.assertEqual(len(reloaded), 3)
        for cp_id in seeded["turn_checkpoint"]:
            self.assertIn(event_id_hash(cp_id), reloaded)

        # (b) 集合快取損毀且無任何有效備份 -> load 拋錯、memory_status 回報、依紀錄仍可完整修復
        (mem / COMPACTED_SET_NAME).write_text("{corrupt-after-del-backups", encoding="utf-8")
        with self.assertRaises(CompactedSetError):
            CompactedSet(mem).load()
        st_data = json.loads(svc._tool_memory_status({})["content"][0]["text"])
        self.assertIsNone(st_data["compaction"]["count"])
        self.assertEqual(st_data["compaction"]["ledger_entries"], 1)
        self.assertTrue(st_data["compaction"]["ledger_valid"])
        self.assertIn("--repair-set", st_data["compaction"]["recovery_hint"])

        repaired = compaction.repair_compacted_set(mem, confirm=True)
        self.assertTrue(repaired["repaired"])
        self.assertEqual(repaired["count"], 3)
        self.assertEqual(repaired["ledger_entries"], 1)

        cset = CompactedSet(mem)
        for cp_id in seeded["turn_checkpoint"]:
            self.assertTrue(cset.contains_event_id(cp_id))

    # 21. FIX-170E：compact -> restore -> repair 後，被還原的事件不再被封鎖，未還原的仍被封鎖
    def test_compact_restore_then_repair_keeps_restored_unblocked(self) -> None:
        mem = self.root / "mem_compact_restore_repair"
        jm = JournalManager(mem, device_id="dev-crr")

        # 批次 1 壓縮（稍後會還原）
        cp1 = jm.append_event("p", "turn_checkpoint", {"step": 1})["event_id"]
        ReplayEngine(mem).replay_all_journals()
        res1 = compaction.apply(mem, RULE_TURN_CHECKPOINT, confirm=True)
        backup1 = Path(res1["backup_dir"])

        # 批次 2 壓縮（不還原，必須維持封鎖）
        cp2 = jm.append_event("p", "turn_checkpoint", {"step": 2})["event_id"]
        ReplayEngine(mem).replay_all_journals()
        compaction.apply(mem, RULE_TURN_CHECKPOINT, confirm=True)

        # 還原批次 1（會寫入 restore 紀錄）
        run = subprocess.run(
            [sys.executable, str(backup1 / "restore.py"), "--apply"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(run.returncode, 0, run.stderr)

        # 刪除所有備份、損毀集合，再執行 repair-set
        shutil.rmtree(mem / BACKUP_DIR_NAME)
        (mem / COMPACTED_SET_NAME).write_text("{corrupt!", encoding="utf-8")
        repaired = compaction.repair_compacted_set(mem, confirm=True)
        self.assertTrue(repaired["repaired"])
        self.assertEqual(repaired["ledger_entries"], 3)  # compact + compact + restore
        self.assertEqual(repaired["count"], 1)

        cset = CompactedSet(mem)
        self.assertFalse(cset.contains_event_id(cp1), "被還原的事件在 repair 後不得再被封鎖")
        self.assertTrue(cset.contains_event_id(cp2), "未還原的事件在 repair 後必須維持封鎖")

    # 22. FIX-170F #1/#3：寫紀錄後、寫快取前中斷，同步與重播仍封鎖且快取自動追上；restore 反向亦同
    def test_mid_write_cache_failure_still_blocks_and_catches_up(self) -> None:
        a_home = _init_agents_home(self.root / "mid_a")
        b_home = _init_agents_home(self.root / "mid_b")
        daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222")
        daemon_b = _make_daemon(b_home, "BBBB2222", "AAAA1111")
        mem_a = a_home / "memory"

        # 第一次壓縮（seq=1）正常完成
        cp1 = daemon_a.journal_mgr.append_event("p", "turn_checkpoint", {"step": 1})["event_id"]
        ReplayEngine(mem_a).replay_all_journals()
        compaction.apply(mem_a, RULE_TURN_CHECKPOINT, confirm=True)

        # 第二次壓縮（seq=2）於寫快取時注入故障（紀錄已寫完、快取停在 seq=1）
        cp2 = daemon_a.journal_mgr.append_event("p", "turn_checkpoint", {"step": 2})["event_id"]
        ReplayEngine(mem_a).replay_all_journals()
        with mock.patch("memory.compaction._write_anchor_cache", side_effect=OSError("cache write crash")):
            with self.assertRaises(OSError):
                compaction.apply(mem_a, RULE_TURN_CHECKPOINT, confirm=True)

        # 快取仍停在 ledger_seq=1
        stale_cache = json.loads((mem_a / COMPACTED_SET_NAME).read_text(encoding="utf-8"))
        self.assertEqual(stale_cache["ledger_seq"], 1)

        # 即使快取落後，CompactedSet.load / replay / 同步接收端都以紀錄為準封鎖 cp2 並自動追上快取
        self.assertTrue(daemon_a.compacted.contains_event_id(cp2))
        caught_up = json.loads((mem_a / COMPACTED_SET_NAME).read_text(encoding="utf-8"))
        self.assertEqual(caught_up["ledger_seq"], 2)

        # 模擬同步：B 送 cp2 給 A，A 必須拒收
        jname = daemon_a.journal_mgr.get_current_journal_path().name
        added = daemon_a._append_journal_lines(
            jname,
            [json.dumps({"event_id": cp2, "action": "turn_checkpoint", "project_namespace": "p", "payload": {}})],
        )
        self.assertEqual(added, 0)

        # restore 反向：追加 restore 紀錄（seq=3）後快取仍停在 seq=2，載入必須立即解除 cp1 並追上 seq=3
        compaction._append_ledger_entry(mem_a, "restore", RULE_TURN_CHECKPOINT, [event_id_hash(cp1)])
        before_restore_cache = json.loads((mem_a / COMPACTED_SET_NAME).read_text(encoding="utf-8"))
        self.assertEqual(before_restore_cache["ledger_seq"], 2)
        self.assertFalse(CompactedSet(mem_a).contains_event_id(cp1))
        after_restore_cache = json.loads((mem_a / COMPACTED_SET_NAME).read_text(encoding="utf-8"))
        self.assertEqual(after_restore_cache["ledger_seq"], 3)
        self.assertIsNotNone(daemon_b)

    # 23. FIX-170F #2：串連校驗（刪中間一行、調換兩行、改行內容皆被拒）
    def test_ledger_chain_rejects_deleted_middle_swapped_and_modified_lines(self) -> None:
        mem = self.root / "mem_chain"
        cset = CompactedSet(mem)
        cset.add([event_id_hash("e1")])
        cset.add([event_id_hash("e2")])
        cset.add([event_id_hash("e3")])

        ledger_path = mem / COMPACTION_LEDGER_NAME
        orig_lines = ledger_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(orig_lines), 3)

        # (a) 刪中間一行（剩 seq 1, 3）
        ledger_path.write_text("\n".join([orig_lines[0], orig_lines[2]]) + "\n", encoding="utf-8")
        with self.assertRaises(CompactedSetError):
            CompactedSet(mem).load()
        with self.assertRaises(CompactedSetError):
            compaction.repair_compacted_set(mem, confirm=True)

        # (b) 調換前兩行（seq 2, 1, 3）
        ledger_path.write_text("\n".join([orig_lines[1], orig_lines[0], orig_lines[2]]) + "\n", encoding="utf-8")
        with self.assertRaises(CompactedSetError):
            CompactedSet(mem).load()
        with self.assertRaises(CompactedSetError):
            compaction.repair_compacted_set(mem, confirm=True)

        # (c) 修改第 2 行內容（不改 digest）
        mod = json.loads(orig_lines[1])
        mod["hashes"] = []
        ledger_path.write_text(
            "\n".join([orig_lines[0], json.dumps(mod), orig_lines[2]]) + "\n", encoding="utf-8"
        )
        with self.assertRaises(CompactedSetError):
            CompactedSet(mem).load()
        with self.assertRaises(CompactedSetError):
            compaction.repair_compacted_set(mem, confirm=True)

    # 24. FIX-170F #3：錨點防尾截斷（刪去紀錄尾行時 load 與 repair-set 皆拒絕）
    def test_anchor_detects_tail_truncation(self) -> None:
        mem = self.root / "mem_tail_trunc"
        cset = CompactedSet(mem)
        cset.add([event_id_hash("t1")])
        cset.add([event_id_hash("t2")])

        ledger_path = mem / COMPACTION_LEDGER_NAME
        lines = ledger_path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 2)

        # 刪去尾行（只剩 seq=1），但快取錨點仍為 ledger_seq=2
        ledger_path.write_text(lines[0] + "\n", encoding="utf-8")
        with self.assertRaises(CompactedSetError) as ctx:
            CompactedSet(mem).load()
        self.assertIn("尾截斷", str(ctx.exception))
        with self.assertRaises(CompactedSetError):
            compaction.repair_compacted_set(mem, confirm=True)

    # 25. FIX-170F #4：紀錄單獨遺失但快取錨點 ledger_seq > 0 時拋錯，memory_status 顯示錯誤且 repair-set 拒絕
    def test_missing_ledger_with_cache_anchor_raises_and_reports_error(self) -> None:
        svc_root = self.root / "svc_missing_ledger"
        svc = MemoryProxyService(svc_root, start_worker=False)
        self.addCleanup(svc.close)
        mem = svc.memory_db_path.parent

        self._seed_memory(mem)
        compaction.apply(mem, RULE_TURN_CHECKPOINT, confirm=True)

        # 單獨刪除壓縮紀錄，保留快取錨點檔（ledger_seq=1）
        (mem / COMPACTION_LEDGER_NAME).unlink()

        with self.assertRaises(CompactedSetError):
            CompactedSet(mem).load()
        with self.assertRaises(CompactedSetError):
            compaction.repair_compacted_set(mem, confirm=True)

        st_data = json.loads(svc._tool_memory_status({})["content"][0]["text"])
        self.assertIsNone(st_data["compaction"]["count"])
        self.assertFalse(st_data["compaction"]["ledger_valid"])
        self.assertIsNone(st_data["compaction"]["ledger_entries"])
        self.assertTrue(st_data["compaction"]["error"])

    # 26. FIX-170G #1：journal 有 1 筆、DB 另有 1 筆 DB-only，apply 後兩筆雜湊皆進紀錄與集合
    def test_mixed_journal_and_db_only_events_both_recorded_in_ledger(self) -> None:
        mem = self.root / "mem_mixed_db_only"
        jm = JournalManager(mem, device_id="dev-mix")
        cp_j = jm.append_event("proj-1", "turn_checkpoint", {"summary": "in-journal"})["event_id"]
        keep_id = jm.append_event("proj-1", "memory_retain", {"content": "keep-mix"})["event_id"]
        ReplayEngine(mem).replay_all_journals()

        # 另外直接塞入一筆僅存在於 DB 的 turn_checkpoint（不在任何 journal 中）
        cp_db_only = "evt_db_only_checkpoint_1"
        with closing(sqlite3.connect(str(mem / "memory.db"))) as conn, conn:
            conn.execute(
                "INSERT INTO memory_events (event_id, origin_device, project_namespace, action, timestamp, payload_json, signature, replayed_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
                (
                    cp_db_only,
                    "dev-mix",
                    "proj-1",
                    RULE_TURN_CHECKPOINT,
                    "2026-12-16T00:00:00Z",
                    json.dumps({"summary": "db-only"}),
                    "",
                    "2026-12-16T00:00:00Z",
                ),
            )

        res = compaction.apply(mem, RULE_TURN_CHECKPOINT, confirm=True)
        self.assertEqual(res["removed_lines"], 1)
        self.assertEqual(res["deleted_rows"], 2)
        self.assertEqual(res["added_hashes"], 2)

        cset = CompactedSet(mem)
        self.assertTrue(cset.contains_event_id(cp_j))
        self.assertTrue(cset.contains_event_id(cp_db_only))
        self.assertFalse(cset.contains_event_id(keep_id))

        # 直接由紀錄重播也必須包含這兩筆雜湊
        replayed = compaction._replay_ledger(mem)
        self.assertIn(event_id_hash(cp_j), replayed.hashes)
        self.assertIn(event_id_hash(cp_db_only), replayed.hashes)

    # 27. FIX-170I/J：load 不取 C、錨點寫入失敗仍回傳最新雜湊、錨點只前進絕不回退、截尾行必被拒
    def test_load_anchor_write_failure_returns_latest_and_never_regresses(self) -> None:
        mem = self.root / "mem_load_lock_and_write_fail"
        writer = CompactedSet(mem)
        h1 = event_id_hash("m1")
        h2 = event_id_hash("m2")
        h3 = event_id_hash("m3")
        writer.add([h1])
        # 追加 seq=2 至紀錄但不更新快取（快取停在 seq=1）
        compaction._append_ledger_entry(mem, "compact", RULE_TURN_CHECKPOINT, [h2])

        # (a) 追趕錨點時 _write_anchor_cache 拋 OSError：當次 load() 仍須回傳包含 h2 的最新集合
        with mock.patch("memory.compaction._write_anchor_cache", side_effect=OSError("disk full")):
            loaded = CompactedSet(mem).load()
        self.assertIn(h1, loaded)
        self.assertIn(h2, loaded)

        # (b) 正常 load() 追上 seq=2，再追加 seq=3 後錨點前進至 seq=3；截去尾行必被拒
        writer.add([h3])
        latest = CompactedSet(mem).load()
        self.assertIn(h3, latest)
        final_anchor = json.loads((mem / COMPACTED_SET_NAME).read_text(encoding="utf-8"))
        self.assertEqual(final_anchor["ledger_seq"], 3)

        ledger_path = mem / COMPACTION_LEDGER_NAME
        lines = ledger_path.read_text(encoding="utf-8").splitlines()
        ledger_path.write_text("\n".join(lines[:2]) + "\n", encoding="utf-8")
        with self.assertRaises(CompactedSetError):
            CompactedSet(mem).load()
        with self.assertRaises(CompactedSetError):
            compaction.repair_compacted_set(mem, confirm=True)

    # 30. FIX-170J (a)：apply 與 restore 全程持 C 互斥，apply 寫完紀錄後、刪 DB 前啟動 restore 必須等待 apply 結束
    def test_apply_and_restore_serialized_by_compaction_lock(self) -> None:
        mem = self.root / "mem_apply_restore_serial"
        seeded = self._seed_memory(mem)

        before_db_delete = threading.Event()
        release_db_delete = threading.Event()
        restore_finished = threading.Event()
        restore_rc: list[int] = []
        backup_dir_box: list[Path] = []

        orig_delete = compaction._delete_db_rows_by_ids

        def paused_delete(memory_root: Path, event_ids, *, vacuum: bool = False):
            # 找到本次 apply 剛建立的備份目錄
            bdirs = sorted((memory_root / BACKUP_DIR_NAME).iterdir())
            backup_dir_box.append(bdirs[-1])
            before_db_delete.set()
            release_db_delete.wait(timeout=5.0)
            return orig_delete(memory_root, event_ids, vacuum=vacuum)

        def run_restore() -> None:
            before_db_delete.wait(timeout=5.0)
            proc = subprocess.run(
                [sys.executable, str(backup_dir_box[0] / "restore.py"), "--apply"],
                capture_output=True,
                text=True,
                check=False,
            )
            restore_rc.append(proc.returncode)
            restore_finished.set()

        t_restore = threading.Thread(target=run_restore, daemon=True)
        t_restore.start()

        with mock.patch("memory.compaction._delete_db_rows_by_ids", side_effect=paused_delete):
            def release_soon() -> None:
                before_db_delete.wait(timeout=5.0)
                # 確認 restore 在 apply 釋放 C 鎖前被阻塞，不會提前完成
                self.assertFalse(restore_finished.wait(timeout=0.3))
                release_db_delete.set()

            t_rel = threading.Thread(target=release_soon, daemon=True)
            t_rel.start()
            compaction.apply(mem, RULE_TURN_CHECKPOINT, confirm=True)
            t_rel.join(timeout=5.0)

        t_restore.join(timeout=10.0)
        self.assertTrue(restore_finished.is_set())
        self.assertEqual(restore_rc, [0])

        # 最終事件必須完整恢復於 journal 與 DB，且未再被封鎖
        cset = CompactedSet(mem)
        for cp_id in seeded["turn_checkpoint"]:
            self.assertFalse(cset.contains_event_id(cp_id))
        journal_ids = {ev["event_id"] for ev in _read_all_events(mem)}
        self.assertTrue(set(seeded["turn_checkpoint"]).issubset(journal_ids))
        with closing(sqlite3.connect(str(mem / "memory.db"))) as conn:
            db_ids = {r[0] for r in conn.execute("SELECT event_id FROM memory_events").fetchall()}
        self.assertTrue(set(seeded["turn_checkpoint"]).issubset(db_ids))

    # 31. FIX-170J (b)：一執行緒持 J（journal append 鎖）後呼叫 load、另一執行緒同時 apply，10 秒內皆完成無死結
    def test_no_deadlock_between_journal_lock_load_and_apply(self) -> None:
        mem = self.root / "mem_no_deadlock_j_load"
        self._seed_memory(mem)
        jfile = next((mem / "journals").glob("*.jsonl"))

        j_locked = threading.Event()
        errors: list[BaseException] = []

        def sync_recv_side() -> None:
            try:
                with journal_append_lock(jfile):
                    j_locked.set()
                    threading.Event().wait(0.15)
                    CompactedSet(mem).load()
            except BaseException as exc:
                errors.append(exc)

        def apply_side() -> None:
            try:
                j_locked.wait(timeout=5.0)
                compaction.apply(mem, RULE_TURN_CHECKPOINT, confirm=True)
            except BaseException as exc:
                errors.append(exc)

        t1 = threading.Thread(target=sync_recv_side, daemon=True)
        t2 = threading.Thread(target=apply_side, daemon=True)
        t1.start()
        t2.start()
        t1.join(timeout=10.0)
        t2.join(timeout=10.0)

        self.assertFalse(t1.is_alive(), "sync_recv_side 疑似死結（超過 10 秒未結束）")
        self.assertFalse(t2.is_alive(), "apply_side 疑似死結（超過 10 秒未結束）")
        self.assertEqual(errors, [], f"並行執行不應出錯: {errors}")

    # 32. FIX-170J (d)：讀取時紀錄末行寫到一半（無換行），load 只採用完整行且不報錯
    def test_load_ignores_partial_tail_line_without_newline(self) -> None:
        mem = self.root / "mem_partial_tail"
        h1 = event_id_hash("complete_1")
        CompactedSet(mem).add([h1])

        # 在紀錄檔尾端追加未完成的半行（無換行符）
        ledger_path = mem / COMPACTION_LEDGER_NAME
        with open(ledger_path, "ab") as f:
            f.write(b'{"seq":2,"prev":"0000","op":"compact","hashes":[')

        loaded = CompactedSet(mem).load()
        self.assertEqual(loaded, frozenset({h1}))

    # 33. FIX-170K #1：首筆紀錄半行期間，同步接收把同一事件寫進另一 journal，apply 完成後所有 journal 皆不含該事件
    def test_cross_journal_backfill_during_partial_first_ledger_line_is_cleaned(self) -> None:
        a_home = _init_agents_home(self.root / "cross_j_a")
        daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222")
        mem_a = a_home / "memory"

        cp_evt = daemon_a.journal_mgr.append_event("p", "turn_checkpoint", {"step": 1})
        cp_id = cp_evt["event_id"]
        keep_evt = daemon_a.journal_mgr.append_event("p", "memory_retain", {"content": "keep-a"})
        ReplayEngine(mem_a).replay_all_journals()

        # 建立另一份無關的 journal（不含 cp_id），記錄其 inode 以確認無符合行時不改寫
        untouched_j = mem_a / "journals" / "journal_CCCC3333.jsonl"
        untouched_j.write_text(
            json.dumps({"event_id": "evt_other_keep", "action": "memory_retain", "project_namespace": "p", "payload": {"content": "c"}}) + "\n",
            encoding="utf-8",
        )
        untouched_ino_before = untouched_j.stat().st_ino

        orig_append = compaction._append_ledger_entry

        def racing_append(memory_root: Path, op: str, rule: str, hashes):
            ledger_path = Path(memory_root) / COMPACTION_LEDGER_NAME
            # 模擬首筆紀錄正寫到一半（無換行）
            ledger_path.write_bytes(b'{"seq":1,"prev":"0000","op":"compact","hashes":[')
            # 此時同步接收讀取集合（回傳空集合）並將 cp_id 寫進不在本次計畫中的 journal_BBBB2222.jsonl
            added_recv = daemon_a._append_journal_lines(
                "journal_BBBB2222.jsonl",
                [json.dumps(cp_evt)],
            )
            self.assertEqual(added_recv, 1)
            # 清掉模擬的半行，由原本 _append_ledger_entry 寫入完整首筆紀錄
            ledger_path.unlink()
            return orig_append(memory_root, op, rule, hashes)

        with mock.patch("memory.compaction._append_ledger_entry", side_effect=racing_append):
            res = compaction.apply(mem_a, RULE_TURN_CHECKPOINT, confirm=True)

        self.assertEqual(res["removed_lines"], 2)
        all_remaining_ids = {ev["event_id"] for ev in _read_all_events(mem_a)}
        self.assertNotIn(cp_id, all_remaining_ids, "所有 journal（含半行期間寫入的跨 journal）皆不得殘留該事件")
        self.assertIn(keep_evt["event_id"], all_remaining_ids)
        self.assertIn("evt_other_keep", all_remaining_ids)
        self.assertEqual(untouched_j.stat().st_ino, untouched_ino_before, "無符合行的 journal 不得無謂改寫")

    # 34. FIX-170K #2：同長度原地修改紀錄後，既有 CompactedSet 實例的下一次 load 必偵測 digest 錯誤
    def test_same_length_inplace_ledger_modification_detected_by_existing_instance(self) -> None:
        mem = self.root / "mem_same_len_tamper"
        cset = CompactedSet(mem)
        h1 = event_id_hash("orig_1")
        cset.add([h1])
        # 先命中一次記憶體快取
        self.assertEqual(cset.load(), frozenset({h1}))

        ledger_path = mem / COMPACTION_LEDGER_NAME
        orig_bytes = ledger_path.read_bytes()
        orig_stat = ledger_path.stat()

        # 以 r+b 原地翻轉最後一個 hex 字元（長度與 inode 完全不變）
        tampered = bytearray(orig_bytes)
        idx = orig_bytes.rindex(b'"digest":"') + len(b'"digest":"')
        tampered[idx] = ord("a") if tampered[idx] != ord("a") else ord("b")
        self.assertEqual(len(tampered), len(orig_bytes))
        with open(ledger_path, "r+b") as f:
            f.seek(0)
            f.write(tampered)
            f.flush()
        self.assertEqual(ledger_path.stat().st_ino, orig_stat.st_ino)
        self.assertEqual(ledger_path.stat().st_size, orig_stat.st_size)

        # 既有實例的下一次 load() 必須偵測到內容雜湊改變並拋 CompactedSetError
        with self.assertRaises(CompactedSetError):
            cset.load()

    # 35. FIX-170L (a)/(c)：半行期間讀空集合、暫停於建立新 journal 前、apply 完成後接收端繼續，寫入後複查清除且回傳正確新增筆數
    def test_post_write_recheck_blocks_new_journal_paused_before_create(self) -> None:
        a_home = _init_agents_home(self.root / "recheck_new_j")
        daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222")
        mem_a = a_home / "memory"

        cp_evt = daemon_a.journal_mgr.append_event("p", "turn_checkpoint", {"step": 1})
        cp_id = cp_evt["event_id"]
        keep_evt = daemon_a.journal_mgr.append_event("p", "memory_retain", {"content": "keep-recheck"})
        ReplayEngine(mem_a).replay_all_journals()

        ok_evt = {
            "event_id": "evt_normal_alongside_cp",
            "origin_device": "BBBB2222",
            "project_namespace": "p",
            "action": "memory_retain",
            "timestamp": "2026-12-16T00:00:00Z",
            "payload": {"content": "stay-alive"},
            "signature": "",
        }
        new_j_name = "journal_BBBB2222.jsonl"
        new_j_path = mem_a / "journals" / new_j_name
        self.assertFalse(new_j_path.exists())

        # 模擬接收端第一次 load() 在首筆紀錄半行期間讀到空集合，接著在建立新 journal 之前暫停，
        # 讓 apply 完整執行完畢（apply 看不到尚未建立的新 journal），再讓接收端繼續寫入並觸發寫入後複查。
        orig_load = daemon_a.compacted.load
        load_calls = {"n": 0}

        def staged_load():
            load_calls["n"] += 1
            if load_calls["n"] == 1:
                # 寫入半行模擬首筆紀錄進行中 -> load() 回傳空集合
                ledger_path = mem_a / COMPACTION_LEDGER_NAME
                ledger_path.write_bytes(b'{"seq":1,"prev":"0000","op":"compact","hashes":[')
                empty = orig_load()
                self.assertEqual(empty, frozenset())
                # 清除模擬半行，於接收端建立新 journal 之前讓 apply 完整跑完
                ledger_path.unlink()
                res = compaction.apply(mem_a, RULE_TURN_CHECKPOINT, confirm=True)
                self.assertEqual(res["removed_lines"], 1)
                self.assertFalse(new_j_path.exists())
                return empty
            return orig_load()

        with mock.patch.object(daemon_a.compacted, "load", side_effect=staged_load):
            added = daemon_a._append_journal_lines(
                new_j_name,
                [json.dumps(cp_evt), json.dumps(ok_evt)],
            )

        # (c) 只計未被複查移除的一般事件 ok_evt（1 筆）
        self.assertEqual(added, 1)
        self.assertGreaterEqual(load_calls["n"], 2)
        all_ids = {ev["event_id"] for ev in _read_all_events(mem_a)}
        self.assertNotIn(cp_id, all_ids, "寫入後複查必須移除在半行期間漏判的已壓縮事件")
        self.assertIn(keep_evt["event_id"], all_ids)
        self.assertIn(ok_evt["event_id"], all_ids)

    # 36. FIX-170M (a)/(b)/(c)：寫入或 fsync 失敗時截回原長／刪新建檔並回傳 0；截回失敗則執行複查，複查失敗則拋錯
    def test_append_write_failure_rollback_and_recheck_fallback(self) -> None:
        # (a) Codex 情境：半行期間讀空集合、apply 完成後新建 journal 寫入成功但 fsync 拋 OSError
        #     -> 新建 journal 被刪除（不含該事件），回傳 0
        a_home = _init_agents_home(self.root / "fix170m_a")
        daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222")
        mem_a = a_home / "memory"
        cp_evt = daemon_a.journal_mgr.append_event("p", "turn_checkpoint", {"step": 1})
        cp_id = cp_evt["event_id"]
        ReplayEngine(mem_a).replay_all_journals()

        new_j_name = "journal_BBBB2222.jsonl"
        new_j_path = mem_a / "journals" / new_j_name
        orig_load = daemon_a.compacted.load
        orig_fsync = os.fsync
        first_call = {"done": False}
        fail_a = {"on": False}

        def staged_load_a():
            if not first_call["done"]:
                first_call["done"] = True
                ledger_path = mem_a / COMPACTION_LEDGER_NAME
                ledger_path.write_bytes(b'{"seq":1,"prev":"0000","op":"compact","hashes":[')
                empty = orig_load()
                ledger_path.unlink()
                compaction.apply(mem_a, RULE_TURN_CHECKPOINT, confirm=True)
                fail_a["on"] = True
                return empty
            return orig_load()

        def fsync_a(fd):
            if fail_a["on"]:
                raise OSError("simulated fsync error")
            return orig_fsync(fd)

        with mock.patch.object(daemon_a.compacted, "load", side_effect=staged_load_a), mock.patch(
            "mesh.daemon.os.fsync", side_effect=fsync_a
        ):
            added_a = daemon_a._append_journal_lines(new_j_name, [json.dumps(cp_evt)])

        self.assertEqual(added_a, 0)
        self.assertFalse(new_j_path.exists(), "新建 journal 寫入失敗時應移除新建檔")
        self.assertNotIn(cp_id, {ev["event_id"] for ev in _read_all_events(mem_a)})

        # (b) 既有 journal 寫入中途 fsync 失敗 -> 截回原長度、原有行完整且回傳 0
        b_home = _init_agents_home(self.root / "fix170m_b")
        daemon_b = _make_daemon(b_home, "AAAA1111", "BBBB2222")
        mem_b = b_home / "memory"
        orig_evt = daemon_b.journal_mgr.append_event("p", "memory_retain", {"content": "orig-line"})
        jpath_b = daemon_b.journal_mgr.get_current_journal_path()
        orig_bytes_b = jpath_b.read_bytes()

        fsync_calls = {"n": 0}

        def fail_first_fsync(fd):
            fsync_calls["n"] += 1
            if fsync_calls["n"] == 1:
                raise OSError("first fsync failed")
            return orig_fsync(fd)

        extra_line = json.dumps({"event_id": "evt_extra_fail", "action": "memory_retain", "project_namespace": "p", "payload": {"content": "x"}})
        with mock.patch("mesh.daemon.os.fsync", side_effect=fail_first_fsync):
            added_b = daemon_b._append_journal_lines(jpath_b.name, [extra_line])

        self.assertEqual(added_b, 0)
        self.assertEqual(jpath_b.read_bytes(), orig_bytes_b)
        self.assertEqual([ev["event_id"] for ev in _read_all_events(mem_b)], [orig_evt["event_id"]])

        # (c1) 截回本身失敗（unlink 失敗）＋ 複查成功 -> 移除已壓縮事件並回傳 0
        c1_home = _init_agents_home(self.root / "fix170m_c1")
        daemon_c1 = _make_daemon(c1_home, "AAAA1111", "BBBB2222")
        mem_c1 = c1_home / "memory"
        cp_c1 = daemon_c1.journal_mgr.append_event("p", "turn_checkpoint", {"step": 1})
        ReplayEngine(mem_c1).replay_all_journals()

        orig_load_c1 = daemon_c1.compacted.load
        c1_first = {"done": False}
        fail_c1 = {"on": False}

        def staged_load_c1():
            if not c1_first["done"]:
                c1_first["done"] = True
                compaction.apply(mem_c1, RULE_TURN_CHECKPOINT, confirm=True)
                fail_c1["on"] = True
                return frozenset()
            return orig_load_c1()

        def fsync_c1(fd):
            if fail_c1["on"]:
                fail_c1["on"] = False
                raise OSError("fsync boom")
            return orig_fsync(fd)

        orig_unlink = Path.unlink

        def fail_unlink_new_j(self_p: Path, *args, **kwargs):
            if self_p.name == "journal_BBBB2222.jsonl":
                raise OSError("unlink blocked")
            return orig_unlink(self_p, *args, **kwargs)

        with mock.patch.object(daemon_c1.compacted, "load", side_effect=staged_load_c1), mock.patch(
            "mesh.daemon.os.fsync", side_effect=fsync_c1
        ), mock.patch.object(Path, "unlink", autospec=True, side_effect=fail_unlink_new_j):
            added_c1 = daemon_c1._append_journal_lines("journal_BBBB2222.jsonl", [json.dumps(cp_c1)])

        self.assertEqual(added_c1, 0)
        self.assertNotIn(cp_c1["event_id"], {ev["event_id"] for ev in _read_all_events(mem_c1)})

        # (c2) 截回本身失敗 ＋ 複查也失敗 -> 必須拋出例外（不得默默回傳成功）
        c2_home = _init_agents_home(self.root / "fix170m_c2")
        daemon_c2 = _make_daemon(c2_home, "AAAA1111", "BBBB2222")
        mem_c2 = c2_home / "memory"
        cp_c2 = daemon_c2.journal_mgr.append_event("p", "turn_checkpoint", {"step": 1})
        ReplayEngine(mem_c2).replay_all_journals()

        c2_calls = {"n": 0}

        def failing_recheck_load():
            c2_calls["n"] += 1
            if c2_calls["n"] == 1:
                return frozenset()
            raise CompactedSetError("recheck load failed")

        with mock.patch.object(daemon_c2.compacted, "load", side_effect=failing_recheck_load), mock.patch(
            "mesh.daemon.os.fsync", side_effect=OSError("fsync boom")
        ), mock.patch.object(Path, "unlink", autospec=True, side_effect=fail_unlink_new_j):
            with self.assertRaises(CompactedSetError):
                daemon_c2._append_journal_lines("journal_BBBB2222.jsonl", [json.dumps(cp_c2)])

    # 37. FIX-170N (a)/(b)：寫入後複查 load 拋 CompactedSetError 或複查移除重寫拋錯時，統一截回原長度／刪新建檔並回傳 0
    def test_append_recheck_or_rewrite_failure_rolls_back(self) -> None:
        # (a1) Codex 情境：半行期間讀空集合、apply 完成、寫入新建 journal 並 fsync 後，複查 load 拋 CompactedSetError
        #      -> 新建 journal 已移除且回傳 0
        a_home = _init_agents_home(self.root / "fix170n_a1")
        daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222")
        mem_a = a_home / "memory"
        cp_evt = daemon_a.journal_mgr.append_event("p", "turn_checkpoint", {"step": 1})
        cp_id = cp_evt["event_id"]
        ReplayEngine(mem_a).replay_all_journals()

        new_j_name = "journal_BBBB2222.jsonl"
        new_j_path = mem_a / "journals" / new_j_name
        orig_load_a = daemon_a.compacted.load
        calls_a = {"n": 0}

        def staged_load_a():
            calls_a["n"] += 1
            if calls_a["n"] == 1:
                ledger_path = mem_a / COMPACTION_LEDGER_NAME
                ledger_path.write_bytes(b'{"seq":1,"prev":"0000","op":"compact","hashes":[')
                empty = orig_load_a()
                ledger_path.unlink()
                compaction.apply(mem_a, RULE_TURN_CHECKPOINT, confirm=True)
                return empty
            raise CompactedSetError("recheck load failed after fsync")

        with mock.patch.object(daemon_a.compacted, "load", side_effect=staged_load_a):
            added_a = daemon_a._append_journal_lines(new_j_name, [json.dumps(cp_evt)])

        self.assertEqual(added_a, 0)
        self.assertEqual(calls_a["n"], 2)
        self.assertFalse(new_j_path.exists(), "複查 load 失敗時應移除新建 journal")
        self.assertNotIn(cp_id, {ev["event_id"] for ev in _read_all_events(mem_a)})

        # (a2) 既有 journal 上複查 load 拋 CompactedSetError -> 截回原長度、原有行完整且回傳 0
        a2_home = _init_agents_home(self.root / "fix170n_a2")
        daemon_a2 = _make_daemon(a2_home, "AAAA1111", "BBBB2222")
        mem_a2 = a2_home / "memory"
        orig_evt = daemon_a2.journal_mgr.append_event("p", "memory_retain", {"content": "keep-orig"})
        jpath_a2 = daemon_a2.journal_mgr.get_current_journal_path()
        orig_bytes_a2 = jpath_a2.read_bytes()

        calls_a2 = {"n": 0}

        def failing_second_load_a2():
            calls_a2["n"] += 1
            if calls_a2["n"] == 1:
                return frozenset()
            raise CompactedSetError("recheck load failed on existing journal")

        extra_a2 = json.dumps({"event_id": "evt_fix170n_a2", "action": "memory_retain", "project_namespace": "p", "payload": {"content": "tmp"}})
        with mock.patch.object(daemon_a2.compacted, "load", side_effect=failing_second_load_a2):
            added_a2 = daemon_a2._append_journal_lines(jpath_a2.name, [extra_a2])

        self.assertEqual(added_a2, 0)
        self.assertEqual(jpath_a2.read_bytes(), orig_bytes_a2)
        self.assertEqual([ev["event_id"] for ev in _read_all_events(mem_a2)], [orig_evt["event_id"]])

        # (b1) 新建 journal：複查 load 偵測到已壓縮事件，但移除重寫 _rewrite_journal_locked 拋 OSError -> 刪新建檔且回傳 0
        b1_home = _init_agents_home(self.root / "fix170n_b1")
        daemon_b1 = _make_daemon(b1_home, "AAAA1111", "BBBB2222")
        mem_b1 = b1_home / "memory"
        cp_b1 = daemon_b1.journal_mgr.append_event("p", "turn_checkpoint", {"step": 1})
        ReplayEngine(mem_b1).replay_all_journals()
        orig_load_b1 = daemon_b1.compacted.load
        b1_first = {"done": False}

        def staged_load_b1():
            if not b1_first["done"]:
                b1_first["done"] = True
                compaction.apply(mem_b1, RULE_TURN_CHECKPOINT, confirm=True)
                return frozenset()
            return orig_load_b1()

        b1_new_path = mem_b1 / "journals" / "journal_BBBB2222.jsonl"
        with mock.patch.object(daemon_b1.compacted, "load", side_effect=staged_load_b1), mock.patch(
            "mesh.daemon._rewrite_journal_locked", side_effect=OSError("rewrite boom")
        ):
            added_b1 = daemon_b1._append_journal_lines("journal_BBBB2222.jsonl", [json.dumps(cp_b1)])

        self.assertEqual(added_b1, 0)
        self.assertFalse(b1_new_path.exists(), "複查移除重寫失敗時應刪除新建 journal")
        self.assertNotIn(cp_b1["event_id"], {ev["event_id"] for ev in _read_all_events(mem_b1)})

        # (b2) 既有 journal：複查移除重寫拋 OSError -> 截回原長度、原有行完整且回傳 0
        b2_home = _init_agents_home(self.root / "fix170n_b2")
        daemon_b2 = _make_daemon(b2_home, "AAAA1111", "BBBB2222")
        mem_b2 = b2_home / "memory"
        keep_b2 = daemon_b2.journal_mgr.append_event("p", "memory_retain", {"content": "keep-b2"})
        cp_b2 = daemon_b2.journal_mgr.append_event("p", "turn_checkpoint", {"step": 1})
        ReplayEngine(mem_b2).replay_all_journals()
        compaction.apply(mem_b2, RULE_TURN_CHECKPOINT, confirm=True)

        jpath_b2 = daemon_b2.journal_mgr.get_current_journal_path()
        orig_bytes_b2 = jpath_b2.read_bytes()
        orig_load_b2 = daemon_b2.compacted.load
        b2_first = {"done": False}

        def staged_load_b2():
            if not b2_first["done"]:
                b2_first["done"] = True
                return frozenset()
            return orig_load_b2()

        with mock.patch.object(daemon_b2.compacted, "load", side_effect=staged_load_b2), mock.patch(
            "mesh.daemon._rewrite_journal_locked", side_effect=OSError("rewrite boom existing")
        ):
            added_b2 = daemon_b2._append_journal_lines(jpath_b2.name, [json.dumps(cp_b2)])

        self.assertEqual(added_b2, 0)
        self.assertEqual(jpath_b2.read_bytes(), orig_bytes_b2)
        self.assertEqual([ev["event_id"] for ev in _read_all_events(mem_b2)], [keep_b2["event_id"]])

    # 38. FIX-170O：重現 FIX-170N-R 三重故障（兩次複查失敗＋刪檔失敗）造成新 journal 殘留後，
    #     驗證殘留行為「惰性殘留」：雙機同步兩輪不外流、replay 不進 DB/FTS、下次 apply 清除
    def test_triple_fault_inert_residue_does_not_leak_or_replay_and_cleans_on_next_apply(self) -> None:
        a_home = _init_agents_home(self.root / "fix170o_a")
        b_home = _init_agents_home(self.root / "fix170o_b")
        daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222")
        daemon_b = _make_daemon(b_home, "BBBB2222", "AAAA1111")
        mem_a = a_home / "memory"
        mem_b = b_home / "memory"

        keep_evt = daemon_a.journal_mgr.append_event("p", "memory_retain", {"content": "fix170o-keep"})
        cp_evt = daemon_a.journal_mgr.append_event("p", "turn_checkpoint", {"summary": "fix170o-triple-fault-cp"})
        cp_id = cp_evt["event_id"]
        ReplayEngine(mem_a).replay_all_journals()

        # 重現 FIX-170N-R 三重故障：首筆半行讀空集合 -> apply 完成 -> 寫入並 fsync 新 journal ->
        # 第一次複查 CompactedSetError -> 刪新建檔 OSError -> 第二次複查 CompactedSetError
        new_j_name = "journal_BBBB2222.jsonl"
        new_j_path = mem_a / "journals" / new_j_name
        orig_load = daemon_a.compacted.load
        orig_unlink = Path.unlink
        load_calls = {"n": 0}

        def triple_fault_load():
            load_calls["n"] += 1
            if load_calls["n"] == 1:
                ledger_path = mem_a / COMPACTION_LEDGER_NAME
                ledger_path.write_bytes(b'{"seq":1,"prev":"0000","op":"compact","hashes":[')
                empty = orig_load()
                ledger_path.unlink()
                compaction.apply(mem_a, RULE_TURN_CHECKPOINT, confirm=True)
                return empty
            raise CompactedSetError(f"simulated recheck failure #{load_calls['n'] - 1}")

        def fail_unlink_new_j(self_p: Path, *args, **kwargs):
            if self_p.name == new_j_name:
                raise OSError("simulated unlink failure")
            return orig_unlink(self_p, *args, **kwargs)

        with mock.patch.object(daemon_a.compacted, "load", side_effect=triple_fault_load), mock.patch.object(
            Path, "unlink", autospec=True, side_effect=fail_unlink_new_j
        ):
            with self.assertRaises(CompactedSetError):
                daemon_a._append_journal_lines(new_j_name, [json.dumps(cp_evt)])

        # 確認前置條件：三重故障確實在新 journal 留下殘留行，且集合中已有其 hash
        self.assertEqual(load_calls["n"], 3)
        self.assertTrue(new_j_path.exists())
        self.assertIn(cp_id, {ev["event_id"] for ev in _read_all_events(mem_a)})
        self.assertIn(event_id_hash(cp_id), daemon_a.compacted.load())

        # (a) 與另一個 MeshDaemon 同步兩輪，對端不會收到該已壓縮事件（正常事件仍同步成功）
        self.assertTrue(_run_sync_round(daemon_b, daemon_a, "AAAA1111"))
        self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))
        b_event_ids = {ev["event_id"] for ev in _read_all_events(mem_b)}
        self.assertIn(keep_evt["event_id"], b_event_ids)
        self.assertNotIn(cp_id, b_event_ids, "殘留的已壓縮事件不得透過同步外流至對端")

        # (b) 本機 replay 後 DB 與 FTS 皆不含該已壓縮事件
        ReplayEngine(mem_a).replay_all_journals()
        with closing(sqlite3.connect(str(mem_a / "memory.db"))) as conn:
            ev_ids = {r[0] for r in conn.execute("SELECT event_id FROM memory_events").fetchall()}
            fts_ids = {r[0] for r in conn.execute("SELECT event_id FROM memory_events_fts").fetchall()}
        self.assertIn(keep_evt["event_id"], ev_ids)
        self.assertNotIn(cp_id, ev_ids, "replay 後 memory_events 不得包含已壓縮事件")
        self.assertNotIn(cp_id, fts_ids, "replay 後 memory_events_fts 不得包含已壓縮事件")

        # (c) 再執行一次 apply 後，殘留行被清除且正常事件保留
        res = compaction.apply(mem_a, RULE_TURN_CHECKPOINT, confirm=True)
        self.assertGreaterEqual(res["removed_lines"], 1)
        a_event_ids_after = {ev["event_id"] for ev in _read_all_events(mem_a)}
        self.assertNotIn(cp_id, a_event_ids_after, "再次 apply 必須清除殘留行")
        self.assertIn(keep_evt["event_id"], a_event_ids_after)

    # 29. FIX-170I (c)：防死結測試（一執行緒在 BEGIN IMMEDIATE 內呼叫 load、另一執行緒同時 apply，10 秒內皆完成）
    def test_no_deadlock_between_immediate_tx_load_and_apply(self) -> None:
        mem = self.root / "mem_no_deadlock"
        self._seed_memory(mem)

        tx_started = threading.Event()
        errors: list[BaseException] = []

        def replay_side() -> None:
            try:
                with closing(sqlite3.connect(str(mem / "memory.db"), timeout=10)) as conn, conn:
                    conn.execute("BEGIN IMMEDIATE")
                    tx_started.set()
                    # 模擬交易進行中，稍微停頓讓 apply 同時啟動
                    threading.Event().wait(0.1)
                    CompactedSet(mem).load()
            except BaseException as exc:
                errors.append(exc)

        def apply_side() -> None:
            try:
                tx_started.wait(timeout=5.0)
                compaction.apply(mem, RULE_TURN_CHECKPOINT, confirm=True)
            except BaseException as exc:
                errors.append(exc)

        t1 = threading.Thread(target=replay_side, daemon=True)
        t2 = threading.Thread(target=apply_side, daemon=True)
        t1.start()
        t2.start()
        t1.join(timeout=10.0)
        t2.join(timeout=10.0)

        self.assertFalse(t1.is_alive(), "replay_side 疑似死結（超過 10 秒未結束）")
        self.assertFalse(t2.is_alive(), "apply_side 疑似死結（超過 10 秒未結束）")
        self.assertEqual(errors, [], f"並行執行不應出錯: {errors}")

        with closing(sqlite3.connect(str(mem / "memory.db"))) as conn:
            cp_cnt = conn.execute(
                "SELECT count(*) FROM memory_events WHERE action = ?", (RULE_TURN_CHECKPOINT,)
            ).fetchone()[0]
        self.assertEqual(cp_cnt, 0)

    # 28. FIX-170H #2：紀錄寫入後、刪 DB 前新增一筆符合規則事件，該筆不得被本次 apply 刪除
    def test_apply_deletes_only_recorded_event_ids_not_concurrent_new_events(self) -> None:
        mem = self.root / "mem_concurrent_new_cp"
        seeded = self._seed_memory(mem)

        cp_late = "evt_concurrent_new_checkpoint_1"
        orig_delete = compaction._delete_db_rows_by_ids
        injected = {"done": False}

        def racing_delete(memory_root: Path, event_ids, *, vacuum: bool = False):
            if not injected["done"]:
                injected["done"] = True
                # 模擬在紀錄寫完後、刪 DB 前，外部寫入一筆新的 turn_checkpoint 到 DB
                with closing(sqlite3.connect(str(memory_root / "memory.db"))) as conn, conn:
                    conn.execute(
                        "INSERT INTO memory_events (event_id, origin_device, project_namespace, action, timestamp, payload_json, signature, replayed_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?);",
                        (
                            cp_late,
                            "dev-a",
                            "proj-1",
                            RULE_TURN_CHECKPOINT,
                            "2026-12-16T00:00:00Z",
                            json.dumps({"summary": "late-arriving"}),
                            "",
                            "2026-12-16T00:00:00Z",
                        ),
                    )
            return orig_delete(memory_root, event_ids, vacuum=vacuum)

        with mock.patch("memory.compaction._delete_db_rows_by_ids", side_effect=racing_delete):
            res = compaction.apply(mem, RULE_TURN_CHECKPOINT, confirm=True)

        self.assertEqual(res["deleted_rows"], 3)
        with closing(sqlite3.connect(str(mem / "memory.db"))) as conn:
            db_ids = {r[0] for r in conn.execute("SELECT event_id FROM memory_events").fetchall()}
        self.assertIn(cp_late, db_ids, "未入紀錄的新增事件不得被本次 apply 刪除")
        for old_cp in seeded["turn_checkpoint"]:
            self.assertNotIn(old_cp, db_ids)


if __name__ == "__main__":
    unittest.main()
