"""BUG-13：同一個 MeshDaemon 被多個連線執行緒並行使用時，來源不可讀狀態不得互相覆寫。

背景：掃描結果（_source_unreadable_seen、last_sync_stats 的 source_* 欄位）與打包略過清單
（_last_package_skipped_paths）原本是 daemon 層級的共用可變狀態；MeshDaemon 的 TCP 伺服器對每個連線開獨立執行緒，
並行掃描會互相清空，可能讓同步被誤報為完整。正式服務（BackgroundP2PSyncManager）每個連線各建一個 daemon 且
在 _sync_lock 下執行，不受影響；此處驗證 daemon 本身在並行下也正確。
"""
import threading
from pathlib import Path
from unittest import TestCase, mock

import scripts.test_bug09_sync_delivery as fixtures

WAIT = 10.0


class TestScanStateIsPerThread(TestCase):
    def setUp(self):
        self.fixture = fixtures.TestSyncDelivery()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.daemon = self.fixture.nodes[0]
        self.root = self.fixture.roots[0]
        (self.root / "rules").mkdir(parents=True, exist_ok=True)
        self.blocked = self.root / "rules" / "blocked.md"
        self.blocked.write_text("blocked", encoding="utf-8")
        self.good = self.root / "rules" / "good.md"
        self.good.write_text("good", encoding="utf-8")

    def _run_interleaved(self, scan_a, scan_b):
        """A 記錄失敗後暫停，等 B 完整跑完一次，再放行 A；回傳 (A 結果, B 結果)。"""
        a_recorded, b_done = threading.Event(), threading.Event()
        out, errors = {}, []
        orig_record = self.daemon._record_source_failure
        orig_read = Path.read_bytes

        def record(rel, exc):
            orig_record(rel, exc)
            # 只在 A 記錄 blocked.md 的失敗後暫停：先前的「檔案不存在」呼叫不算，否則 B 會先把 blocked.md 寫進共用快取，
            # A 恢復後命中快取而不再讀檔（這是 PERF-02 的正確行為，但會讓測試失去意義）。
            if threading.current_thread().name == "A" and rel.endswith("blocked.md"):
                a_recorded.set()
                if not b_done.wait(WAIT):
                    errors.append("B 未在時限內完成")

        def read(path):
            if threading.current_thread().name == "A" and path.name == "blocked.md":
                raise PermissionError("synthetic")
            return orig_read(path)

        def run_a():
            try:
                out["A"] = scan_a()
            except Exception as exc:  # pragma: no cover
                errors.append(repr(exc))

        def run_b():
            try:
                if not a_recorded.wait(WAIT):
                    errors.append("A 未記錄失敗")
                out["B"] = scan_b()
            except Exception as exc:  # pragma: no cover
                errors.append(repr(exc))
            finally:
                b_done.set()

        with mock.patch.object(self.daemon, "_record_source_failure", record), mock.patch.object(Path, "read_bytes", read):
            ta, tb = threading.Thread(target=run_a, name="A"), threading.Thread(target=run_b, name="B")
            ta.start(); tb.start(); ta.join(WAIT * 3); tb.join(WAIT * 3)
        self.assertEqual(errors, [])
        return out["A"], out["B"]

    def test_concurrent_scan_does_not_erase_other_threads_unreadable_count(self):
        def scan_a():
            self.daemon._get_local_portable_manifest()
            return self.daemon.thread_scan_result()

        def scan_b():
            self.daemon._get_local_portable_manifest()
            return self.daemon.thread_scan_result()

        a, b = self._run_interleaved(scan_a, scan_b)
        self.assertEqual(a["source_unreadable"], 1, "B 的掃描不得清掉 A 已記錄的不可讀檔")
        self.assertEqual(len(a["source_unreadable_files"]), 1)
        self.assertEqual(b["source_unreadable"], 0, "A 的失敗不得出現在 B 的結果")

    def test_published_stats_always_come_from_a_complete_scan(self):
        """對外發布的 last_sync_stats 不得出現「計數與清單不一致」的中間狀態。"""
        seen = []

        def scan():
            self.daemon._get_local_portable_manifest()
            st = self.daemon.last_sync_stats
            seen.append((st["source_unreadable"], len(st["source_unreadable_files"])))
            return self.daemon.thread_scan_result()

        self._run_interleaved(scan, scan)
        for count, listed in seen:
            self.assertEqual(count, listed)

    def test_package_skipped_paths_are_per_thread(self):
        def pkg_a():
            self.daemon._package_portable_files(["rules/blocked.md", "rules/good.md"])
            return set(self.daemon._last_package_skipped_paths)

        def pkg_b():
            self.daemon._package_portable_files(["rules/good.md"])
            return set(self.daemon._last_package_skipped_paths)

        a, b = self._run_interleaved(pkg_a, pkg_b)
        self.assertEqual(a, {"rules/blocked.md"}, "B 的打包不得重設 A 的略過清單")
        self.assertEqual(b, set())

    def test_scan_result_accessor_is_none_before_any_scan_on_a_thread(self):
        got = []
        t = threading.Thread(target=lambda: got.append(self.daemon.thread_scan_result()))
        t.start(); t.join()
        self.assertEqual(got, [None])
