#!/usr/bin/env python3
"""BUG-13 獨立對抗測試：不可讀的來源檔不得被靜默略過而讓同步回報完全成功。"""

from __future__ import annotations

import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mesh.daemon import MeshDaemon
import scripts.memory_mcp_proxy as proxy_mod


def _make_node(root: Path, fp: str) -> MeshDaemon:
    sec = root / "security"
    mem = root / "memory"
    skills = root / "skills"
    for p in (sec, mem, skills):
        p.mkdir(parents=True, exist_ok=True)
    d = MeshDaemon(
        cluster_token=b"test_bug13_cluster_token",
        security_root=sec,
        memory_root=mem,
        skills_root=skills,
        agents_root=root,
        local_fingerprint=fp,
    )
    return d


def _sync_pair(sender: MeshDaemon, receiver: MeshDaemon, receiver_fp: str = "NODEB222") -> dict:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    port = listener.getsockname()[1]

    def serve() -> None:
        conn, addr = listener.accept()
        try:
            receiver._handle_sync_client(conn, addr)
        finally:
            listener.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    ok = sender.sync_with_peer("127.0.0.1", port, receiver_fp)
    t.join(15)
    return {
        "ok": bool(ok),
        "synced_peers": [{"peer": receiver_fp, "stats": dict(sender.last_sync_stats or {})}],
    }


class TestBug13Adversarial(unittest.TestCase):
    def test_e2e_unreadable_source_not_fully_successful_and_other_files_sync(self) -> None:
        """雙節點端到端：來源端一檔可讀、一檔不可讀時，可讀檔照常同步，但結果不得為完全成功。"""
        with tempfile.TemporaryDirectory() as td_a, tempfile.TemporaryDirectory() as td_b:
            root_a = Path(td_a).resolve()
            root_b = Path(td_b).resolve()
            (root_a / "rules").mkdir(parents=True, exist_ok=True)
            good = root_a / "rules" / "good.md"
            bad = root_a / "rules" / "secret_unreadable_name.md"
            good.write_bytes(b"good content\n")
            bad.write_bytes(b"unreadable secret content\n")

            node_a = _make_node(root_a, "NODEA111")
            node_b = _make_node(root_b, "NODEB222")
            node_a.pairing_mgr.approve_device("NODEB222", "peer-b")
            node_b.pairing_mgr.approve_device("NODEA111", "peer-a")

            orig_read_bytes = Path.read_bytes

            def flaky_read_bytes(path_self: Path):
                if path_self == bad:
                    raise PermissionError(13, "simulated permission denied")
                return orig_read_bytes(path_self)

            with mock.patch.object(Path, "read_bytes", autospec=True, side_effect=flaky_read_bytes):
                report = _sync_pair(node_a, node_b)

            self.assertTrue(report.get("ok"), f"單檔不可讀不應讓整個同步中止: {report}")
            self.assertTrue((root_b / "rules" / "good.md").exists(), "可讀檔應照常同步到對端")
            self.assertFalse((root_b / "rules" / "secret_unreadable_name.md").exists(), "不可讀檔不應出現在對端")
            partial = proxy_mod._report_partial(report)
            self.assertIsNotNone(partial, f"對端缺檔時不得回報完全成功（_report_partial 不得為 None）: {report}")

    def test_unreadable_source_recovers_on_next_sync_when_readable_again(self) -> None:
        """不可讀檔恢復可讀後，下一次同步應自動補齊且不再回報 partial。"""
        with tempfile.TemporaryDirectory() as td_a, tempfile.TemporaryDirectory() as td_b:
            root_a = Path(td_a).resolve()
            root_b = Path(td_b).resolve()
            (root_a / "rules").mkdir(parents=True, exist_ok=True)
            target = root_a / "rules" / "recover_me.md"
            target.write_bytes(b"recovered payload\n")

            node_a = _make_node(root_a, "NODEA111")
            node_b = _make_node(root_b, "NODEB222")
            node_a.pairing_mgr.approve_device("NODEB222", "peer-b")
            node_b.pairing_mgr.approve_device("NODEA111", "peer-a")

            orig_read_bytes = Path.read_bytes
            blocked = [True]

            def flaky_read_bytes(path_self: Path):
                if blocked[0] and path_self == target:
                    raise PermissionError(13, "temporarily unreadable")
                return orig_read_bytes(path_self)

            with mock.patch.object(Path, "read_bytes", autospec=True, side_effect=flaky_read_bytes):
                r1 = _sync_pair(node_a, node_b)
            self.assertIsNotNone(proxy_mod._report_partial(r1), f"第一次不可讀應回報 partial: {r1}")
            self.assertFalse((root_b / "rules" / "recover_me.md").exists())

            blocked[0] = False
            r2 = _sync_pair(node_a, node_b)
            self.assertTrue(r2.get("ok"), r2)
            self.assertIsNone(proxy_mod._report_partial(r2), f"恢復可讀後第二次同步應完全成功: {r2}")
            self.assertEqual((root_b / "rules" / "recover_me.md").read_bytes(), b"recovered payload\n")

    def test_unreadable_source_redacts_path_filename_and_content(self) -> None:
        """同步結果與進度文字不得洩漏不可讀來源檔的路徑、檔名或內容。"""
        with tempfile.TemporaryDirectory() as td_a, tempfile.TemporaryDirectory() as td_b:
            root_a = Path(td_a).resolve()
            root_b = Path(td_b).resolve()
            (root_a / "rules").mkdir(parents=True, exist_ok=True)
            secret_name = "ultra_secret_filename_xyz.md"
            bad = root_a / "rules" / secret_name
            bad.write_bytes(b"TOP_SECRET_BODY_12345\n")

            node_a = _make_node(root_a, "NODEA111")
            node_b = _make_node(root_b, "NODEB222")
            node_a.pairing_mgr.approve_device("NODEB222", "peer-b")
            node_b.pairing_mgr.approve_device("NODEA111", "peer-a")

            orig_read_bytes = Path.read_bytes

            def flaky_read_bytes(path_self: Path):
                if path_self == bad:
                    raise OSError(5, f"I/O error on {bad}")
                return orig_read_bytes(path_self)

            with mock.patch.object(Path, "read_bytes", autospec=True, side_effect=flaky_read_bytes):
                report = _sync_pair(node_a, node_b)

            self.assertIsNotNone(proxy_mod._report_partial(report), f"應回報 partial: {report}")
            dumped = json.dumps(report, ensure_ascii=False)
            progress_text = proxy_mod.render_sync_progress(report)
            for sensitive in (secret_name, f"rules/{secret_name}", "TOP_SECRET_BODY_12345"):
                self.assertNotIn(sensitive, dumped, f"report 不得含敏感字串 {sensitive}")
                self.assertNotIn(sensitive, progress_text, f"progress_text 不得含敏感字串 {sensitive}")

    def test_missing_file_during_scan_not_treated_as_unreadable(self) -> None:
        """掃描期間若來源檔已不存在（FileNotFoundError），不得誤報為不可讀。"""
        with tempfile.TemporaryDirectory() as td_a, tempfile.TemporaryDirectory() as td_b:
            root_a = Path(td_a).resolve()
            root_b = Path(td_b).resolve()
            (root_a / "rules").mkdir(parents=True, exist_ok=True)
            vanishing = root_a / "rules" / "vanishing.md"
            vanishing.write_bytes(b"bye\n")

            node_a = _make_node(root_a, "NODEA111")
            node_b = _make_node(root_b, "NODEB222")
            node_a.pairing_mgr.approve_device("NODEB222", "peer-b")
            node_b.pairing_mgr.approve_device("NODEA111", "peer-a")

            orig_read_bytes = Path.read_bytes

            def vanish_read_bytes(path_self: Path):
                if path_self == vanishing:
                    raise FileNotFoundError(2, "vanished during scan")
                return orig_read_bytes(path_self)

            with mock.patch.object(Path, "read_bytes", autospec=True, side_effect=vanish_read_bytes):
                report = _sync_pair(node_a, node_b)

            self.assertTrue(report.get("ok"), report)
            self.assertIsNone(proxy_mod._report_partial(report), f"FileNotFoundError 不應誤報為 partial: {report}")

    def test_pending_target_unreadable_isolates_and_preserves_pending_without_leaking_path(self) -> None:
        """P1-A：pending 恢復時目標檔不可讀，必須隔離單檔、保留 pending、不中止同步，且日誌與結果不得洩漏檔名。"""
        import contextlib
        import hashlib
        import io

        with tempfile.TemporaryDirectory() as td_a, tempfile.TemporaryDirectory() as td_b:
            root_a = Path(td_a).resolve()
            root_b = Path(td_b).resolve()
            (root_a / "rules").mkdir(parents=True, exist_ok=True)
            good = root_a / "rules" / "good.md"
            pending_file = root_a / "rules" / "pending_secret_xyz.md"
            good.write_bytes(b"good content\n")
            pending_file.write_bytes(b"pending body\n")

            node_a = _make_node(root_a, "NODEA111")
            node_b = _make_node(root_b, "NODEB222")
            node_a.pairing_mgr.approve_device("NODEB222", "peer-b")
            node_b.pairing_mgr.approve_device("NODEA111", "peer-a")

            sha = hashlib.sha256(b"pending body\n").hexdigest()[:16]
            clocks = {
                "rules/pending_secret_xyz.md": {
                    "sha256": "",
                    "vc": {},
                    "pending": {"sha256": sha, "vc": {"NODEB222": 3}, "previous_missing": True},
                }
            }
            node_a._save_vector_clocks(clocks, must_exist=False)

            orig_read_bytes = Path.read_bytes

            def flaky_read_bytes(path_self: Path):
                if path_self == pending_file:
                    raise PermissionError(13, f"denied: {pending_file}")
                return orig_read_bytes(path_self)

            out_buf, err_buf = io.StringIO(), io.StringIO()
            with (
                mock.patch.object(Path, "read_bytes", autospec=True, side_effect=flaky_read_bytes),
                contextlib.redirect_stdout(out_buf),
                contextlib.redirect_stderr(err_buf),
            ):
                report = _sync_pair(node_a, node_b)

            self.assertTrue(report.get("ok"), f"pending 目標檔不可讀不應中止整次同步: {report}")
            self.assertTrue((root_b / "rules" / "good.md").exists(), "其他可讀檔應照常同步")
            self.assertIsNotNone(proxy_mod._report_partial(report), f"應回報 partial: {report}")
            saved = node_a._load_vector_clocks().get("rules/pending_secret_xyz.md") or {}
            self.assertIn("pending", saved, f"pending 紀錄必須保留: {saved}")
            for text in (out_buf.getvalue(), err_buf.getvalue(), json.dumps(report, ensure_ascii=False)):
                self.assertNotIn("pending_secret_xyz.md", text, "日誌與結果不得洩漏不可讀檔名")

    def test_auto_sync_pass_updates_clears_source_unreadable_with_timestamp(self) -> None:
        """P1-B：背景自動同步 _run_auto_sync_pass 必須更新並清除 manager.source_unreadable 且附 last_scan_at。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "security").mkdir(parents=True, exist_ok=True)
            (root / "memory").mkdir(parents=True, exist_ok=True)
            (root / "skills").mkdir(parents=True, exist_ok=True)
            mgr = proxy_mod.BackgroundP2PSyncManager(agents_home=root, layer1_lock=threading.Lock())
            fake_daemon = mock.MagicMock()
            fake_daemon.last_sync_stats = {
                "source_unreadable": 1,
                "source_unreadable_files": [{"path_hash": "a" * 64, "error_type": "PermissionError"}],
                "source_scan_at": "2026-12-03T00:00:00Z",
            }
            fake_daemon.sync_with_peer.return_value = True
            fake_daemon.replay_engine.replay_all_journals.return_value = {}
            fake_daemon.pairing_mgr.local_fingerprint = "ZZZZ1111"
            fake_daemon.discover_peers.return_value = {"NODEB222": {"ip": "127.0.0.1", "sync_port": 49201}}
            fake_daemon._get_local_portable_manifest.return_value = {}

            with (
                mock.patch.object(mgr, "_load_group_specs", return_value=([{}], None)),
                mock.patch.object(mgr, "_make_daemon", return_value=fake_daemon),
            ):
                mgr._run_auto_sync_pass()
                self.assertEqual(mgr.source_unreadable.get("count"), 1, mgr.source_unreadable)
                self.assertTrue(mgr.source_unreadable.get("last_scan_at"), mgr.source_unreadable)

                mgr._last_sync_times.clear()
                mgr._synced_states.clear()  # 心跳同步：狀態未變不會重同步，測試需清除同步紀錄才會再跑
                fake_daemon.last_sync_stats = {"source_unreadable": 0, "source_unreadable_files": [], "source_scan_at": "2026-12-03T00:01:00Z"}
                mgr._run_auto_sync_pass()
                self.assertEqual(mgr.source_unreadable.get("count"), 0, mgr.source_unreadable)
                self.assertEqual(mgr.source_unreadable.get("files"), [], mgr.source_unreadable)
                self.assertTrue(mgr.source_unreadable.get("last_scan_at"), mgr.source_unreadable)

    def test_many_unreadable_files_bounded_and_truncated(self) -> None:
        """容量上限：大量不可讀檔時逐檔清單必須有上限且帶 truncated 標示，總大小有界。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            rules = root / "rules"
            rules.mkdir(parents=True, exist_ok=True)
            for i in range(250):
                (rules / f"f_{i:04d}.md").write_bytes(b"x\n")
            node = _make_node(root, "NODEA111")

            orig_read_bytes = Path.read_bytes

            def deny_rules(path_self: Path):
                if path_self.parent == rules:
                    raise PermissionError(13, "denied")
                return orig_read_bytes(path_self)

            with mock.patch.object(Path, "read_bytes", autospec=True, side_effect=deny_rules):
                node._get_local_portable_manifest(include_skills=False)

            st = node.last_sync_stats
            self.assertEqual(st.get("source_unreadable"), 250)
            self.assertLessEqual(len(st.get("source_unreadable_files", [])), 100)
            self.assertTrue(
                st.get("source_unreadable_truncated") or st.get("truncated"),
                f"超過上限時應有 truncated 標示: {list(st.keys())}",
            )
            self.assertLess(len(json.dumps(st).encode("utf-8")), 65536)

    def test_unreadable_cap_boundary_100_vs_101(self) -> None:
        """反例 1：恰好 100 個不可讀檔時不得標示 truncated=True；101 個時必須截斷為 100 並標示 truncated=True。"""
        for total, expect_truncated in ((100, False), (101, True)):
            with self.subTest(total=total), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                rules = root / "rules"
                rules.mkdir(parents=True, exist_ok=True)
                for i in range(total):
                    (rules / f"b_{i:04d}.md").write_bytes(b"x\n")
                node = _make_node(root, "NODEA111")
                orig_read_bytes = Path.read_bytes

                def deny_rules(path_self: Path):
                    if path_self.parent == rules:
                        raise PermissionError(13, "denied")
                    return orig_read_bytes(path_self)

                with mock.patch.object(Path, "read_bytes", autospec=True, side_effect=deny_rules):
                    node._get_local_portable_manifest(include_skills=False)

                st = node.last_sync_stats
                self.assertEqual(st.get("source_unreadable"), total)
                self.assertEqual(len(st.get("source_unreadable_files", [])), 100)
                self.assertIs(bool(st.get("source_unreadable_truncated")), expect_truncated)

    def test_source_status_last_scan_at_preserved_when_unscanned(self) -> None:
        """反例 2：未完成掃描（source_scan_at=None）時，_update_source_status 不得用 None 覆蓋既有的 last_scan_at。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            mgr = proxy_mod.BackgroundP2PSyncManager(agents_home=root, layer1_lock=threading.Lock())
            mgr._update_source_status({"source_unreadable": 1, "source_unreadable_files": [], "source_scan_at": "2026-12-03T00:00:00Z"})
            first_ts = mgr.source_unreadable.get("last_scan_at")
            self.assertEqual(first_ts, "2026-12-03T00:00:00Z")
            mgr._update_source_status({"source_unreadable": 0, "source_unreadable_files": [], "source_scan_at": None})
            self.assertEqual(mgr.source_unreadable.get("last_scan_at"), first_ts)


if __name__ == "__main__":
    unittest.main()
