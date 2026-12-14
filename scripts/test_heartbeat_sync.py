"""v1.5.0 心跳同步單元測試。"""

import json
import threading
import time
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, mock

import scripts.memory_mcp_proxy as proxy_mod
from mesh.discovery import (
    PROTO_VERSION,
    create_discovery_packet,
    verify_discovery_packet,
)
from scripts.memory_mcp_proxy import BackgroundP2PSyncManager


class TestDiscoveryPacketHeartbeat(TestCase):
    """測試探索封包的 proto 與 state 欄位及簽章驗證。"""

    def setUp(self) -> None:
        self.token = b"test-cluster-token-32bytes-padding!"
        self.device_id = "AAAA1111BBBB2222"

    def test_create_and_verify_packet_with_proto_and_state(self) -> None:
        raw = create_discovery_packet(
            device_id=self.device_id,
            token=self.token,
            sync_port=49299,
            state="0123456789abcdef",
        )
        ok, pkt, err = verify_discovery_packet(raw, self.token)
        self.assertTrue(ok, err)
        self.assertIsNone(err)
        self.assertIsNotNone(pkt)
        self.assertEqual(pkt["proto"], PROTO_VERSION)
        self.assertEqual(pkt["state"], "0123456789abcdef")

    def test_tampered_state_or_proto_fails_signature(self) -> None:
        raw = create_discovery_packet(
            device_id=self.device_id,
            token=self.token,
            sync_port=49299,
            state="abcdef0123456789",
        )
        pkt = json.loads(raw.decode("utf-8"))

        # 竄改 state
        tampered_state = dict(pkt)
        tampered_state["state"] = "1111111111111111"
        ok, _, err = verify_discovery_packet(
            json.dumps(tampered_state).encode("utf-8"), self.token
        )
        self.assertFalse(ok)
        self.assertIsNotNone(err)

        # 竄改 proto（高於或等於 MIN_PROTO_VERSION 但與簽章不符）
        tampered_proto = dict(pkt)
        tampered_proto["proto"] = PROTO_VERSION + 1
        ok, _, err = verify_discovery_packet(
            json.dumps(tampered_proto).encode("utf-8"), self.token
        )
        self.assertFalse(ok)
        self.assertIsNotNone(err)

    def test_missing_or_old_proto_returns_outdated_protocol(self) -> None:
        raw = create_discovery_packet(
            device_id=self.device_id,
            token=self.token,
            sync_port=49299,
            state="0123456789abcdef",
        )
        pkt = json.loads(raw.decode("utf-8"))

        # 移除 proto
        no_proto = dict(pkt)
        no_proto.pop("proto", None)
        ok, parsed, err = verify_discovery_packet(
            json.dumps(no_proto).encode("utf-8"), self.token
        )
        self.assertFalse(ok)
        self.assertEqual(err, "outdated_protocol")
        self.assertIsNotNone(parsed)

        # proto 設為 3
        old_proto = dict(pkt)
        old_proto["proto"] = 3
        ok, parsed, err = verify_discovery_packet(
            json.dumps(old_proto).encode("utf-8"), self.token
        )
        self.assertFalse(ok)
        self.assertEqual(err, "outdated_protocol")
        self.assertIsNotNone(parsed)

    def test_invalid_state_rejected(self) -> None:
        raw = create_discovery_packet(
            device_id=self.device_id,
            token=self.token,
            sync_port=49299,
            state="0123456789abcdef",
        )
        pkt = json.loads(raw.decode("utf-8"))

        # 非十六進位字元
        bad_hex = dict(pkt)
        bad_hex["state"] = "zzzz"
        ok, parsed, err = verify_discovery_packet(
            json.dumps(bad_hex).encode("utf-8"), self.token
        )
        self.assertFalse(ok)
        self.assertIsNone(parsed)
        self.assertEqual(err, "Invalid state field")

        # 超過 32 字元
        too_long = dict(pkt)
        too_long["state"] = "a" * 33
        ok, parsed, err = verify_discovery_packet(
            json.dumps(too_long).encode("utf-8"), self.token
        )
        self.assertFalse(ok)
        self.assertIsNone(parsed)
        self.assertEqual(err, "Invalid state field")


class TestComputeLocalState(TestCase):
    """測試 BackgroundP2PSyncManager.compute_local_state。"""

    def test_compute_local_state_cache_force_and_ignored_dirs(self) -> None:
        with TemporaryDirectory() as td:
            home = Path(td)
            journals = home / "memory" / "journals"
            journals.mkdir(parents=True)
            jfile = journals / "x.jsonl"
            jfile.write_text('{"id": 1}\n', encoding="utf-8")

            agents_md = home / "AGENTS.md"
            agents_md.write_text("initial rules\n", encoding="utf-8")

            mgr = BackgroundP2PSyncManager(home, layer1_lock=threading.Lock())

            s1 = mgr.compute_local_state()
            s2 = mgr.compute_local_state()
            self.assertEqual(len(s1), 16)
            self.assertEqual(s1, s2)

            # 修改可攜檔後 force=True 應產生不同摘要
            agents_md.write_text("updated rules with more content\n", encoding="utf-8")
            # 未 force 時仍在 60 秒快取內，應維持原值
            self.assertEqual(mgr.compute_local_state(force=False), s1)
            s3 = mgr.compute_local_state(force=True)
            self.assertNotEqual(s3, s1)

            # backups/ 與 logs/ 內變更不影響結果
            backups_dir = home / "backups"
            logs_dir = home / "logs"
            backups_dir.mkdir(parents=True)
            logs_dir.mkdir(parents=True)
            (backups_dir / "snap.tar.gz").write_bytes(b"backup-data")
            (logs_dir / "proxy.log").write_text("log line\n", encoding="utf-8")

            s4 = mgr.compute_local_state(force=True)
            self.assertEqual(s4, s3)


class TestRunAutoSyncPass(TestCase):
    """測試 BackgroundP2PSyncManager._run_auto_sync_pass 與 outdated_peers。"""

    def _make_mgr_and_daemon(self, home: Path, local_fp: str = "BBBB2222"):
        mgr = BackgroundP2PSyncManager(home, layer1_lock=threading.Lock())
        daemon = mock.Mock()
        daemon.pairing_mgr.local_fingerprint = local_fp
        daemon.discover_peers.return_value = {
            "AAAA1111": {
                "ip": "127.0.0.1",
                "sync_port": 49299,
                "state": "1111222233334444",
            }
        }
        daemon.sync_with_peer.return_value = True
        daemon.last_sync_stats = {}
        daemon.outdated_peers = {}
        daemon.replay_engine.replay_all_journals.return_value = {}
        return mgr, daemon

    def test_skip_unchanged_state_and_sync_on_peer_or_local_change(self) -> None:
        with TemporaryDirectory() as td:
            mgr, daemon = self._make_mgr_and_daemon(Path(td), local_fp="BBBB2222")
            with (
                mock.patch.object(
                    mgr, "_load_group_specs", return_value=([{"hosts": []}], None)
                ),
                mock.patch.object(mgr, "_make_daemon", return_value=daemon),
            ):
                # 第一次心跳：應同步並記錄 _synced_states
                self.assertTrue(mgr._run_auto_sync_pass())
                self.assertEqual(daemon.sync_with_peer.call_count, 1)

                # 第二次心跳且雙方狀態未變：不應呼叫 sync_with_peer
                self.assertFalse(mgr._run_auto_sync_pass())
                self.assertEqual(daemon.sync_with_peer.call_count, 1)

                # 對端 state 改變：應再次同步
                daemon.discover_peers.return_value["AAAA1111"]["state"] = "5555666677778888"
                self.assertTrue(mgr._run_auto_sync_pass())
                self.assertEqual(daemon.sync_with_peer.call_count, 2)

                # 本機 note_local_change() 並改變本機檔案後：應再次同步
                (Path(td) / "AGENTS.md").write_text("changed\n", encoding="utf-8")
                mgr.note_local_change()
                self.assertTrue(mgr._run_auto_sync_pass())
                self.assertEqual(daemon.sync_with_peer.call_count, 3)

    def test_fingerprint_tie_break_skips_when_local_fp_smaller_or_equal(self) -> None:
        with TemporaryDirectory() as td:
            # 本機指紋 AAAA1111 <= 對端 BBBB2222：依目前實作應跳過不發起
            mgr, daemon = self._make_mgr_and_daemon(Path(td), local_fp="AAAA1111")
            daemon.discover_peers.return_value = {
                "BBBB2222": {
                    "ip": "127.0.0.1",
                    "sync_port": 49299,
                    "state": "1111222233334444",
                }
            }
            with (
                mock.patch.object(
                    mgr, "_load_group_specs", return_value=([{"hosts": []}], None)
                ),
                mock.patch.object(mgr, "_make_daemon", return_value=daemon),
            ):
                self.assertFalse(mgr._run_auto_sync_pass())
                daemon.sync_with_peer.assert_not_called()

    def test_layer1_lock_held_skips_without_blocking(self) -> None:
        with TemporaryDirectory() as td:
            mgr, daemon = self._make_mgr_and_daemon(Path(td), local_fp="BBBB2222")
            acquired = threading.Event()
            release = threading.Event()

            def hold_lock() -> None:
                with mgr._layer1_lock:
                    acquired.set()
                    release.wait(timeout=5.0)

            t = threading.Thread(target=hold_lock, daemon=True)
            t.start()
            self.assertTrue(acquired.wait(timeout=2.0))
            try:
                start = time.monotonic()
                with (
                    mock.patch.object(
                        mgr, "_load_group_specs", return_value=([{"hosts": []}], None)
                    ),
                    mock.patch.object(mgr, "_make_daemon", return_value=daemon),
                ):
                    result = mgr._run_auto_sync_pass()
                elapsed = time.monotonic() - start
                self.assertFalse(result)
                self.assertLess(elapsed, 1.0)
                daemon.sync_with_peer.assert_not_called()
            finally:
                release.set()
                t.join(timeout=2.0)

    def test_incomplete_sync_is_not_recorded_and_retries(self) -> None:
        """有傳送失敗或來源無法讀取時不記錄為已同步，下次心跳會重試（Codex 審查修正）。"""
        with TemporaryDirectory() as td:
            mgr, daemon = self._make_mgr_and_daemon(Path(td), local_fp="BBBB2222")
            daemon.last_sync_stats = {"outgoing_portable_failed": 1}
            with (
                mock.patch.object(mgr, "_load_group_specs", return_value=([{"hosts": []}], None)),
                mock.patch.object(mgr, "_make_daemon", return_value=daemon),
            ):
                mgr._run_auto_sync_pass()
                self.assertEqual(mgr._synced_states, {})
                mgr._run_auto_sync_pass()
                self.assertEqual(daemon.sync_with_peer.call_count, 2)

    def test_periodic_full_resync_safety_net(self) -> None:
        """狀態未變時不同步，但超過 HEARTBEAT_FULL_RESYNC 仍強制同步一次。"""
        with TemporaryDirectory() as td:
            mgr, daemon = self._make_mgr_and_daemon(Path(td), local_fp="BBBB2222")
            with (
                mock.patch.object(mgr, "_load_group_specs", return_value=([{"hosts": []}], None)),
                mock.patch.object(mgr, "_make_daemon", return_value=daemon),
            ):
                mgr._run_auto_sync_pass()
                mgr._run_auto_sync_pass()
                self.assertEqual(daemon.sync_with_peer.call_count, 1)
                for k in list(mgr._last_sync_times):
                    mgr._last_sync_times[k] -= 1801
                mgr._run_auto_sync_pass()
                self.assertEqual(daemon.sync_with_peer.call_count, 2)

    def test_outdated_peers_filters_expired_entries(self) -> None:
        with TemporaryDirectory() as td:
            mgr, daemon = self._make_mgr_and_daemon(Path(td), local_fp="BBBB2222")
            now = time.time()
            daemon.discover_peers.return_value = {}
            daemon.outdated_peers = {
                "10.0.0.9": now,
                "10.0.0.10": now - 3601,
            }
            with (
                mock.patch.object(
                    mgr, "_load_group_specs", return_value=([{"hosts": []}], None)
                ),
                mock.patch.object(mgr, "_make_daemon", return_value=daemon),
            ):
                mgr._run_auto_sync_pass()

            peers = mgr.outdated_peers()
            self.assertIn("10.0.0.9", peers)
            self.assertNotIn("10.0.0.10", peers)


class TestAutoSyncLoop(TestCase):
    """測試 BackgroundP2PSyncManager._auto_sync_loop 防抖與停止行為。"""

    def test_auto_sync_loop_debounce_and_clean_stop(self) -> None:
        with TemporaryDirectory() as td:
            mgr = BackgroundP2PSyncManager(
                Path(td), layer1_lock=threading.Lock(), auto_interval=0.1
            )
            called = threading.Event()

            def fake_pass() -> bool:
                called.set()
                return False

            with (
                mock.patch.object(proxy_mod, "HEARTBEAT_WRITE_DEBOUNCE", 0.05),
                mock.patch.object(proxy_mod, "HEARTBEAT_MEMORY_OP_GRACE", 0.02),
                mock.patch.object(mgr, "_run_auto_sync_pass", side_effect=fake_pass),
            ):
                t = threading.Thread(target=mgr._auto_sync_loop, daemon=True)
                t.start()
                mgr.note_local_change()
                self.assertTrue(called.wait(timeout=3.0))
                mgr._stop_event.set()
                mgr._wake.set()
                t.join(timeout=3.0)
                self.assertFalse(t.is_alive())
