"""BUG-09：實際傳送與回報必須一致。"""
import os
import json
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from mesh.daemon import MeshDaemon, _atomic_write_bytes
from security.pairing import DevicePairingManager


class TestSyncDelivery(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        env = mock.patch.dict(os.environ, {'HOME': self.temp.name, 'USERPROFILE': self.temp.name})
        env.start()
        self.addCleanup(env.stop)
        self.roots = [Path(self.temp.name) / x for x in ('a', 'b')]
        self.nodes = []
        for root, fp, peer in zip(self.roots, ('AAAA1111', 'BBBB2222'), ('BBBB2222', 'AAAA1111')):
            mgr = DevicePairingManager(root / 'security', local_fingerprint=fp)
            mgr.approve_device(peer, 'peer')
            self.nodes.append(MeshDaemon(cluster_token=b'x' * 32, security_root=root / 'security',
                                         memory_root=root / 'memory', skills_root=root / 'skills',
                                         agents_root=root, pairing_mgr=mgr, key_id='test'))

    def sync(self):
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        listener.settimeout(10)
        def serve():
            try:
                conn, addr = listener.accept()
                self.nodes[1]._handle_sync_client(conn, addr)
            finally:
                listener.close()
        thread = threading.Thread(target=serve)
        thread.start()
        result = self.nodes[0].sync_with_peer('127.0.0.1', listener.getsockname()[1], 'BBBB2222')
        thread.join(15)
        self.assertFalse(thread.is_alive())
        return result

    def test_successful_second_sync_transfers_nothing(self):
        for rel in ('scripts/demo.py', 'skills/demo/SKILL.md'):
            path = self.roots[0] / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('portable content', encoding='utf-8')
        self.assertTrue(self.sync())
        self.assertEqual(self.nodes[0].last_sync_stats['outgoing_portable'], 2)
        self.assertTrue(self.sync())
        self.assertEqual(self.nodes[0].last_sync_stats['outgoing_portable'], 0)
        self.assertEqual(self.nodes[0].last_sync_stats['outgoing_skills'], 0)
        for node in self.nodes:
            self.assertEqual(len(node._get_local_portable_manifest()), 2)
            self.assertTrue((node.sync_base_dir / 'scripts/demo.py').is_file())
            self.assertTrue(node.vector_clock_file.is_file())

    def test_package_failure_is_not_reported_as_successful_transfer(self):
        path = self.roots[0] / 'skills/demo/SKILL.md'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('portable content', encoding='utf-8')
        self.nodes[0].MAX_SKILL_PACKAGE_BYTES = 1
        self.assertFalse(self.sync())
        self.assertEqual(self.nodes[0].last_sync_stats['outgoing_portable'], 0)
        self.assertEqual(self.nodes[0].last_sync_stats['outgoing_skills'], 0)
        self.assertFalse((self.roots[1] / 'skills/demo/SKILL.md').exists())
        self.assertFalse((self.nodes[0].sync_base_dir / 'skills/demo/SKILL.md').exists())

    def test_receiver_write_failure_is_not_acknowledged_as_success(self):
        path = self.roots[0] / 'skills/demo/SKILL.md'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('portable content', encoding='utf-8')
        receiver_file = self.roots[1] / 'skills/demo/SKILL.md'
        import mesh.daemon as _md
        orig_link = _md._link_no_clobber
        def fail_receiver(src, target):
            if Path(target).resolve() == receiver_file.resolve():
                raise PermissionError('isolated simulated failure')
            return orig_link(src, target)
        with mock.patch('mesh.daemon._link_no_clobber', side_effect=fail_receiver):
            self.assertTrue(self.sync())
            self.assertEqual(self.nodes[0].last_sync_stats['outgoing_portable_failed'], 1)
        self.assertFalse(receiver_file.exists())
        retry_file = self.nodes[0]._retry_file()
        state = json.loads(retry_file.read_text(encoding='utf-8'))
        for record in state['BBBB2222'].values(): record['retry_after'] = 0
        retry_file.write_text(json.dumps(state), encoding='utf-8')
        self.assertTrue(self.sync())
        self.assertTrue(receiver_file.exists())
        self.assertTrue(self.sync())
        self.assertEqual(self.nodes[0].last_sync_stats['outgoing_portable'], 0)

    def test_secret_file_skipped_does_not_block_other_files(self):
        """Claude 審查回歸防護：含機密的檔案在建立清單時即被排除，不可卡住其他檔案的同步。"""
        normal = self.roots[0] / 'scripts/demo.py'
        secret = self.roots[0] / 'rules/leak.md'
        for path, text in ((normal, 'portable content'), (secret, 'SECRET-MARKER')):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding='utf-8')
        real = self.nodes[0]._contains_secret
        with mock.patch.object(self.nodes[0], '_contains_secret', side_effect=lambda b: b'SECRET-MARKER' in b or real(b)):
            self.assertTrue(self.sync())
            self.assertTrue((self.roots[1] / 'scripts/demo.py').is_file())
            self.assertFalse((self.roots[1] / 'rules/leak.md').exists())
            self.assertEqual(self.nodes[0].last_sync_stats['outgoing_portable'], 1)
            self.assertTrue(self.sync())
            self.assertEqual(self.nodes[0].last_sync_stats['outgoing_portable'], 0)

    def test_slow_receiver_within_ack_timeout_is_success(self):
        """Windows 實測：接收端套用數百個檔案需 12～23 秒，ACK 等待時間不足會被誤判為失敗並每次重送。"""
        path = self.roots[0] / 'scripts/demo.py'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('portable content', encoding='utf-8')
        real = self.nodes[1]._unpack_portable_files_server
        def slow(*a, **k):
            import time
            time.sleep(1.0)
            return real(*a, **k)
        with mock.patch.object(self.nodes[1], '_unpack_portable_files_server', side_effect=slow):
            with mock.patch.dict(os.environ, {'MEMORY_MCP_SYNC_ACK_TIMEOUT_S': '0.3'}):
                self.assertFalse(self.sync())
            with mock.patch.dict(os.environ, {'MEMORY_MCP_SYNC_ACK_TIMEOUT_S': '5'}):
                self.assertTrue(self.sync())
        self.assertTrue(self.sync())
        self.assertEqual(self.nodes[0].last_sync_stats['outgoing_portable'], 0)

    def test_ack_timeout_default_is_generous_and_blank_uses_default(self):
        from mesh.daemon import _sync_ack_timeout_s
        with mock.patch.dict(os.environ, {'MEMORY_MCP_SYNC_ACK_TIMEOUT_S': ''}):
            self.assertGreaterEqual(_sync_ack_timeout_s(), 120)
        with mock.patch.dict(os.environ, {'MEMORY_MCP_SYNC_ACK_TIMEOUT_S': '45'}):
            self.assertEqual(_sync_ack_timeout_s(), 45)
        with mock.patch.dict(os.environ, {'MEMORY_MCP_SYNC_ACK_TIMEOUT_S': 'abc'}):
            self.assertGreaterEqual(_sync_ack_timeout_s(), 120)

    def test_slow_sender_packaging_is_not_dropped_by_receiver(self):
        """Windows 實測根因：發送端打包數百個檔案超過 20 秒，接收端等待推送逾時即默默關閉連線，
        發送端收不到 ACK；舊程式不檢查 ACK 而誤報成功並每次重送。接收端等待推送須使用可設定的寬裕時間。"""
        path = self.roots[0] / 'scripts/demo.py'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('portable content', encoding='utf-8')
        real = self.nodes[0]._package_portable_files
        def slow(*a, **k):
            import time
            time.sleep(1.0)
            return real(*a, **k)
        with mock.patch.object(self.nodes[0], '_package_portable_files', side_effect=slow):
            with mock.patch.dict(os.environ, {'MEMORY_MCP_SYNC_ACK_TIMEOUT_S': '0.3'}):
                self.assertFalse(self.sync())
            with mock.patch.dict(os.environ, {'MEMORY_MCP_SYNC_ACK_TIMEOUT_S': '5'}):
                self.assertTrue(self.sync())
        self.assertTrue(self.sync())
        self.assertEqual(self.nodes[0].last_sync_stats['outgoing_portable'], 0)

    def test_receiver_rejecting_content_does_not_acknowledge_success(self):
        path = self.roots[0] / 'skills/demo/SKILL.md'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('portable content', encoding='utf-8')
        with mock.patch.object(self.nodes[1], '_contains_secret', return_value=True):
            self.assertTrue(self.sync())
            self.assertEqual(self.nodes[0].last_sync_stats['outgoing_portable_failed'], 1)
