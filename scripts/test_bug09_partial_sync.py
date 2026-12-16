"""BUG-09：單檔失敗隔離、ACK 相容與有界重試。"""
import unittest
import json
import socket
import threading
from pathlib import Path
from unittest import mock

import scripts.test_bug09_sync_delivery as fixtures
from mesh.daemon import MeshDaemon, recv_framed_msg, send_framed_msg
from mesh.discovery import PROTO_VERSION
from scripts.memory_mcp_proxy import BackgroundP2PSyncManager


class TestPartialSync(unittest.TestCase):
    def setUp(self):
        self.fixture = fixtures.TestSyncDelivery()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.sender, self.receiver = self.fixture.nodes
        self.a, self.b = self.fixture.roots

    def test_unreadable_middle_file_does_not_block_following_files(self):
        for name in ('a.md', 'b.md', 'c.md'):
            p = self.a / 'skills/demo' / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(name, encoding='utf-8')
        blocked = self.b / 'skills/demo/b.md'
        blocked.parent.mkdir(parents=True, exist_ok=True)
        blocked.write_text('older value', encoding='utf-8')
        original = Path.read_bytes
        def guarded(path):
            if path.resolve() == blocked.resolve():
                raise PermissionError('private exception')
            return original(path)
        with mock.patch.object(Path, 'read_bytes', guarded):
            self.assertTrue(self.fixture.sync())
            stats = self.sender.last_sync_stats
            self.assertEqual(stats['outgoing_portable_applied'], 2)
            self.assertEqual(stats['outgoing_portable_failed'], 1)
            self.assertTrue((self.b / 'skills/demo/c.md').is_file())
            self.assertFalse((self.sender.sync_base_dir / 'skills/demo/b.md').exists())
            self.assertTrue(self.fixture.sync())
            self.assertEqual(self.sender.last_sync_stats['outgoing_portable_deferred'], 1)
            self.assertEqual(self.sender.last_sync_stats['outgoing_portable'], 0)

    def test_legacy_ack_is_accepted_without_claiming_confirmed_delivery(self):
        p = self.a / 'scripts/demo.py'
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text('portable content', encoding='utf-8')
        original = self.receiver.transport.encrypt_payload
        def old_ack(peer, payload):
            if payload.get('type') == 'ack':
                payload = {'type': 'ack'}
            return original(peer, payload)
        with mock.patch.object(self.receiver.transport, 'encrypt_payload', side_effect=old_ack):
            self.assertTrue(self.fixture.sync())
        self.assertEqual(self.sender.last_sync_stats['outgoing_portable'], 0)
        self.assertEqual(self.sender.last_sync_stats['outgoing_portable_unverified'], 1)

    def test_invalid_ack_counts_are_rejected(self):
        path = self.a / 'scripts/demo.py'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('portable content', encoding='utf-8')
        original = self.receiver.transport.encrypt_payload
        def malformed(peer, payload):
            if payload.get('type') == 'ack':
                payload = {'type': 'ack', 'portable_result': {'applied': 100, 'skipped': 0,
                                                               'failed_count': 0, 'failed': []}}
            return original(peer, payload)
        with mock.patch.object(self.receiver.transport, 'encrypt_payload', side_effect=malformed):
            self.assertFalse(self.fixture.sync())
        self.assertEqual(self.sender.last_sync_stats['outgoing_portable'], 0)

    def test_failed_vector_update_does_not_record_merge_base(self):
        rel = 'skills/demo/vector.md'
        path = self.a / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('portable content', encoding='utf-8')
        with mock.patch.object(self.receiver, '_update_vector_clock_record', side_effect=PermissionError('private')):
            self.assertTrue(self.fixture.sync())
        self.assertEqual(self.sender.last_sync_stats['outgoing_portable_failed'], 1)
        self.assertFalse((self.receiver.sync_base_dir / rel).exists())

    def test_old_style_client_can_ignore_new_optional_ack_fields(self):
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        port = listener.getsockname()[1]
        def serve():
            conn, addr = listener.accept()
            self.receiver._handle_sync_client(conn, addr)
            listener.close()
        thread = threading.Thread(target=serve)
        thread.start()
        with socket.create_connection(('127.0.0.1', port)) as sock:
            query = {'type': 'watermark_query', 'proto': PROTO_VERSION, 'key_id': 'test', 'checkpoints': {},
                     'journal_event_ids': {}, 'skills_manifest': {}, 'portable_manifest': {}}
            send_framed_msg(sock, self.sender.transport.encrypt_payload('BBBB2222', query))
            self.sender.transport.decrypt_payload(recv_framed_msg(sock))
            send_framed_msg(sock, self.sender.transport.encrypt_payload('BBBB2222', {'type': 'delta_push'}))
            _, ack = self.sender.transport.decrypt_payload(recv_framed_msg(sock))
            self.assertEqual(ack.get('type'), 'ack')  # 舊解析器只使用既有 type 欄位
            self.assertEqual(ack['portable_result']['failed_count'], 0)
        thread.join(15)
        self.assertFalse(thread.is_alive())

    def test_retry_survives_engine_recreation_and_recovers(self):
        p = self.a / 'skills/demo/retry.md'
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text('synthetic', encoding='utf-8')
        blocked = self.b / 'skills/demo/retry.md'
        blocked.parent.mkdir(parents=True, exist_ok=True)
        blocked.write_text('older', encoding='utf-8')
        original = Path.read_bytes
        def guarded(path):
            if path.resolve() == blocked.resolve():
                raise PermissionError('private exception')
            return original(path)
        with mock.patch.object(Path, 'read_bytes', guarded):
            self.assertTrue(self.fixture.sync())
            self.assertEqual(self.sender.last_sync_stats['outgoing_access_denied'], 1)
        retry_file = self.sender._retry_file()
        records = json.loads(retry_file.read_text(encoding='utf-8'))
        for item in records['BBBB2222'].values(): item['retry_after'] = 0
        retry_file.write_text(json.dumps(records), encoding='utf-8')
        self.fixture.nodes[0] = MeshDaemon(cluster_token=b'x' * 32, security_root=self.a/'security',
            memory_root=self.a/'memory', skills_root=self.a/'skills', agents_root=self.a,
            pairing_mgr=self.sender.pairing_mgr, key_id='test')
        self.assertTrue(self.fixture.sync())
        self.assertEqual(blocked.read_text(encoding='utf-8'), 'synthetic')
        self.assertEqual(self.fixture.nodes[0].last_sync_stats['outgoing_portable_failed'], 0)

    def test_retry_confirms_identical_file_before_clearing_failure(self):
        source = self.a / 'skills/demo/same.md'
        target = self.b / 'skills/demo/same.md'
        for path in (source, target):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text('same', encoding='utf-8')
        original = Path.read_bytes
        def guarded(path):
            if path.resolve() == target.resolve():
                raise PermissionError('private exception')
            return original(path)
        with mock.patch.object(Path, 'read_bytes', guarded):
            self.assertTrue(self.fixture.sync())
        state_file = self.sender._retry_file()
        state = json.loads(state_file.read_text(encoding='utf-8'))
        for record in state['BBBB2222'].values(): record['retry_after'] = 0
        state_file.write_text(json.dumps(state), encoding='utf-8')
        self.assertTrue(self.fixture.sync())
        self.assertEqual(self.sender.last_sync_stats['outgoing_portable_skipped'], 1)
        self.assertEqual(self.sender.last_sync_stats['outgoing_portable_failed'], 0)

    def test_background_receiver_ack_reports_partial_result(self):
        for name in ('a.md', 'b.md', 'c.md'):
            path = self.a / 'skills/demo' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(name, encoding='utf-8')
        blocked = self.b / 'skills/demo/b.md'
        blocked.parent.mkdir(parents=True, exist_ok=True)
        blocked.write_text('older', encoding='utf-8')
        manager = BackgroundP2PSyncManager(self.b, layer1_lock=threading.Lock())
        self.assertIsNotNone(manager._mesh)
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        port = listener.getsockname()[1]
        def serve():
            conn, addr = listener.accept()
            manager._handle_incoming_sync(conn, addr)
            listener.close()
        original = Path.read_bytes
        def guarded(path):
            if path.resolve() == blocked.resolve():
                raise PermissionError('private exception')
            return original(path)
        with mock.patch.object(manager, '_load_group_specs', return_value=([{}], None)), \
             mock.patch.object(manager, '_make_daemon', return_value=self.receiver), \
             mock.patch.object(Path, 'read_bytes', guarded):
            thread = threading.Thread(target=serve)
            thread.start()
            self.assertTrue(self.sender.sync_with_peer('127.0.0.1', port, 'BBBB2222'))
            thread.join(15)
        self.assertFalse(thread.is_alive())
        self.assertEqual(self.sender.last_sync_stats['outgoing_portable_failed'], 1)
        self.assertEqual(self.sender.last_sync_stats['outgoing_portable_applied'], 2)
        self.assertTrue((self.b / 'skills/demo/c.md').is_file())

    def test_initiator_receiving_unreadable_file_still_applies_later_file(self):
        for name in ('a.md', 'b.md', 'c.md'):
            p = self.b / 'skills/demo' / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(name, encoding='utf-8')
        blocked = self.a / 'skills/demo/b.md'
        blocked.parent.mkdir(parents=True, exist_ok=True)
        blocked.write_text('older value', encoding='utf-8')
        original = Path.read_bytes
        def guarded(path):
            if path.resolve() == blocked.resolve():
                raise PermissionError('private exception')
            return original(path)
        with mock.patch.object(Path, 'read_bytes', guarded):
            self.assertTrue(self.fixture.sync())
        self.assertTrue((self.a / 'skills/demo/c.md').is_file())
        self.assertEqual(self.sender.last_sync_stats['incoming_portable_failed'], 1)

    def test_sync_result_warns_user_about_access_denied(self):
        path = self.a / 'skills/demo/b.md'
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('new value', encoding='utf-8')
        blocked = self.b / 'skills/demo/b.md'
        blocked.parent.mkdir(parents=True, exist_ok=True)
        blocked.write_text('older', encoding='utf-8')
        manager = BackgroundP2PSyncManager(self.a, layer1_lock=threading.Lock())
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        port = listener.getsockname()[1]
        def serve():
            conn, addr = listener.accept()
            self.receiver._handle_sync_client(conn, addr)
            listener.close()
        original = Path.read_bytes
        def guarded(p):
            if p.resolve() == blocked.resolve():
                raise PermissionError('private exception')
            return original(p)
        with mock.patch.object(manager, '_make_daemon', return_value=self.sender), \
             mock.patch.object(self.sender, 'discover_peers', return_value={'BBBB2222': {'ip': '127.0.0.1', 'sync_port': port}}), \
             mock.patch.object(Path, 'read_bytes', guarded):
            thread = threading.Thread(target=serve)
            thread.start()
            result = manager._sync_single_group({'name': 'test', 'key_id': 'test'}, dry_run=False,
                                                timeout=0.2, peer=None, discovery_port_override=None)
            thread.join(15)
        self.assertFalse(thread.is_alive())
        self.assertIn('1 個檔案因存取被拒未同步', result['synced_peers'][0]['warning'])
