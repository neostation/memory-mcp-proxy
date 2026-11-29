import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from unittest import mock

from mesh.transport import SecureTransport


class TestExpiringReplay(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.env = mock.patch.dict(os.environ, {
            'HOME': self.temp.name, 'USERPROFILE': self.temp.name,
            'MEMORY_MCP_REPLAY_WINDOW_S': '60',
            'MEMORY_MCP_ALLOW_UNTIMED_V2': '0',
        })
        self.env.start(); self.addCleanup(self.env.stop)
        def mgr(fp):
            root = Path(self.temp.name) / fp; root.mkdir()
            return mock.Mock(local_fingerprint=fp, security_root=root, is_trusted=mock.Mock(return_value=True))
        self.a = SecureTransport(mgr('AAAA1111'), b'cluster-token')
        self.b = SecureTransport(mgr('BBBB2222'), b'cluster-token')

    def packet(self, timestamp):
        with mock.patch('mesh.transport.time.time', return_value=timestamp):
            return self.a.encrypt_payload('BBBB2222', {'message': 'test'})

    def test_time_bound_replay_and_clock_skew(self):
        raw = self.packet(1000)
        self.assertEqual(json.loads(raw)['version'], 3)
        with mock.patch('mesh.transport.time.time', return_value=1020):
            self.assertEqual(self.b.decrypt_payload(raw)[1], {'message':'test'})
            with self.assertRaises(ValueError): self.b.decrypt_payload(raw)
        with mock.patch('mesh.transport.time.time', return_value=1061):
            with self.assertRaises(ValueError): self.b.decrypt_payload(raw)
        future = self.packet(1100)
        with mock.patch('mesh.transport.time.time', return_value=1039):
            with self.assertRaises(ValueError): self.b.decrypt_payload(future)

    def test_cleanup_keeps_live_nonce_and_reuses_storage(self):
        first = self.packet(1000); live = self.packet(87400)
        with mock.patch('mesh.transport.time.time', return_value=1000):
            self.b.decrypt_payload(first)
        with mock.patch('mesh.transport.time.time', return_value=87400):
            self.b.decrypt_payload(live)
        later = self.packet(87401)
        with mock.patch('mesh.transport.time.time', return_value=87401):
            self.b.decrypt_payload(later)
            with self.assertRaises(ValueError): self.b.decrypt_payload(live)
        db = self.b.pairing_mgr.security_root / 'mesh_replay_guard.db'
        with closing(sqlite3.connect(db)) as c:
            self.assertEqual(c.execute('SELECT count(*) FROM timed_nonces').fetchone()[0], 2)
            print('replay database bytes', db.stat().st_size)

    def test_increasing_window_does_not_allow_old_replay(self):
        first = self.packet(1000)
        with mock.patch('mesh.transport.time.time', return_value=1000):
            self.b.decrypt_payload(first)
        later = self.packet(1061)
        with mock.patch('mesh.transport.time.time', return_value=1061):
            self.b.decrypt_payload(later)
            self.b.replay_window_s = 100
            with self.assertRaises(ValueError): self.b.decrypt_payload(first)

    def test_explicit_v2_migration_and_strict_rejection(self):
        self.a.send_version = '2'
        raw = self.a.encrypt_payload('BBBB2222', {'legacy': 'v2'})
        with self.assertRaises(ValueError): self.b.decrypt_payload(raw)
        self.b.allow_untimed = True
        self.assertEqual(self.b.decrypt_payload(raw)[1], {'legacy': 'v2'})
        with self.assertRaises(ValueError): self.b.decrypt_payload(raw)

    def test_clock_rollback_after_cleanup_rejects_old_packet(self):
        old = self.packet(1000)
        with mock.patch('mesh.transport.time.time', return_value=1000):
            self.b.decrypt_payload(old)
        new = self.packet(87401)
        with mock.patch('mesh.transport.time.time', return_value=87401):
            self.b.decrypt_payload(new)
        with mock.patch('mesh.transport.time.time', return_value=1001):
            with self.assertRaises(ValueError): self.b.decrypt_payload(old)

    def test_strict_cutover_cleans_v2_and_cannot_reenable_it(self):
        self.a.send_version = '2'; self.b.allow_untimed = True
        old = self.a.encrypt_payload('BBBB2222', {'legacy': 1})
        self.b.decrypt_payload(old)
        self.a.send_version = '3'; self.b.allow_untimed = False
        self.b.decrypt_payload(self.a.encrypt_payload('BBBB2222', {'cutover': True}))
        db = self.b.pairing_mgr.security_root / 'mesh_replay_guard.db'
        with closing(sqlite3.connect(db)) as c:
            self.assertEqual(c.execute('SELECT count(*) FROM received_nonces').fetchone()[0], 0)
        self.a.send_version = '2'; self.b.allow_untimed = True
        with self.assertRaises(ValueError):
            self.b.decrypt_payload(self.a.encrypt_payload('BBBB2222', {'legacy': 2}))

    def test_cleanup_frees_pages_for_reuse(self):
        with mock.patch('mesh.transport.time.time', return_value=1000):
            self.b.decrypt_payload(self.a.encrypt_payload('BBBB2222', {'seed': True}))
        db = self.b.pairing_mgr.security_root / 'mesh_replay_guard.db'
        with closing(sqlite3.connect(db)) as c, c:
            c.executemany('INSERT INTO timed_nonces(digest, expires_at) VALUES (?, ?)',
                          [(i.to_bytes(32, 'big'), 1) for i in range(2000)])
        before = db.stat().st_size
        with mock.patch('mesh.transport.time.time', return_value=1001):
            self.b.decrypt_payload(self.a.encrypt_payload('BBBB2222', {'next': True}))
        with closing(sqlite3.connect(db)) as c:
            rows = c.execute('SELECT count(*) FROM timed_nonces').fetchone()[0]
            free_pages = c.execute('PRAGMA freelist_count').fetchone()[0]
        after = db.stat().st_size
        print('replay database bytes before', before, 'after', after, 'free pages', free_pages)
        self.assertEqual(rows, 2)
        self.assertGreater(free_pages, 0)

    def test_concurrent_duplicate_only_one_accepted(self):
        packet = self.a.encrypt_payload('BBBB2222', {'concurrent': True})
        def receive(_):
            try:
                self.b.decrypt_payload(packet)
                return True
            except ValueError:
                return False
        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(receive, range(4)))
        self.assertEqual(outcomes.count(True), 1)
