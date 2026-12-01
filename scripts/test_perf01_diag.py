import json
import os
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from mesh.daemon import MeshDaemon, _perf_call, _perf_end, _perf_start
from security.pairing import DevicePairingManager


class PerfDiagnosticsTest(unittest.TestCase):
    def test_format_redaction_and_rotation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            _perf_call(root, 'client', 'mf_event_ids', lambda: {'secret-file': 'secret-value'})
            path = root / 'logs' / 'perf_diag.jsonl'
            data = path.read_text()
            row = json.loads(data)
            self.assertEqual(set(row), {'ts', 'pid', 'side', 'step', 'ms', 'n', 'bytes'})
            self.assertNotIn('secret', data)
            self.assertEqual(row['n'], 1)
            self.assertIsNone(row['bytes'])
            path.write_bytes(b'x' * (2 * 1024 * 1024))
            _perf_end(root, 'server', 'total', _perf_start())
            self.assertEqual((root / 'logs' / 'perf_diag.jsonl.1').stat().st_size, 2 * 1024 * 1024)
            self.assertEqual(json.loads(path.read_text())['step'], 'total')

    def test_record_failure_does_not_change_result_or_exception(self):
        with tempfile.TemporaryDirectory() as td:
            with patch('pathlib.Path.mkdir', side_effect=PermissionError('private')):
                self.assertEqual(_perf_call(td, 'client', 'discover', lambda: 42), 42)
                with self.assertRaisesRegex(ValueError, 'original'):
                    _perf_call(td, 'client', 'discover', lambda: (_ for _ in ()).throw(ValueError('original')))
            with patch('mesh.daemon.time.perf_counter', side_effect=OSError('clock')):
                self.assertEqual(_perf_call(td, 'client', 'discover', lambda: 42), 42)

    def test_background_listener_emits_server_steps(self):
        from scripts.test_memory_mcp_proxy import TestDualNodeSingleSidedP2PSync
        import mesh.daemon as daemon_module
        seen = []
        original = daemon_module._perf_end
        def capture(root, side, step, start, *args, **kwargs):
            seen.append((side, step))
            return original(root, side, step, start, *args, **kwargs)
        with patch.object(daemon_module, '_perf_end', side_effect=capture):
            case = TestDualNodeSingleSidedP2PSync('test_single_sided_memory_sync_against_passive_peer')
            case.test_single_sided_memory_sync_against_passive_peer()
        for step in ('recv_query', 'decrypt_query', 'own_mf_event_ids', 'export_observations', 'seed_bases', 'select_package_portable', 'send_response', 'send_ack', 'total'):
            self.assertIn(('server', step), seen)
        for step in ('recv_response', 'build_query', 'seed_bases', 'reconcile', 'package_portable'):
            self.assertIn(('client', step), seen)

    def test_two_nodes_produce_diagnostics_and_failure_is_safe(self):
        with tempfile.TemporaryDirectory() as td:
            nodes = []
            for name, fp, peer in [('a', 'AAAA1111', 'BBBB2222'), ('b', 'BBBB2222', 'AAAA1111')]:
                root = Path(td) / name
                pm = DevicePairingManager(root / 'security', local_fingerprint=fp)
                pm.approve_device(peer, 'synthetic')
                nodes.append(MeshDaemon(cluster_token=b'x'*32, security_root=root/'security',
                    memory_root=root/'memory', skills_root=root/'skills', agents_root=root,
                    pairing_mgr=pm, key_id='test'))
            a, b = nodes
            def sync():
                listener = socket.socket()
                listener.bind(('127.0.0.1', 0)); listener.listen()
                port = listener.getsockname()[1]
                def serve():
                    try:
                        conn, addr = listener.accept()
                        b._handle_sync_client(conn, addr)
                    finally:
                        listener.close()
                thread = threading.Thread(target=serve)
                thread.start()
                try:
                    self.assertTrue(a.sync_with_peer('127.0.0.1', port, 'BBBB2222'))
                finally:
                    thread.join(timeout=30)
                self.assertFalse(thread.is_alive())
            sync()
            for node, side in ((a, 'client'), (b, 'server')):
                rows = [json.loads(x) for x in (node.agents_root/'logs'/'perf_diag.jsonl').read_text().splitlines()]
                expected = {'total', 'export_observations', 'seed_bases'}
                expected |= {'select_package_portable'} if side == 'server' else {'build_query', 'reconcile', 'package_portable'}
                self.assertTrue(expected <= {r['step'] for r in rows})
                self.assertTrue(all(set(r) == {'ts', 'pid', 'side', 'step', 'ms', 'n', 'bytes'} for r in rows))
                self.assertNotIn('synthetic', json.dumps(rows))
                self.assertTrue(all(r['side'] == side for r in rows))
            for node in nodes:
                (node.agents_root/'logs'/'perf_diag.jsonl').unlink()
                (node.agents_root/'logs'/'perf_diag.jsonl').mkdir()
            sync()

if __name__ == '__main__':
    unittest.main()
