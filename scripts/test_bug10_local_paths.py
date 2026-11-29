"""BUG-10：跨平台換行與本機區塊不得製造同步衝突。"""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from mesh.daemon import MeshDaemon, _normalize_portable_bytes_for_sync
from security.pairing import DevicePairingManager

BLOCK_A = '<!-- BEGIN LOCAL_DEVICE_PATHS -->\n/Users/a\n<!-- END LOCAL_DEVICE_PATHS -->'
BLOCK_B = '<!-- BEGIN LOCAL_DEVICE_PATHS -->\nC:\\Users\\b\n<!-- END LOCAL_DEVICE_PATHS -->'


class TestPortableLocalPaths(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        env = mock.patch.dict(os.environ, {'HOME': self.temp.name, 'USERPROFILE': self.temp.name})
        env.start()
        self.addCleanup(env.stop)
        self.roots = [Path(self.temp.name) / x for x in ('a', 'b')]
        self.nodes = []
        for root, fp in zip(self.roots, ('AAAA1111', 'BBBB2222')):
            pm = DevicePairingManager(root / 'security', local_fingerprint=fp)
            self.nodes.append(MeshDaemon(cluster_token=b'x' * 32, security_root=root / 'security',
                                         memory_root=root / 'memory', skills_root=root / 'skills',
                                         agents_root=root, pairing_mgr=pm, key_id='test'))

    def test_only_local_blocks_and_line_endings_differ(self):
        a = ('# Policy\n' + BLOCK_A + '\nlast\n').encode()
        b = ('# Policy\n' + BLOCK_B + '\nlast\n').replace('\n', '\r\n').encode()
        for root, raw in zip(self.roots, (a, b)):
            (root / 'AGENTS.md').write_bytes(raw)
        ma, mb = [n._get_local_portable_manifest() for n in self.nodes]
        self.assertEqual(ma['AGENTS.md']['sha256'], mb['AGENTS.md']['sha256'])
        self.assertEqual(self.nodes[0]._select_server_portable_paths(ma, mb), [])
        self.assertEqual(_normalize_portable_bytes_for_sync('AGENTS.md', a), _normalize_portable_bytes_for_sync('AGENTS.md', b))

    def test_line_endings_without_local_block(self):
        self.assertEqual(_normalize_portable_bytes_for_sync('AGENTS.md', b'one\r\ntwo\r\n'),
                         _normalize_portable_bytes_for_sync('AGENTS.md', b'one\ntwo\n'))

    def test_nonoverlapping_changes_merge_and_preserve_local_block(self):
        base = '# Policy\n' + BLOCK_A + '\none\ntwo\n'
        local = '# Policy\n' + BLOCK_A + '\nONE\ntwo\n'
        remote = ('# Policy\n' + BLOCK_B + '\none\nTWO\n').replace('\n', '\r\n')
        (self.roots[0] / 'AGENTS.md').write_bytes(local.encode())
        (self.roots[1] / 'AGENTS.md').write_bytes(remote.encode())
        a, b = self.nodes
        a._write_merge_base('AGENTS.md', base.encode())
        ma, mb = a._get_local_portable_manifest(), b._get_local_portable_manifest()
        result = a._reconcile_client_portable(b._package_portable_files(['AGENTS.md']), ma, mb, 'BBBB2222')
        self.assertEqual(result[3], [])
        self.assertEqual(result[4], [])
        contents = (self.roots[0] / 'AGENTS.md').read_text(encoding='utf-8')
        self.assertIn('/Users/a', contents)
        self.assertNotIn('C:\\Users\\b', contents)
        self.assertIn('ONE\nTWO\n', contents)
