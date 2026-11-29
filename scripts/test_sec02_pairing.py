import contextlib
import hashlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from mesh.daemon import MeshDaemon, get_cluster_token


class TestExplicitPairing(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        env = mock.patch.dict(os.environ, {'HOME': str(self.home), 'USERPROFILE': str(self.home)})
        env.start()
        self.addCleanup(env.stop)

    def test_fresh_tokens_are_random_private_and_stable(self):
        a = self.home / 'a'; b = self.home / 'b'
        a.mkdir(); b.mkdir()
        first = get_cluster_token(a)
        self.assertNotEqual(first, get_cluster_token(b))
        self.assertNotEqual(first, hashlib.sha256(b'agent_mesh_sovereign_cluster_v1').digest())
        self.assertEqual(first, get_cluster_token(a))
        if os.name != 'nt':
            self.assertEqual((a / 'cluster.token').stat().st_mode & 0o777, 0o600)

    def test_existing_default_warns_without_replacing(self):
        root = self.home / 'security'; root.mkdir()
        old = hashlib.sha256(b'agent_mesh_sovereign_cluster_v1').digest()
        (root / 'cluster.token').write_bytes(old)
        output = io.StringIO()
        with contextlib.redirect_stderr(output):
            self.assertEqual(get_cluster_token(root), old)
        self.assertIn('重新配對', output.getvalue())

    def test_discovered_peer_requires_explicit_approval(self):
        d = MeshDaemon(cluster_token=b'test-token', security_root=self.home / 'sec',
                       memory_root=self.home / 'mem', skills_root=self.home / 'skills',
                       agents_root=self.home, local_fingerprint='LOCAL123', auto_approve_same_key=True)
        with mock.patch('mesh.daemon.prompt_desktop_approval', return_value=False) as approve:
            d.handle_discovered_peer('127.0.0.1', 49201, 'PEER1234')
        approve.assert_called_once()
        self.assertFalse(d.pairing_mgr.is_trusted('PEER1234'))

    def test_explicit_default_token_warns(self):
        old = hashlib.sha256(b'agent_mesh_sovereign_cluster_v1').digest()
        output = io.StringIO()
        with contextlib.redirect_stderr(output):
            MeshDaemon(cluster_token=old, security_root=self.home / 'sec',
                       memory_root=self.home / 'mem', skills_root=self.home / 'skills',
                       agents_root=self.home, local_fingerprint='LOCAL123')
        self.assertIn('重新配對', output.getvalue())
