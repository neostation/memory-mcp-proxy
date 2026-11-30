"""BUG-09：接收失敗的可選診斷不得洩漏同步內容或原始路徑。"""
import base64
import hashlib
import io
import json
import os
import tempfile
import unittest
import zipfile
from contextlib import redirect_stderr
from pathlib import Path
from unittest import mock

from mesh.daemon import MeshDaemon
from security.pairing import DevicePairingManager


class TestSyncDiagnostics(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        env = mock.patch.dict(os.environ, {'HOME': self.temp.name, 'USERPROFILE': self.temp.name})
        env.start()
        self.addCleanup(env.stop)
        mgr = DevicePairingManager(self.home / 'security', local_fingerprint='AAAA1111')
        self.node = MeshDaemon(cluster_token=b'x'*32, security_root=self.home/'security',
                               memory_root=self.home/'memory', skills_root=self.home/'skills',
                               agents_root=self.home, pairing_mgr=mgr)
        self.rel = 'skills/demo/private-label.md'
        data = io.BytesIO()
        with zipfile.ZipFile(data, 'w') as z:
            z.writestr(self.rel, 'synthetic private content')
        self.pkg = base64.b64encode(data.getvalue()).decode()

    def test_diagnostic_records_stage_and_hash_without_sensitive_data(self):
        stream = io.StringIO()
        with mock.patch.dict(os.environ, {'MEMORY_MCP_SYNC_DIAGNOSTICS': '1'}), \
             mock.patch('mesh.daemon._atomic_write_bytes', side_effect=PermissionError('PRIVATE EXCEPTION TEXT')), \
             redirect_stderr(stream):
            result = self.node._unpack_portable_files_server(self.pkg, return_details=True)
            self.assertEqual(result['failed_count'], 1)
        output = stream.getvalue()
        self.assertIn('destination_write', output)
        self.assertIn(hashlib.sha256(self.rel.encode()).hexdigest(), output)
        self.assertIn('PermissionError', output)
        self.assertNotIn(self.rel, output)
        self.assertNotIn('synthetic private content', output)
        self.assertNotIn('PRIVATE EXCEPTION TEXT', output)

    def test_diagnostic_is_off_by_default(self):
        stream = io.StringIO()
        with mock.patch.dict(os.environ, {'MEMORY_MCP_SYNC_DIAGNOSTICS': '0'}), \
             mock.patch('mesh.daemon._atomic_write_bytes', side_effect=PermissionError('PRIVATE')), \
             redirect_stderr(stream):
            result = self.node._unpack_portable_files_server(self.pkg, return_details=True)
            self.assertEqual(result['failed_count'], 1)
        self.assertEqual(stream.getvalue(), '')
