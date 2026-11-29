import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from scripts.manage_memory_mcp_proxy import cmd_pair_info, cmd_pair_approve


class TestManualPairing(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        env = mock.patch.dict(os.environ, {'HOME': self.tmp.name, 'USERPROFILE': self.tmp.name})
        env.start(); self.addCleanup(env.stop)
        (self.home / 'conf').mkdir()
        (self.home / 'conf' / 'test.key').write_text('synthetic key for test\n')
        (self.home / 'security').mkdir()
        (self.home / 'security' / 'identity.pub').write_text('test identity\n')

    def test_manual_approval_requires_correct_sas(self):
        info = cmd_pair_info(self.home, 'test', 'AABBCCDD')
        self.assertTrue(info['ok'])
        self.assertNotIn('synthetic key', str(info))
        wrong = '000000' if info['sas'].replace(' ', '') != '000000' else '000001'
        with self.assertRaises(ValueError):
            cmd_pair_approve(self.home, 'AABBCCDD', wrong, 'test peer')
        result = cmd_pair_approve(self.home, 'AABBCCDD', info['sas'], 'test peer')
        self.assertTrue(result['ok'])
        from security.pairing import DevicePairingManager
        self.assertTrue(DevicePairingManager(self.home / 'security').is_trusted('AABBCCDD'))

    def test_invalid_peer_and_missing_group_are_rejected(self):
        with self.assertRaises(ValueError): cmd_pair_info(self.home, 'test', '../bad')
        with self.assertRaises(ValueError): cmd_pair_info(self.home, 'missing', 'AABBCCDD')
