import hashlib
import hmac
import json
import os
import tempfile
import unittest
import subprocess
import sys
from unittest import mock

from mesh.transport import SecureTransport


class TestAuthenticatedTransport(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        # 固定舊協定接收為程式預設值（1），測試不受主機 MEMORY_MCP_ALLOW_LEGACY 設定影響
        p = mock.patch.dict(os.environ, {'HOME': self.temp.name, 'USERPROFILE': self.temp.name, 'MEMORY_MCP_ALLOW_LEGACY': '1'})
        p.start(); self.addCleanup(p.stop)
        def manager(fp):
            from pathlib import Path
            root = Path(self.temp.name) / fp
            root.mkdir(exist_ok=True)
            return mock.Mock(local_fingerprint=fp, security_root=root, is_trusted=mock.Mock(return_value=True))
        self.a = SecureTransport(manager('AAAA1111'), b'test cluster token')
        self.b = SecureTransport(manager('BBBB2222'), b'test cluster token')

    def test_new_packets_have_random_nonce_and_roundtrip(self):
        one = self.a.encrypt_payload('BBBB2222', {'message': 'hello'})
        two = self.a.encrypt_payload('BBBB2222', {'message': 'hello'})
        self.assertNotEqual(one, two)
        self.assertEqual(json.loads(one)['version'], 3)
        self.assertEqual(self.b.decrypt_payload(one), ('AAAA1111', {'message': 'hello'}))

    def test_tampering_and_replay_rejected(self):
        raw = self.a.encrypt_payload('BBBB2222', {'message': 'hello'})
        env = json.loads(raw); env['cipher'] = ('00' if env['cipher'][:2] != '00' else '01') + env['cipher'][2:]
        with self.assertRaises((ValueError, PermissionError)):
            self.b.decrypt_payload(json.dumps(env).encode())
        self.b.decrypt_payload(raw)
        with self.assertRaises(ValueError):
            self.b.decrypt_payload(raw)

    def test_replay_rejected_across_transport_instances(self):
        raw = self.a.encrypt_payload('BBBB2222', {'message': 'second'})
        self.b.decrypt_payload(raw)
        other = SecureTransport(self.b.pairing_mgr, b'test cluster token')
        with self.assertRaises(ValueError): other.decrypt_payload(raw)

    def test_replay_rejected_after_process_restart(self):
        raw = self.a.encrypt_payload('BBBB2222', {'message': 'restart'})
        self.b.decrypt_payload(raw)
        code = (
            "import sys; from pathlib import Path; from unittest.mock import Mock; "
            "from mesh.transport import SecureTransport; "
            "p=Mock(local_fingerprint='BBBB2222',security_root=Path(sys.argv[1]),"
            "is_trusted=Mock(return_value=True)); "
            "SecureTransport(p,b'test cluster token').decrypt_payload(bytes.fromhex(sys.argv[2]))"
        )
        result = subprocess.run([sys.executable, '-c', code, str(self.b.pairing_mgr.security_root), raw.hex()],
                                capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('拒絕重放封包', result.stderr)

    def test_header_and_nonce_tampering_rejected(self):
        raw = self.a.encrypt_payload('BBBB2222', {'message': 'headers'})
        for field, value in (('from', 'CCCC3333'), ('to', 'CCCC3333'), ('version', 4), ('nonce', '00' * 12), ('timestamp', 1)):
            with self.subTest(field=field):
                env = json.loads(raw); env[field] = value
                with self.assertRaises((ValueError, PermissionError)):
                    self.b.decrypt_payload(json.dumps(env).encode())

    def test_legacy_policy_environment(self):
        with mock.patch.dict(os.environ, {'MEMORY_MCP_ALLOW_LEGACY': '0'}):
            transport = SecureTransport(self.b.pairing_mgr, b'test cluster token')
            self.assertFalse(transport.allow_legacy_receive)

    def test_blank_environment_values_fall_back_to_defaults(self):
        """Windows 移除使用者環境變數時可能留下空字串：空白值須視為未設定，採用預設值而非拋出例外。"""
        blanks = {k: '' for k in ('MEMORY_MCP_MESH_SEND_VERSION', 'MEMORY_MCP_ALLOW_UNTIMED_V2',
                                  'MEMORY_MCP_ALLOW_LEGACY', 'MEMORY_MCP_REPLAY_WINDOW_S')}
        with mock.patch.dict(os.environ, blanks):
            transport = SecureTransport(self.a.pairing_mgr, b'test cluster token')
        self.assertEqual(transport.send_version, '3')
        self.assertFalse(transport.allow_untimed)
        self.assertTrue(transport.allow_legacy_receive)
        self.assertEqual(transport.replay_window_s, 300)
        with mock.patch.dict(os.environ, {'MEMORY_MCP_MESH_SEND_VERSION': '  '}):
            self.assertEqual(SecureTransport(self.a.pairing_mgr, b'test cluster token').send_version, '3')

    def test_missing_cryptography_reports_clear_error(self):
        code = ("import sys; from pathlib import Path; sys.path.insert(0, 'scripts'); "
                "from memory_mcp_proxy import _load_mesh_support; "
                "print(_load_mesh_support(Path(sys.argv[1])) is None)")
        result = subprocess.run([sys.executable, '-S', '-c', code, self.temp.name],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0)
        self.assertIn('True', result.stdout)
        self.assertIn('P2P 無法啟動', result.stderr)
        self.assertIn('cryptography', result.stderr)

    def test_legacy_receive_can_be_disabled(self):
        data = json.dumps({'legacy': True}).encode()
        key = self.a.derive_session_key('BBBB2222')
        tag = hmac.new(key, data, hashlib.sha256).hexdigest()
        stream = hashlib.sha256(key + tag.encode()).digest()
        cipher = bytes(x ^ stream[i % len(stream)] for i, x in enumerate(data))
        legacy = json.dumps({'from':'AAAA1111','to':'BBBB2222','tag':tag,'cipher':cipher.hex()}).encode()
        self.b.allow_untimed = True
        self.assertEqual(self.b.decrypt_payload(legacy)[1], {'legacy': True})
        self.b.allow_legacy_receive = False
        with self.assertRaises(ValueError): self.b.decrypt_payload(legacy)
