import base64
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

from mesh.daemon import MeshDaemon
from memory.journal import journal_append_lock


def daemon(root):
    return MeshDaemon(cluster_token='test', security_root=root/'security', memory_root=root/'memory', skills_root=root/'skills', agents_root=root, local_fingerprint='TEST0001', key_id='test')


class RecoveryTests(unittest.TestCase):
    def test_pending_before_replace_preserves_old(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve(); target=root/'AGENTS.md'; target.write_text('old')
            d=daemon(root); before=d._get_local_portable_manifest()['AGENTS.md']['vc']
            code='''import os,sys\nfrom pathlib import Path\nfrom mesh.daemon import MeshDaemon\nr=Path(sys.argv[1]); d=MeshDaemon(cluster_token="test", security_root=r/"security", memory_root=r/"memory", skills_root=r/"skills", agents_root=r, local_fingerprint="TEST0001", key_id="test")\np=r/"AGENTS.md"; rec=d._load_vector_clocks()["AGENTS.md"]\ndef crash(commit): os._exit(77)\nd._apply_portable_with_clock("AGENTS.md", b"remote", {"PEER":5}, rec, p, b"remote", crash)\n'''
            p=subprocess.run([sys.executable,'-c',code,str(root)],cwd=Path(__file__).resolve().parent.parent)
            self.assertEqual(p.returncode,77)
            self.assertEqual(d._get_local_portable_manifest()['AGENTS.md']['vc'],before)
            self.assertEqual(target.read_text(),'old')

    def test_pending_external_edit_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve(); target=root/'AGENTS.md'; target.write_text('old')
            d=daemon(root); d._get_local_portable_manifest()
            record=d._load_vector_clocks();record['AGENTS.md']['pending']={'sha256':'not-the-current-hash','vc':{'PEER':5},'previous_missing':False}
            with journal_append_lock(d.vector_clock_file): d._save_vector_clocks(record)
            target.write_text('external')
            m=d._get_local_portable_manifest()['AGENTS.md']
            self.assertEqual(target.read_text(),'external');self.assertEqual(m['vc'],{'TEST0001':2})

    def test_pending_cleanup_only_aged_own_temporary_files(self):
        import time
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve(); target=root/'AGENTS.md';target.write_text('old')
            d=daemon(root);d._get_local_portable_manifest();record=d._load_vector_clocks()
            record['AGENTS.md']['pending']={'sha256':'new','vc':{'PEER':1},'previous_missing':False}
            with journal_append_lock(d.vector_clock_file): d._save_vector_clocks(record)
            old=root/'.AGENTS.md.mesh-portable-old.tmp';old.write_text('old')
            fresh=root/'.AGENTS.md.mesh-portable-fresh.tmp';fresh.write_text('fresh')
            other=root/'.AGENTS.md.other.tmp';other.write_text('other')
            os.utime(old,(time.time()-90000,)*2);os.utime(other,(time.time()-90000,)*2)
            d._get_local_portable_manifest()
            self.assertFalse(old.exists());self.assertTrue(fresh.exists());self.assertTrue(other.exists())
            # 即使已完成時鐘轉正，崩潰殘留仍會在後續掃描清除。
            old.write_text('old');os.utime(old,(time.time()-90000,)*2)
            d._get_local_portable_manifest()
            self.assertFalse(old.exists());self.assertTrue(other.exists())

    def test_pending_cannot_follow_replaced_parent_symlink(self):
        with tempfile.TemporaryDirectory() as td, tempfile.TemporaryDirectory() as outside:
            root=Path(td).resolve(); rules=root/'rules';rules.mkdir(); target=rules/'x.md';target.write_text('old')
            d=daemon(root);d._get_local_portable_manifest();record=d._load_vector_clocks()
            record['rules/x.md']['pending']={'sha256':'new','vc':{'PEER':1},'previous_missing':False}
            with journal_append_lock(d.vector_clock_file): d._save_vector_clocks(record)
            target.unlink();rules.rmdir()
            try: rules.symlink_to(Path(outside),target_is_directory=True)
            except OSError: self.skipTest('symlink unavailable')
            with self.assertRaises(Exception): d._get_local_portable_manifest()

    def test_legacy_packet_without_clock_is_applied_with_clock(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve(); target=root/'AGENTS.md';target.write_text('old')
            d=daemon(root); manifest=d._get_local_portable_manifest()
            buf=io.BytesIO()
            with zipfile.ZipFile(buf,'w') as z: z.writestr('AGENTS.md','remote')
            result=d._unpack_portable_files_server(base64.b64encode(buf.getvalue()).decode(),None,return_details=True,expected_manifest=manifest)
            self.assertEqual(result['applied'],1);self.assertEqual(target.read_text(),'remote')
            self.assertEqual(d._get_local_portable_manifest()['AGENTS.md']['vc'],{'TEST0001':2})

    def test_error_code_survives_progress(self):
        from scripts.memory_mcp_proxy import SyncProgress, SyncJobRunner
        from mesh.daemon import ManifestUnstableError
        class P2P:
            progress=SyncProgress()
            last_error=None
            def sync_now(self, **kw): raise ManifestUnstableError()
        p=P2P();result=SyncJobRunner(p).run({},background=False)
        self.assertEqual(result['error'],'manifest_unstable')
        self.assertEqual(p.progress.snapshot()['error'],'manifest_unstable')
        self.assertEqual(p.last_error,'manifest_unstable')

    def test_continuous_change_fails_closed(self):
        import mesh.daemon as mod
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve(); target=root/'AGENTS.md'; target.write_text('base')
            d=daemon(root); real=mod.journal_append_lock; n=[0]
            from contextlib import contextmanager
            @contextmanager
            def changed(path):
                n[0]+=1
                if n[0]>1: target.write_text('x'*n[0])
                with real(path): yield
            with mock.patch.object(mod,'journal_append_lock',changed):
                with self.assertRaisesRegex(Exception,'manifest_unstable'):
                    d._get_local_portable_manifest()

    def test_crash_after_replace_recovers_remote_clock(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve(); target=root/'AGENTS.md'; target.write_text('old')
            d=daemon(root); d._get_local_portable_manifest()
            code='''import os,sys\nfrom pathlib import Path\nfrom mesh.daemon import MeshDaemon\nr=Path(sys.argv[1]); d=MeshDaemon(cluster_token="test", security_root=r/"security", memory_root=r/"memory", skills_root=r/"skills", agents_root=r, local_fingerprint="TEST0001", key_id="test")\np=r/"AGENTS.md"; rec=d._load_vector_clocks()["AGENTS.md"]\ndef crash(commit):\n commit(); os._exit(77)\nd._apply_portable_with_clock("AGENTS.md", b"remote", {"PEER":5}, rec, p, b"remote", crash)\n'''
            proc=subprocess.run([sys.executable,'-c',code,str(root)],cwd=Path(__file__).resolve().parent.parent)
            self.assertEqual(proc.returncode,77)
            self.assertEqual(d._get_local_portable_manifest()['AGENTS.md']['vc'],{'PEER':5})

    def test_crash_after_clock_commit_retains_remote_clock(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve(); target=root/'AGENTS.md'; target.write_text('old')
            d=daemon(root);d._get_local_portable_manifest()
            code='''import os,sys\nfrom pathlib import Path\nfrom mesh.daemon import MeshDaemon\nr=Path(sys.argv[1]); d=MeshDaemon(cluster_token="test", security_root=r/"security", memory_root=r/"memory", skills_root=r/"skills", agents_root=r, local_fingerprint="TEST0001", key_id="test")\np=r/"AGENTS.md"; rec=d._load_vector_clocks()["AGENTS.md"]; save=d._save_vector_clocks; n=[0]\ndef crash(clocks,**kw):\n save(clocks,**kw); n[0]+=1\n if n[0]==2: os._exit(77)\nd._save_vector_clocks=crash\nd._apply_portable_with_clock("AGENTS.md", b"remote", {"PEER":5}, rec, p, b"remote", lambda commit:commit())\n'''
            proc=subprocess.run([sys.executable,'-c',code,str(root)],cwd=Path(__file__).resolve().parent.parent)
            self.assertEqual(proc.returncode,77)
            self.assertEqual(d._get_local_portable_manifest()['AGENTS.md']['vc'],{'PEER':5})

    def test_legacy_packet_rejects_clock_changed_since_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve(); target=root/'AGENTS.md';target.write_text('old')
            d=daemon(root); manifest=d._get_local_portable_manifest()
            d._update_vector_clock_record('AGENTS.md',b'old',{'OTHER':7})
            buf=io.BytesIO()
            with zipfile.ZipFile(buf,'w') as z: z.writestr('AGENTS.md','remote')
            result=d._unpack_portable_files_server(base64.b64encode(buf.getvalue()).decode(),None,return_details=True,expected_manifest=manifest)
            self.assertEqual(result['failed_count'],1);self.assertEqual(target.read_text(),'old')
            buf=io.BytesIO()
            with zipfile.ZipFile(buf,'w') as z: z.writestr('AGENTS.md','old')
            result=d._unpack_portable_files_server(base64.b64encode(buf.getvalue()).decode(),None,return_details=True,expected_manifest=manifest)
            self.assertEqual(result['failed_count'],1);self.assertEqual(result['skipped'],0)
