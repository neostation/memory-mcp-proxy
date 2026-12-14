import contextlib
import hashlib
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Lock
from unittest import TestCase, mock
from memory.journal import journal_append_lock
import scripts.test_bug09_sync_delivery as fixtures
from scripts.memory_mcp_proxy import BackgroundP2PSyncManager


class TestBug13PendingState(TestCase):
    def test_pending_unreadable_does_not_block_other_file_or_leak(self):
        f=fixtures.TestSyncDelivery();f.setUp();self.addCleanup(f.doCleanups)
        a,b=f.roots;p=a/'rules'/'private-name.md';p.parent.mkdir(parents=True);p.write_bytes(b'old')
        (a/'rules'/'good.md').write_bytes(b'good');d=f.nodes[0];d._get_local_portable_manifest();clocks=d._load_vector_clocks()
        clocks['rules/private-name.md']['pending']={'sha256':hashlib.sha256(b'remote').hexdigest()[:16], 'vc':{'REMOTE':1},'previous_missing':False}
        with journal_append_lock(d.vector_clock_file):d._save_vector_clocks(clocks)
        original=Path.read_bytes;output=io.StringIO()
        def read(path):
            if path.resolve()==p.resolve():raise PermissionError(13,'private',str(p))
            return original(path)
        with mock.patch.object(Path,'read_bytes',read),contextlib.redirect_stdout(output),contextlib.redirect_stderr(output):
            self.assertTrue(f.sync())
        self.assertTrue((b/'rules'/'good.md').exists());self.assertFalse((b/'rules'/'private-name.md').exists())
        self.assertEqual(d.last_sync_stats['source_unreadable'],1)
        self.assertIn('pending',d._load_vector_clocks()['rules/private-name.md'])
        self.assertNotIn('private-name',output.getvalue())
        self.assertTrue(f.sync());self.assertNotIn('pending',d._load_vector_clocks()['rules/private-name.md'])

    def test_auto_status_tracks_latest_scan_and_time(self):
        with TemporaryDirectory() as td:
            m=BackgroundP2PSyncManager(Path(td),layer1_lock=Lock());d=mock.Mock();d.pairing_mgr.local_fingerprint='BBBB2222'
            d.discover_peers.return_value={'AAAA1111':{'ip':'127.0.0.1','sync_port':1234}};d.sync_with_peer.return_value=True
            d.last_sync_stats={'source_unreadable':1,'source_unreadable_files':[{'path_hash':'a'*64,'error_type':'PermissionError'}], 'source_scan_at':'2026-12-03T12:00:00Z'}
            d.replay_engine.replay_all_journals.return_value={}
            with mock.patch.object(m,'_load_group_specs',return_value=([{'hosts':[]}],None)),mock.patch.object(m,'_make_daemon',return_value=d):
                m._run_auto_sync_pass();self.assertEqual(m.source_unreadable['count'],1)
                self.assertRegex(m.source_unreadable['last_scan_at'],r'^\d{4}-\d\d-\d\dT.*Z$')
                d.last_sync_stats={'source_unreadable':0,'source_unreadable_files':[],'source_scan_at':'2026-12-03T12:01:00Z'};m._last_sync_times.clear();m._synced_states.clear();m._run_auto_sync_pass()
                self.assertEqual(m.source_unreadable['count'],0)
                before=dict(m.source_unreadable);d.last_sync_stats={'source_unreadable':0,'source_unreadable_files':[],'source_scan_at':None}
                m._last_sync_times.clear();m._synced_states.clear();m._run_auto_sync_pass();self.assertEqual(m.source_unreadable,before)

    def test_pending_unreadable_cannot_be_overwritten_by_clock_update(self):
        with TemporaryDirectory() as td:
            root=Path(td).resolve();path=root/'AGENTS.md';path.write_bytes(b'old')
            from mesh.daemon import MeshDaemon, VectorClockConflictError
            d=MeshDaemon(cluster_token='test',security_root=root/'security',memory_root=root/'memory',skills_root=root/'skills',agents_root=root,local_fingerprint='TEST0001',key_id='test');d._get_local_portable_manifest();clocks=d._load_vector_clocks()
            clocks['AGENTS.md']['pending']={'sha256':hashlib.sha256(b'new').hexdigest()[:16],'vc':{'R':1},'previous_missing':False}
            with journal_append_lock(d.vector_clock_file):d._save_vector_clocks(clocks)
            original=Path.read_bytes
            def read(p):
                if p==path:raise PermissionError(13,'private',str(path))
                return original(p)
            with mock.patch.object(Path,'read_bytes',read):
                with self.assertRaises(VectorClockConflictError):d._update_vector_clock_record('AGENTS.md',b'other',{'R':2},expected_record=clocks['AGENTS.md'])
            self.assertIn('pending',d._load_vector_clocks()['AGENTS.md']);self.assertEqual(path.read_bytes(),b'old')

    def test_dry_run_scan_updates_status(self):
        with TemporaryDirectory() as td:
            m=BackgroundP2PSyncManager(Path(td),layer1_lock=Lock());d=mock.Mock()
            d.pairing_mgr.local_fingerprint='TEST0001';d.pairing_mgr.load_trusted_devices.return_value={}
            d._get_local_portable_manifest.return_value={};d._get_local_skills_manifest.return_value={}
            d.last_sync_stats={'source_unreadable':1,'source_unreadable_files':[], 'source_scan_at':'2026-12-03T12:00:00Z'}
            m._mesh={'_perf_call':lambda root,side,step,fn,*args,**kw:fn(*args,**kw)}
            with mock.patch.object(m,'_make_daemon',return_value=d):
                result=m._sync_single_group({'name':'test'},dry_run=True,timeout=1,peer=None,discovery_port_override=None)
            self.assertTrue(result['ok']);self.assertEqual(m.source_unreadable['count'],1)

    def test_one_unreadable_pending_does_not_block_another_pending(self):
        with TemporaryDirectory() as td:
            root=Path(td).resolve();a=root/'rules'/'a.md';b=root/'rules'/'b.md';a.parent.mkdir();a.write_bytes(b'old-a');b.write_bytes(b'old-b')
            from mesh.daemon import MeshDaemon
            d=MeshDaemon(cluster_token='test',security_root=root/'security',memory_root=root/'memory',skills_root=root/'skills',agents_root=root,local_fingerprint='TEST0001',key_id='test');d._get_local_portable_manifest();clocks=d._load_vector_clocks()
            for rel in ('rules/a.md','rules/b.md'):clocks[rel]['pending']={'sha256':hashlib.sha256(b'new').hexdigest()[:16],'vc':{'R':1},'previous_missing':False}
            b.write_bytes(b'new')
            with journal_append_lock(d.vector_clock_file):d._save_vector_clocks(clocks)
            original=Path.read_bytes
            def read(p):
                if p==a:raise PermissionError(13,'private',str(a))
                return original(p)
            with mock.patch.object(Path,'read_bytes',read):manifest=d._get_local_portable_manifest()
            self.assertNotIn('rules/a.md',manifest);self.assertEqual(manifest['rules/b.md']['vc'],{'R':1})
            clocks=d._load_vector_clocks();self.assertIn('pending',clocks['rules/a.md']);self.assertNotIn('pending',clocks['rules/b.md'])

    def test_output_is_bounded_for_10000_failures(self):
        with TemporaryDirectory() as td:
            root=Path(td).resolve();rules=root/'rules';rules.mkdir()
            for i in range(10000):(rules/f'{i}.md').write_bytes(b'x')
            from mesh.daemon import MeshDaemon
            d=MeshDaemon(cluster_token='test',security_root=root/'security',memory_root=root/'memory',skills_root=root/'skills',agents_root=root,local_fingerprint='TEST0001',key_id='test');orig=Path.read_bytes
            def read(path):
                if path.parent==rules:raise PermissionError(13,'private',str(path))
                return orig(path)
            with mock.patch.object(Path,'read_bytes',read):d._get_local_portable_manifest()
            s=d.last_sync_stats;self.assertEqual(s['source_unreadable'],10000)
            self.assertLessEqual(len(s['source_unreadable_files']),100);self.assertTrue(s['source_unreadable_truncated'])
            self.assertLess(len(json.dumps(s).encode()),65536);self.assertNotIn('0.md',json.dumps(s))
