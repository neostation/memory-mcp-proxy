"""BUG-13：來源檔不可讀需去敏回報，其他檔案仍可同步。"""
import hashlib
import os
import socket
import threading
from pathlib import Path
from unittest import TestCase, mock
import scripts.test_bug09_sync_delivery as fixtures
from scripts.memory_mcp_proxy import _report_partial, render_sync_progress, SyncJobRunner, SyncProgress, BackgroundP2PSyncManager


class TestSourceUnreadable(TestCase):
    def setUp(self):
        self.fixture=fixtures.TestSyncDelivery();self.fixture.setUp();self.addCleanup(self.fixture.doCleanups)
        self.sender,self.receiver=self.fixture.nodes;self.a,self.b=self.fixture.roots

    def test_unreadable_then_recovered(self):
        blocked=self.a/'rules'/'secret-name.md'; blocked.parent.mkdir(parents=True)
        blocked.write_text('synthetic'); good=self.a/'rules'/'good.md';good.write_text('good')
        orig=Path.read_bytes
        def read(p):
            if p.resolve()==blocked.resolve():raise PermissionError('private details')
            return orig(p)
        with mock.patch.object(Path,'read_bytes',read):
            self.assertTrue(self.fixture.sync())
        st=self.sender.last_sync_stats
        self.assertEqual(st['source_unreadable'],1);self.assertTrue((self.b/'rules'/'good.md').exists())
        self.assertFalse((self.b/'rules'/'secret-name.md').exists())
        self.assertEqual(st['source_unreadable_files'][0]['path_hash'],hashlib.sha256(b'rules/secret-name.md').hexdigest())
        report={'ok':True,'synced_peers':[{'fingerprint':'TEST','stats':st}]}
        self.assertEqual(_report_partial(report),'files_incomplete')
        text=render_sync_progress(report);self.assertIn('1',text);self.assertNotIn('secret-name',text);self.assertNotIn('private details',text)
        class P2P:
            progress=SyncProgress()
            def sync_now(self, **kwargs):return report
        p=P2P();SyncJobRunner(p).run({},background=False)
        self.assertEqual(p.progress.snapshot()['state'],'partial')
        self.assertEqual(p.progress.snapshot()['error'],'files_incomplete')
        self.assertTrue(self.fixture.sync());self.assertEqual(self.sender.last_sync_stats['source_unreadable'],0)
        self.assertEqual((self.b/'rules'/'secret-name.md').read_text(),'synthetic')

    def test_missing_file_is_not_unreadable(self):
        missing=self.a/'rules'/'gone.md';missing.parent.mkdir(parents=True);missing.write_text('gone')
        orig=Path.read_bytes
        def read(p):
            if p.resolve()==missing.resolve():raise FileNotFoundError('gone')
            return orig(p)
        with mock.patch.object(Path,'read_bytes',read):self.sender._get_local_portable_manifest()
        self.assertEqual(self.sender.last_sync_stats['source_unreadable'],0)

    def test_directory_unreadable_is_reported(self):
        p=self.a/'rules'/'private-dir';p.mkdir(parents=True);(p/'x.md').write_text('x')
        real=os.scandir
        def scan(path):
            if Path(path).resolve()==p.resolve():raise PermissionError('private path')
            return real(path)
        with mock.patch('os.scandir',scan):self.sender._get_local_portable_manifest()
        self.assertEqual(self.sender.last_sync_stats['source_unreadable'],1)

    def test_root_stat_failure_is_reported_without_path(self):
        root=self.sender.agents_root;real=Path.stat
        def info(path,*args,**kwargs):
            if path==root:raise PermissionError('private root')
            return real(path,*args,**kwargs)
        with mock.patch.object(Path,'stat',info):self.sender._get_local_portable_manifest()
        self.assertEqual(self.sender.last_sync_stats['source_unreadable'],1)
        self.assertNotIn('private root',str(self.sender.last_sync_stats))

    def test_chmod_unreadable_is_reported(self):
        p=self.a/'rules'/'chmod.md';p.parent.mkdir(parents=True);p.write_text('x');p.chmod(0)
        try:
            if os.access(p,os.R_OK):self.skipTest('platform/user can read chmod 000')
            self.sender._get_local_portable_manifest()
            self.assertEqual(self.sender.last_sync_stats['source_unreadable'],1)
        finally:p.chmod(0o600)

    def test_generic_io_error_does_not_leak_or_skip_other_files(self):
        p=self.a/'rules'/'private.md';p.parent.mkdir(parents=True);p.write_text('secret value')
        good=self.a/'rules'/'good.md';good.write_text('good');orig=Path.read_bytes
        def read(path):
            if path.resolve()==p.resolve():raise OSError('private.md secret value')
            return orig(path)
        with mock.patch.object(Path,'read_bytes',read):self.assertTrue(self.fixture.sync())
        self.assertTrue((self.b/'rules'/'good.md').exists())
        st=self.sender.last_sync_stats;self.assertEqual(st['source_unreadable_files'][0]['error_type'],'OSError')
        self.assertNotIn('private.md',str(st));self.assertNotIn('secret value',str(st))

    def test_many_unreadable_files_are_counted_by_relative_path(self):
        for folder in ('one','two'):
            p=self.a/'rules'/folder/'same.md';p.parent.mkdir(parents=True);p.write_text('synthetic')
        orig=Path.read_bytes
        def read(path):
            if path.name=='same.md':raise OSError('synthetic')
            return orig(path)
        with mock.patch.object(Path,'read_bytes',read):self.sender._get_local_portable_manifest()
        st=self.sender.last_sync_stats;self.assertEqual(st['source_unreadable'],2)
        self.assertEqual(len({x['path_hash'] for x in st['source_unreadable_files']}),2)

    @mock.patch("mesh.daemon._CACHE_RACY_WINDOW_NS", 0)  # 驗證快取命中本身；racy 時間窗另有專測（LINUX-01）
    def test_cached_file_not_needed_is_not_read_or_reported(self):
        p=self.a/'rules'/'cached.md';p.parent.mkdir(parents=True);p.write_text('x')
        self.assertTrue(self.fixture.sync());self.assertTrue(self.fixture.sync());orig=Path.read_bytes;calls=[0]
        def read(path):
            if path.resolve()==p.resolve():calls[0]+=1;raise PermissionError('private')
            return orig(path)
        with mock.patch.object(Path,'read_bytes',read):self.assertTrue(self.fixture.sync())
        self.assertEqual(calls[0],0);self.assertEqual(self.sender.last_sync_stats['source_unreadable'],0)

    def test_cached_file_needed_but_package_unreadable_is_partial(self):
        p=self.a/'rules'/'cached.md';p.parent.mkdir(parents=True);p.write_text('x')
        self.sender._get_local_portable_manifest();orig=Path.read_bytes
        def read(path):
            if path.resolve()==p.resolve():raise PermissionError('private')
            return orig(path)
        with mock.patch.object(Path,'read_bytes',read):self.assertTrue(self.fixture.sync())
        st=self.sender.last_sync_stats;self.assertEqual(st['source_unreadable'],1)
        self.assertEqual(_report_partial({'ok':True,'synced_peers':[{'stats':st}]}),'files_incomplete')
        self.assertFalse((self.b/'rules'/'cached.md').exists())

    def test_package_read_error_keeps_other_files(self):
        bad=self.a/'rules'/'bad.md';bad.parent.mkdir(parents=True);bad.write_text('bad')
        good=self.a/'rules'/'good.md';good.write_text('good');orig=Path.read_bytes;count=[0]
        def read(path):
            if path.resolve()==bad.resolve():
                count[0]+=1
                if count[0]>1:raise PermissionError('private')
            return orig(path)
        with mock.patch.object(Path,'read_bytes',read):self.assertTrue(self.fixture.sync())
        self.assertTrue((self.b/'rules'/'good.md').exists());self.assertFalse((self.b/'rules'/'bad.md').exists())
        self.assertEqual(self.sender.last_sync_stats['source_unreadable'],1)

    def test_disappearing_during_packaging_does_not_fail_other_files(self):
        gone=self.a/'rules'/'gone.md';gone.parent.mkdir(parents=True);gone.write_text('gone')
        good=self.a/'rules'/'good.md';good.write_text('good');orig=Path.read_bytes;count=[0]
        def read(path):
            if path.resolve()==gone.resolve():
                count[0]+=1
                if count[0]>1:
                    path.unlink();raise FileNotFoundError('gone')
            return orig(path)
        with mock.patch.object(Path,'read_bytes',read):self.assertTrue(self.fixture.sync())
        self.assertEqual(self.sender.last_sync_stats['source_unreadable'],0)
        self.assertTrue((self.b/'rules'/'good.md').exists())

    def test_package_path_resolution_error_keeps_other_files(self):
        bad=self.a/'rules'/'bad.md';bad.parent.mkdir(parents=True);bad.write_text('bad')
        good=self.a/'rules'/'good.md';good.write_text('good');orig=self.sender._resolve_local_portable_path
        def resolve(rel):
            if rel=='rules/bad.md':raise PermissionError('private')
            return orig(rel)
        with mock.patch.object(self.sender,'_resolve_local_portable_path',resolve):self.assertTrue(self.fixture.sync())
        self.assertTrue((self.b/'rules'/'good.md').exists())
        self.assertEqual(self.sender.last_sync_stats['source_unreadable'],1)

    def test_passive_device_reports_local_sources(self):
        p=self.b/'rules'/'not-readable.md';p.parent.mkdir(parents=True);p.write_text('synthetic')
        manager=BackgroundP2PSyncManager(self.b,layer1_lock=threading.Lock())
        listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen();port=listener.getsockname()[1]
        def serve():
            conn,addr=listener.accept();manager._handle_incoming_sync(conn,addr);listener.close()
        orig=Path.read_bytes
        def read(path):
            if path.resolve()==p.resolve():raise PermissionError('private')
            return orig(path)
        with mock.patch.object(manager,'_load_group_specs',return_value=([{}],None)), \
             mock.patch.object(manager,'_make_daemon',return_value=self.receiver), mock.patch.object(Path,'read_bytes',read):
            t=threading.Thread(target=serve);t.start();self.assertTrue(self.sender.sync_with_peer('127.0.0.1',port,'BBBB2222'));t.join(15)
        self.assertFalse(t.is_alive());self.assertEqual(manager.source_unreadable['count'],1)
        self.assertNotIn('not-readable',str(manager.source_unreadable))

    def test_passive_cached_file_needed_but_package_unreadable(self):
        p=self.b/'rules'/'passive.md';p.parent.mkdir(parents=True);p.write_text('synthetic')
        good=self.b/'rules'/'good.md';good.write_text('good');self.receiver._get_local_portable_manifest()
        manager=BackgroundP2PSyncManager(self.b,layer1_lock=threading.Lock())
        listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen();port=listener.getsockname()[1]
        def serve():
            conn,addr=listener.accept();manager._handle_incoming_sync(conn,addr);listener.close()
        orig=Path.read_bytes
        def read(path):
            if path.resolve()==p.resolve():raise PermissionError('private')
            return orig(path)
        with mock.patch.object(manager,'_load_group_specs',return_value=([{}],None)), \
             mock.patch.object(manager,'_make_daemon',return_value=self.receiver), mock.patch.object(Path,'read_bytes',read):
            t=threading.Thread(target=serve);t.start();self.assertTrue(self.sender.sync_with_peer('127.0.0.1',port,'BBBB2222'));t.join(15)
        self.assertFalse(t.is_alive());self.assertEqual(manager.source_unreadable['count'],1)
        self.assertTrue((self.a/'rules'/'good.md').exists());self.assertFalse((self.a/'rules'/'passive.md').exists())
