"""PERF-02：跨 daemon 的雜湊與合併基準快取。"""
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from mesh.daemon import MeshDaemon


def daemon(root):
    return MeshDaemon(cluster_token='perf02-test-token', security_root=root/'security',
                      memory_root=root/'memory', skills_root=root/'skills',
                      agents_root=root, local_fingerprint='PERF02')


class TestPerf02Cache(unittest.TestCase):
    @mock.patch("mesh.daemon._CACHE_RACY_WINDOW_NS", 0)  # 驗證快取命中本身；racy 時間窗另有專測（LINUX-01）
    def test_cache_is_shared_and_invalidated(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td); path = root/'AGENTS.md'; path.write_text('alpha\n')
            a, b = daemon(root), daemon(root)
            first = a._get_local_portable_manifest()
            original = Path.read_bytes
            reads = []
            def read(p):
                reads.append(p); return original(p)
            with mock.patch.object(Path, 'read_bytes', autospec=True, side_effect=read):
                second = b._get_local_portable_manifest()
            self.assertEqual(first, second)
            self.assertNotIn(path, reads)
            before = path.stat(); path.write_text('bravo\n'); os.utime(path, ns=(before.st_atime_ns,before.st_mtime_ns))
            if os.name != 'nt':
                self.assertNotEqual(first['AGENTS.md']['sha256'], b._get_local_portable_manifest()['AGENTS.md']['sha256'])
            replacement = root/'swap'; replacement.write_text('charl\n'); os.utime(replacement, ns=(before.st_atime_ns,before.st_mtime_ns)); os.replace(replacement,path)
            self.assertEqual(b._get_local_portable_manifest()['AGENTS.md']['sha256'], __import__('hashlib').sha256(b'charl\n').hexdigest()[:16])

    def test_secret_switch_and_root_isolation(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); x=root/'a'; y=root/'b'; x.mkdir(); y.mkdir()
            (x/'AGENTS.md').write_text('public'); (y/'AGENTS.md').write_text('second')
            a,b=daemon(x),daemon(y)
            self.assertNotEqual(a._get_local_portable_manifest()['AGENTS.md']['sha256'],b._get_local_portable_manifest()['AGENTS.md']['sha256'])
            (x/'AGENTS.md').write_text('-----BEGIN PRIVATE KEY-----')
            self.assertNotIn('AGENTS.md',daemon(x)._get_local_portable_manifest())
            (x/'AGENTS.md').write_text('public')
            self.assertIn('AGENTS.md',daemon(x)._get_local_portable_manifest())

    def test_seed_cache_and_deleted_base(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); path=root/'AGENTS.md'; path.write_text('policy')
            a,b=daemon(root),daemon(root); manifest=a._get_local_portable_manifest()
            a._seed_identical_bases(manifest,manifest)
            base=a.sync_base_dir/'AGENTS.md'; self.assertTrue(base.exists())
            # 剛寫入的檔案在 racy 時間窗內不進快取；等穩定後再走一次才建立快取
            time.sleep(0.15); a._seed_identical_bases(manifest,manifest)
            with mock.patch.object(Path,'read_bytes',side_effect=AssertionError('cache should avoid reads')):
                b._seed_identical_bases(manifest,manifest)
            base.unlink(); b._seed_identical_bases(manifest,manifest)
            self.assertEqual(base.read_text(),'policy')
            base.write_text('broken')
            b._seed_identical_bases(manifest,manifest)
            self.assertEqual(base.read_text(),'policy')

    def test_concurrent_cache_access(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); (root/'AGENTS.md').write_text('hello')
            instances=[daemon(root) for _ in range(6)]; instances[0]._get_local_portable_manifest()
            errors=[]
            def run(d):
                try:
                    for _ in range(10): self.assertIn('AGENTS.md',d._get_local_portable_manifest())
                except Exception as e: errors.append(e)
            threads=[threading.Thread(target=run,args=(d,)) for d in instances]
            for t in threads:t.start()
            for t in threads:t.join()
            self.assertEqual(errors,[])

    def test_racy_same_size_rewrite_is_not_masked_by_cache(self):
        """LINUX-01：快取剛建立後，同一時間戳刻度內同大小改寫基準檔，下一次仍須偵測並修復（不得命中舊快取）。"""
        with tempfile.TemporaryDirectory() as td:
            root=Path(td); (root/'AGENTS.md').write_text('policy')
            a=daemon(root); manifest=a._get_local_portable_manifest()
            a._seed_identical_bases(manifest,manifest)
            base=a.sync_base_dir/'AGENTS.md'
            st=base.stat()
            base.write_text('broken')
            # 模擬時間戳刻度：把改寫後的時間戳設回與改寫前相同，大小與 inode 也相同
            os.utime(base, ns=(st.st_atime_ns, st.st_mtime_ns))
            a._seed_identical_bases(manifest,manifest)
            self.assertEqual(base.read_text(),'policy')


class TestPerf02Expiry(unittest.TestCase):
    def setUp(self):
        # 本類別驗證快取機制本身；racy 時間窗（LINUX-01）另有專門測試，這裡關閉以免剛寫入的檔案不進快取
        p = mock.patch("mesh.daemon._CACHE_RACY_WINDOW_NS", 0); p.start(); self.addCleanup(p.stop)

    def test_ttl_and_root_invalidation(self):
        import mesh.daemon as mesh
        with tempfile.TemporaryDirectory() as td:
            roots = [Path(td).resolve()/'a', Path(td).resolve()/'b']
            for root in roots:
                root.mkdir(); (root/'AGENTS.md').write_text('safe')
            clock = [1000.0]
            with mock.patch.object(mesh, '_cache_now', side_effect=lambda: clock[0]):
                ds = [daemon(r) for r in roots]
                for d in ds: d._get_local_portable_manifest()
                real = Path.read_bytes; reads = []
                def read(p): reads.append(p); return real(p)
                with mock.patch.object(Path, 'read_bytes', autospec=True, side_effect=read):
                    daemon(roots[0])._get_local_portable_manifest()
                    self.assertNotIn(roots[0]/'AGENTS.md', reads)
                    mesh.invalidate_manifest_cache(roots[0])
                    daemon(roots[0])._get_local_portable_manifest()
                    self.assertIn(roots[0]/'AGENTS.md', reads)
                    reads.clear(); daemon(roots[1])._get_local_portable_manifest()
                    self.assertNotIn(roots[1]/'AGENTS.md', reads)
                    clock[0] += mesh.MANIFEST_CACHE_TTL_SECONDS
                    daemon(roots[1])._get_local_portable_manifest()
                    self.assertIn(roots[1]/'AGENTS.md', reads)
                    reads.clear(); mesh.invalidate_manifest_cache()
                    daemon(roots[0])._get_local_portable_manifest()
                    self.assertIn(roots[0]/'AGENTS.md', reads)

    def test_windows_same_metadata_is_known_limit_until_ttl(self):
        import mesh.daemon as mesh
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve(); path=root/'AGENTS.md'
            secret=b'-----BEGIN PRIVATE KEY-----'; safe=b'x'*len(secret)
            path.write_bytes(safe); clock=[1000.0]
            win_sig=lambda st:(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns)
            with mock.patch.object(mesh,'_cache_now',side_effect=lambda: clock[0]), mock.patch.object(mesh,'_cache_file_signature',side_effect=win_sig):
                a=daemon(root); manifest=a._get_local_portable_manifest(); a._seed_identical_bases(manifest,manifest)
                stat=path.stat(); path.write_bytes(secret); os.utime(path,ns=(stat.st_atime_ns,stat.st_mtime_ns))
                # 已知限制：同大小且 mtime 還原，在 TTL 內可能保留舊狀態。
                self.assertIn('AGENTS.md',daemon(root)._get_local_portable_manifest())
                clock[0] += mesh.MANIFEST_CACHE_TTL_SECONDS
                self.assertNotIn('AGENTS.md',daemon(root)._get_local_portable_manifest())

    def test_seed_expires_and_inflight_write_cannot_repopulate(self):
        import mesh.daemon as mesh
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve(); (root/'AGENTS.md').write_text('policy'); clock=[1000.0]
            with mock.patch.object(mesh,'_cache_now',side_effect=lambda: clock[0]):
                a=daemon(root); manifest=a._get_local_portable_manifest(); a._seed_identical_bases(manifest,manifest)
                key=(str(root),'AGENTS.md'); token=mesh._cache_begin(mesh._shared_manifest_cache,key)
                mesh.invalidate_manifest_cache(root)
                mesh._shared_cache_put(mesh._shared_manifest_cache,key,('stale',),token)
                mesh._cache_end(mesh._shared_manifest_cache,key,token)
                self.assertIsNone(mesh._shared_cache_get(mesh._shared_manifest_cache,(str(root),'AGENTS.md')))
                a._seed_identical_bases(manifest,manifest)
                clock[0] += mesh.MANIFEST_CACHE_TTL_SECONDS
                reads=[]; real=Path.read_bytes
                def read(p): reads.append(p); return real(p)
                with mock.patch.object(Path,'read_bytes',autospec=True,side_effect=read):
                    a._seed_identical_bases(manifest,manifest)
                self.assertIn(root/'AGENTS.md',reads)
                self.assertIn(a.sync_base_dir/'AGENTS.md',reads)

    def test_full_rescan_validation_and_dry_run(self):
        from scripts.memory_mcp_proxy import MemoryProxyService, JSONRPCError, TOOL_DEFINITIONS
        self.assertIn('full_rescan', next(t for t in TOOL_DEFINITIONS if t['name'] == 'memory_sync')['inputSchema']['properties'])
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve(); (root/'conf').mkdir(); (root/'conf'/'home.key').write_text('testkey\n127.0.0.1\n')
            path = root/'AGENTS.md'; path.write_text('public')
            svc = MemoryProxyService(root, start_worker=False)
            try:
                with self.assertRaises(JSONRPCError) as caught: svc._tool_memory_sync({'full_rescan': 'yes'})
                self.assertEqual(caught.exception.code, -32602)
                svc._tool_memory_sync({'dry_run':True})
                real=Path.read_bytes; reads=[]
                def read(p): reads.append(p); return real(p)
                with mock.patch.object(Path,'read_bytes',autospec=True,side_effect=read):
                    svc._tool_memory_sync({'dry_run':True,'full_rescan':True})
                self.assertIn(path,reads)
            finally: svc.close()

class TestPerf02ConcurrentRegression(unittest.TestCase):
    def setUp(self):
        # 本類別驗證快取機制本身；racy 時間窗（LINUX-01）另有專門測試，這裡關閉以免剛寫入的檔案不進快取
        p = mock.patch("mesh.daemon._CACHE_RACY_WINDOW_NS", 0); p.start(); self.addCleanup(p.stop)

    def test_older_read_never_overwrites_newer_even_after_eviction(self):
        import mesh.daemon as mesh
        mesh.invalidate_manifest_cache(); key=('root','file'); cache=mesh._shared_manifest_cache
        old=mesh._cache_begin(cache,key); new=mesh._cache_begin(cache,key)
        try:
            mesh._shared_cache_put(cache,key,('new',),new)
            with mesh._shared_cache_lock: cache.pop(key)
            mesh._shared_cache_put(cache,key,('old',),old)
            self.assertIsNone(mesh._shared_cache_get(cache,key))
        finally:
            mesh._cache_end(cache,key,new); mesh._cache_end(cache,key,old)

    def test_inflight_ttl_counts_from_start(self):
        import mesh.daemon as mesh
        cache=mesh._shared_manifest_cache; key=('root','ttl'); clock=[0.0]
        mesh.invalidate_manifest_cache()
        with mock.patch.object(mesh,'_cache_now',side_effect=lambda:clock[0]):
            token=mesh._cache_begin(cache,key); clock[0]=601.0
            try:
                mesh._shared_cache_put(cache,key,('old',),token)
                self.assertIsNone(mesh._shared_cache_get(cache,key))
            finally: mesh._cache_end(cache,key,token)

    def test_seed_cache_rejects_older_read_and_invalidation(self):
        import mesh.daemon as mesh
        cache=mesh._shared_seed_cache; key=('base',str(Path('root').resolve()),'file');mesh.invalidate_manifest_cache()
        old=mesh._cache_begin(cache,key);new=mesh._cache_begin(cache,key)
        try:
            mesh._shared_cache_put(cache,key,('new',),new)
            mesh._shared_cache_put(cache,key,('old',),old)
            self.assertEqual(mesh._shared_cache_get(cache,key),('new',))
            mesh.invalidate_manifest_cache('root')
            mesh._shared_cache_put(cache,key,('old',),old)
            self.assertIsNone(mesh._shared_cache_get(cache,key))
        finally:
            mesh._cache_end(cache,key,new);mesh._cache_end(cache,key,old)

    def test_full_rescan_bypasses_repopulated_cache(self):
        import mesh.daemon as mesh
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();p=root/'AGENTS.md';p.write_text('aaaa');a=daemon(root)
            with mock.patch.object(mesh,'_cache_file_signature',side_effect=lambda st:(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns)):
                mesh.invalidate_manifest_cache(root);a._get_local_portable_manifest()
                st=p.stat();p.write_text('bbbb');os.utime(p,ns=(st.st_atime_ns,st.st_mtime_ns))
                a._force_manifest_rescan=True
                result=a._get_local_portable_manifest()
                self.assertEqual(result['AGENTS.md']['sha256'],__import__('hashlib').sha256(b'bbbb').hexdigest()[:16])

    def test_seed_does_not_write_from_stale_manifest(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();p=root/'AGENTS.md';p.write_text('aaaa');a=daemon(root)
            old=a._get_local_portable_manifest();p.write_text('bbbb')
            a._seed_identical_bases(old,old)
            self.assertFalse((a.sync_base_dir/'AGENTS.md').exists())

    def test_old_real_reader_cannot_overwrite_new_reader(self):
        import hashlib
        import mesh.daemon as mesh
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve(); path=root/'AGENTS.md';path.write_text('aaaa')
            a,b=daemon(root),daemon(root); ready=threading.Event();release=threading.Event();clock=[0.0]
            original=mesh._shared_cache_put
            def delayed(cache,key,value,token):
                if threading.current_thread().name=='old-reader' and cache is mesh._shared_manifest_cache:
                    ready.set();self.assertTrue(release.wait(10))
                return original(cache,key,value,token)
            with mock.patch.object(mesh,'_cache_now',side_effect=lambda:clock[0]), mock.patch.object(mesh,'_cache_file_signature',side_effect=lambda st:(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns)), mock.patch.object(mesh,'_shared_cache_put',side_effect=delayed):
                t=threading.Thread(target=a._get_local_portable_manifest,name='old-reader');t.start()
                try:
                    self.assertTrue(ready.wait(10));st=path.stat();path.write_text('bbbb');os.utime(path,ns=(st.st_atime_ns,st.st_mtime_ns));clock[0]=700
                    self.assertEqual(b._get_local_portable_manifest()['AGENTS.md']['sha256'],hashlib.sha256(b'bbbb').hexdigest()[:16])
                finally:
                    release.set();t.join(10)
                self.assertFalse(t.is_alive())
                self.assertEqual(daemon(root)._get_local_portable_manifest()['AGENTS.md']['sha256'],hashlib.sha256(b'bbbb').hexdigest()[:16])

    def test_full_rescan_repopulated_during_scan_dry_and_sync(self):
        import hashlib
        import mesh.daemon as mesh
        from scripts.memory_mcp_proxy import MemoryProxyService
        for dry in (True,False):
            with self.subTest(dry=dry), tempfile.TemporaryDirectory() as td:
                root=Path(td).resolve();(root/'conf').mkdir();(root/'conf'/'home.key').write_text('testkey\n127.0.0.1\n')
                path=root/'AGENTS.md';path.write_text('aaaa');svc=MemoryProxyService(root,start_worker=False);captured=[]
                original=mesh.MeshDaemon._get_local_portable_manifest
                triggered=[False]
                def interleaved(d,*args,**kwargs):
                    if d._force_manifest_rescan and not triggered[0]:
                        triggered[0]=True;other=daemon(root);original(other)
                        st=path.stat();path.write_text('bbbb');os.utime(path,ns=(st.st_atime_ns,st.st_mtime_ns))
                    result=original(d,*args,**kwargs)
                    if d._force_manifest_rescan: captured.append(result['AGENTS.md']['sha256'])
                    return result
                orig_make=svc.p2p._make_daemon
                def make(*args,**kwargs):
                    d=orig_make(*args,**kwargs)
                    if not dry:
                        d.discover_peers=lambda **kw:{'BBBB2222':{'ip':'127.0.0.1','sync_port':1}}
                        d.sync_with_peer=lambda *a: bool(d._get_local_portable_manifest()) and False
                    return d
                try:
                    with mock.patch.object(mesh,'_cache_file_signature',side_effect=lambda st:(st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns)), mock.patch.object(mesh.MeshDaemon,'_get_local_portable_manifest',new=interleaved), mock.patch.object(svc.p2p,'_make_daemon',side_effect=make):
                        svc._tool_memory_sync({'dry_run':dry,'full_rescan':True,'timeout':0.2})
                    self.assertTrue(triggered[0]);self.assertIn(hashlib.sha256(b'bbbb').hexdigest()[:16],captured)
                finally:svc.close()

if __name__ == '__main__': unittest.main()
