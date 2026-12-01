"""PERF-02：跨 daemon 的雜湊與合併基準快取。"""
import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from mesh.daemon import MeshDaemon


def daemon(root):
    return MeshDaemon(cluster_token='perf02-test-token', security_root=root/'security',
                      memory_root=root/'memory', skills_root=root/'skills',
                      agents_root=root, local_fingerprint='PERF02')


class TestPerf02Cache(unittest.TestCase):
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

class TestPerf02Expiry(unittest.TestCase):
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
                generation=mesh._cache_generation(); mesh.invalidate_manifest_cache(root)
                mesh._shared_cache_put(mesh._shared_manifest_cache,(str(root),'AGENTS.md'),('stale',),generation)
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

if __name__ == '__main__': unittest.main()
