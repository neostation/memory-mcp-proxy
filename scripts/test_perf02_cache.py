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

if __name__ == '__main__': unittest.main()
