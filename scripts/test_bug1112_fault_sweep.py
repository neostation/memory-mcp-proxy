"""依序注入單次檔案系統故障，檢查向量時鐘和檔案的恢復。"""
import hashlib
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest import mock

from mesh.daemon import MeshDaemon


def daemon(root):
    return MeshDaemon(cluster_token='test', security_root=root/'security', memory_root=root/'memory',
                      skills_root=root/'skills', agents_root=root, local_fingerprint='TEST0001', key_id='test')


class FaultSweepTests(unittest.TestCase):
    def test_replace_that_succeeds_then_raises_keeps_pending(self):
        import mesh.daemon as mod
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();path=root/'AGENTS.md';path.write_bytes(b'old');d=daemon(root)
            before=d._get_local_portable_manifest()['AGENTS.md'];link_fn=mod._link_no_clobber
            def link_then_fail(src,dst):
                link_fn(src,dst)
                if Path(dst)==path: raise OSError('injected after link')
            with mock.patch.object(mod,'_link_no_clobber',link_then_fail):
                with self.assertRaises(Exception):
                    d._apply_portable_with_clock('AGENTS.md',b'remote',{'TEST0001':1,'PEER':5},
                        {'sha256':before['sha256'],'vc':dict(before['vc'])},path,b'remote',lambda c:c())
            self.assertEqual(path.read_bytes(),b'remote')
            self.assertIn('pending',d._load_vector_clocks()['AGENTS.md'])
            self.assertEqual(d._get_local_portable_manifest()['AGENTS.md']['vc'],{'TEST0001':1,'PEER':5})

    def test_postreplace_stat_failure_preserves_pending(self):
        import mesh.daemon as mod
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();path=root/'AGENTS.md';path.write_bytes(b'old');d=daemon(root)
            before=d._get_local_portable_manifest()['AGENTS.md'];link_fn=mod._link_no_clobber;stat=Path.stat;after_replace=[False]
            def link_spy(src,dst):
                link_fn(src,dst)
                if Path(dst)==path:after_replace[0]=True
            def probe(target,*args,**kw):
                if target==path and after_replace[0]:
                    after_replace[0]=False
                    raise PermissionError('injected')
                return stat(target,*args,**kw)
            with mock.patch.object(mod,'_link_no_clobber',link_spy), mock.patch.object(Path,'stat',probe):
                with self.assertRaises(Exception):
                    d._apply_portable_with_clock('AGENTS.md',b'remote',{'TEST0001':1,'PEER':5},
                        {'sha256':before['sha256'],'vc':dict(before['vc'])},path,b'remote',lambda c:c())
            self.assertEqual(path.read_bytes(),b'remote')
            self.assertIn('pending',d._load_vector_clocks()['AGENTS.md'])
            self.assertEqual(d._get_local_portable_manifest()['AGENTS.md']['vc'],{'TEST0001':1,'PEER':5})

    def exercise(self, owner, name, fail_at):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve(); path=root/'AGENTS.md';path.write_bytes(b'old')
            d=daemon(root);before=d._get_local_portable_manifest()['AGENTS.md']; original=getattr(owner,name); count=[0]
            def injected(*args,**kw):
                count[0]+=1
                if count[0] == fail_at:
                    if owner is os and name == 'close': original(*args,**kw)
                    raise PermissionError('injected')
                return original(*args,**kw)
            with mock.patch.object(owner,name,new=injected):
                try: d._apply_portable_with_clock('AGENTS.md',b'remote',{'TEST0001':1,'PEER':5},
                          {'sha256':before['sha256'],'vc':dict(before['vc'])},path,b'remote',lambda commit:commit())
                except (OSError,RuntimeError): pass
            disk=path.read_bytes();self.assertIn(disk,(b'old',b'remote'))
            clocks=d._load_vector_clocks();record=clocks['AGENTS.md']
            if 'pending' not in record:
                self.assertEqual(record['sha256'],hashlib.sha256(disk).hexdigest()[:16],f'{name} call {fail_at}')
            after=d._get_local_portable_manifest()['AGENTS.md']
            if disk==b'remote': self.assertEqual(after['vc'],{'TEST0001':1,'PEER':5},f'{name} call {fail_at}')
            else: self.assertEqual(after['vc'],before['vc'],f'{name} call {fail_at}')
            leftovers=[p for p in root.rglob('*.tmp') if '.mesh-portable-' in p.name or '.mesh-clock-' in p.name]
            for temp in leftovers: os.utime(temp,(time.time()-90000,)*2)
            d._get_local_portable_manifest()
            self.assertFalse([p for p in leftovers if p.exists()],f'{name} call {fail_at}: stale temp')
            return count[0]

    def test_each_filesystem_call_failure(self):
        for owner,name in ((Path,'read_bytes'),(Path,'read_text'),(Path,'stat'),(Path,'unlink'),
                           (os,'open'),(os,'close'),(os,'stat'),(os,'lstat'),(os,'unlink'),(os,'replace'),(os,'fdopen'),
                           (tempfile,'mkstemp'),(MeshDaemon,'_save_vector_clocks')):
            total=self.exercise(owner,name,None)
            for k in range(1,total+1):
                with self.subTest(operation=name,call=k): self.exercise(owner,name,k)

    def test_each_write_and_flush_failure(self):
        for operation in ('write','flush'):
            for fail_at in range(1, 5):
                with self.subTest(operation=operation, call=fail_at), tempfile.TemporaryDirectory() as td:
                    root=Path(td).resolve(); path=root/'AGENTS.md';path.write_bytes(b'old')
                    d=daemon(root);before=d._get_local_portable_manifest()['AGENTS.md']; real=os.fdopen; count=[0]
                    class Wrapped:
                        def __init__(self, inner): self.inner=inner
                        def __enter__(self): self.inner.__enter__();return self
                        def __exit__(self,*args): return self.inner.__exit__(*args)
                        def __getattr__(self,name):
                            value=getattr(self.inner,name)
                            if name != operation: return value
                            def injected(*args,**kw):
                                count[0]+=1
                                if count[0]==fail_at: raise PermissionError('injected')
                                return value(*args,**kw)
                            return injected
                    with mock.patch('os.fdopen',side_effect=lambda *a,**kw:Wrapped(real(*a,**kw))):
                        try: d._apply_portable_with_clock('AGENTS.md',b'remote',{'TEST0001':1,'PEER':5},
                                  {'sha256':before['sha256'],'vc':dict(before['vc'])},path,b'remote',lambda c:c())
                        except (OSError,RuntimeError): pass
                    disk=path.read_bytes();self.assertIn(disk,(b'old',b'remote'))
                    after=d._get_local_portable_manifest()['AGENTS.md']
                    self.assertEqual(after['vc'], {'TEST0001':1,'PEER':5} if disk==b'remote' else before['vc'])

    def test_pending_recovery_write_failure_is_retryable(self):
        from memory.journal import journal_append_lock
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();path=root/'AGENTS.md';path.write_bytes(b'old');d=daemon(root)
            d._get_local_portable_manifest();clocks=d._load_vector_clocks()
            clocks['AGENTS.md']['pending']={'sha256':hashlib.sha256(b'remote').hexdigest()[:16],
                                             'vc':{'TEST0001':1,'PEER':5},'previous_missing':False}
            with journal_append_lock(d.vector_clock_file):d._save_vector_clocks(clocks)
            path.write_bytes(b'remote')
            with mock.patch.object(d,'_save_vector_clocks',side_effect=PermissionError('injected')):
                with self.assertRaises(PermissionError):d._get_local_portable_manifest()
            self.assertIn('pending',d._load_vector_clocks()['AGENTS.md'])
            self.assertEqual(d._get_local_portable_manifest()['AGENTS.md']['vc'],{'TEST0001':1,'PEER':5})

    def test_failed_clock_commit_and_failed_rollback_keep_pending(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();path=root/'AGENTS.md';path.write_bytes(b'old');d=daemon(root)
            before=d._get_local_portable_manifest()['AGENTS.md'];save=d._save_vector_clocks;replace=os.replace
            counts={'save':0,'target':0}
            def fail_save(*args,**kw):
                counts['save']+=1
                if counts['save']==2: raise PermissionError('clock commit')
                return save(*args,**kw)
            def fail_rollback(src,dst):
                if Path(dst)==path:
                    counts['target']+=1
                    if counts['target']==2: raise OSError('rollback')
                return replace(src,dst)
            with mock.patch.object(d,'_save_vector_clocks',fail_save), mock.patch('os.replace',fail_rollback):
                with self.assertRaises(OSError):
                    d._apply_portable_with_clock('AGENTS.md',b'remote',{'TEST0001':1,'PEER':5},
                        {'sha256':before['sha256'],'vc':dict(before['vc'])},path,b'remote',lambda c:c())
            self.assertEqual(path.read_bytes(),b'remote')
            self.assertIn('pending',d._load_vector_clocks()['AGENTS.md'])
            self.assertEqual(d._get_local_portable_manifest()['AGENTS.md']['vc'],{'TEST0001':1,'PEER':5})

    def test_normal_clock_update_failed_write_preserves_previous(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();path=root/'AGENTS.md';path.write_bytes(b'old');d=daemon(root)
            d._get_local_portable_manifest();before=d._load_vector_clocks()['AGENTS.md']
            with mock.patch.object(os,'replace',side_effect=OSError('injected')):
                with self.assertRaises(OSError):d._update_vector_clock_record('AGENTS.md',b'old',{'PEER':5})
            self.assertEqual(d._load_vector_clocks()['AGENTS.md'],before)
