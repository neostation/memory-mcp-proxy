"""測試狀態改變前失敗與已生效後回報失敗的混合情境。"""
import hashlib
import itertools
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from scripts.test_bug1112_fault_sweep import daemon


class FaultModeTests(unittest.TestCase):
    def run_case(self, failures):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();target=root/'AGENTS.md';target.write_bytes(b'old')
            d=daemon(root);before=d._get_local_portable_manifest()['AGENTS.md']; real=os.replace; count=[0]
            def replace(src,dst):
                count[0]+=1;mode=failures.get(count[0])
                if mode=='before':raise OSError('before')
                real(src,dst)
                if mode=='after':raise OSError('after')
            with mock.patch('os.replace',replace):
                try:d._apply_portable_with_clock('AGENTS.md',b'remote',{'TEST0001':1,'PEER':5},
                    {'sha256':before['sha256'],'vc':dict(before['vc'])},target,b'remote',lambda c:c())
                except (OSError,RuntimeError):pass
            record=d._load_vector_clocks()['AGENTS.md']
            # 不變條件（恢復前）：目標內容（目標不存在時看 disp）與時鐘 sha 一致，否則時鐘必有 pending
            if target.exists():
                pre_disk=target.read_bytes()
            else:
                disps=list(root.glob('.AGENTS.md.mesh-disp-*.tmp'))
                self.assertEqual(len(disps), 1, f'目標不存在且無唯一 disp: {failures}')
                pre_disk=disps[0].read_bytes()
            self.assertIn(pre_disk,(b'old',b'remote'),str(failures))
            if 'pending' not in record:
                self.assertEqual(record['sha256'],hashlib.sha256(pre_disk).hexdigest()[:16],str(failures))
            actual=d._get_local_portable_manifest()['AGENTS.md']['vc']
            disk=target.read_bytes();self.assertIn(disk,(b'old',b'remote'))
            self.assertEqual(actual,{'TEST0001':1,'PEER':5} if disk==b'remote' else before['vc'],str(failures))
            return count[0]

    def test_final_clock_replace_effect_then_rollback_fails(self):
        # normal replace sequence: pending clock, file, final clock, rollback file, rollback clock
        self.run_case({3:'after',5:'before'})

    def test_failed_final_write_then_readback_failure_preserves_recovery(self):
        for mode in ('before','after'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as td:
                root=Path(td).resolve();target=root/'AGENTS.md';target.write_bytes(b'old')
                d=daemon(root);before=d._get_local_portable_manifest()['AGENTS.md']
                replace=os.replace;load=d._load_vector_clocks;failed=[False];calls=[0]
                def replacement(src,dst):
                    if Path(dst)==d.vector_clock_file:
                        calls[0]+=1
                        if calls[0]==2:
                            if mode=='after':replace(src,dst)
                            failed[0]=True
                            raise OSError('uncertain final write')
                    return replace(src,dst)
                def readback():
                    if failed[0]:raise OSError('unreadable clock')
                    return load()
                with mock.patch('os.replace',replacement),mock.patch.object(d,'_load_vector_clocks',readback):
                    with self.assertRaises(OSError):d._apply_portable_with_clock('AGENTS.md',b'remote',
                        {'TEST0001':1,'PEER':5},{'sha256':before['sha256'],'vc':dict(before['vc'])},
                        target,b'remote',lambda c:c())
                self.assertEqual(target.read_bytes(),b'remote')
                self.assertEqual(d._get_local_portable_manifest()['AGENTS.md']['vc'],{'TEST0001':1,'PEER':5})

    def test_each_replace_before_and_after_and_mixed_faults(self):
        total=self.run_case({})
        for k in range(1,total+1):
            for mode in ('before','after'):
                with self.subTest(k=k,mode=mode):self.run_case({k:mode})
        for modes in (('after','before'),('before','after'),('after','after')):
            for k in range(1,total):
                with self.subTest(k=k,modes=modes):self.run_case({k:modes[0],k+1:modes[1]})
        self.run_case({2:'after',3:'before',4:'after'})

    def test_combined_replace_and_unlink_mixed_failures(self):
        def run(failures):
            with tempfile.TemporaryDirectory() as td:
                root=Path(td).resolve();target=root/'AGENTS.md';target.write_bytes(b'old')
                d=daemon(root);before=d._get_local_portable_manifest()['AGENTS.md'];count=[0]
                replace,unlink=os.replace,os.unlink
                def inject(fn,*args,**kw):
                    count[0]+=1;mode=failures.get(count[0])
                    if mode=='before':raise OSError('before')
                    result=fn(*args,**kw)
                    if mode=='after':raise OSError('after')
                    return result
                with mock.patch('os.replace',lambda *a,**kw:inject(replace,*a,**kw)), \
                     mock.patch('os.unlink',lambda *a,**kw:inject(unlink,*a,**kw)):
                    try:d._apply_portable_with_clock('AGENTS.md',b'remote',{'TEST0001':1,'PEER':5},
                        {'sha256':before['sha256'],'vc':dict(before['vc'])},target,b'remote',lambda c:c())
                    except (OSError,RuntimeError):pass
                record=d._load_vector_clocks()['AGENTS.md']
                if target.exists():
                    pre_disk=target.read_bytes()
                else:
                    disps=list(root.glob('.AGENTS.md.mesh-disp-*.tmp'))
                    self.assertEqual(len(disps), 1, f'目標不存在且無唯一 disp: {failures}')
                    pre_disk=disps[0].read_bytes()
                self.assertIn(pre_disk,(b'old',b'remote'),str(failures))
                if 'pending' not in record:
                    self.assertEqual(record['sha256'],hashlib.sha256(pre_disk).hexdigest()[:16],str(failures))
                actual=d._get_local_portable_manifest()['AGENTS.md']['vc']
                disk=target.read_bytes();self.assertIn(disk,(b'old',b'remote'))
                self.assertEqual(actual,
                                 {'TEST0001':1,'PEER':5} if disk==b'remote' else before['vc'])
                return count[0]
        total=run({})
        for width in (1,2,3):
            for positions in itertools.combinations(range(1,total+1),width):
                for modes in itertools.product(('before','after'),repeat=width):
                    with self.subTest(positions=positions,modes=modes):run(dict(zip(positions,modes)))

    def test_write_and_flush_before_after_failure(self):
        def run(failures):
            with tempfile.TemporaryDirectory() as td:
                root=Path(td).resolve();target=root/'AGENTS.md';target.write_bytes(b'old')
                d=daemon(root);before=d._get_local_portable_manifest()['AGENTS.md'];real=os.fdopen;count=[0]
                class Wrapped:
                    def __init__(self,inner):self.inner=inner
                    def __enter__(self):self.inner.__enter__();return self
                    def __exit__(self,*args):return self.inner.__exit__(*args)
                    def __getattr__(self,name):
                        fn=getattr(self.inner,name)
                        if name not in ('write','flush'):return fn
                        def invoke(*args,**kw):
                            count[0]+=1;mode=failures.get(count[0])
                            if mode=='before':raise OSError('before')
                            result=fn(*args,**kw)
                            if mode=='after':raise OSError('after')
                            return result
                        return invoke
                with mock.patch('os.fdopen',side_effect=lambda *a,**kw:Wrapped(real(*a,**kw))):
                    try:d._apply_portable_with_clock('AGENTS.md',b'remote',{'TEST0001':1,'PEER':5},
                        {'sha256':before['sha256'],'vc':dict(before['vc'])},target,b'remote',lambda c:c())
                    except (OSError,RuntimeError):pass
                disk=target.read_bytes();self.assertIn(disk,(b'old',b'remote'))
                record=d._load_vector_clocks()['AGENTS.md']
                if 'pending' not in record:self.assertEqual(record['sha256'],hashlib.sha256(disk).hexdigest()[:16])
                self.assertEqual(d._get_local_portable_manifest()['AGENTS.md']['vc'],
                                 {'TEST0001':1,'PEER':5} if disk==b'remote' else before['vc'])
                return count[0]
        total=run({})
        for k in range(1,total+1):
            for mode in ('before','after'):
                with self.subTest(call=k,mode=mode):run({k:mode})
        for width in (2,3):
            for start in range(1,total-width+2):
                for modes in itertools.product(('before','after'),repeat=width):
                    with self.subTest(start=start,modes=modes):run(dict(zip(range(start,start+width),modes)))
