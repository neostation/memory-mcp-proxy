import json
import os
import errno
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock
from mesh.daemon import MeshDaemon, VectorClockCorruptError, _is_excluded_part
from memory.replay import ReplayEngine


def new_daemon(root):
    return MeshDaemon(cluster_token='test',security_root=root/'security',memory_root=root/'memory',skills_root=root/'skills',agents_root=root,local_fingerprint='TEST0001',key_id='test')


class TestBug1112(unittest.TestCase):
    def test_simultaneous_updates_keep_all_records(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve(); ds=[new_daemon(root) for _ in range(8)]; barrier=threading.Barrier(len(ds)); errors=[]
            def run(i):
                try: barrier.wait();ds[i]._update_vector_clock_record(f'rules/{i}.md',str(i).encode(),{'TEST0001':i+1})
                except Exception as e:errors.append(e)
            ts=[threading.Thread(target=run,args=(i,)) for i in range(len(ds))]
            for t in ts:t.start()
            for t in ts:t.join()
            self.assertEqual(errors,[]); self.assertEqual(len(ds[0]._load_vector_clocks()),len(ds))

    def test_transient_read_failure_never_overwrites(self):
        with tempfile.TemporaryDirectory() as td:
            d=new_daemon(Path(td).resolve());d._update_vector_clock_record('rules/a.md',b'a',{'A':4});original=Path.read_text; attempts=[0]
            def read(path,*args,**kwargs):
                if path == d.vector_clock_file and attempts[0] == 0:
                    attempts[0]+=1;raise PermissionError('test')
                return original(path,*args,**kwargs)
            with mock.patch.object(Path,'read_text',new=read):d._update_vector_clock_record('rules/b.md',b'b',{'B':2})
            self.assertEqual(set(d._load_vector_clocks()),{'rules/a.md','rules/b.md'})

    def test_persistent_io_error_and_corrupt_do_not_reset(self):
        with tempfile.TemporaryDirectory() as td:
            d=new_daemon(Path(td).resolve());p=d.vector_clock_file;p.write_bytes(b'{bad json')
            with self.assertRaises(Exception):d._update_vector_clock_record('rules/b.md',b'b',{'B':2})
            self.assertEqual(p.read_bytes(),b'{bad json')
            self.assertTrue(list(p.parent.glob('.'+p.name+'.corrupt*')))
            p.write_text('{"old": {"vc": {"A": 9}}}')
            with mock.patch.object(Path,'read_text',side_effect=PermissionError('busy')):
                with self.assertRaises(PermissionError):d._update_vector_clock_record('rules/b.md',b'b',{'B':2})
            self.assertIn('old',json.loads(p.read_text()))

    def test_schema_only_initializes_once_for_same_database(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);ReplayEngine(root)
            with mock.patch.object(ReplayEngine,'_initialize_schema',side_effect=AssertionError('reinitialized')):
                ReplayEngine(root)

    def test_multiple_processes_preserve_updates(self):
        code = ("import sys;from pathlib import Path;from mesh.daemon import MeshDaemon;"
                "r=Path(sys.argv[1]);d=MeshDaemon(cluster_token='test',security_root=r/'security',"
                "memory_root=r/'memory',skills_root=r/'skills',agents_root=r,local_fingerprint='TEST0001',key_id='test');"
                "d._update_vector_clock_record('rules/'+sys.argv[2]+'.md',sys.argv[2].encode(),{'X':1})")
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve(); d=new_daemon(root)
            children=[subprocess.Popen([sys.executable,'-c',code,str(root),str(i)],stdout=subprocess.PIPE,stderr=subprocess.PIPE) for i in range(6)]
            for child in children:
                out,err=child.communicate(timeout=30)
                self.assertEqual(child.returncode,0,(out,err))
            self.assertEqual(len(d._load_vector_clocks()),6)

    def test_write_failure_keeps_previous_complete_file(self):
        with tempfile.TemporaryDirectory() as td:
            d=new_daemon(Path(td).resolve());d._update_vector_clock_record('rules/a.md',b'a',{'A':4});before=d.vector_clock_file.read_bytes()
            with mock.patch('mesh.daemon.os.replace',side_effect=OSError('disk full')):
                with self.assertRaises(OSError): d._update_vector_clock_record('rules/b.md',b'b',{'B':2})
            self.assertEqual(d.vector_clock_file.read_bytes(),before)
            self.assertFalse(list(d.vector_clock_file.parent.glob('.'+d.vector_clock_file.name+'.*.tmp')))

    def test_non_utf8_is_preserved_and_fails_closed(self):
        with tempfile.TemporaryDirectory() as td:
            d=new_daemon(Path(td).resolve());p=d.vector_clock_file;p.write_bytes(b'\xff\xfe')
            with self.assertRaises(VectorClockCorruptError): d._update_vector_clock_record('rules/a.md',b'a',{'A':1})
            self.assertEqual(p.read_bytes(),b'\xff\xfe')
            self.assertEqual(p.with_name('.'+p.name+'.corrupt').read_bytes(),b'\xff\xfe')

    def test_lock_failure_does_not_change_clock(self):
        with tempfile.TemporaryDirectory() as td:
            d=new_daemon(Path(td).resolve());d._update_vector_clock_record('rules/a.md',b'a',{'A':4});before=d.vector_clock_file.read_bytes()
            with mock.patch('mesh.daemon.journal_append_lock',side_effect=TimeoutError('lock')):
                with self.assertRaises(TimeoutError):d._update_vector_clock_record('rules/b.md',b'b',{'B':1})
            self.assertEqual(d.vector_clock_file.read_bytes(),before)

    def test_corrupt_record_and_clock_regression(self):
        with tempfile.TemporaryDirectory() as td:
            d=new_daemon(Path(td).resolve());p=d.vector_clock_file
            d._update_vector_clock_record('rules/a.md',b'a',{'A':9,'B':2})
            d._update_vector_clock_record('rules/a.md',b'a',{'A':1,'C':3})
            self.assertEqual(d._load_vector_clocks()['rules/a.md']['vc'],{'A':9,'B':2,'C':3})
            p.write_text('{"rules/a.md":{"sha256":"x","vc":null}}')
            with self.assertRaises(ValueError): d._update_vector_clock_record('rules/b.md',b'b',{'A':1})
            self.assertEqual(json.loads(p.read_text())['rules/a.md']['vc'],None)

    def test_transient_busy_read_retries_and_fatal_error_propagates(self):
        with tempfile.TemporaryDirectory() as td:
            d=new_daemon(Path(td).resolve());d._update_vector_clock_record('rules/a.md',b'a',{'A':1});original=Path.read_text;attempts=[0]
            def read(path,*args,**kwargs):
                if path == d.vector_clock_file and attempts[0] < 2:
                    attempts[0]+=1;raise OSError(errno.EBUSY,'busy')
                return original(path,*args,**kwargs)
            with mock.patch.object(Path,'read_text',new=read): d._update_vector_clock_record('rules/b.md',b'b',{'B':1})
            self.assertEqual(attempts[0],2);self.assertEqual(len(d._load_vector_clocks()),2)

    def test_schema_change_invalidates_fast_path(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);engine=ReplayEngine(root)
            from contextlib import closing
            with closing(sqlite3.connect(engine.db_path)) as conn, conn: conn.execute('DROP TABLE memory_tombstones')
            ReplayEngine(root)
            with closing(sqlite3.connect(engine.db_path)) as conn:
                self.assertIsNotNone(conn.execute("SELECT name FROM sqlite_master WHERE name='memory_tombstones'").fetchone())

    def test_deleted_clock_during_update_does_not_get_recreated(self):
        with tempfile.TemporaryDirectory() as td:
            d=new_daemon(Path(td).resolve());d._update_vector_clock_record('rules/a.md',b'a',{'A':2})
            original=d._save_vector_clocks
            def delete_then_save(*args,**kwargs):
                d.vector_clock_file.unlink();return original(*args,**kwargs)
            with mock.patch.object(d,'_save_vector_clocks',side_effect=delete_then_save):
                with self.assertRaises(FileNotFoundError):d._update_vector_clock_record('rules/b.md',b'b',{'B':1})
            self.assertFalse(d.vector_clock_file.exists())

    def test_replace_permission_error_retries(self):
        with tempfile.TemporaryDirectory() as td:
            d=new_daemon(Path(td).resolve());real=os.replace;attempts=[0]
            def replace(src,dst):
                attempts[0]+=1
                if attempts[0] < 3: raise PermissionError('sharing violation')
                return real(src,dst)
            with mock.patch('mesh.daemon.os.replace',side_effect=replace):
                d._update_vector_clock_record('rules/a.md',b'a',{'A':1})
            self.assertEqual(attempts[0],3)
            self.assertIn('rules/a.md',d._load_vector_clocks())

    def test_corruption_is_visible_in_sync_and_memory_status(self):
        from scripts.memory_mcp_proxy import MemoryProxyService
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();(root/'conf').mkdir();(root/'conf'/'home.key').write_text('key\n127.0.0.1\n')
            (root/'AGENTS.md').write_text('content')
            svc=MemoryProxyService(root,start_worker=False)
            try:
                specs,err=svc.p2p._load_group_specs();self.assertIsNone(err)
                d=svc.p2p._make_daemon(specs[0]);d.vector_clock_file.write_text('{bad')
                result=svc._tool_memory_sync({'dry_run':True}); report=json.loads(result['content'][0]['text'])
                self.assertEqual(report['error'],'vector_clock_corrupt')
                status=json.loads(svc._tool_memory_status({})['content'][0]['text'])
                self.assertEqual(status['p2p_error'],'vector_clock_corrupt')
                self.assertTrue(d.vector_clock_file.with_name('.'+d.vector_clock_file.name+'.corrupt').exists())
                self.assertTrue(_is_excluded_part('.'+d.vector_clock_file.name+'.corrupt'))
            finally:svc.close()

    def test_live_and_background_propagate_fixed_error(self):
        from scripts.memory_mcp_proxy import MemoryProxyService
        import mesh.daemon as mesh
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();svc=MemoryProxyService(root,start_worker=False)
            try:
                with mock.patch.object(svc.p2p,'sync_now',side_effect=mesh.VectorClockCorruptError('vector_clock_corrupt')):
                    result=svc._tool_memory_sync({});report=json.loads(result['content'][0]['text'])
                    self.assertEqual(report['error'],'vector_clock_corrupt')
                    svc._tool_memory_sync({'background':True});svc.sync_jobs.join()
                    self.assertEqual(svc.p2p.progress.snapshot()['error'],'vector_clock_corrupt')
            finally:svc.close()

    def test_real_peer_sync_reports_corrupt_clock(self):
        from scripts.memory_mcp_proxy import MemoryProxyService
        import mesh.daemon as mesh
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();(root/'conf').mkdir();(root/'conf'/'home.key').write_text('key\n127.0.0.1\n')
            (root/'AGENTS.md').write_text('content');svc=MemoryProxyService(root,start_worker=False)
            try:
                spec=svc.p2p._load_group_specs()[0][0];d=svc.p2p._make_daemon(spec);d.vector_clock_file.write_text('{bad')
                fake_sock=mock.MagicMock()
                with mock.patch.object(svc.p2p,'_make_daemon',return_value=d), mock.patch.object(d,'discover_peers',return_value={'BBBB2222':{'ip':'127.0.0.1','sync_port':1000}}), mock.patch.object(d.pairing_mgr,'is_trusted',return_value=True), mock.patch.object(mesh.socket,'socket',return_value=fake_sock):
                    out=svc._tool_memory_sync({'timeout':0.2});report=json.loads(out['content'][0]['text'])
                self.assertFalse(report['ok']);self.assertEqual(report['error'],'vector_clock_corrupt')
                self.assertEqual(svc.p2p.progress.snapshot()['error'],'vector_clock_corrupt')
                self.assertEqual(json.loads(svc._tool_memory_status({})['content'][0]['text'])['p2p_error'],'vector_clock_corrupt')
            finally:svc.close()

    def test_corrupt_backup_blocks_missing_file_reset(self):
        with tempfile.TemporaryDirectory() as td:
            d=new_daemon(Path(td).resolve());d.vector_clock_file.write_text('{bad')
            with self.assertRaises(VectorClockCorruptError): d._load_vector_clocks()
            d.vector_clock_file.unlink()
            with self.assertRaises(VectorClockCorruptError): d._update_vector_clock_record('rules/a.md',b'a',{'A':1})
            self.assertFalse(d.vector_clock_file.exists())

    def test_multigroup_corrupt_failure_is_not_masked_by_success(self):
        from scripts.memory_mcp_proxy import MemoryProxyService
        with tempfile.TemporaryDirectory() as td:
            svc=MemoryProxyService(Path(td).resolve(),start_worker=False)
            try:
                specs=[{'name':'a'},{'name':'b'}]
                with mock.patch.object(svc.p2p,'_load_group_specs',return_value=(specs,None)), mock.patch.object(svc.p2p,'_sync_single_group',side_effect=[{'ok':True},{'ok':False,'error':'vector_clock_corrupt'}]):
                    result=svc.p2p.sync_now()
                self.assertFalse(result['ok']);self.assertEqual(result['error'],'vector_clock_corrupt')
            finally:svc.close()

    def test_backup_write_error_reports_corruption_and_keeps_original(self):
        with tempfile.TemporaryDirectory() as td:
            d=new_daemon(Path(td).resolve());p=d.vector_clock_file;p.write_bytes(b'{bad')
            with mock.patch.object(d,'_backup_corrupt_vector_clocks',side_effect=OSError('disk full')):
                with self.assertRaises(VectorClockCorruptError) as err:d._load_vector_clocks()
            self.assertEqual(err.exception.code,'vector_clock_corrupt');self.assertEqual(p.read_bytes(),b'{bad')

    def test_distinct_corruptions_get_private_distinct_backups(self):
        with tempfile.TemporaryDirectory() as td:
            d=new_daemon(Path(td).resolve());p=d.vector_clock_file
            for bad in (b'{one',b'{two'):
                p.write_bytes(bad)
                with self.assertRaises(VectorClockCorruptError):d._load_vector_clocks()
            backups=list(p.parent.glob('.'+p.name+'.corrupt*'))
            self.assertEqual({x.read_bytes() for x in backups},{b'{one',b'{two'})
            if os.name != 'nt':
                for x in backups:self.assertEqual(x.stat().st_mode & 0o077,0)

    def test_duplicate_keys_are_corrupt_at_every_level(self):
        cases = [b'{"x":{"sha256":"a","vc":{"A":9}},"x":{"sha256":"b","vc":{"A":1}}}',
                 b'{"x":{"sha256":"a","vc":{"A":9,"A":1}}}']
        for raw in cases:
            with self.subTest(raw=raw), tempfile.TemporaryDirectory() as td:
                d=new_daemon(Path(td).resolve());d.vector_clock_file.write_bytes(raw)
                with self.assertRaises(VectorClockCorruptError):d._update_vector_clock_record('rules/a',b'a',{'A':1})
                self.assertEqual(d.vector_clock_file.read_bytes(),raw)

    def test_older_scanner_cannot_commit_after_newer_scan(self):
        from contextlib import contextmanager
        import hashlib
        import mesh.daemon as mesh
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();p=root/'AGENTS.md';p.write_text('old-content');a,b=new_daemon(root),new_daemon(root)
            ready=threading.Event();release=threading.Event();original=mesh.journal_append_lock;seen=[]
            lock_calls=[0]
            @contextmanager
            def block(path):
                if threading.current_thread().name=='oldscan' and path==a.vector_clock_file:
                    lock_calls[0]+=1
                    if lock_calls[0]==2:
                        ready.set();self.assertTrue(release.wait(10))
                with original(path):yield
            def worker():seen.append(a._get_local_portable_manifest())
            with mock.patch.object(mesh,'journal_append_lock',block):
                t=threading.Thread(target=worker,name='oldscan');t.start()
                try:
                    self.assertTrue(ready.wait(10));p.write_text('new-content-and-size');b._get_local_portable_manifest()
                finally: release.set();t.join(10)
            self.assertFalse(t.is_alive())
            actual=hashlib.sha256(p.read_bytes()).hexdigest()[:16]
            self.assertEqual(b._load_vector_clocks()['AGENTS.md']['sha256'],actual)

    def test_different_content_must_not_invent_causality(self):
        with tempfile.TemporaryDirectory() as td:
            d=new_daemon(Path(td).resolve());d._update_vector_clock_record('rules/a.md',b'local',{'A':5})
            with self.assertRaises(Exception):d._update_vector_clock_record('rules/a.md',b'remote',{'B':1})
            self.assertEqual(d._load_vector_clocks()['rules/a.md']['vc'],{'A':5})

    def test_invalid_device_clock_values_fail_closed(self):
        bad_vcs = ['{"":1}', '{"A":-1}', '{"A":1.5}', '{"A":true}']
        for vc in bad_vcs:
            with self.subTest(vc=vc), tempfile.TemporaryDirectory() as td:
                d=new_daemon(Path(td).resolve());raw='{"rules/a":{"sha256":"abc","vc":'+vc+'}}';d.vector_clock_file.write_text(raw)
                with self.assertRaises(VectorClockCorruptError):d._update_vector_clock_record('rules/b',b'x',{'B':1})
                self.assertEqual(d.vector_clock_file.read_text(),raw)

    def test_older_process_scan_cannot_overwrite_newer_clock(self):
        import hashlib
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();target=root/'AGENTS.md';target.write_text('old-content'); d=new_daemon(root)
            code = """import sys,time
from pathlib import Path
from contextlib import contextmanager
import mesh.daemon as m
r=Path(sys.argv[1]); ready=r/'ready'; go=r/'go';orig=m.journal_append_lock;calls=[0]
@contextmanager
def hold(path):
 calls[0]+=1
 if calls[0]==2:
  ready.touch(); deadline=time.monotonic()+15
  while not go.exists() and time.monotonic()<deadline:time.sleep(.01)
  if not go.exists():raise TimeoutError('parent')
 with orig(path):yield
m.journal_append_lock=hold
d=m.MeshDaemon(cluster_token='test',security_root=r/'security',memory_root=r/'memory',skills_root=r/'skills',agents_root=r,local_fingerprint='TEST0001',key_id='test');d._get_local_portable_manifest()
"""
            child=subprocess.Popen([sys.executable,'-c',code,str(root)],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                deadline=time.monotonic()+15
                while not (root/'ready').exists() and time.monotonic()<deadline:time.sleep(.01)
                self.assertTrue((root/'ready').exists());target.write_text('new-content-and-size');d._get_local_portable_manifest();(root/'go').touch()
                out,err=child.communicate(timeout=20);self.assertEqual(child.returncode,0,(out,err))
                self.assertEqual(d._load_vector_clocks()['AGENTS.md']['sha256'],hashlib.sha256(target.read_bytes()).hexdigest()[:16])
            finally:
                if child.poll() is None:child.kill();child.communicate()

    def test_two_daemons_interleaved_remote_apply_cas(self):
        import hashlib
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();target=root/'AGENTS.md';target.write_bytes(b'base')
            a,b=new_daemon(root),new_daemon(root);base=a._get_local_portable_manifest()['AGENTS.md']
            expected={'sha256':base['sha256'],'vc':dict(base['vc'])};barrier=threading.Barrier(2);out=[]
            def run(d,data):
                try:
                    barrier.wait();d._apply_portable_with_clock('AGENTS.md',data,{'REMOTE':1},expected,target,data,lambda commit:commit());out.append('ok')
                except Exception as exc:out.append(type(exc).__name__)
            ts=[threading.Thread(target=run,args=(a,b'from-a')),threading.Thread(target=run,args=(b,b'from-b'))]
            for t in ts:t.start()
            for t in ts:t.join(15)
            self.assertTrue(all(not t.is_alive() for t in ts));self.assertEqual(sorted(out),['VectorClockConflictError','ok'])
            clock=a._load_vector_clocks()['AGENTS.md'];self.assertEqual(clock['sha256'],hashlib.sha256(target.read_bytes()).hexdigest()[:16])

    def test_input_vector_rejects_invalid_devices_and_values(self):
        with tempfile.TemporaryDirectory() as td:
            d=new_daemon(Path(td).resolve())
            for vc in ({'':1},{'A':-1},{'A':True},{'A':1.5}):
                with self.subTest(vc=vc), self.assertRaises(ValueError):d._update_vector_clock_record('rules/a',b'a',vc)
            self.assertFalse(d.vector_clock_file.exists())

    def test_stale_expected_rejected_before_apply(self):
        with tempfile.TemporaryDirectory() as td:
            d=new_daemon(Path(td).resolve());rel='rules/a';d._update_vector_clock_record(rel,b'old',{'A':1})
            expected=d._load_vector_clocks()[rel];d._update_vector_clock_record(rel,b'new',{'A':2},expected_record=expected)
            touched=[]
            with self.assertRaises(Exception):d._update_vector_clock_record(rel,b'third',{'A':3},expected_record=expected,apply=lambda:touched.append(1))
            self.assertEqual(touched,[])

    def test_two_processes_cas_only_one_wins(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();d=new_daemon(root);rel='rules/a';d._update_vector_clock_record(rel,b'base',{'A':1});expected=json.dumps(d._load_vector_clocks()[rel])
            code="""import json,sys,time
from pathlib import Path
from mesh.daemon import MeshDaemon,VectorClockConflictError
r=Path(sys.argv[1]);n=sys.argv[2];d=MeshDaemon(cluster_token='test',security_root=r/'security',memory_root=r/'memory',skills_root=r/'skills',agents_root=r,local_fingerprint='TEST0001',key_id='test');(r/('ready'+n)).touch();deadline=time.monotonic()+15
while not (r/'go').exists() and time.monotonic()<deadline:time.sleep(.01)
try:d._update_vector_clock_record('rules/a',n.encode(),{'R':1},expected_record=json.loads(sys.argv[3]));sys.exit(0)
except VectorClockConflictError:sys.exit(7)
"""
            children=[subprocess.Popen([sys.executable,'-c',code,str(root),str(i),expected],stdout=subprocess.PIPE,stderr=subprocess.PIPE) for i in range(2)]
            try:
                deadline=time.monotonic()+15
                while not all((root/('ready'+str(i))).exists() for i in range(2)) and time.monotonic()<deadline:time.sleep(.01)
                self.assertTrue(all((root/('ready'+str(i))).exists() for i in range(2)));(root/'go').touch()
                codes=[]
                for child in children:child.communicate(timeout=20);codes.append(child.returncode)
                self.assertEqual(sorted(codes),[0,7])
            finally:
                for child in children:
                    if child.poll() is None:child.kill();child.communicate()

    def test_remote_apply_rejects_local_change_after_manifest(self):
        import base64,hashlib,io,zipfile
        from contextlib import contextmanager
        import mesh.daemon as mesh
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();target=root/'AGENTS.md';target.write_bytes(b'local-old')
            a,b=new_daemon(root),new_daemon(root);manifest=a._get_local_portable_manifest()
            peer={'AGENTS.md':{'sha256':hashlib.sha256(b'remote').hexdigest()[:16], 'vc':{**manifest['AGENTS.md']['vc'],'REMOTE':1}}}
            buf=io.BytesIO()
            with zipfile.ZipFile(buf,'w') as z:z.writestr('AGENTS.md',b'remote')
            package=base64.b64encode(buf.getvalue()).decode();ready=threading.Event();release=threading.Event();orig=mesh._staged_portable_write;results=[]
            @contextmanager
            def delayed(dest,data):
                with orig(dest,data) as commit:
                    ready.set();self.assertTrue(release.wait(10));yield commit
            def receive():results.append(a._reconcile_client_portable(package,manifest,peer,'REMOTE'))
            with mock.patch.object(mesh,'_staged_portable_write',delayed):
                t=threading.Thread(target=receive);t.start()
                try:
                    self.assertTrue(ready.wait(10));target.write_bytes(b'local-newer');b._get_local_portable_manifest()
                finally:release.set();t.join(10)
            self.assertFalse(t.is_alive());self.assertEqual(target.read_bytes(),b'local-newer')
            self.assertEqual(a._load_vector_clocks()['AGENTS.md']['sha256'],hashlib.sha256(b'local-newer').hexdigest()[:16])
            self.assertEqual(results[0][-1][0]['error_type'],'VectorClockConflictError')

    def test_same_sha_merges_but_different_sha_uses_decided_clock(self):
        with tempfile.TemporaryDirectory() as td:
            d=new_daemon(Path(td).resolve());rel='rules/a';d._update_vector_clock_record(rel,b'one',{'A':5})
            d._update_vector_clock_record(rel,b'one',{'B':1})
            before=d._load_vector_clocks()[rel];self.assertEqual(before['vc'],{'A':5,'B':1})
            d._update_vector_clock_record(rel,b'two',{'C':3},expected_record=before)
            self.assertEqual(d._load_vector_clocks()[rel]['vc'],{'C':3})

    def test_clock_write_failure_restores_portable_file(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();target=root/'AGENTS.md';target.write_bytes(b'old');d=new_daemon(root)
            meta=d._get_local_portable_manifest()['AGENTS.md'];expected={'sha256':meta['sha256'],'vc':dict(meta['vc'])}
            with mock.patch.object(d,'_save_vector_clocks',side_effect=OSError('disk full')):
                with self.assertRaises(OSError):d._apply_portable_with_clock('AGENTS.md',b'new',{'R':1},expected,target,b'new',lambda commit:commit())
            self.assertEqual(target.read_bytes(),b'old');self.assertEqual(d._load_vector_clocks()['AGENTS.md'],expected)

    def test_failed_clock_write_does_not_overwrite_intervening_user_edit(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();target=root/'AGENTS.md';target.write_bytes(b'old');d=new_daemon(root)
            meta=d._get_local_portable_manifest()['AGENTS.md'];expected={'sha256':meta['sha256'],'vc':dict(meta['vc'])}
            def fail(*a,**kw):target.write_bytes(b'user-newer-longer');raise OSError('disk full')
            with mock.patch.object(d,'_save_vector_clocks',side_effect=fail):
                with self.assertRaises(Exception):d._apply_portable_with_clock('AGENTS.md',b'new',{'R':1},expected,target,b'new',lambda commit:commit())
            self.assertEqual(target.read_bytes(),b'user-newer-longer')

    def test_failed_clock_write_removes_newly_created_file(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td).resolve();target=root/'AGENTS.md';d=new_daemon(root)
            with mock.patch.object(d,'_save_vector_clocks',side_effect=OSError('disk full')):
                with self.assertRaises(OSError):d._apply_portable_with_clock('AGENTS.md',b'new',{'R':1},None,target,b'new',lambda commit:commit())
            self.assertFalse(target.exists())

if __name__ == '__main__': unittest.main()
