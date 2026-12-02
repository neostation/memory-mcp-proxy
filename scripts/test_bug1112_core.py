import json
import os
import errno
import sqlite3
import subprocess
import sys
import tempfile
import threading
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
            d._update_vector_clock_record('rules/a.md',b'b',{'A':1,'C':3})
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

if __name__ == '__main__': unittest.main()
