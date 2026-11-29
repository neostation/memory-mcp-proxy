import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock

from mesh.daemon import MeshDaemon


class TestCacheRefresh(unittest.TestCase):
    def test_periodic_refresh_repairs_unchanged_metadata(self):
        with tempfile.TemporaryDirectory() as home, mock.patch.dict(os.environ, {
            'HOME': home, 'USERPROFILE': home, 'MEMORY_MCP_JOURNAL_CACHE_MAX_HITS': '2',
        }):
            journal = Path(home) / 'test.jsonl'
            daemon = MeshDaemon.__new__(MeshDaemon)
            daemon._cache_lock = threading.Lock()
            daemon._journal_line_cache = {}
            daemon.journal_mgr = mock.Mock()
            daemon.journal_mgr.list_all_journals.return_value = [journal]
            def count():
                return daemon._get_local_journal_checkpoints()[journal.name]
            journal.write_bytes(b'a\nb\n')
            self.assertEqual(count(), 2)
            st = journal.stat()
            journal.write_bytes(b'abc\n')
            os.utime(journal, ns=(st.st_atime_ns, st.st_mtime_ns))
            self.assertEqual(count(), 2)
            self.assertEqual(count(), 2)
            self.assertEqual(count(), 1)
