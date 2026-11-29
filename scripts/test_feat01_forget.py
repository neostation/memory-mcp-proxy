import json
import sqlite3
import tempfile
import unittest
import re
import os
from unittest import mock
from contextlib import closing
from pathlib import Path

from memory.journal import JournalManager
from memory.replay import ReplayEngine
from scripts.memory_mcp_proxy import ALLOWED_TOOLS, MemoryProxyService, JSONRPCError


class TestForgetReplay(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.journal = JournalManager(self.root, device_id='one')
        self.engine = ReplayEngine(self.root)

    def rows(self, table):
        with closing(sqlite3.connect(self.engine.db_path)) as conn:
            return conn.execute(f'SELECT count(*) FROM {table}').fetchone()[0]

    def test_target_and_indexes_removed_without_affecting_other_event(self):
        target = self.journal.append_event('p', 'observation_upsert', {'observation_id': 'obs1', 'title': 'forgotten', 'fingerprint': 'fp1'})
        self.journal.append_event('p', 'memory_retain', {'content': 'kept'})
        self.engine.replay_all_journals()
        self.journal.append_event('p', 'memory_forget', {'target_event_id': target['event_id'], 'actor': 'tester', 'reason': 'request'})
        self.engine.replay_all_journals()
        self.assertEqual(self.rows('memory_events'), 1)
        self.assertEqual(self.rows('memory_events_fts'), 1)
        self.assertEqual(self.rows('observations'), 0)
        self.assertEqual(self.rows('observations_fts'), 0)

    def test_tombstone_before_original_and_duplicates(self):
        target = 'evt_late'
        for _ in range(2):
            self.journal.append_event('p', 'memory_forget', {'target_event_id': target, 'actor': 'tester', 'reason': 'request'})
        self.engine.replay_all_journals()
        path = self.journal.get_current_journal_path()
        with path.open('a', encoding='utf-8') as handle:
            handle.write(json.dumps({'event_id': target, 'action': 'memory_retain', 'project_namespace': 'p', 'payload': {'content': 'late'}}) + '\n')
        self.engine.replay_all_journals()
        self.assertEqual(self.rows('memory_events'), 0)
        self.assertEqual(self.rows('memory_events_fts'), 0)
        self.assertEqual(self.rows('memory_tombstones'), 1)

    def test_tool_registered(self):
        self.assertIn('memory_forget', ALLOWED_TOOLS)

    def test_shared_observation_keeps_other_events_value(self):
        first = self.journal.append_event('p', 'observation_upsert', {'observation_id': 'shared', 'title': 'preserve me', 'fingerprint': 'same'})
        second = self.journal.append_event('p', 'observation_upsert', {'observation_id': 'shared', 'title': 'forget me', 'fingerprint': 'same'})
        self.engine.replay_all_journals()
        self.journal.append_event('p', 'memory_forget', {'target_event_id': second['event_id'], 'actor': 'tester', 'reason': 'request'})
        self.engine.replay_all_journals()
        with closing(sqlite3.connect(self.engine.db_path)) as conn:
            self.assertEqual(conn.execute('SELECT title FROM observations WHERE observation_id=?', ('shared',)).fetchone(), ('preserve me',))
            self.assertIsNotNone(conn.execute('SELECT 1 FROM memory_events WHERE event_id=?', (first['event_id'],)).fetchone())

    def test_service_scope_and_receipt(self):
        with mock.patch.dict(os.environ, {'HOME': str(self.root), 'USERPROFILE': str(self.root)}):
            svc = MemoryProxyService(self.root, start_worker=False)
            self.addCleanup(svc.close)
            receipt = svc._tool_memory_retain({'content': 'private marker', 'project_id': 'project-a', 'local_only': True})
            target = re.search(r'事件 ID: (evt_[a-zA-Z0-9_]+)', receipt['content'][0]['text']).group(1)
            with self.assertRaises(JSONRPCError):
                svc._tool_memory_forget({'event_id': target, 'project_id': 'project-b', 'actor': 'user', 'reason': 'request'})
            result = svc._tool_memory_forget({'event_id': target, 'project_id': 'project-a', 'actor': 'user', 'reason': 'request'})
            self.assertFalse(result['isError'])
            text = result['content'][0]['text']
            self.assertIn('🧠 [Memory Gateway Receipt]', text)
            self.assertIn('未執行遠端刪除', text)
            with closing(sqlite3.connect(svc.memory_db_path)) as conn:
                self.assertIsNone(conn.execute('SELECT 1 FROM memory_events WHERE event_id=?', (target,)).fetchone())
