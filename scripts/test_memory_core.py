from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from memory.journal import JournalManager
from memory.replay import ReplayEngine, event_search_tags, event_search_text
from memory.privacy_guard import (PrivacyPolicy, evaluate_privacy_policy,
                                  load_privacy_policy, redact_sensitive_text)


class IsolatedTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        env = patch.dict(os.environ, {'HOME': str(self.root)})
        env.start()
        self.addCleanup(env.stop)


class PrivacyTests(IsolatedTest):
    def test_normal_local_and_secret(self):
        policy = PrivacyPolicy()
        self.assertTrue(evaluate_privacy_policy('一般內容', policy=policy).allow_remote)
        self.assertFalse(evaluate_privacy_policy('一般內容', tags=['PRIVATE'], policy=policy).allow_remote)
        result = evaluate_privacy_policy('PASSWORD=synthetic123', policy=policy)
        self.assertFalse(result.allow_remote)
        self.assertNotIn('synthetic123', result.sanitized_text)

    def test_placeholder_and_invalid_policy(self):
        self.assertEqual(redact_sensitive_text('PASSWORD=${PASSWORD}'), ('PASSWORD=${PASSWORD}', False))
        path = self.root / 'policy.json'
        path.write_text('{broken', encoding='utf-8')
        self.assertEqual(load_privacy_policy(path), PrivacyPolicy())
        path.write_text(json.dumps({'local_only_keywords': [' Custom ', 3]}), encoding='utf-8')
        self.assertIn('custom', load_privacy_policy(path).local_only_keywords)


class JournalTests(IsolatedTest):
    def test_append_read_offsets_and_limits(self):
        journal = JournalManager(self.root, device_id='test')
        first = journal.append_event('demo', 'retain', {'content': '一'})
        second = journal.append_event('demo', 'retain', {'content': '二'})
        path = journal.get_current_journal_path()
        self.assertEqual(journal.read_events(path, 1, 1), [(1, second)])
        self.assertEqual(journal.read_events(path, 0, 0), [])
        self.assertNotEqual(first['event_id'], second['event_id'])
        self.assertEqual(journal.read_events(self.root / 'missing'), [])

    def test_malformed_lines_are_skipped(self):
        journal = JournalManager(self.root, device_id='test')
        path = journal.get_current_journal_path()
        path.write_text('\nnot json\n{"event_id":"valid"}\n', encoding='utf-8')
        self.assertEqual(journal.read_events(path), [(2, {'event_id': 'valid'})])


class ReplayTests(IsolatedTest):
    def test_replay_is_incremental_and_idempotent(self):
        journal = JournalManager(self.root, device_id='test')
        first = journal.append_event('demo', 'retain', {'content': 'hello'})
        engine = ReplayEngine(self.root)
        path = journal.get_current_journal_path()
        self.assertEqual(engine.replay_journal(path), 1)
        self.assertEqual(engine.replay_journal(path), 0)
        self.assertEqual(engine.query_project_memories('demo')[0]['event_id'], first['event_id'])
        self.assertEqual(engine.query_project_memories('missing'), [])
        journal.append_event('demo', 'retain', {'content': 'next'})
        self.assertEqual(engine.replay_journal(path), 1)
        with closing(sqlite3.connect(engine.db_path)) as conn:
            self.assertEqual(conn.execute('SELECT count(*) FROM memory_events').fetchone()[0], 2)

    def test_invalid_checkpoint_and_search_values(self):
        engine = ReplayEngine(self.root)
        engine.checkpoints_path.write_text('{bad', encoding='utf-8')
        self.assertEqual(engine.load_checkpoints(), {})
        self.assertEqual(engine.replay_journal(self.root / 'missing'), 0)
        self.assertEqual(event_search_text({'content': '', 'title': '標題'}), '標題')
        self.assertEqual(event_search_tags({'tags': ['a', 2]}), 'a 2')
        self.assertEqual(event_search_tags({}), '')


if __name__ == "__main__":
    unittest.main()
