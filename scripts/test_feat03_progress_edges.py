"""FEAT-03：以真實同步統計語意及不可信資料驗證進度顯示。"""
import unittest

from scripts.memory_mcp_proxy import render_sync_progress


def report(stats):
    return {'group': 'home', 'synced_peers': [{'fingerprint': 'ABCDEFGH', 'stats': stats}]}


class TestProgressEdges(unittest.TestCase):
    def test_deferred_is_already_in_failed_count(self):
        # mesh/daemon.py 的 failed 包含尚未到期的 deferred，不能加兩次。
        text = render_sync_progress(report({'outgoing_portable_applied': 2,
                                            'outgoing_portable_failed': 1,
                                            'outgoing_portable_deferred': 1}))
        self.assertIn('2/3', text)

    def test_legacy_unverified_is_not_reported_as_complete(self):
        text = render_sync_progress(report({'outgoing_portable_unverified': 3}))
        self.assertIn('未確認', text)
        self.assertNotIn('檔案   傳出 [####################] 100%', text)

    def test_malformed_peer_and_nonfinite_number_do_not_raise(self):
        for value in (None, 'bad', 7):
            with self.subTest(peer=value):
                self.assertIsInstance(render_sync_progress({'synced_peers': [value]}), str)
        self.assertIsInstance(render_sync_progress(report({'incoming_events': float('inf')})), str)

    def test_multiple_groups_show_each_group_and_peer(self):
        text = render_sync_progress({'mode': 'multi_key', 'groups': [
            {'group': 'one', 'synced_peers': [{'fingerprint': 'PEERONE', 'stats': {}}]},
            {'group': 'two', 'synced_peers': [{'fingerprint': 'PEERTWO', 'stats': {}}]},
        ]})
        self.assertIn('PEERONE', text)
        self.assertIn('PEERTWO', text)


if __name__ == '__main__':
    unittest.main()
