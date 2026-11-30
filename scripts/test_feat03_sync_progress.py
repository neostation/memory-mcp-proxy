"""memory_sync 結果的 ASCII 進度條測試（純函式，不碰網路與 ~/.agents）。"""
import unittest

from scripts.memory_mcp_proxy import render_sync_progress, MemoryProxyService


def peer(**stats):
    base = {k: 0 for k in (
        "incoming_events", "outgoing_events", "incoming_skills", "outgoing_skills",
        "incoming_portable", "outgoing_portable_applied", "outgoing_portable_failed",
        "incoming_portable_failed", "outgoing_portable_deferred", "outgoing_portable_unverified")}
    base.update(stats)
    return {"fingerprint": "0F0E0D0C", "ip": "192.0.2.24", "port": 49201, "replayed_total": 0, "stats": base}


class TestSyncProgress(unittest.TestCase):
    def test_all_ok_is_full_bar_and_ascii_only_bar(self):
        text = render_sync_progress({"ok": True, "group": "home", "synced_peers": [peer()], "failed_peers": []})
        self.assertIn("[####################] 100%", text)
        self.assertIn("0F0E0D0C", text)
        self.assertNotIn("█", text)

    def test_partial_files_shows_less_than_full(self):
        text = render_sync_progress({"ok": True, "group": "home", "failed_peers": [],
            "synced_peers": [peer(outgoing_portable_applied=3, outgoing_portable_failed=1)]})
        self.assertIn("[###############-----]  75%", text)
        self.assertIn("3/4", text)

    def test_deferred_is_not_double_counted(self):
        text = render_sync_progress({"ok": True, "group": "home", "failed_peers": [],
            "synced_peers": [peer(outgoing_portable_applied=1, outgoing_portable_failed=1, outgoing_portable_deferred=1)]})
        self.assertIn("1/2", text)

    def test_failed_peer_is_zero_bar(self):
        text = render_sync_progress({"ok": False, "group": "home", "synced_peers": [],
            "failed_peers": [{"fingerprint": "AAAA1111", "ip": "10.0.0.2", "port": 49201}], "error": "peer_unreachable"})
        self.assertIn("[--------------------]   0%", text)
        self.assertIn("AAAA1111", text)

    def test_no_peers_message(self):
        text = render_sync_progress({"ok": False, "group": "home", "synced_peers": [], "failed_peers": [], "error": "no_online_peers"})
        self.assertIn("沒有在線對端", text)

    def test_missing_or_bad_fields_do_not_crash(self):
        self.assertIsInstance(render_sync_progress({}), str)
        self.assertIsInstance(render_sync_progress({"synced_peers": [{"stats": None}]}), str)

    def test_tool_returns_progress_text_and_keeps_json(self):
        import json
        from types import SimpleNamespace
        rep = {"ok": True, "group": "home", "synced_peers": [peer()], "failed_peers": []}
        svc = SimpleNamespace(p2p=SimpleNamespace(sync_now=lambda **k: dict(rep)))
        out = MemoryProxyService._tool_memory_sync(svc, {})
        self.assertEqual(out["isError"], False)
        self.assertIn("100%", out["content"][1]["text"])
        data = json.loads(out["content"][0]["text"])
        self.assertEqual(data["ok"], True)
        self.assertIn("progress", data)

    def test_failed_and_unverified_overlap_is_not_double_counted(self):
        text = render_sync_progress({"group": "home", "failed_peers": [],
            "synced_peers": [peer(outgoing_portable_failed=1, outgoing_portable_unverified=1)]})
        self.assertIn("0/1", text)
        self.assertIn("可能重疊", text)

    def test_dry_run_is_preview_not_offline(self):
        text = render_sync_progress({"ok": True, "group": "home", "mode": "dry-run", "trusted_devices": {}})
        self.assertIn("預覽", text)
        self.assertNotIn("沒有在線對端", text)


if __name__ == "__main__":
    unittest.main()
