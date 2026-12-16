import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import scripts.memory_mcp_proxy as proxy_mod


class _FakeHindsightClient:
    sent_events: list[dict] = []
    fail_send: bool = False

    def __init__(self, cfg):
        self.cfg = cfg

    def retain(self, bank, content, **kwargs):
        if _FakeHindsightClient.fail_send:
            raise ConnectionError("remote offline")
        _FakeHindsightClient.sent_events.append({"bank": bank, "content": content})
        return {"ok": True, "operation_id": "op_fake_1"}

    def call_tool_result(self, bank, tool, args):
        if tool == "sync_retain":
            # FIX-RCPT：遠端需明確表示接受（附操作 ID）才算已同步，假回應比照真實 MCP 結果格式
            if _FakeHindsightClient.fail_send:
                raise ConnectionError("remote offline")
            _FakeHindsightClient.sent_events.append({"bank": bank, "args": args})
            body = json.dumps({"success": True, "operation_id": "op_fake_1"})
            return {"result": {"content": [{"type": "text", "text": body}]}}
        raw = self.call_tool(bank, tool, args)
        return json.loads(raw) if raw.startswith("{") else {"text": raw}

    def call_tool(self, bank, tool, args):
        if tool == "_tool_memory_retain":
            if _FakeHindsightClient.fail_send:
                raise ConnectionError("remote offline")
            _FakeHindsightClient.sent_events.append({"bank": bank, "args": args})
            return json.dumps({"ok": True})
        if tool == "_tool_memory_recall":
            return json.dumps({"results": [{"text": "remote-hit"}]})
        if tool == "reflect":
            return "remote-reflection"
        return "{}"


def _write_hs_cfg(agents_home: Path, *, enabled: bool = True, url: str = "http://127.0.0.1:19999/bank/{bank}") -> Path:
    conf = agents_home / "conf"
    conf.mkdir(parents=True, exist_ok=True)
    p = conf / "hindsight.json"
    p.write_text(json.dumps({
        "enabled": enabled,
        "transport": {"api_mode": "mcp", "default_bank_url_template": url},
        "banks": {"default": "shared"},
    }), encoding="utf-8")
    return p


class TestFeat06LocalMode(unittest.TestCase):
    def setUp(self) -> None:
        _FakeHindsightClient.sent_events = []
        _FakeHindsightClient.fail_send = False

    def _make_service(self, home: Path):
        svc = proxy_mod.MemoryProxyService(home)
        svc._hindsight_client_cls = _FakeHindsightClient
        svc._stop_event.set()
        return svc

    def test_local_only__tool_memory_retain_does_not_enqueue_and__tool_memory_recalls_locally(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "agents"
            home.mkdir(parents=True, exist_ok=True)
            svc = self._make_service(home)

            # 1. 設定檔不存在 -> local_only
            mode, reason, _, _ = svc.get_hindsight_mode()
            self.assertEqual(mode, "local_only")
            self.assertEqual(reason, "hindsight_config_missing")

            ret = svc._tool_memory_retain({"content": "本地記憶測試", "project_id": "p1", "session_id": "s1"})
            text = ret["content"][0]["text"]
            self.assertIn("已略過（Hindsight 未啟用，僅本機保存）", text)
            self.assertEqual(svc.outbox.counts()["pending"], 0)

            rec = svc._tool_memory_recall({"query": "本地記憶", "project_id": "p1"})
            rec_data = json.loads(rec["content"][0]["text"])
            self.assertGreaterEqual(len(rec_data["local_results"]), 1)

            st = json.loads(svc._tool_memory_status({})["content"][0]["text"])
            self.assertEqual(st["hindsight_mode"], "local_only")
            self.assertEqual(st["outbox_pending"], 0)

            # 2. enabled=false -> local_only
            _write_hs_cfg(home, enabled=False)
            mode2, reason2, _, _ = svc.get_hindsight_mode()
            self.assertEqual(mode2, "local_only")
            self.assertEqual(reason2, "hindsight_disabled")
            ret2 = svc._tool_memory_retain({"content": "停用時記憶", "project_id": "p1", "session_id": "s1"})
            self.assertIn("已略過（Hindsight 未啟用，僅本機保存）", ret2["content"][0]["text"])
            self.assertEqual(svc.outbox.counts()["pending"], 0)

            # 3. 範本 example.com -> local_only
            _write_hs_cfg(home, enabled=True, url="https://example.com/bank/{bank}")
            mode3, reason3, _, _ = svc.get_hindsight_mode()
            self.assertEqual(mode3, "local_only")
            self.assertEqual(reason3, "hindsight_config_placeholder_or_incomplete")

    def test_switch_remote_to_local_only_and_back_preserves_outbox_without_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "agents"
            _write_hs_cfg(home, enabled=True)
            svc = self._make_service(home)

            # remote 離線 -> 排入 outbox
            svc.outbox.enqueue(event_id="evt_pending_1", project_id="p1", session_id="s1", content="待傳事件一", tags=[])
            self.assertEqual(svc.outbox.counts()["pending"], 1)

            # 免重啟切換為 local_only -> 保留待傳事件，新 _tool_memory_retain 不排佇列
            _write_hs_cfg(home, enabled=False)
            self.assertEqual(svc.get_hindsight_mode()[0], "local_only")
            svc.process_outbox_once()
            self.assertEqual(svc.outbox.counts()["pending"], 1)
            svc._tool_memory_retain({"content": "純本地事件", "project_id": "p1", "session_id": "s1"})
            self.assertEqual(svc.outbox.counts()["pending"], 1)

            # 免重啟切回 remote -> 恢復傳送待傳事件
            _FakeHindsightClient.fail_send = False
            _write_hs_cfg(home, enabled=True)
            self.assertEqual(svc.get_hindsight_mode()[0], "remote")
            import contextlib, sqlite3
            with contextlib.closing(sqlite3.connect(str(svc.outbox.db_path))) as conn:
                conn.execute("UPDATE outbox SET next_retry_at = 0;")
                conn.commit()
            svc._stop_event.clear()
            svc.process_outbox_once()
            self.assertEqual(svc.outbox.counts()["pending"], 0)
            self.assertEqual(svc.outbox.counts()["synced"], 1)

    @unittest.skipIf(os.name == "nt", "POSIX chmod 0o000 read error test")
    def test_error_mode_on_real_unreadable_config_preserves_events(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "agents"
            cfg_path = _write_hs_cfg(home, enabled=True)
            svc = self._make_service(home)

            os.chmod(cfg_path, 0o000)
            try:
                mode, reason, _, _ = svc.get_hindsight_mode()
                self.assertEqual(mode, "error")
                self.assertIn("hindsight_config_error", reason)
                svc._tool_memory_retain({"content": "讀取失敗時保留事件", "project_id": "p1", "session_id": "s1"})
                self.assertEqual(svc.outbox.counts()["pending"], 1)
            finally:
                os.chmod(cfg_path, 0o600)

    def test_reverse_check_disabling_local_only_fails(self) -> None:
        """反向驗證：停用 local_only 判斷時，local_only 測試必失敗。"""
        orig_mode = proxy_mod.MemoryProxyService.get_hindsight_mode

        def always_remote(self_svc):
            mode, reason, cfg, client = orig_mode(self_svc)
            if mode == "local_only":
                return "remote", "forced_remote", cfg, client
            return mode, reason, cfg, client

        with patch.object(proxy_mod.MemoryProxyService, "get_hindsight_mode", always_remote):
            res = unittest.TextTestRunner(verbosity=0, stream=io.StringIO()).run(
                unittest.TestSuite([TestFeat06LocalMode("test_local_only__tool_memory_retain_does_not_enqueue_and__tool_memory_recalls_locally")])
            )
            self.assertFalse(res.wasSuccessful())


if __name__ == "__main__":
    unittest.main()
