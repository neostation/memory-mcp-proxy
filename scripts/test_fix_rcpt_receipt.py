#!/usr/bin/env python3
"""FIX-RCPT 測試：記憶寫入類工具（memory_retain / memory_forget / memory_verify）收執聯契約。

涵蓋範圍：
1. memory_retain 成功（synced / queued / local_only）、去重（not_queued）、失敗（not_queued）：
   - structuredContent 皆附帶 receipt（與 content[0].text 完全相同）與 layer2（status / operation_id / scope）。
   - synced 狀態時，Hindsight 操作 ID 同時出現在 receipt 與 layer2.operation_id。
2. memory_retain 去重回應也輸出完整收執聯，Layer 1 標示既有記憶、未重複寫入並附既有事件 ID。
3. memory_forget 與 memory_verify 回應的 structuredContent 皆附帶與 content[0].text 相同的 receipt，
   且 memory_verify 的 Layer 2 照實說明未送遠端或實際狀態。

全部測試於 tempfile 隔離目錄執行，HOME/USERPROFILE 指到暫存目錄，Hindsight 使用假 transport。
"""

from __future__ import annotations

import gc
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest import mock

# 單獨執行本測試檔時也固定正體中文顯示語系，不受執行環境 LANG 影響
os.environ.setdefault("MEMORY_INSTALLER_LANG", "zh-TW")

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import memory_mcp_proxy as proxy  # noqa: E402

FAKE_CFG = {
    "transport": {"api_mode": "rest", "api_base_url": "https://hindsight.local/v1"},
    "banks": {"controller": "ctrl_bank"},
}


def _fake_client(behavior):
    client = mock.MagicMock()
    client.call_tool_result.side_effect = behavior
    return client


def _online_with_op(op_id: str):
    def _call(*_a, **_k):
        return {
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": json.dumps({"success": True, "operation_id": op_id}),
                    }
                ]
            }
        }

    return _call


def _offline(*_a, **_k):
    raise RuntimeError("API request failed: connection refused")


class TestFixRcptReceipt(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        env = mock.patch.dict(
            os.environ,
            {
                "HOME": self._td.name,
                "USERPROFILE": self._td.name,
                "MEMORY_MCP_LANG": "zh-TW",
                "MEMORY_INSTALLER_LANG": "zh-TW",
            },
        )
        env.start()
        self.addCleanup(env.stop)
        self.home = Path(self._td.name)

    def _start_service(
        self,
        *,
        mode: str = "remote",
        client=None,
        start_worker: bool = True,
    ) -> "proxy.MemoryProxyService":
        svc = proxy.MemoryProxyService(self.home, start_worker=False)
        if mode == "remote":
            if client is None:
                client = _fake_client(_online_with_op("op-default-0001"))
            p1 = mock.patch.object(svc, "_get_hindsight_client", return_value=(FAKE_CFG, client, "ok"))
            p2 = mock.patch.object(svc, "get_hindsight_mode", return_value=("remote", "ok", FAKE_CFG, client))
        else:
            p1 = mock.patch.object(svc, "_get_hindsight_client", return_value=(None, None, "disabled"))
            p2 = mock.patch.object(svc, "get_hindsight_mode", return_value=("local_only", "disabled", None, None))
        p1.start()
        p2.start()
        self.addCleanup(p1.stop)
        self.addCleanup(p2.stop)

        if start_worker and mode == "remote":
            svc._worker_thread = threading.Thread(
                target=svc._outbox_worker_loop,
                name="test-fix-rcpt-outbox-worker",
                daemon=True,
            )
            svc._worker_thread.start()

        def _close() -> None:
            svc.close()
            gc.collect()

        self.addCleanup(_close)
        return svc

    def _assert_receipt_matches_content(self, res: dict) -> tuple[str, dict]:
        """驗證 content 文字與 structuredContent.receipt 完全一致，並符合收執聯基本格式。"""
        content_list = res.get("content") or []
        self.assertTrue(content_list, f"缺少 content: {res}")
        text = content_list[0].get("text")
        self.assertIsInstance(text, str)

        structured = res.get("structuredContent")
        self.assertIsInstance(structured, dict, f"回應缺少 structuredContent: {res}")
        self.assertIn("receipt", structured, f"structuredContent 缺少 receipt 欄位: {structured}")
        self.assertEqual(
            structured["receipt"],
            text,
            "structuredContent.receipt 必須與 content[0].text 完全相同",
        )

        lines = text.splitlines()
        self.assertGreaterEqual(len(lines), 5, f"收執聯行數不足: {text!r}")
        self.assertEqual(lines[0], "```text")
        self.assertEqual(lines[1], "🧠 [Memory Gateway Receipt]")
        self.assertTrue(lines[2].startswith("├─ 💾 Layer 1 (Machine Core) : "), lines[2])
        self.assertTrue(lines[3].startswith("└─ 🌐 Layer 2 (Hindsight Index): "), lines[3])
        self.assertEqual(lines[4], "```")
        return text, structured

    def test_retain_synced_has_receipt_and_layer2_with_operation_id(self) -> None:
        op_id = "op-rcpt-9f8e7d6c-1234"
        svc = self._start_service(mode="remote", client=_fake_client(_online_with_op(op_id)))

        res = svc._tool_memory_retain({"content": "fix-rcpt synced alpha", "project_id": "proj_rcpt"})
        self.assertFalse(res["isError"])
        text, structured = self._assert_receipt_matches_content(res)

        event_id = structured.get("event_id")
        self.assertTrue(event_id)
        self.assertTrue(structured.get("ok"))
        self.assertFalse(structured.get("deduplicated"))
        self.assertEqual(structured.get("project_id"), "proj_rcpt")

        lines = text.splitlines()
        self.assertIn(str(svc.memory_db_path), lines[2])
        self.assertIn(event_id, lines[2])
        self.assertIn("同步成功", lines[3])
        self.assertIn("proj_rcpt", lines[3])
        self.assertIn(op_id, lines[3])

        layer2 = structured.get("layer2")
        self.assertIsInstance(layer2, dict, f"structuredContent 缺少 layer2: {structured}")
        self.assertEqual(layer2.get("status"), "synced")
        self.assertEqual(layer2.get("operation_id"), op_id)
        self.assertEqual(layer2.get("scope"), "proj_rcpt")

    def test_retain_queued_when_remote_offline(self) -> None:
        svc = self._start_service(mode="remote", client=_fake_client(_offline))

        res = svc._tool_memory_retain({"content": "fix-rcpt offline beta", "project_id": "proj_queue"})
        self.assertFalse(res["isError"])
        text, structured = self._assert_receipt_matches_content(res)

        event_id = structured.get("event_id")
        self.assertTrue(event_id)
        lines = text.splitlines()
        self.assertIn(str(svc.memory_db_path), lines[2])
        self.assertIn(event_id, lines[2])
        self.assertIn("佇列", lines[3])

        layer2 = structured.get("layer2")
        self.assertIsInstance(layer2, dict, f"structuredContent 缺少 layer2: {structured}")
        self.assertEqual(layer2.get("status"), "queued")
        self.assertIsNone(layer2.get("operation_id"))
        self.assertEqual(layer2.get("scope"), "proj_queue")

    def test_retain_remote_tool_is_error_not_marked_synced(self) -> None:
        """FIX-RCPT-T2：遠端 MCP tools/call 回傳 result.isError=true 時，不得標為 synced 或宣稱同步成功。"""
        cases = [
            (
                "plain_text_permission_denied",
                {
                    "result": {
                        "isError": True,
                        "content": [{"type": "text", "text": "permission denied"}],
                    }
                },
            ),
            (
                "json_with_success_true_but_is_error_true",
                {
                    "result": {
                        "isError": True,
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps({"success": True, "operation_id": "op-should-ignore"}),
                            }
                        ],
                    }
                },
            ),
        ]
        for label, payload in cases:
            with self.subTest(case=label):
                svc = self._start_service(
                    mode="remote",
                    client=_fake_client(lambda *_a, _p=payload, **_k: _p),
                )
                proj = f"proj_iserr_{label}"
                res = svc._tool_memory_retain({"content": f"fix-rcpt isError {label}", "project_id": proj})
                self.assertFalse(res["isError"])
                text, structured = self._assert_receipt_matches_content(res)

                event_id = structured.get("event_id")
                self.assertTrue(event_id)

                # outbox 不得標為 synced，應維持待重試（pending）
                st_outbox = svc.outbox.get_status(event_id)
                self.assertIsNotNone(st_outbox)
                self.assertNotEqual(st_outbox.get("status"), "synced")
                self.assertEqual(st_outbox.get("status"), "pending")
                self.assertIsNone(st_outbox.get("operation_id"))
                self.assertGreaterEqual(int(st_outbox.get("attempts") or 0), 1)

                # structuredContent.layer2 不得為 synced，應為 queued 且無 operation_id
                layer2 = structured.get("layer2")
                self.assertIsInstance(layer2, dict, f"structuredContent 缺少 layer2: {structured}")
                self.assertNotEqual(layer2.get("status"), "synced")
                self.assertEqual(layer2.get("status"), "queued")
                self.assertIsNone(layer2.get("operation_id"))
                self.assertEqual(layer2.get("scope"), proj)

                # 收執聯不得含「同步成功」，應顯示佇列狀態
                self.assertNotIn("同步成功", text)
                self.assertIn("佇列", text.splitlines()[3])

    def test_retain_unconfirmed_remote_responses_stay_queued(self) -> None:
        """FIX-RCPT-T3：遠端回傳 {}、非 JSON 文字或空 content 時缺少接受證據，不得標為 synced。"""
        cases = [
            (
                "empty_json_object",
                {"result": {"content": [{"type": "text", "text": "{}"}]}},
            ),
            (
                "non_json_text",
                {"result": {"content": [{"type": "text", "text": "accepted without json"}]}},
            ),
            (
                "empty_content_list",
                {"result": {"content": []}},
            ),
        ]
        for label, payload in cases:
            with self.subTest(case=label):
                svc = self._start_service(
                    mode="remote",
                    client=_fake_client(lambda *_a, _p=payload, **_k: _p),
                )
                proj = f"proj_unconfirmed_{label}"
                res = svc._tool_memory_retain({"content": f"fix-rcpt unconfirmed {label}", "project_id": proj})
                self.assertFalse(res["isError"])
                text, structured = self._assert_receipt_matches_content(res)

                event_id = structured.get("event_id")
                self.assertTrue(event_id)

                st_outbox = svc.outbox.get_status(event_id)
                self.assertIsNotNone(st_outbox)
                self.assertEqual(st_outbox.get("status"), "pending")
                self.assertIsNone(st_outbox.get("operation_id"))
                self.assertGreaterEqual(int(st_outbox.get("attempts") or 0), 1)

                layer2 = structured.get("layer2")
                self.assertIsInstance(layer2, dict, f"structuredContent 缺少 layer2: {structured}")
                self.assertEqual(layer2.get("status"), "queued")
                self.assertIsNone(layer2.get("operation_id"))
                self.assertEqual(layer2.get("scope"), proj)

                self.assertNotIn("同步成功", text)
                self.assertIn("佇列", text.splitlines()[3])

    def test_retain_success_true_without_operation_id_marks_synced_with_null_op_id(self) -> None:
        """FIX-RCPT-T3：遠端回傳 {"success": true} 但無 operation_id 時，應標為 synced 且 operation_id 為 None。"""
        payload = {"result": {"content": [{"type": "text", "text": json.dumps({"success": True})}]}}
        svc = self._start_service(
            mode="remote",
            client=_fake_client(lambda *_a, **_k: payload),
        )
        res = svc._tool_memory_retain({"content": "fix-rcpt success without op_id", "project_id": "proj_no_op"})
        self.assertFalse(res["isError"])
        text, structured = self._assert_receipt_matches_content(res)

        event_id = structured.get("event_id")
        self.assertTrue(event_id)

        st_outbox = svc.outbox.get_status(event_id)
        self.assertIsNotNone(st_outbox)
        self.assertEqual(st_outbox.get("status"), "synced")
        self.assertIsNone(st_outbox.get("operation_id"))

        layer2 = structured.get("layer2")
        self.assertIsInstance(layer2, dict, f"structuredContent 缺少 layer2: {structured}")
        self.assertEqual(layer2.get("status"), "synced")
        self.assertIsNone(layer2.get("operation_id"))
        self.assertEqual(layer2.get("scope"), "proj_no_op")

        lines = text.splitlines()
        self.assertIn("同步成功", lines[3])
        self.assertIn("proj_no_op", lines[3])
        self.assertIn(event_id, lines[3])

    def test_retain_local_only_explicit_and_disabled(self) -> None:
        # 情境 A：使用者／參數明確指定 local_only=True
        svc_remote = self._start_service(mode="remote", client=_fake_client(_online_with_op("op-unused")))
        res_explicit = svc_remote._tool_memory_retain(
            {"content": "fix-rcpt explicit local only", "project_id": "proj_local", "local_only": True}
        )
        self.assertFalse(res_explicit["isError"])
        text_a, st_a = self._assert_receipt_matches_content(res_explicit)
        self.assertIn(str(svc_remote.memory_db_path), text_a.splitlines()[2])
        self.assertIn(st_a["event_id"], text_a.splitlines()[2])
        layer2_a = st_a.get("layer2")
        self.assertIsInstance(layer2_a, dict, f"structuredContent 缺少 layer2: {st_a}")
        self.assertEqual(layer2_a.get("status"), "local_only")
        self.assertIsNone(layer2_a.get("operation_id"))
        self.assertEqual(layer2_a.get("scope"), "proj_local")

        # 情境 B：Hindsight 未啟用（local_only 模式）
        svc_local = self._start_service(mode="local_only", start_worker=False)
        res_disabled = svc_local._tool_memory_retain(
            {"content": "fix-rcpt hindsight disabled", "project_id": "proj_disabled"}
        )
        self.assertFalse(res_disabled["isError"])
        text_b, st_b = self._assert_receipt_matches_content(res_disabled)
        self.assertIn(str(svc_local.memory_db_path), text_b.splitlines()[2])
        self.assertIn(st_b["event_id"], text_b.splitlines()[2])
        layer2_b = st_b.get("layer2")
        self.assertIsInstance(layer2_b, dict, f"structuredContent 缺少 layer2: {st_b}")
        self.assertEqual(layer2_b.get("status"), "local_only")
        self.assertIsNone(layer2_b.get("operation_id"))
        self.assertEqual(layer2_b.get("scope"), "proj_disabled")

    def test_retain_deduplicated_outputs_receipt_and_layer2(self) -> None:
        svc = self._start_service(mode="remote", client=_fake_client(_online_with_op("op-dedup-001")))
        first = svc._tool_memory_retain({"content": "fix-rcpt duplicate content", "project_id": "proj_dup"})
        self.assertFalse(first["isError"])
        first_event_id = first["structuredContent"]["event_id"]

        second = svc._tool_memory_retain({"content": "fix-rcpt duplicate content", "project_id": "proj_dup"})
        self.assertFalse(second["isError"])
        text, structured = self._assert_receipt_matches_content(second)

        self.assertTrue(structured.get("ok"))
        self.assertTrue(structured.get("deduplicated"))
        self.assertEqual(structured.get("event_id"), first_event_id)
        self.assertEqual(structured.get("project_id"), "proj_dup")

        lines = text.splitlines()
        self.assertIn("既有記憶", lines[2])
        self.assertIn("未重複寫入", lines[2])
        self.assertIn(first_event_id, lines[2])

        layer2 = structured.get("layer2")
        self.assertIsInstance(layer2, dict, f"去重回應 structuredContent 缺少 layer2: {structured}")
        self.assertEqual(layer2.get("status"), "not_queued")
        self.assertIsNone(layer2.get("operation_id"))
        self.assertEqual(layer2.get("scope"), "proj_dup")

    def test_retain_layer1_failure_includes_structured_receipt_and_layer2(self) -> None:
        svc = self._start_service(mode="remote", client=_fake_client(_online_with_op("op-never")))
        broken_journal_cls = mock.MagicMock()
        broken_journal_cls.return_value.append_event.side_effect = RuntimeError("simulated disk full")

        with mock.patch.object(svc, "_journal_cls", broken_journal_cls):
            res = svc._tool_memory_retain({"content": "fix-rcpt fail delta", "project_id": "proj_fail"})

        self.assertTrue(res["isError"])
        text, structured = self._assert_receipt_matches_content(res)
        self.assertFalse(structured.get("ok"))
        self.assertIn("寫入失敗", text.splitlines()[2])
        self.assertIn("未排入", text.splitlines()[3])

        layer2 = structured.get("layer2")
        self.assertIsInstance(layer2, dict, f"失敗回應 structuredContent 缺少 layer2: {structured}")
        self.assertEqual(layer2.get("status"), "not_queued")
        self.assertIsNone(layer2.get("operation_id"))
        self.assertEqual(layer2.get("scope"), "proj_fail")

    def test_memory_forget_includes_structured_receipt(self) -> None:
        svc = self._start_service(mode="local_only", start_worker=False)
        retained = svc._tool_memory_retain(
            {"content": "fix-rcpt forget target", "project_id": "proj_forget", "local_only": True}
        )
        self.assertFalse(retained["isError"])
        target_id = retained["structuredContent"]["event_id"]

        res = svc._tool_memory_forget(
            {
                "event_id": target_id,
                "project_id": "proj_forget",
                "actor": "tester",
                "reason": "fix-rcpt verify forget receipt",
            }
        )
        self.assertFalse(res["isError"])
        text, _structured = self._assert_receipt_matches_content(res)
        self.assertIn(target_id, text.splitlines()[2])
        self.assertIn("未執行遠端刪除", text.splitlines()[3])

    def test_memory_verify_includes_structured_receipt(self) -> None:
        svc = self._start_service(mode="local_only", start_worker=False)
        retained = svc._tool_memory_retain(
            {"content": "fix-rcpt verify target", "project_id": "proj_verify", "local_only": True}
        )
        self.assertFalse(retained["isError"])
        target_id = retained["structuredContent"]["event_id"]

        res = svc._tool_memory_verify(
            {
                "event_id": target_id,
                "status": "verified",
                "actor": "tester",
                "reason": "checked against source",
            }
        )
        self.assertFalse(res["isError"])
        text, structured = self._assert_receipt_matches_content(res)
        self.assertTrue(structured.get("ok"))
        self.assertEqual(structured.get("event_id"), target_id)
        self.assertEqual(structured.get("status"), "verified")
        self.assertTrue(structured.get("status_event_id"))

        lines = text.splitlines()
        self.assertIn(target_id, lines[2])
        self.assertIn("verified", lines[2])
        # Layer 2 照實說明未送遠端／僅本機，不得宣稱已遠端同步成功
        self.assertNotIn("同步成功", lines[3])
        self.assertTrue(
            any(kw in lines[3] for kw in ("未送遠端", "未執行遠端", "未同步遠端", "僅本機", "本機", "not sent", "local")),
            f"memory_verify Layer 2 應照實說明未送遠端或本機狀態，實際為：{lines[3]!r}",
        )


if __name__ == "__main__":
    unittest.main()
