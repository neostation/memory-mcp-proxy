"""v1.6.0 分層可驗證記憶（Layered Verifiable Memory）單元測試。"""

import hashlib
import json
import os
import re
import sqlite3
import tempfile
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from scripts.memory_mcp_proxy import ALLOWED_TOOLS, JSONRPCError, MemoryProxyService


def _parse_tool_payload(result: dict) -> dict:
    """優先使用 structuredContent，否則從 content[0].text 解析 JSON 或回傳文字包裝。"""
    if isinstance(result.get("structuredContent"), dict):
        return result["structuredContent"]
    text = result["content"][0]["text"]
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return {"_raw_text": text}


def _extract_event_id(result: dict) -> str:
    """從 memory_retain 回傳結果取得 event_id。"""
    payload = _parse_tool_payload(result)
    if "event_id" in payload:
        return payload["event_id"]
    match = re.search(r"(evt_[a-zA-Z0-9_]+)", payload.get("_raw_text", ""))
    if match:
        return match.group(1)
    raise AssertionError(f"無法從回傳結果解析 event_id: {result}")


class TestLayeredMemory(unittest.TestCase):
    """涵蓋 v1.6.0 分層可驗證記憶所有規格的單元測試。"""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.project_root = self.root / "proj"
        self.project_root.mkdir(parents=True, exist_ok=True)
        self.env_patch = mock.patch.dict(
            os.environ,
            {
                "HOME": str(self.root),
                "USERPROFILE": str(self.root),
            },
        )
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

        self.svc = MemoryProxyService(self.root, start_worker=False)
        self.addCleanup(self.svc.close)

    def _retain(self, **kwargs) -> dict:
        params = {
            "project_id": "proj-layered",
            "project_root": str(self.project_root),
            "local_only": True,
        }
        params.update(kwargs)
        return self.svc._tool_memory_retain(params)

    def _count_journal_events(self) -> int:
        journals_dir = self.root / "memory" / "journals"
        if not journals_dir.exists():
            return 0
        total = 0
        for path in journals_dir.rglob("*.jsonl"):
            lines = [ln for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            total += len(lines)
        return total

    def test_tools_registered(self) -> None:
        """新工具 memory_verify 與 memory_consolidate 應已註冊。"""
        self.assertIn("memory_verify", ALLOWED_TOOLS)
        self.assertIn("memory_consolidate", ALLOWED_TOOLS)

    def test_evidence_verification_results(self) -> None:
        """測試證據三種結果：verified、unverified、stale（含 quote/sha256/event 不符）。"""
        sample_file = self.project_root / "src" / "app.py"
        sample_file.parent.mkdir(parents=True, exist_ok=True)
        file_bytes = b"def greet():\n    return 'hello layered memory'\n"
        sample_file.write_bytes(file_bytes)
        file_sha = hashlib.sha256(file_bytes).hexdigest()

        # 1. 無證據 -> unverified
        res_unverified = self._retain(content="無證據筆記", kind="fact")
        data_unverified = _parse_tool_payload(res_unverified)
        self.assertEqual(data_unverified.get("note", {}).get("status"), "unverified")
        evt_unverified = _extract_event_id(res_unverified)

        # 2. file（相對路徑 + quote + sha256）與 event 證據皆通過 -> verified
        res_verified = self._retain(
            content="有完整證據的事實",
            kind="fact",
            owner="antigravity",
            volatility="stable",
            evidence=[
                {
                    "type": "file",
                    "path": "src/app.py",
                    "quote": "hello layered memory",
                    "sha256": file_sha,
                },
                {
                    "type": "event",
                    "event_id": evt_unverified,
                },
            ],
        )
        data_verified = _parse_tool_payload(res_verified)
        self.assertEqual(data_verified.get("note", {}).get("status"), "verified")

        # 3. quote 不符 -> stale
        res_bad_quote = self._retain(
            content="quote 不符的事實",
            kind="fact",
            evidence=[
                {
                    "type": "file",
                    "path": str(sample_file),
                    "quote": "not-in-file-content",
                }
            ],
        )
        self.assertEqual(_parse_tool_payload(res_bad_quote).get("note", {}).get("status"), "stale")

        # 4. sha256 不符 -> stale
        res_bad_sha = self._retain(
            content="sha256 不符的事實",
            kind="fact",
            evidence=[
                {
                    "type": "file",
                    "path": "src/app.py",
                    "sha256": "0" * 64,
                }
            ],
        )
        self.assertEqual(_parse_tool_payload(res_bad_sha).get("note", {}).get("status"), "stale")

        # 5. event 證據指向不存在事件 -> stale
        res_bad_event = self._retain(
            content="指向不存在事件的事實",
            kind="fact",
            evidence=[
                {
                    "type": "event",
                    "event_id": "evt_nonexistent_999999",
                }
            ],
        )
        self.assertEqual(_parse_tool_payload(res_bad_event).get("note", {}).get("status"), "stale")

    def test_note_size_limit_2048(self) -> None:
        """kind 不是 note 時內容上限 2048 字元，超過回錯誤 note_too_large；note 則不限。"""
        oversized = "x" * 2049
        with self.assertRaises(JSONRPCError) as ctx:
            self._retain(content=oversized, kind="decision")
        self.assertIn("note_too_large", str(ctx.exception))

        # kind == note 超過 2048 應允許
        res_note = self._retain(content=oversized, kind="note")
        self.assertFalse(res_note.get("isError", False))

    def test_deduplication_normalized_content(self) -> None:
        """同專案未遺忘的 retain，正規化後雜湊相同應去重並回傳既有 event_id。"""
        first = self._retain(content="  Hello   Layered\tMemory  ", kind="fact")
        first_id = _extract_event_id(first)

        second = self._retain(content="hello layered memory", kind="fact")
        second_data = _parse_tool_payload(second)
        self.assertTrue(second_data.get("deduplicated"))
        self.assertEqual(second_data.get("event_id"), first_id)

        # 不同專案不應去重
        other_proj = self._retain(project_id="proj-other", content="hello layered memory", kind="fact")
        self.assertFalse(_parse_tool_payload(other_proj).get("deduplicated", False))

    def test_memory_verify_status_and_evidence_failed(self) -> None:
        """memory_verify 應驗證 evidence、寫入 memory_note_status 事件並以最新狀態為準。"""
        target_file = self.project_root / "README.md"
        target_file.write_text("v1.6.0 layered memory", encoding="utf-8")

        res = self._retain(content="待驗證的規則", kind="rule")
        event_id = _extract_event_id(res)

        # status=verified 且附不通過的 evidence -> 拒絕並回傳 evidence_failed
        with self.assertRaises(JSONRPCError) as ctx:
            self.svc._tool_memory_verify(
                {
                    "event_id": event_id,
                    "status": "verified",
                    "evidence": [{"type": "file", "path": "README.md", "quote": "missing-quote"}],
                    "reason": "bad evidence",
                    "actor": "antigravity",
                    "project_root": str(self.project_root),
                }
            )
        self.assertIn("evidence_failed", str(ctx.exception))

        # status=verified 且附通過的 evidence -> 成功
        ok_res = self.svc._tool_memory_verify(
            {
                "event_id": event_id,
                "status": "verified",
                "evidence": [{"type": "file", "path": "README.md", "quote": "v1.6.0 layered memory"}],
                "reason": "confirmed",
                "actor": "antigravity",
                    "project_root": str(self.project_root),
            }
        )
        self.assertFalse(ok_res.get("isError", False))

        # 再改為 wrong，應以最新一筆狀態事件為準
        wrong_res = self.svc._tool_memory_verify(
            {
                "event_id": event_id,
                "status": "wrong",
                "reason": "superseded",
                "actor": "antigravity",
                    "project_root": str(self.project_root),
            }
        )
        self.assertFalse(wrong_res.get("isError", False))

        recall_res = _parse_tool_payload(
            self.svc._tool_memory_recall({"project_id": "proj-layered", "query": "待驗證的規則"})
        )
        items = recall_res.get("local_results", [])
        matched = [it for it in items if it.get("event_id") == event_id]
        self.assertTrue(matched)
        self.assertEqual(matched[0].get("note_status"), "wrong")

    def test_memory_consolidate_does_not_write_journal(self) -> None:
        """memory_consolidate 重跑機械驗證但不得寫入 journal，且 volatile 優先。"""
        doc = self.project_root / "volatile.txt"
        doc.write_text("initial", encoding="utf-8")

        self._retain(content="穩定未驗證", kind="fact", volatility="stable")
        self._retain(content="易變未驗證", kind="fact", volatility="volatile")
        self._retain(
            content="會變 stale 的事實",
            kind="fact",
            volatility="volatile",
            evidence=[{"type": "file", "path": "volatile.txt", "quote": "initial"}],
        )

        # 修改檔案讓上述事實機械驗證失敗
        doc.write_text("changed", encoding="utf-8")

        before_events = self._count_journal_events()
        consolidate_res = _parse_tool_payload(
            self.svc._tool_memory_consolidate(
                {"project_id": "proj-layered", "limit": 20, "recheck": True}
            )
        )
        after_events = self._count_journal_events()

        self.assertEqual(before_events, after_events, "memory_consolidate 不得寫入 journal")
        pending = consolidate_res.get("items", consolidate_res.get("pending", []))
        self.assertGreaterEqual(len(pending), 3)
        self.assertEqual(pending[0].get("volatility"), "volatile")
        self.assertIn("content", pending[0])
        self.assertIn("evidence", pending[0])

    def test_archival_derivation_and_recall_notices(self) -> None:
        """unverified 且超過 30 天未存取、建立超過 30 天視為 archived；recall 預設排除並附註記。"""
        old_res = self._retain(content="三十天前建立的未驗證記憶", kind="fact")
        old_id = _extract_event_id(old_res)
        fresh_res = self._retain(content="剛建立的未驗證記憶", kind="fact")
        fresh_id = _extract_event_id(fresh_res)

        old_ts = (datetime.now(timezone.utc) - timedelta(days=31)).isoformat()
        with closing(sqlite3.connect(self.svc.memory_db_path)) as conn:
            conn.execute(
                "UPDATE memory_events SET timestamp = ? WHERE event_id = ?",
                (old_ts, old_id),
            )
            conn.commit()

        # 預設排除 archived
        default_recall = _parse_tool_payload(
            self.svc._tool_memory_recall({"project_id": "proj-layered", "query": "未驗證記憶"})
        )
        default_items = default_recall.get("local_results", [])
        default_ids = {it.get("event_id") for it in default_items}
        self.assertNotIn(old_id, default_ids)
        self.assertIn(fresh_id, default_ids)

        fresh_item = [it for it in default_items if it.get("event_id") == fresh_id][0]
        self.assertEqual(fresh_item.get("note_status"), "unverified")
        self.assertEqual(fresh_item.get("kind"), "fact")
        self.assertTrue(fresh_item.get("unverified_notice"))

        # include_archived=True 時應包含
        with_archived = _parse_tool_payload(
            self.svc._tool_memory_recall(
                {
                    "project_id": "proj-layered",
                    "query": "未驗證記憶",
                    "include_archived": True,
                }
            )
        )
        archived_items = with_archived.get("local_results", [])
        self.assertIn(old_id, {it.get("event_id") for it in archived_items})

    def test_legacy_memory_is_never_auto_archived(self) -> None:
        """回歸：升級前的舊記憶（沒有 note 欄位）超過 30 天仍可查到，只附未驗證提醒。"""
        legacy_id = _extract_event_id(self._retain(content="升級前的舊版記憶 legacy-kiwi"))
        old_ts = (datetime.now(timezone.utc) - timedelta(days=400)).isoformat()
        with closing(sqlite3.connect(self.svc.memory_db_path)) as conn:
            conn.execute("UPDATE memory_events SET timestamp = ? WHERE event_id = ?", (old_ts, legacy_id))
            conn.commit()
        data = _parse_tool_payload(
            self.svc._tool_memory_recall({"project_id": "proj-layered", "query": "legacy-kiwi"})
        )
        items = [it for it in data.get("local_results", []) if it.get("event_id") == legacy_id]
        self.assertTrue(items)
        self.assertEqual(items[0].get("note_status"), "unverified")
        self.assertTrue(items[0].get("unverified_notice"))

    def test_project_health_memory_index_limits(self) -> None:
        """project_health.memory_index 只含 verified，且符合 <= 4096 bytes 與 <= 60 行。"""
        ev_file = self.project_root / "idx.txt"
        ev_file.write_text("ok", encoding="utf-8")

        # 建立超過 60 筆 verified 筆記與 1 筆 unverified 筆記
        self._retain(content="不應出現的未驗證筆記", kind="fact")
        for i in range(65):
            self._retain(
                content=f"verified-line-{i}-" + ("a" * 100),
                kind="decision",
                evidence=[{"type": "file", "path": "idx.txt", "quote": "ok"}],
            )

        health = _parse_tool_payload(
            self.svc._tool_project_health(
                {"project_id": "proj-layered", "project_root": str(self.project_root)}
            )
        )
        index_text = health.get("memory_index", "")
        self.assertNotIn("不應出現的未驗證筆記", index_text)
        lines = [ln for ln in index_text.splitlines() if ln.strip()]
        self.assertLessEqual(len(lines), 60)
        self.assertLessEqual(len(index_text.encode("utf-8")), 4096)
        if lines:
            self.assertIn("decision・", lines[0])

    def test_project_health_memory_index_shows_full_event_id(self) -> None:
        """回歸：索引每行要顯示完整 event_id；只取前 8 字元時同一時段的筆記全變成 evt_XXXX 而無法分辨。"""
        ev_file = self.project_root / "idx-id.txt"
        ev_file.write_text("ok", encoding="utf-8")
        ids = []
        for i in range(2):
            res = _parse_tool_payload(
                self._retain(
                    content=f"索引 ID 回歸筆記 {i}",
                    kind="rule",
                    evidence=[{"type": "file", "path": "idx-id.txt", "quote": "ok"}],
                )
            )
            ids.append(res["event_id"])
        self.assertNotEqual(ids[0], ids[1])
        self.assertEqual(ids[0][:8], ids[1][:8])  # 同一時段寫入，前 8 字元相同才能重現問題

        health = _parse_tool_payload(
            self.svc._tool_project_health(
                {"project_id": "proj-layered", "project_root": str(self.project_root)}
            )
        )
        lines = [ln for ln in health.get("memory_index", "").splitlines() if ln.strip()]
        for eid in ids:
            matched = [ln for ln in lines if f"・{eid}・" in ln]
            self.assertEqual(len(matched), 1, f"索引應以完整 ID 列出 {eid}")

    def test_memory_status_storage_fields(self) -> None:
        """memory_status 應包含 storage 欄位（db_bytes、freelist_ratio、event_count、writes_24h、warning）。"""
        self._retain(content="觸發狀態檢查的記憶", kind="note")
        status = _parse_tool_payload(self.svc._tool_memory_status({}))
        storage = status.get("storage", {})
        self.assertIsInstance(storage, dict)
        self.assertGreater(len(storage), 0)
        # 檢查關鍵統計欄位存在（容許命名微調但須涵蓋這 5 項）
        joined_keys = " ".join(storage.keys()).lower()
        self.assertTrue(any(k in joined_keys for k in ("byte", "size")))
        self.assertTrue(any(k in joined_keys for k in ("free", "ratio")))
        self.assertTrue(any(k in joined_keys for k in ("event", "count")))
        self.assertTrue(any(k in joined_keys for k in ("24h", "write")))
        self.assertIn("warning", storage)


if __name__ == "__main__":
    unittest.main()


class TestLayeredMemoryReviewFixes(TestLayeredMemory):
    """Codex 審查問題的回歸測試（v1.6.0）。"""

    def _err(self, **kwargs) -> str:
        with self.assertRaises(JSONRPCError) as ctx:
            self._retain(**kwargs)
        return str(ctx.exception)

    def test_evidence_outside_project_is_rejected(self) -> None:
        outside = self.root / "outside.txt"
        outside.write_text("secret-ish", encoding="utf-8")
        self.assertIn("evidence_outside_project", self._err(
            content="路徑穿越", kind="fact", evidence=[{"type": "file", "path": "../outside.txt"}]))
        self.assertIn("evidence_outside_project", self._err(
            content="絕對路徑在外", kind="fact", evidence=[{"type": "file", "path": str(outside)}]))

    def test_symlink_escape_is_rejected(self) -> None:
        outside = self.root / "outside2.txt"
        outside.write_text("x", encoding="utf-8")
        link = self.project_root / "link.txt"
        try:
            link.symlink_to(outside)
        except (OSError, NotImplementedError):
            self.skipTest("無法建立符號連結")
        self.assertIn("evidence_outside_project", self._err(
            content="符號連結逃逸", kind="fact", evidence=[{"type": "file", "path": "link.txt"}]))

    def test_agentignore_protected_evidence_is_rejected(self) -> None:
        (self.project_root / ".agentignore").write_text("private/\n", encoding="utf-8")
        (self.project_root / "private").mkdir()
        (self.project_root / "private" / "a.txt").write_text("x", encoding="utf-8")
        self.assertIn("evidence_protected", self._err(
            content="受保護證據", kind="fact", evidence=[{"type": "file", "path": "private/a.txt"}]))

    def test_only_relative_path_is_synced(self) -> None:
        f = self.project_root / "rel.txt"
        f.write_text("ok", encoding="utf-8")
        res = self._retain(content="只存相對路徑", kind="fact", evidence=[{"type": "file", "path": str(f), "quote": "ok"}])
        self.assertEqual(_parse_tool_payload(res)["note"]["status"], "verified")
        journals = list((self.root / "memory" / "journals").rglob("*.jsonl"))
        text = "".join(p.read_text(encoding="utf-8") for p in journals)
        self.assertIn('"path": "rel.txt"', text)
        self.assertNotIn(str(self.project_root), text)

    def test_evidence_limits_raise_instead_of_truncating(self) -> None:
        f = self.project_root / "a.txt"
        f.write_text("ok", encoding="utf-8")
        many = [{"type": "file", "path": "a.txt"}] * 21
        self.assertIn("invalid_evidence", self._err(content="太多證據", kind="fact", evidence=many))
        self.assertIn("invalid_evidence", self._err(
            content="引用太長", kind="fact", evidence=[{"type": "file", "path": "a.txt", "quote": "q" * 501}]))

    def test_same_content_with_new_evidence_is_kept(self) -> None:
        f = self.project_root / "b.txt"
        f.write_text("proof", encoding="utf-8")
        first = _extract_event_id(self._retain(content="同內容後補證據", kind="fact"))
        second = _parse_tool_payload(self._retain(
            content="同內容後補證據", kind="fact", evidence=[{"type": "file", "path": "b.txt", "quote": "proof"}]))
        self.assertFalse(second.get("deduplicated"))
        self.assertNotEqual(second["event_id"], first)
        self.assertEqual(second["note"]["status"], "verified")

    def test_concurrent_status_takes_most_conservative(self) -> None:
        """模擬兩台設備時鐘不同、並行標記：不論時間戳，分歧時取最保守的狀態。"""
        eid = _extract_event_id(self._retain(content="跨設備狀態", kind="rule"))
        jm = self.svc._journal_cls(memory_root=self.svc.memory_root)
        # 設備 A（時鐘超前）標 verified，設備 B 標 wrong，兩者都沒看到對方
        jm.append_event(project_namespace="proj-layered", action="memory_note_status",
                        payload={"target_event_id": eid, "prev": [], "status": "verified", "timestamp": "2099-01-01T00:00:00Z"})
        jm.append_event(project_namespace="proj-layered", action="memory_note_status",
                        payload={"target_event_id": eid, "prev": [], "status": "wrong", "timestamp": "2000-01-01T00:00:00Z"})
        self.svc._replay_cls(memory_root=self.svc.memory_root).replay_all_journals()
        with closing(sqlite3.connect(self.svc.memory_db_path)) as conn:
            st = self.svc._notes.latest_status_events(conn, "proj-layered")[eid]
        self.assertEqual(st["status"], "wrong")
        # 之後接續兩者的 verified 才會生效
        self.svc._tool_memory_verify({"event_id": eid, "status": "verified", "reason": "重新確認"})
        with closing(sqlite3.connect(self.svc.memory_db_path)) as conn:
            st = self.svc._notes.latest_status_events(conn, "proj-layered")[eid]
        self.assertEqual(st["status"], "verified")

    def test_verify_evidence_replaces_original_for_recheck(self) -> None:
        f = self.project_root / "c.txt"
        f.write_text("v1", encoding="utf-8")
        eid = _extract_event_id(self._retain(content="核對換新證據", kind="fact"))
        self.svc._tool_memory_verify({"event_id": eid, "status": "verified", "project_root": str(self.project_root),
                                      "evidence": [{"type": "file", "path": "c.txt", "quote": "v1"}]})
        f.write_text("v2", encoding="utf-8")
        items = _parse_tool_payload(self.svc._tool_memory_consolidate(
            {"project_id": "proj-layered", "project_root": str(self.project_root)}))["items"]
        hit = [it for it in items if it["event_id"] == eid]
        self.assertTrue(hit)
        self.assertTrue(any("quote_not_found" in p for p in hit[0]["recheck_problems"]))

    # ---- 第二輪複審回歸測試 ----
    def _verified(self, content: str) -> str:
        f = self.project_root / "proof.txt"
        f.write_text("proof", encoding="utf-8")
        return _extract_event_id(self._retain(content=content, kind="fact",
                                              evidence=[{"type": "file", "path": "proof.txt", "quote": "proof"}]))

    def test_forgotten_notes_leave_index_and_consolidate(self) -> None:
        vid = self._verified("已遺忘的已驗證筆記 zeta")
        uid = _extract_event_id(self._retain(content="已遺忘的未驗證筆記 zeta", kind="fact"))
        for eid in (vid, uid):
            self.svc._tool_memory_forget({"event_id": eid, "project_id": "proj-layered", "actor": "test", "reason": "test"})
        health = _parse_tool_payload(self.svc._tool_project_health(
            {"project_id": "proj-layered", "project_root": str(self.project_root)}))
        self.assertNotIn("zeta", health.get("memory_index", ""))
        items = _parse_tool_payload(self.svc._tool_memory_consolidate({"project_id": "proj-layered"}))["items"]
        self.assertFalse({vid, uid} & {it["event_id"] for it in items})

    def test_recheck_respects_new_agentignore(self) -> None:
        eid = self._verified("後來被保護的證據")
        (self.project_root / ".agentignore").write_text("proof.txt\n", encoding="utf-8")
        items = _parse_tool_payload(self.svc._tool_memory_consolidate(
            {"project_id": "proj-layered", "project_root": str(self.project_root)}))["items"]
        hit = [it for it in items if it["event_id"] == eid]
        self.assertTrue(hit)
        self.assertIn("evidence_protected", hit[0]["recheck_problems"])

    def test_verify_reason_secret_is_rejected(self) -> None:
        eid = _extract_event_id(self._retain(content="原因含密鑰", kind="fact"))
        with self.assertRaises(JSONRPCError) as ctx:
            self.svc._tool_memory_verify({"event_id": eid, "status": "wrong",
                                          "reason": "token ghp_" + "a" * 36})
        self.assertIn("reason_secret", str(ctx.exception))

    def test_status_change_keeps_supplied_evidence(self) -> None:
        f = self.project_root / "d.txt"
        f.write_text("v1", encoding="utf-8")
        eid = _extract_event_id(self._retain(content="沿用證據", kind="fact"))
        self.svc._tool_memory_verify({"event_id": eid, "status": "verified", "project_root": str(self.project_root),
                                      "evidence": [{"type": "file", "path": "d.txt", "quote": "v1"}]})
        self.svc._tool_memory_verify({"event_id": eid, "status": "verified", "reason": "再次確認"})
        with closing(sqlite3.connect(self.svc.memory_db_path)) as conn:
            st = self.svc._notes.latest_status_events(conn, "proj-layered")[eid]
        self.assertEqual(st["evidence"][0]["path"], "d.txt")

    def test_dedup_respects_note_metadata(self) -> None:
        first = _extract_event_id(self._retain(content="同內容不同分類"))
        second = _parse_tool_payload(self._retain(content="同內容不同分類", kind="rule", volatility="volatile"))
        self.assertFalse(second.get("deduplicated"))
        self.assertNotEqual(second["event_id"], first)
