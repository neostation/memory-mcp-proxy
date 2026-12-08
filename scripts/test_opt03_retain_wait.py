#!/usr/bin/env python3
"""OPT-03 測試：retain 不再輪詢等待 Layer 2。

- outbox worker 處理完事件時以 Condition 通知，retain 不呼叫 time.sleep 輪詢。
- 已知遠端離線（連續失敗中）時不等待，直接回報「已排入背景重試佇列」。
- 等待上限由 MEMORY_MCP_PROXY_RETAIN_WAIT_S 設定，0 表示不等待。
- 服務層共用一個 ReplayEngine 實例。
全部在 tempfile 隔離目錄執行，並把 HOME 與 USERPROFILE 指到暫存目錄。
"""

from __future__ import annotations

import gc
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import memory_mcp_proxy as proxy

FAKE_CFG = {
    "transport": {"api_mode": "rest", "api_base_url": "https://hindsight.local/v1"},
    "banks": {"controller": "ctrl_bank"},
}


def _client(behavior):
    c = mock.MagicMock()
    c.call_tool_result.side_effect = behavior
    return c


def _offline(*_a, **_k):
    raise RuntimeError("API request failed: connection refused")


def _online(*_a, **_k):
    return {"result": {"content": [{"type": "text", "text": json.dumps({"success": True, "operation_id": "op_opt03"})}]}}


class _Service(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        env = mock.patch.dict(os.environ, {"HOME": self._td.name, "USERPROFILE": self._td.name})
        env.start()
        self.addCleanup(env.stop)
        self.home = Path(self._td.name)

    def _start(self, client, env: dict[str, str] | None = None) -> "proxy.MemoryProxyService":
        if env:
            p = mock.patch.dict(os.environ, env)
            p.start()
            self.addCleanup(p.stop)
        svc = proxy.MemoryProxyService(self.home, start_worker=False)
        patcher = mock.patch.object(svc, "_get_hindsight_client", return_value=(FAKE_CFG, client, "ok"))
        patcher.start()
        self.addCleanup(patcher.stop)
        mode_patcher = mock.patch.object(svc, "get_hindsight_mode", return_value=("remote", "ok", FAKE_CFG, client))
        mode_patcher.start()
        self.addCleanup(mode_patcher.stop)
        # 先替換遠端 client 再啟動 worker（與建構子相同的啟動方式）
        svc._worker_thread = threading.Thread(target=svc._outbox_worker_loop, name="test-outbox-worker", daemon=True)
        svc._worker_thread.start()

        def _close():
            svc.close()
            gc.collect()

        self.addCleanup(_close)
        return svc

    def _retain(self, svc, text: str) -> tuple[str, float]:
        t0 = time.monotonic()
        res = svc._tool_memory_retain({"content": text, "project_id": "p_opt03"})
        elapsed = time.monotonic() - t0
        self.assertFalse(res["isError"])
        return res["content"][0]["text"], elapsed

    def _assert_receipt_format(self, text: str) -> None:
        lines = text.splitlines()
        self.assertEqual(lines[0], "```text")
        self.assertEqual(lines[1], "🧠 [Memory Gateway Receipt]")
        self.assertTrue(lines[2].startswith("├─ 💾 Layer 1 (Machine Core) : "))
        self.assertTrue(lines[3].startswith("└─ 🌐 Layer 2 (Hindsight Index): "))
        self.assertEqual(lines[4], "```")


class TestRetainWait(_Service):
    def test_offline_retain_returns_quickly_with_queue_receipt(self) -> None:
        svc = self._start(_client(_offline))
        text, elapsed = self._retain(svc, "offline quick opt03 alpha")
        self.assertLess(elapsed, 0.5)
        self.assertIn("已排入背景重試佇列", text)
        self._assert_receipt_format(text)

    def test_known_offline_skips_wait_even_if_remote_hangs(self) -> None:
        """已知遠端連續失敗中：即使下一次遠端呼叫會卡住，retain 仍立即回傳。"""
        calls = {"n": 0}
        release = threading.Event()

        def first_fail_then_hang(*_a, **_k):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("connection refused")
            release.wait(5)
            raise RuntimeError("timed out")

        svc = self._start(_client(first_fail_then_hang))
        self.addCleanup(release.set)
        self._retain(svc, "first offline opt03 beta")
        deadline = time.monotonic() + 3
        while calls["n"] < 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        with svc.outbox._lock:  # 讓第二筆立即到期
            pass
        text, elapsed = self._retain(svc, "second offline opt03 gamma")
        self.assertLess(elapsed, 0.5)
        self.assertIn("已排入背景重試佇列", text)

    def test_wait_zero_returns_without_waiting(self) -> None:
        release = threading.Event()

        def hang(*_a, **_k):
            release.wait(5)
            return _online()

        svc = self._start(_client(hang), env={"MEMORY_MCP_PROXY_RETAIN_WAIT_S": "0"})
        self.addCleanup(release.set)
        text, elapsed = self._retain(svc, "no wait opt03 delta")
        self.assertLess(elapsed, 0.5)
        self.assertIn("已排入背景重試佇列", text)

    def test_online_retain_reports_synced_via_notification(self) -> None:
        svc = self._start(_client(_online))
        text, elapsed = self._retain(svc, "online opt03 epsilon")
        self.assertLess(elapsed, 1.0)
        self.assertIn("同步成功", text)
        self.assertIn("op_opt03", text)
        self._assert_receipt_format(text)

    def test_retain_does_not_poll_with_sleep(self) -> None:
        svc = self._start(_client(_online))
        retain_thread = threading.get_ident()
        sleeps: list[float] = []
        real_sleep = time.sleep

        def spy_sleep(s):
            if threading.get_ident() == retain_thread:
                sleeps.append(s)
            real_sleep(s)

        with mock.patch.object(proxy.time, "sleep", side_effect=spy_sleep):
            self._retain(svc, "no polling opt03 zeta")
        self.assertEqual(sleeps, [], "retain 仍以 time.sleep 輪詢")


class TestConcurrentWaiters(_Service):
    def test_waiting_retain_released_when_another_event_detects_offline(self) -> None:
        """Codex 反例：B 已在等待自己的嘗試（遠端卡住），A 的嘗試失敗後 B 須立即結束，不可等滿上限。"""
        calls = {"n": 0}
        lock = threading.Lock()
        release = threading.Event()

        def first_slow_fail_then_hang(*_a, **_k):
            with lock:
                calls["n"] += 1
                n = calls["n"]
            if n == 1:
                time.sleep(0.2)
                raise RuntimeError("connection refused")
            release.wait(5)
            raise RuntimeError("timed out")

        svc = self._start(_client(first_slow_fail_then_hang), env={"MEMORY_MCP_PROXY_RETAIN_WAIT_S": "2.0"})
        self.addCleanup(release.set)
        results: dict[str, tuple[str, float]] = {}

        def run(name: str) -> None:
            results[name] = self._retain(svc, f"concurrent waiter opt03 {name}")

        threads = [threading.Thread(target=run, args=(n,)) for n in ("A", "B")]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=10)
        self.assertEqual(sorted(results), ["A", "B"])
        for name, (text, elapsed) in results.items():
            self.assertLess(elapsed, 1.0, f"{name} 等待 {elapsed:.2f} 秒")
            self.assertIn("已排入背景重試佇列", text)

    def test_secret_blocked_outbox_entry_wakes_waiter(self) -> None:
        """outbox 中被機密檢查永久擋下的事件，也須喚醒等待者（不等到逾時）。"""
        svc = self._start(_client(_online), env={"MEMORY_MCP_PROXY_RETAIN_WAIT_S": "2.0"})
        woke: list[float] = []
        real_notify = svc._notify_outbox_result

        def spy(*, success):
            woke.append(time.monotonic())
            return real_notify(success=success)

        with mock.patch.object(svc, "_notify_outbox_result", side_effect=spy), \
             mock.patch.object(svc._privacy_guard, "contains_secret_pattern", side_effect=[False, True]):
            text, elapsed = self._retain(svc, "secret path opt03 eta")
        self.assertTrue(woke, "機密擋下路徑沒有通知等待者")
        self.assertLess(elapsed, 1.0)


class TestSharedReplayEngine(_Service):
    def test_replay_engine_reused_across_retains(self) -> None:
        svc = self._start(_client(_offline))
        real_cls = svc._replay_cls
        created: list[int] = []

        def counting(*a, **k):
            created.append(1)
            return real_cls(*a, **k)

        svc._replay_cls = counting
        for i in range(5):
            self._retain(svc, f"shared engine opt03 {i}")
        self.assertLessEqual(len(created), 1, f"每次 retain 都新建 ReplayEngine（共 {len(created)} 次）")


if __name__ == "__main__":
    unittest.main()
