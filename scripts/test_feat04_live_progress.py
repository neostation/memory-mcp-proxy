"""FEAT-04：同步即時進度（SyncProgress／SyncJobRunner／daemon 回呼／GET /sync-status／錯誤文案）。

全程使用暫存目錄與本機迴圈位址，不碰 ~/.agents。
"""
import json
import socket
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from types import SimpleNamespace

from scripts import memory_mcp_proxy as proxy
from scripts.memory_mcp_proxy import SyncJobRunner, SyncProgress, render_sync_progress

STAGES = ["discover", "connect", "exchange", "apply_in", "send_out", "confirm", "replay"]


class TestSyncProgress(unittest.TestCase):
    def test_idle_before_begin_and_calls_are_noops(self):
        p = SyncProgress()
        p.enter("connect")
        p.begin_peer(0, 1)
        p.finish(True)
        s = p.snapshot()
        self.assertEqual(s["state"], "idle")
        self.assertEqual(s["percent"], 0)

    def test_full_run_is_monotonic_and_ends_at_100(self):
        p = SyncProgress()
        self.assertTrue(p.begin())
        seen = [p.snapshot()["percent"]]
        p.begin_peer(0, 1)
        for st in STAGES[1:]:
            p.enter(st)
            seen.append(p.snapshot()["percent"])
        self.assertEqual(seen, sorted(seen))
        self.assertLess(max(seen), 100, "執行中不得顯示 100%")
        p.finish(True)
        s = p.snapshot()
        self.assertEqual((s["state"], s["percent"]), ("done", 100))
        self.assertEqual(p.history(), STAGES)

    def test_second_begin_is_rejected_while_running_and_allowed_after(self):
        p = SyncProgress()
        self.assertTrue(p.begin())
        self.assertFalse(p.begin())
        p.finish(True)
        self.assertTrue(p.begin())
        self.assertEqual(p.snapshot()["run_id"], 2)

    def test_partial_progress_inside_stage_and_never_goes_back(self):
        p = SyncProgress()
        p.begin()
        p.begin_peer(0, 1)
        p.enter("send_out", 0, 4)
        a = p.snapshot()["percent"]
        p.enter("send_out", 2, 4)
        b = p.snapshot()["percent"]
        p.enter("send_out", 1, 4)  # 倒退的資料要被忽略
        c = p.snapshot()["percent"]
        self.assertLess(a, b)
        self.assertEqual(b, c)
        p.enter("connect")  # 倒退的階段也要被忽略
        self.assertEqual(p.snapshot()["stage"], "send_out")

    def test_failed_keeps_percent_and_error(self):
        p = SyncProgress()
        p.begin()
        p.begin_peer(0, 1)
        p.enter("exchange")
        before = p.snapshot()["percent"]
        p.finish(False, "peer_unreachable")
        s = p.snapshot()
        self.assertEqual((s["state"], s["error"], s["percent"]), ("failed", "peer_unreachable", before))

    def test_two_peers_scale_and_second_peer_starts_after_first(self):
        p = SyncProgress()
        p.begin()
        p.begin_peer(0, 2)
        p.enter("replay")
        end_first = p.snapshot()["percent"]
        p.begin_peer(1, 2)
        start_second = p.snapshot()["percent"]
        self.assertGreaterEqual(start_second, end_first)
        self.assertLess(start_second, 100)

    def test_snapshot_has_no_network_identity(self):
        p = SyncProgress()
        p.begin()
        p.begin_peer(0, 1)
        text = json.dumps(p.snapshot())
        for bad in ("ip", "fingerprint", "192.", "127."):
            self.assertNotIn(f'"{bad}', text)
        self.assertIn("[", p.snapshot()["bar"])

    def test_unknown_stage_and_bad_numbers_are_ignored(self):
        p = SyncProgress()
        p.begin()
        p.begin_peer(0, 1)
        p.enter("nope")
        p.enter("send_out", float("inf"), -3)
        p.enter("send_out", "x", None)
        self.assertEqual(p.snapshot()["stage"], "send_out")
        self.assertLess(p.snapshot()["percent"], 100)

    def test_thread_safety_smoke(self):
        p = SyncProgress()
        p.begin()
        p.begin_peer(0, 1)
        errors = []

        def hammer():
            try:
                for i in range(300):
                    p.enter("send_out", i, 300)
                    p.snapshot()
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        ts = [threading.Thread(target=hammer) for _ in range(4)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(errors, [])


class FakeP2P:
    def __init__(self):
        self.progress = SyncProgress()
        self.release = threading.Event()
        self.entered = threading.Event()
        self.report = {"ok": True, "group": "home", "synced_peers": [{"fingerprint": "AA", "ip": "x", "stats": {}}], "failed_peers": []}
        self.calls = 0

    def sync_now(self, **kw):
        self.calls += 1
        self.entered.set()
        self.release.wait(5)
        return dict(self.report)


class TestSyncJobRunner(unittest.TestCase):
    def test_foreground_runs_tracks_and_adds_progress(self):
        p2p = FakeP2P()
        p2p.release.set()
        r = SyncJobRunner(p2p)
        out = r.run({}, background=False)
        self.assertTrue(out["ok"])
        self.assertIn("progress", out)
        self.assertEqual(p2p.progress.snapshot()["state"], "done")

    def test_background_returns_immediately_then_completes(self):
        p2p = FakeP2P()
        r = SyncJobRunner(p2p)
        t0 = time.time()
        out = r.run({}, background=True)
        self.assertLess(time.time() - t0, 1.0)
        self.assertTrue(out["started"])
        self.assertTrue(p2p.entered.wait(2))
        st = r.status()
        self.assertEqual(st["progress"]["state"], "running")
        again = r.run({}, background=True)
        self.assertFalse(again["started"])
        self.assertEqual(again["reason"], "already_running")
        self.assertEqual(p2p.calls, 1)
        fg = r.run({}, background=False)
        self.assertEqual(fg["error"], "sync_already_running")
        p2p.release.set()
        r.join(5)
        st = r.status()
        self.assertEqual(st["progress"]["state"], "done")
        self.assertTrue(st["last_report"]["ok"])
        self.assertIn("100%", st["last_report"]["progress_text"])

    def test_exception_in_sync_marks_failed_and_frees_the_slot(self):
        p2p = FakeP2P()

        def boom(**kw):
            raise RuntimeError("x")

        p2p.sync_now = boom
        r = SyncJobRunner(p2p)
        out = r.run({}, background=False)
        self.assertFalse(out["ok"])
        self.assertEqual(out["error"], "sync_crashed")
        self.assertEqual(p2p.progress.snapshot()["state"], "failed")
        self.assertTrue(p2p.progress.begin(), "例外後必須釋放，不能卡死")

    def test_dry_run_is_not_tracked(self):
        p2p = FakeP2P()
        p2p.release.set()
        r = SyncJobRunner(p2p)
        r.run({"dry_run": True}, background=False)
        self.assertEqual(p2p.progress.snapshot()["state"], "idle")

    def test_background_ignores_dry_run_tracking_too(self):
        p2p = FakeP2P()
        p2p.release.set()
        r = SyncJobRunner(p2p)
        out = r.run({"dry_run": True}, background=True)
        self.assertNotIn("started", out)  # dry-run 一律同步執行並直接回報


class TestReviewRegressions(unittest.TestCase):
    def test_partial_failure_is_not_reported_as_done_100(self):
        for report in (
            {"ok": True, "synced_peers": [{"stats": {}}], "failed_peers": [{"fingerprint": "X"}]},
            {"ok": True, "synced_peers": [{"stats": {"outgoing_portable_failed": 8}}], "failed_peers": []},
            {"ok": True, "synced_peers": [{"stats": {"outgoing_portable_unverified": 2}}], "failed_peers": []},
            {"ok": True, "synced_peers": [{"stats": {"incoming_portable_failed": 1}}], "failed_peers": []},
        ):
            with self.subTest(report=report):
                p2p = FakeP2P()
                p2p.release.set()
                p2p.report = report
                SyncJobRunner(p2p).run({}, background=False)
                s = p2p.progress.snapshot()
                self.assertEqual(s["state"], "partial")
                self.assertLess(s["percent"], 100)

    def test_clean_report_is_done_100(self):
        p2p = FakeP2P()
        p2p.release.set()
        SyncJobRunner(p2p).run({}, background=False)
        s = p2p.progress.snapshot()
        self.assertEqual((s["state"], s["percent"]), ("done", 100))

    def test_error_is_sanitized_in_snapshot(self):
        for raw in ("key_group_not_found:192.168.1.5/AAAA1111", "../../etc/passwd", "x" * 200, "peer_unreachable", "", None):
            p = SyncProgress()
            p.begin()
            p.finish(False, raw)
            err = p.snapshot()["error"]
            self.assertRegex(err, r"^[a-z][a-z0-9_]{0,39}$")
            self.assertNotIn("192", err)
        p = SyncProgress()
        p.begin()
        p.finish(False, "key_group_not_found:evil")
        self.assertEqual(p.snapshot()["error"], "key_group_not_found")

    def test_dry_run_cannot_rewrite_running_group(self):
        p = SyncProgress()
        p.begin()
        p.set_group("real")
        p2p = FakeP2P()
        p2p.progress = p
        p2p.release.set()
        SyncJobRunner(p2p).run({"dry_run": True}, background=False)
        self.assertEqual(p.snapshot()["group"], "real")

    def test_thread_start_failure_frees_the_slot(self):
        from unittest import mock
        p2p = FakeP2P()
        r = SyncJobRunner(p2p)
        with mock.patch("scripts.memory_mcp_proxy.threading.Thread.start", side_effect=RuntimeError("no threads")):
            out = r.run({}, background=True)
        self.assertFalse(out["ok"])
        self.assertTrue(p2p.progress.begin(), "啟動失敗後不得停在 running")


class TestRound2Regressions(unittest.TestCase):
    def test_old_run_cannot_overwrite_newer_last_report(self):
        """舊回合渲染期間新回合開始並完成，last_report 仍須屬於較新的回合。"""
        p2p = FakeP2P()
        p2p.release.set()
        r = SyncJobRunner(p2p)
        import scripts.memory_mcp_proxy as m
        real = m.render_sync_progress
        state = {"n": 0}

        def slow_render(report):
            state["n"] += 1
            if state["n"] == 1:
                # 舊回合在渲染時，嘗試開始並跑完新回合；舊回合尚未 finish 時必須被擋下
                again = r.run({}, background=False)
                state["again"] = again
            return real(report)

        m.render_sync_progress = slow_render
        try:
            r.run({}, background=False)
        finally:
            m.render_sync_progress = real
        self.assertEqual(state["again"]["error"], "sync_already_running")
        r.run({}, background=False)
        st = r.status()
        self.assertEqual(st["last_report"]["run_id"], st["progress"]["run_id"])

    def test_thread_start_failure_text_says_not_started(self):
        from unittest import mock
        svc = SimpleNamespace(sync_jobs=SyncJobRunner(FakeP2P()))
        svc._background_notice = proxy.MemoryProxyService._background_notice
        with mock.patch("scripts.memory_mcp_proxy.threading.Thread.start", side_effect=RuntimeError("x")):
            out = proxy.MemoryProxyService._tool_memory_sync(svc, {"background": True})
        text = out["content"][1]["text"]
        self.assertIn("未啟動", text)
        self.assertNotIn("已有同步進行中", text)


class TestRound3Regressions(unittest.TestCase):
    def _with_render_error(self, background):
        import scripts.memory_mcp_proxy as m
        p2p = FakeP2P()
        p2p.release.set()
        r = SyncJobRunner(p2p)
        real = m.render_sync_progress

        def boom(report):
            raise RuntimeError("render")

        m.render_sync_progress = boom
        try:
            out = r.run({}, background=background)
            if background:
                r.join(5)
        finally:
            m.render_sync_progress = real
        self.assertNotEqual(p2p.progress.snapshot()["state"], "running", "渲染例外後不得卡在 running")
        again = r.run({}, background=False)
        self.assertNotEqual(again.get("error"), "sync_already_running")
        return out

    def test_render_exception_releases_running_foreground(self):
        out = self._with_render_error(False)
        self.assertTrue(out["ok"])
        self.assertIn("產生失敗", out["progress"])

    def test_render_exception_releases_running_background(self):
        self._with_render_error(True)

    def test_partial_helper_exception_also_releases(self):
        import scripts.memory_mcp_proxy as m
        p2p = FakeP2P()
        p2p.release.set()
        real = m._report_partial
        m._report_partial = lambda r: (_ for _ in ()).throw(RuntimeError("x"))
        try:
            SyncJobRunner(p2p).run({}, background=False)
        finally:
            m._report_partial = real
        self.assertNotEqual(p2p.progress.snapshot()["state"], "running")


class TestDaemonHook(unittest.TestCase):
    def test_emit_is_safe_without_or_with_bad_callback(self):
        from mesh.daemon import MeshDaemon
        d = MeshDaemon.__new__(MeshDaemon)
        d._emit_progress("connect")  # 沒有 progress_cb 不得拋例外
        got = []
        d.progress_cb = lambda s, a=None, b=None: got.append((s, a, b))
        d._emit_progress("send_out", 1, 4)
        self.assertEqual(got, [("send_out", 1, 4)])

        def bad(*a):
            raise RuntimeError("cb")

        d.progress_cb = bad
        d._emit_progress("connect")  # 回呼出錯不得影響同步


class TestErrorWording(unittest.TestCase):
    def test_real_errors_are_not_reported_as_offline(self):
        for err in ("key_group_not_found:missing", "mesh_unavailable"):
            text = render_sync_progress({"ok": False, "group": "-", "error": err})
            self.assertIn("同步未執行", text)
            self.assertIn(err, text)
            self.assertNotIn("沒有在線對端", text)

    def test_no_online_peers_keeps_offline_wording(self):
        text = render_sync_progress({"ok": False, "group": "home", "error": "no_online_peers"})
        self.assertIn("沒有在線對端", text)

    def test_peer_unreachable_is_shown_as_failed_peer_not_offline(self):
        text = render_sync_progress({"ok": False, "group": "home", "synced_peers": [],
                                     "failed_peers": [{"fingerprint": "AA", "ip": "1.2.3.4"}], "error": "peer_unreachable"})
        self.assertIn("失敗", text)


def _free_port(kind):
    with socket.socket(socket.AF_INET, kind) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TestRealSyncReportsAllStages(unittest.TestCase):
    def test_stages_in_order_status_route_and_tool(self):
        with tempfile.TemporaryDirectory() as ta, tempfile.TemporaryDirectory() as tb:
            ha, hb = Path(ta), Path(tb)
            for home, fp in ((ha, "AAAA1111"), (hb, "BBBB2222")):
                (home / "conf").mkdir(parents=True)
                (home / "conf" / "home.key").write_text("feat04_test_key_v1\n127.0.0.1\n", encoding="utf-8")
                (home / "security").mkdir(parents=True)
                (home / "security" / "identity.pub").write_text(f"ED25519_PUB_{fp}\n", encoding="utf-8")
            from security.pairing import DevicePairingManager
            pa = DevicePairingManager(security_root=ha / "security")
            pb = DevicePairingManager(security_root=hb / "security")
            pa.approve_device(pb.local_fingerprint, "b", ip="127.0.0.1")
            pb.approve_device(pa.local_fingerprint, "a", ip="127.0.0.1")
            dport, sport = _free_port(socket.SOCK_DGRAM), _free_port(socket.SOCK_STREAM)
            srv_b = proxy.create_http_server(host="127.0.0.1", port=0, agents_home=hb, start_worker=False, start_p2p=True,
                                             p2p_discovery_port=dport, p2p_sync_port=sport, p2p_auto_interval=0)
            srv_a = proxy.create_http_server(host="127.0.0.1", port=0, agents_home=ha, start_worker=False, start_p2p=False,
                                             p2p_discovery_port=dport, p2p_sync_port=sport, p2p_auto_interval=0)
            ts = [threading.Thread(target=s.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True) for s in (srv_a, srv_b)]
            [t.start() for t in ts]
            try:
                (ha / "skills" / "demo").mkdir(parents=True)
                (ha / "skills" / "demo" / "SKILL.md").write_text("# demo\n", encoding="utf-8")
                port_a = srv_a.server_address[1]
                svc = srv_a.service
                # 未同步前：路由可用、無需權杖、不含網路識別
                with urllib.request.urlopen(f"http://127.0.0.1:{port_a}/sync-status", timeout=5) as r:
                    body = json.loads(r.read())
                self.assertEqual(body["state"], "idle")
                out = svc.sync_jobs.run({"timeout": 3.0}, background=False)
                self.assertTrue(out["ok"], out)
                self.assertEqual(svc.p2p.progress.history(), STAGES)
                with urllib.request.urlopen(f"http://127.0.0.1:{port_a}/sync-status", timeout=5) as r:
                    body = json.loads(r.read())
                self.assertEqual((body["state"], body["percent"]), ("done", 100))
                self.assertNotIn("127.0.0.1", json.dumps(body))
                self.assertNotIn("group", body, "無權杖路由不得回群組名")
                # 工具介面
                res = svc._tool_memory_sync_status({})
                self.assertEqual(res["isError"], False)
                self.assertIn("100%", res["content"][-1]["text"])
            finally:
                for s in (srv_a, srv_b):
                    s.shutdown()
                    s.server_close()
                    try:
                        s.service.close()
                    except Exception:
                        pass


class TestToolRegistration(unittest.TestCase):
    def test_status_tool_is_listed_and_allowed(self):
        names = {t["name"] for t in proxy.TOOL_DEFINITIONS}
        self.assertIn("memory_sync_status", names)
        self.assertIn("memory_sync_status", proxy.ALLOWED_TOOLS)
        sync = next(t for t in proxy.TOOL_DEFINITIONS if t["name"] == "memory_sync")
        self.assertIn("background", sync["inputSchema"]["properties"])
        self.assertIn("11 tools", proxy.PROXY_INSTRUCTIONS)

    def test_sync_background_arg_must_be_boolean(self):
        svc = SimpleNamespace(sync_jobs=SimpleNamespace(run=lambda kw, background: {"ok": True}))
        with self.assertRaises(proxy.JSONRPCError):
            proxy.MemoryProxyService._tool_memory_sync(svc, {"background": "yes"})


if __name__ == "__main__":
    unittest.main()
