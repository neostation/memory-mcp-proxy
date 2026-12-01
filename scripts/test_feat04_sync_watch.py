"""FEAT-04：終端機即時進度畫面 scripts/sync_watch.py（只連本機暫時的假服務）。"""
import io
import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from scripts import sync_watch


def serve(snapshots):
    """依序回傳 snapshots 的假 /sync-status；最後一筆重複。"""
    state = {"i": 0}

    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            snap = snapshots[min(state["i"], len(snapshots) - 1)]
            state["i"] += 1
            body = json.dumps(snap).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def snap(state, pct, stage="exchange", label="交換清單", error=None):
    return {"state": state, "percent": pct, "stage": stage, "stage_label": label, "error": error,
            "peer_index": 0, "peer_total": 1, "elapsed_s": 1.2, "bar": "x", "run_id": 1}


class TestFormat(unittest.TestCase):
    def test_line_has_ascii_bar_percent_and_label(self):
        line = sync_watch.format_line(snap("running", 50), width=20)
        self.assertIn("[##########----------]  50%", line)
        self.assertIn("交換清單", line)

    def test_bad_snapshot_does_not_raise(self):
        for bad in ({}, {"percent": "x"}, {"percent": float("inf")}, None):
            self.assertIsInstance(sync_watch.format_line(bad), str)


class TestWatch(unittest.TestCase):
    def run_watch(self, snaps, **kw):
        srv = serve(snaps)
        out = io.StringIO()
        try:
            rc = sync_watch.watch(f"http://127.0.0.1:{srv.server_address[1]}", interval=0.01, out=out, tty=False, **kw)
        finally:
            srv.shutdown()
            srv.server_close()
        return rc, out.getvalue()

    def test_follows_run_to_done(self):
        rc, text = self.run_watch([snap("idle", 0), snap("running", 30), snap("running", 70), snap("done", 100, "replay", "重放")], wait=2)
        self.assertEqual(rc, 0)
        self.assertIn(" 30%", text)
        self.assertIn(" 70%", text)
        self.assertIn("100%", text)

    def test_failed_returns_1_and_shows_error(self):
        rc, text = self.run_watch([snap("running", 40), snap("failed", 40, error="peer_unreachable")], wait=2)
        self.assertEqual(rc, 1)
        self.assertIn("peer_unreachable", text)

    def test_partial_returns_1_and_says_not_complete(self):
        rc, text = self.run_watch([snap("running", 60), snap("partial", 60, error="files_incomplete")], wait=2)
        self.assertEqual(rc, 1)
        self.assertIn("部分未完成", text)

    def test_idle_with_no_wait_exits_cleanly(self):
        rc, text = self.run_watch([snap("idle", 0)], wait=0)
        self.assertEqual(rc, 0)
        self.assertIn("目前沒有進行中的同步", text)

    def test_unreachable_service_returns_2(self):
        out = io.StringIO()
        rc = sync_watch.watch("http://127.0.0.1:1", interval=0.01, out=out, tty=False, wait=0)
        self.assertEqual(rc, 2)
        self.assertIn("無法連線", out.getvalue())

    def test_only_loopback_urls_are_accepted(self):
        out = io.StringIO()
        rc = sync_watch.watch("http://example.com:49210", interval=0.01, out=out, tty=False, wait=0)
        self.assertEqual(rc, 2)
        self.assertIn("僅允許本機", out.getvalue())


if __name__ == "__main__":
    unittest.main()
