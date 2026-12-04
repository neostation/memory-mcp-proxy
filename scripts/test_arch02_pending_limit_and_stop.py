#!/usr/bin/env python3
"""ARCH-02 測試：MeshDaemon.start() 排隊連線上限、stop() 後取消排隊連線與例外釋放。"""

from __future__ import annotations

from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mesh.daemon import MeshDaemon


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _make_daemon(root: Path, sync_port: int) -> MeshDaemon:
    sec = root / "security"
    mem = root / "memory"
    skills = root / "skills"
    for p in (sec, mem, skills):
        p.mkdir(parents=True, exist_ok=True)
    return MeshDaemon(
        cluster_token=b"test_arch02_cluster_token",
        security_root=sec,
        memory_root=mem,
        skills_root=skills,
        agents_root=root,
        discovery_port=_free_port(),
        sync_port=sync_port,
        local_fingerprint="ARCH0201",
    )


class TestArch02PendingLimitAndStop(unittest.TestCase):
    def test_pending_limit_rejects_excess_and_releases_semaphore(self) -> None:
        """第 17 條起的連線應被拒（對端看到關閉），且前 16 條處理完後信號量不洩漏。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            port = _free_port()
            d = _make_daemon(root, port)

            first_entered = threading.Event()
            release_handlers = threading.Event()
            handled = 0
            lock = threading.Lock()

            def slow_handler(conn: socket.socket, _addr) -> None:
                nonlocal handled
                first_entered.set()
                release_handlers.wait(timeout=10)
                try:
                    conn.close()
                finally:
                    with lock:
                        handled += 1

            with mock.patch.object(d, "_handle_sync_client", side_effect=slow_handler):
                d.start()
                kept_socks: list[socket.socket] = []
                try:
                    # 第 1 條先進入並持鎖阻塞
                    s0 = socket.create_connection(("127.0.0.1", port), timeout=5)
                    kept_socks.append(s0)
                    self.assertTrue(first_entered.wait(timeout=5))

                    # 再送 15 條排隊（共佔滿 16 個 BoundedSemaphore 名額）
                    for _ in range(15):
                        kept_socks.append(socket.create_connection(("127.0.0.1", port), timeout=5))
                    time.sleep(0.15)

                    # 第 17 條應立即被拒並關閉
                    s17 = socket.create_connection(("127.0.0.1", port), timeout=5)
                    s17.settimeout(2.0)
                    try:
                        data = s17.recv(1)
                    except (ConnectionResetError, BrokenPipeError):
                        data = b""
                    finally:
                        s17.close()
                    self.assertEqual(data, b"", "第 17 條連線應被立即關閉拒絕")

                    # 釋放前 16 條，等待全部完成
                    release_handlers.set()
                    deadline = time.monotonic() + 10.0
                    while time.monotonic() < deadline:
                        with lock:
                            if handled >= 16:
                                break
                        time.sleep(0.02)
                    self.assertEqual(handled, 16)

                    # 信號量應已完全釋放，第 18 條應可正常進入處理
                    s18 = socket.create_connection(("127.0.0.1", port), timeout=5)
                    kept_socks.append(s18)
                    deadline = time.monotonic() + 5.0
                    while time.monotonic() < deadline:
                        with lock:
                            if handled >= 17:
                                break
                        time.sleep(0.02)
                    self.assertEqual(handled, 17, "信號量不應洩漏，第 18 條應正常處理")
                finally:
                    release_handlers.set()
                    for s in kept_socks:
                        try:
                            s.close()
                        except OSError:
                            pass
                    d.stop()

    def test_stop_prevents_queued_connection_from_running_handler(self) -> None:
        """持鎖處理中呼叫 stop() 後，排隊連線不得呼叫 _handle_sync_client 且 conn 被關閉。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            port = _free_port()
            d = _make_daemon(root, port)

            first_entered = threading.Event()
            release_first = threading.Event()
            calls = 0

            def handler(conn: socket.socket, _addr) -> None:
                nonlocal calls
                calls += 1
                if calls == 1:
                    first_entered.set()
                    release_first.wait(timeout=10)
                conn.close()

            with mock.patch.object(d, "_handle_sync_client", side_effect=handler):
                d.start()
                s1 = socket.create_connection(("127.0.0.1", port), timeout=5)
                self.assertTrue(first_entered.wait(timeout=5))
                s2 = socket.create_connection(("127.0.0.1", port), timeout=5)
                s2.settimeout(3.0)
                time.sleep(0.1)

                # 在第 1 條仍持鎖時呼叫 stop()，再放行第 1 條
                stop_thread = threading.Thread(target=d.stop, daemon=True)
                stop_thread.start()
                time.sleep(0.05)
                release_first.set()
                stop_thread.join(5)

                try:
                    data = s2.recv(1)
                except (ConnectionResetError, BrokenPipeError):
                    data = b""
                finally:
                    s1.close()
                    s2.close()

            self.assertEqual(data, b"", "stop() 後排隊連線應被關閉")
            self.assertEqual(calls, 1, f"stop() 後排隊連線不得呼叫 _handle_sync_client，實際 calls={calls}")

    def test_handler_exception_releases_lock_and_semaphore(self) -> None:
        """處理器拋出例外後，信號量與鎖都必須釋放，後續連線可正常處理。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            port = _free_port()
            d = _make_daemon(root, port)

            calls = 0
            second_done = threading.Event()

            def flaky_handler(conn: socket.socket, _addr) -> None:
                nonlocal calls
                calls += 1
                try:
                    conn.close()
                finally:
                    if calls == 1:
                        raise RuntimeError("simulated handler failure")
                    second_done.set()

            with mock.patch.object(d, "_handle_sync_client", side_effect=flaky_handler):
                d.start()
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=5):
                        pass
                    time.sleep(0.05)
                    with socket.create_connection(("127.0.0.1", port), timeout=5):
                        pass
                    self.assertTrue(second_done.wait(timeout=5), "例外後第二條連線應正常處理")
                finally:
                    d.stop()

            self.assertEqual(calls, 2)

    def test_thread_start_failure_releases_semaphore_and_continues(self) -> None:
        """threading.Thread.start 失敗時，名額必須釋放、連線關閉、accept 迴圈繼續。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            port = _free_port()
            d = _make_daemon(root, port)

            orig_start = threading.Thread.start
            failed_once = [False]
            handled = threading.Event()
            calls = 0

            def flaky_thread_start(thread_self: threading.Thread, *args, **kwargs):
                target = getattr(thread_self, "_target", None)
                if not failed_once[0] and getattr(target, "__name__", "") == "_handle_sync_client_serialized":
                    failed_once[0] = True
                    raise RuntimeError("simulated Thread.start failure")
                return orig_start(thread_self, *args, **kwargs)

            def handler(conn: socket.socket, _addr) -> None:
                nonlocal calls
                calls += 1
                conn.close()
                handled.set()

            with (
                mock.patch.object(threading.Thread, "start", autospec=True, side_effect=flaky_thread_start),
                mock.patch.object(d, "_handle_sync_client", side_effect=handler),
            ):
                d.start()
                try:
                    # 第 1 條連線：Thread.start 失敗，應被關閉且釋放名額
                    s1 = socket.create_connection(("127.0.0.1", port), timeout=5)
                    s1.settimeout(2.0)
                    try:
                        data = s1.recv(1)
                    except (ConnectionResetError, BrokenPipeError):
                        data = b""
                    finally:
                        s1.close()
                    self.assertEqual(data, b"", "Thread.start 失敗時連線應被關閉")

                    # 第 2 條連線：accept 迴圈應繼續運作並正常處理
                    with socket.create_connection(("127.0.0.1", port), timeout=5):
                        pass
                    self.assertTrue(handled.wait(timeout=5), "Thread.start 失敗後 accept 迴圈應繼續處理後續連線")
                finally:
                    d.stop()

            self.assertEqual(calls, 1)

    def test_stop_then_restart_skips_stale_generation_queued_connection(self) -> None:
        """stop() 後立即 start()，舊世代排隊連線不得呼叫 _handle_sync_client。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            port = _free_port()
            d = _make_daemon(root, port)

            first_entered = threading.Event()
            release_first = threading.Event()
            third_done = threading.Event()
            calls = 0

            def handler(conn: socket.socket, _addr) -> None:
                nonlocal calls
                calls += 1
                if calls == 1:
                    first_entered.set()
                    release_first.wait(timeout=10)
                    conn.close()
                    return
                conn.close()
                third_done.set()

            with mock.patch.object(d, "_handle_sync_client", side_effect=handler):
                d.start()
                s1 = socket.create_connection(("127.0.0.1", port), timeout=5)
                self.assertTrue(first_entered.wait(timeout=5))
                s2 = socket.create_connection(("127.0.0.1", port), timeout=5)
                s2.settimeout(3.0)
                time.sleep(0.1)

                # stop() 後立即 start()（在新執行緒呼叫 stop，放行 s1 後立即 start）
                stop_t = threading.Thread(target=d.stop, daemon=True)
                stop_t.start()
                time.sleep(0.05)
                release_first.set()
                stop_t.join(5)
                d.start()

                try:
                    try:
                        data = s2.recv(1)
                    except (ConnectionResetError, BrokenPipeError):
                        data = b""
                    self.assertEqual(data, b"", "舊世代排隊連線應被關閉")

                    with socket.create_connection(("127.0.0.1", port), timeout=5):
                        pass
                    self.assertTrue(third_done.wait(timeout=5), "重啟後新連線應正常處理")
                finally:
                    s1.close()
                    s2.close()
                    d.stop()

            self.assertEqual(calls, 2, f"舊世代排隊連線不得呼叫 _handle_sync_client，實際 calls={calls}")

    def test_delayed_old_generation_server_does_not_clobber_new_server_sock(self) -> None:
        """start()->stop()->start() 後，延遲的舊世代 _run_sync_server(old_gen) 必須立即返回且不覆寫新 _server_sock。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            port = _free_port()
            d = _make_daemon(root, port)

            handled = threading.Event()

            def handler(conn: socket.socket, _addr) -> None:
                conn.close()
                handled.set()

            with mock.patch.object(d, "_handle_sync_client", side_effect=handler):
                d.start()
                old_gen = d._server_gen
                d.stop()
                self.assertIsNone(d._server_sock, "stop() 後 _server_sock 應為 None")

                d.start()
                try:
                    deadline = time.monotonic() + 5.0
                    while d._server_sock is None and time.monotonic() < deadline:
                        time.sleep(0.01)
                    new_sock = d._server_sock
                    self.assertIsNotNone(new_sock)

                    # 模擬延遲啟動的舊世代伺服器執行緒
                    d._run_sync_server(old_gen)
                    self.assertIs(d._server_sock, new_sock, "舊世代不得覆寫或清除新伺服器的 _server_sock")

                    with socket.create_connection(("127.0.0.1", port), timeout=5):
                        pass
                    self.assertTrue(handled.wait(timeout=5), "新伺服器應仍可接受連線")
                finally:
                    d.stop()
                    self.assertIsNone(d._server_sock, "stop() 後 _server_sock 應為 None")


if __name__ == "__main__":
    unittest.main()
