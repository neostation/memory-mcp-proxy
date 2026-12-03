#!/usr/bin/env python3
"""ARCH-01 測試：MeshDaemon.start() 伺服器多連線必須序列化，且例外時必須釋放鎖。"""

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
        cluster_token=b"test_arch01_cluster_token",
        security_root=sec,
        memory_root=mem,
        skills_root=skills,
        agents_root=root,
        discovery_port=_free_port(),
        sync_port=sync_port,
        local_fingerprint="ARCH0101",
    )


class TestArch01ServerSerialization(unittest.TestCase):
    def test_server_serializes_concurrent_connections(self) -> None:
        """並行打入兩條連線到同一 MeshDaemon 時，_handle_sync_client 同時只能執行一條。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            port = _free_port()
            d = _make_daemon(root, port)

            state_lock = threading.Lock()
            active = 0
            max_active = 0
            handled = 0
            done = threading.Event()

            def slow_handler(conn: socket.socket, _addr) -> None:
                nonlocal active, max_active, handled
                with state_lock:
                    active += 1
                    if active > max_active:
                        max_active = active
                try:
                    time.sleep(0.15)
                finally:
                    try:
                        conn.close()
                    finally:
                        with state_lock:
                            active -= 1
                            handled += 1
                            if handled >= 2:
                                done.set()

            with mock.patch.object(d, "_handle_sync_client", side_effect=slow_handler):
                d.start()
                try:
                    def dial() -> None:
                        with socket.create_connection(("127.0.0.1", port), timeout=5):
                            time.sleep(0.05)

                    t1 = threading.Thread(target=dial)
                    t2 = threading.Thread(target=dial)
                    t1.start()
                    t2.start()
                    t1.join(5)
                    t2.join(5)
                    self.assertTrue(done.wait(timeout=5), "兩條連線應在逾時前處理完成")
                finally:
                    d.stop()

            self.assertEqual(handled, 2)
            self.assertEqual(max_active, 1, f"並發處理數應為 1，實際為 {max_active}")

    def test_server_releases_lock_after_handler_exception(self) -> None:
        """第一條連線處理器拋出例外後，鎖必須釋放，第二條連線仍可被處理。"""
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
                        raise RuntimeError("simulated handler crash")
                    second_done.set()

            with mock.patch.object(d, "_handle_sync_client", side_effect=flaky_handler):
                d.start()
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=5):
                        pass
                    time.sleep(0.05)
                    with socket.create_connection(("127.0.0.1", port), timeout=5):
                        pass
                    self.assertTrue(second_done.wait(timeout=5), "第一條拋例外後第二條連線應仍可被處理")
                finally:
                    d.stop()

            self.assertEqual(calls, 2)


if __name__ == "__main__":
    unittest.main()
