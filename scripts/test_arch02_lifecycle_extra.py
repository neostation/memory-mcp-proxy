#!/usr/bin/env python3
"""ARCH-02 生命週期補充測試：serve_once/start 互斥、stop(generation)、綁定失敗重試、discovery_listening 與舊心跳結束。"""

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


def _free_udp_port() -> int:
    # 探索監聽以 UDP 綁定 0.0.0.0；只用 TCP 檢查可能挑到 Windows 上 UDP 已占用或保留的埠（WinError 10013）
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("0.0.0.0", 0))
        return int(s.getsockname()[1])


def _make_daemon(root: Path, sync_port: int, disc_port: int | None = None) -> MeshDaemon:
    sec = root / "security"
    mem = root / "memory"
    skills = root / "skills"
    for p in (sec, mem, skills):
        p.mkdir(parents=True, exist_ok=True)
    return MeshDaemon(
        cluster_token=b"test_arch02_lifecycle_token",
        security_root=sec,
        memory_root=mem,
        skills_root=skills,
        agents_root=root,
        discovery_port=disc_port if disc_port is not None else _free_udp_port(),
        sync_port=sync_port,
        local_fingerprint="ARCH02LC",
    )


class TestArch02LifecycleExtra(unittest.TestCase):
    def test_serve_once_and_start_mutually_exclusive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = _make_daemon(Path(td).resolve(), _free_port())
            d.start()
            try:
                with self.assertRaises(RuntimeError):
                    d.serve_once(timeout=0.1)
            finally:
                d.stop()

    def test_stop_with_wrong_generation_is_noop(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = _make_daemon(Path(td).resolve(), _free_port())
            d.start()
            try:
                d.stop(generation=999999)
                self.assertTrue(d.is_running)
            finally:
                d.stop()

    def test_start_tcp_bind_failure_raises_runtime_error_and_can_retry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            port = _free_port()
            d = _make_daemon(root, port)
            orig_bind = socket.socket.bind
            fail_once = [True]

            def flaky_bind(sock_self: socket.socket, addr):
                if fail_once[0] and isinstance(addr, tuple) and len(addr) >= 2 and addr[1] == port:
                    fail_once[0] = False
                    raise OSError(48, "address already in use")
                return orig_bind(sock_self, addr)

            with mock.patch.object(socket.socket, "bind", autospec=True, side_effect=flaky_bind):
                with self.assertRaises(RuntimeError):
                    d.start()
                self.assertFalse(d.is_running)

            # 釋放後可立即重試
            d.start()
            try:
                self.assertTrue(d.is_running)
            finally:
                d.stop()

    def test_discovery_listening_reflects_live_state(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = _make_daemon(Path(td).resolve(), _free_port())
            self.assertFalse(d.discovery_listening)
            d.start()
            try:
                deadline = time.monotonic() + 3.0
                while not d.discovery_listening and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(d.discovery_listening)
            finally:
                d.stop()
            self.assertFalse(d.discovery_listening)

    def test_old_generation_heartbeat_exits_after_stop_start(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = _make_daemon(Path(td).resolve(), _free_port())
            d.start()
            old_gen = d._server_generation if hasattr(d, "_server_generation") else 1
            d.stop()
            d.start()
            try:
                t = threading.Thread(target=d._run_heartbeat_loop, args=(old_gen,), daemon=True)
                t.start()
                t.join(2.0)
                self.assertFalse(t.is_alive(), "舊世代心跳執行緒應立即結束")
            finally:
                d.stop()


if __name__ == "__main__":
    unittest.main()
