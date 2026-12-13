from __future__ import annotations

import socket
import subprocess
import sys
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import manage_memory_mcp_proxy as mgr  # noqa: E402


def _free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class TestInst05StopByPort(unittest.TestCase):
    def test_cmd_stop_finds_and_stops_proxy_subprocess_without_pid_file(self) -> None:
        port = _free_port()
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            fake_proxy = agents / "scripts" / "memory_mcp_proxy.py"
            fake_proxy.write_text(
                "import socket, time\n"
                f"s = socket.socket(); s.bind(('127.0.0.1', {port})); s.listen(1)\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            proc = subprocess.Popen([sys.executable, str(fake_proxy)])
            try:
                # 等待子行程開始監聽
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                            break
                    except OSError:
                        time.sleep(0.05)
                # 實際監聽者：Windows 的虛擬環境 python.exe 為轉接程式，會另啟真正的直譯器，監聽者 PID 可能不是 proc.pid
                listener = mgr._find_listening_pid_by_port(port)
                self.assertIsNotNone(listener)
                res = mgr.cmd_stop(home_dir=home, agents_home=agents, port=port, dry_run=False)
                self.assertTrue(res["ok"], res)
                self.assertEqual(res["stopped_pid"], listener)
                proc.wait(timeout=5)
                self.assertIsNone(mgr._find_listening_pid_by_port(port), "停止後連接埠應已釋放")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

    def test_cmd_stop_refuses_non_proxy_process_on_port(self) -> None:
        port = _free_port()
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            agents.mkdir(parents=True)
            other = Path(tmp) / "other_server.py"
            other.write_text(
                "import socket, time\n"
                f"s = socket.socket(); s.bind(('127.0.0.1', {port})); s.listen(1)\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            proc = subprocess.Popen([sys.executable, str(other)])
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                            break
                    except OSError:
                        time.sleep(0.05)
                res = mgr.cmd_stop(home_dir=home, agents_home=agents, port=port, dry_run=False)
                self.assertFalse(res["ok"])
                self.assertIsNone(proc.poll(), "非本服務行程不得被終止")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

    def test_windows_stop_by_port_mocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            agents.mkdir(parents=True)

            def fake_run(cmd: list[str], **kwargs):
                c = " ".join(cmd)
                if "netstat" in c:
                    return types.SimpleNamespace(
                        returncode=0,
                        stdout="  TCP    127.0.0.1:49210        0.0.0.0:0              LISTENING       4321\n",
                        stderr="",
                    )
                if "Win32_Process" in c:
                    return types.SimpleNamespace(
                        returncode=0, stdout=f"python.exe {agents / 'scripts' / 'memory_mcp_proxy.py'}\n", stderr=""
                    )
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")

            with mock.patch("manage_memory_mcp_proxy.subprocess.run", side_effect=fake_run):
                res = mgr.cmd_stop(home_dir=home, agents_home=agents, port=49210, dry_run=False, platform_override="win32")
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["stopped_pid"], 4321)

    def test_cmd_stop_refuses_proxy_of_another_home(self) -> None:
        """同名 memory_mcp_proxy.py 但屬於別的 HOME（例如本機正式服務）不得被終止。"""
        port = _free_port()
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            agents.mkdir(parents=True)
            other_scripts = Path(tmp) / "other_home" / ".agents" / "scripts"
            other_scripts.mkdir(parents=True)
            other_proxy = other_scripts / "memory_mcp_proxy.py"
            other_proxy.write_text(
                "import socket, time\n"
                f"s = socket.socket(); s.bind(('127.0.0.1', {port})); s.listen(1)\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            proc = subprocess.Popen([sys.executable, str(other_proxy)])
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                            break
                    except OSError:
                        time.sleep(0.05)
                res = mgr.cmd_stop(home_dir=home, agents_home=agents, port=port, dry_run=False)
                self.assertFalse(res["ok"], res)
                self.assertIsNone(proc.poll(), "其他 HOME 的 proxy 不得被終止")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=5)

    def test_macos_stop_without_plist_never_calls_launchctl(self) -> None:
        """launchd 服務名稱全使用者共用；此 HOME 沒有 plist 時不得 bootout（否則會卸載本機正式服務）。"""
        calls: list[str] = []
        real_run = subprocess.run

        def spy(cmd, *a, **k):
            calls.append(" ".join(map(str, cmd)))
            if cmd and cmd[0] == "launchctl":
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")
            return real_run(cmd, *a, **k)

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            agents.mkdir(parents=True)
            with mock.patch("manage_memory_mcp_proxy.subprocess.run", side_effect=spy):
                mgr.cmd_stop(home_dir=home, agents_home=agents, port=_free_port(), dry_run=False, platform_override="darwin")
        self.assertFalse([c for c in calls if c.startswith("launchctl")], calls)


if __name__ == "__main__":
    unittest.main()
