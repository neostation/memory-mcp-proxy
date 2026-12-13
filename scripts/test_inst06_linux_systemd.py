from __future__ import annotations

import sys
import tempfile
import types
import unittest
from pathlib import Path, PurePosixPath

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import manage_memory_mcp_proxy as mgr  # noqa: E402


class TestInst06LinuxSystemd(unittest.TestCase):
    def test_linux_install_dry_run_apply_and_preserve_existing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            (agents / "scripts" / "memory_mcp_proxy.py").write_text("print('ok')\n", encoding="utf-8")

            dr = mgr.cmd_install(
                home_dir=home,
                agents_home=agents,
                port=49299,
                python_exe=sys.executable,
                dry_run=True,
                platform_override="linux",
            )
            self.assertTrue(dr["ok"])
            self.assertEqual(dr["platform"], "linux")
            unit = mgr.linux_unit_path(home)
            self.assertFalse(unit.exists())

            inst = mgr.cmd_install(
                home_dir=home,
                agents_home=agents,
                port=49299,
                python_exe=sys.executable,
                dry_run=False,
                platform_override="linux",
            )
            self.assertTrue(inst["ok"])
            self.assertTrue(unit.is_file())

            # preserve_existing=True 不得改寫既有 unit
            unit.write_text("[Unit]\nDescription=CustomKeep\n", encoding="utf-8")
            pres = mgr.cmd_install(
                home_dir=home,
                agents_home=agents,
                port=49299,
                python_exe=sys.executable,
                dry_run=False,
                platform_override="linux",
                preserve_existing=True,
            )
            self.assertTrue(pres["ok"])
            self.assertTrue(pres.get("preserved"))
            self.assertIn("CustomKeep", unit.read_text(encoding="utf-8"))

    def test_linux_stop_never_calls_systemctl_when_unit_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            agents.mkdir(parents=True)
            calls: list[list[str]] = []

            def fake_sc(cmd: list[str]):
                calls.append(cmd)
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")

            res = mgr.cmd_stop(
                home_dir=home,
                agents_home=agents,
                port=49299,
                dry_run=False,
                platform_override="linux",
                systemctl_runner=fake_sc,
            )
            self.assertTrue(res["ok"])
            self.assertEqual(calls, [], "此 HOME 無 unit 時 stop 不得呼叫 systemctl")

    def test_linux_stop_and_uninstall_call_systemctl_when_unit_exists(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            agents.mkdir(parents=True)
            unit = mgr.linux_unit_path(home)
            unit.parent.mkdir(parents=True)
            unit.write_text("[Unit]\nDescription=Test\n", encoding="utf-8")
            calls: list[list[str]] = []

            def fake_sc(cmd: list[str]):
                calls.append(cmd)
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")

            res = mgr.cmd_uninstall(
                home_dir=home,
                agents_home=agents,
                dry_run=False,
                port=49299,
                platform_override="linux",
                systemctl_runner=fake_sc,
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["unit_removed"])
            self.assertFalse(unit.exists())
            self.assertTrue(any("stop" in c for c in calls))
            self.assertTrue(any("disable" in c for c in calls))

    def test_unit_text_quotes_paths_and_uses_http_transport(self) -> None:
        # unit 檔只在 Linux 產生；以 POSIX 路徑物件組路徑，Windows 上執行本測試也不會轉成反斜線
        text = mgr.build_linux_unit_text(agents_home=PurePosixPath("/h/a b%x/.agents"), port=49299, python_exe="/usr/bin/python3")
        self.assertIn('"/h/a b%%x/.agents/scripts/memory_mcp_proxy.py" "--transport" "http" "--port" "49299"', text)
        self.assertIn("WorkingDirectory=/h/a b%%x/.agents\n", text)

    def test_linux_start_runs_systemctl_sequence_and_reports_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            agents.mkdir(parents=True)
            calls: list[list[str]] = []

            def fake_sc(cmd: list[str]):
                calls.append(cmd)
                if "show" in cmd:
                    return types.SimpleNamespace(returncode=0, stdout="4321\n", stderr="")
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")

            orig_q, orig_w = mgr.query_health, mgr._wait_for_health
            mgr.query_health = lambda port, timeout=1.0: {"ok": False}
            mgr._wait_for_health = lambda port, timeout_sec: {"ok": True}
            try:
                missing = mgr.cmd_start(home_dir=home, agents_home=agents, port=49299, python_exe=sys.executable,
                                        dry_run=False, wait_seconds=0.1, platform_override="linux", systemctl_runner=fake_sc)
                self.assertFalse(missing["ok"])
                self.assertEqual(calls, [], "unit 不存在時不得呼叫 systemctl")

                unit = mgr.linux_unit_path(home)
                unit.parent.mkdir(parents=True)
                unit.write_text("[Unit]\n", encoding="utf-8")
                res = mgr.cmd_start(home_dir=home, agents_home=agents, port=49299, python_exe=sys.executable,
                                    dry_run=False, wait_seconds=0.1, platform_override="linux", systemctl_runner=fake_sc)
                self.assertTrue(res["ok"])
                self.assertEqual(res["pid"], 4321)
                verbs = [c[2] for c in calls]
                self.assertEqual(verbs[:3], ["daemon-reload", "enable", "restart"])

                calls.clear()
                bad = mgr.cmd_start(home_dir=home, agents_home=agents, port=49299, python_exe=sys.executable,
                                    dry_run=False, wait_seconds=0.1, platform_override="linux",
                                    systemctl_runner=lambda c: types.SimpleNamespace(returncode=1, stdout="", stderr="boom"))
                self.assertFalse(bad["ok"])
                self.assertIn("boom", bad["error"])
            finally:
                mgr.query_health, mgr._wait_for_health = orig_q, orig_w

    def test_linux_status_active_inactive_and_query_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            agents.mkdir(parents=True)
            orig_q = mgr.query_health
            mgr.query_health = lambda port, timeout=1.5: {"ok": False}
            try:
                st = mgr.cmd_status(home_dir=home, agents_home=agents, port=49299, platform_override="linux",
                                    systemctl_runner=lambda c: self.fail("未安裝時不得呼叫 systemctl"))
                self.assertTrue(st["ok"])
                self.assertFalse(st["installed"])

                unit = mgr.linux_unit_path(home)
                unit.parent.mkdir(parents=True)
                unit.write_text("[Unit]\n", encoding="utf-8")
                st = mgr.cmd_status(home_dir=home, agents_home=agents, port=49299, platform_override="linux",
                                    systemctl_runner=lambda c: types.SimpleNamespace(returncode=0, stdout="active\n", stderr=""))
                self.assertTrue(st["installed"])
                self.assertTrue(st["systemd_active"])
                st = mgr.cmd_status(home_dir=home, agents_home=agents, port=49299, platform_override="linux",
                                    systemctl_runner=lambda c: types.SimpleNamespace(returncode=3, stdout="inactive\n", stderr=""))
                self.assertTrue(st["ok"])
                self.assertFalse(st["systemd_active"])
                st = mgr.cmd_status(home_dir=home, agents_home=agents, port=49299, platform_override="linux",
                                    systemctl_runner=lambda c: types.SimpleNamespace(returncode=1, stdout="", stderr="Failed to connect to bus"))
                self.assertFalse(st["ok"], "查詢失敗不得當成未安裝或未啟動")
            finally:
                mgr.query_health = orig_q

    def test_linux_stop_reports_systemctl_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            agents.mkdir(parents=True)
            unit = mgr.linux_unit_path(home)
            unit.parent.mkdir(parents=True)
            unit.write_text("[Unit]\n", encoding="utf-8")
            res = mgr.cmd_stop(home_dir=home, agents_home=agents, port=49299, dry_run=False, platform_override="linux",
                               systemctl_runner=lambda c: types.SimpleNamespace(returncode=1, stdout="", stderr="denied"))
            self.assertFalse(res["ok"])


if __name__ == "__main__":
    unittest.main()
