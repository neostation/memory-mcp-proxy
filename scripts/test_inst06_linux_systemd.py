from __future__ import annotations

import sys
import tempfile
import types
import unittest
from pathlib import Path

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
                platform_override="linux",
                systemctl_runner=fake_sc,
            )
            self.assertTrue(res["ok"])
            self.assertTrue(res["unit_removed"])
            self.assertFalse(unit.exists())
            self.assertTrue(any("stop" in c for c in calls))
            self.assertTrue(any("disable" in c for c in calls))


if __name__ == "__main__":
    unittest.main()
