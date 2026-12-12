"""INST-06：安裝器辨識 Linux systemd unit 為既有服務定義，並允許還原該路徑。"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

INSTALLER_DIR = Path(__file__).resolve().parents[1]
if str(INSTALLER_DIR) not in sys.path:
    sys.path.insert(0, str(INSTALLER_DIR))

from memory_installer import apply as apply_mod  # noqa: E402
from memory_installer import restore as restore_mod  # noqa: E402


class TestInst06LinuxServiceDetect(unittest.TestCase):
    def test_status_unit_path_is_returned_as_service_definition(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("# stub\n", encoding="utf-8")
            unit = home / ".config" / "systemd" / "user" / "com.agents.memory-mcp-proxy.service"
            unit.parent.mkdir(parents=True)
            unit.write_text("[Unit]\n", encoding="utf-8")

            def runner(action, opts):
                self.assertEqual(action, "status")
                return {"ok": True, "installed": True, "unit_path": str(unit)}

            installed, path = apply_mod._detect_service_registered(home, agents, {"port": 49299}, runner)
            self.assertTrue(installed)
            self.assertEqual(path, unit)

    def test_unit_path_is_in_restore_allowlist(self) -> None:
        self.assertIn(".config/systemd/user/com.agents.memory-mcp-proxy.service", restore_mod.ALLOWED_HOME_CREATED_TARGETS)


if __name__ == "__main__":
    unittest.main()
