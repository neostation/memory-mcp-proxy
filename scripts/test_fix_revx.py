from __future__ import annotations

import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import manage_memory_mcp_proxy as mgr  # noqa: E402


class TestFixRevxProxy(unittest.TestCase):
    def test_schtasks_query_failure_distinguished_from_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            agents.mkdir(parents=True)

            with mock.patch(
                "manage_memory_mcp_proxy.subprocess.run",
                return_value=types.SimpleNamespace(returncode=1, stdout="", stderr="ERROR: Access is denied."),
            ):
                st_err = mgr.cmd_status(home_dir=home, agents_home=agents, port=49210, platform_override="win32")
                self.assertFalse(st_err["ok"])
                inst_err = mgr.cmd_install(
                    home_dir=home,
                    agents_home=agents,
                    port=49210,
                    python_exe=sys.executable,
                    dry_run=False,
                    platform_override="win32",
                    preserve_existing=True,
                )
                self.assertFalse(inst_err["ok"])

            with mock.patch(
                "manage_memory_mcp_proxy.subprocess.run",
                return_value=types.SimpleNamespace(
                    returncode=1, stdout="", stderr="ERROR: The system cannot find the file specified."
                ),
            ):
                st_missing = mgr.cmd_status(home_dir=home, agents_home=agents, port=49210, platform_override="win32")
                self.assertTrue(st_missing["ok"])
                self.assertFalse(st_missing["installed"])


if __name__ == "__main__":
    unittest.main()
