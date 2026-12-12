from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import memory_mcp_proxy as mmp  # noqa: E402


class TestFixRevxProxy(unittest.TestCase):
    def test_incoming_sync_checks_refresh_sync_exclude_and_tombstones(self) -> None:
        import inspect

        src = inspect.getsource(mmp.MultiGroupMeshManager._handle_incoming_sync)
        self.assertIn("_refresh_sync_exclude_and_tombstones", src)


if __name__ == "__main__":
    unittest.main()
