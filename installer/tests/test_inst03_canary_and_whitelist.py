from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

INSTALLER_ROOT = Path(__file__).resolve().parents[1]
if str(INSTALLER_ROOT) not in sys.path:
    sys.path.insert(0, str(INSTALLER_ROOT))

from install import run_cli  # noqa: E402
from memory_installer.leak_scanner import scan_tree  # noqa: E402
from tools.build_payload import map_whitelist_path  # noqa: E402


class TestInst03CanaryAndWhitelist(unittest.TestCase):
    def test_whitelist_excludes_sensitive_and_runtime_paths(self) -> None:
        blocked = [
            "memory.db",
            "conf/mesh.key",
            "security/proxy.token",
            "journals/2026-01-01.md",
            "local_paths.json",
            ".env",
            "__pycache__/foo.pyc",
        ]
        for rel in blocked:
            self.assertIsNone(map_whitelist_path(rel), f"應排除 {rel}")

        allowed = [
            "scripts/memory_mcp_proxy.py",
            "scripts/manage_memory_mcp_proxy.py",
            "installer/install.py",
        ]
        for rel in allowed:
            self.assertIsNotNone(map_whitelist_path(rel), f"應允許 {rel}")

    def test_canary_tree_detected_by_leak_scanner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "memory.db").write_bytes(b"SQLite format 3\x00")
            (root / "conf").mkdir()
            (root / "conf" / "mesh.key").write_text("dummy-key\n", encoding="utf-8")
            (root / "security").mkdir()
            (root / "security" / "proxy.token").write_text("dummy-tok\n", encoding="utf-8")
            findings = scan_tree(root)
            rules = {f["rule"] for f in findings}
            self.assertTrue(any(r.startswith("dangerous_extension:") for r in rules), rules)

    def test_hindsight_cli_is_offline_no_egress(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            cfg = home / ".agents" / "conf" / "hindsight.json"
            with mock.patch.dict(os.environ, {"HOME": str(home)}), mock.patch(
                "urllib.request.urlopen", side_effect=AssertionError("unexpected network egress")
            ), mock.patch(
                "socket.create_connection", side_effect=AssertionError("unexpected network egress")
            ):
                self.assertEqual(
                    run_cli(["hindsight", "--hindsight-action", "init", "--config-file", str(cfg), "--apply"]),
                    0,
                )
                self.assertEqual(
                    run_cli(["hindsight", "--hindsight-action", "status", "--config-file", str(cfg)]),
                    0,
                )
                cfg.write_text(
                    '{"enabled": false, "banks": {"main": "main"}, "transport": {"mode": "http", "default_bank_url_template": "https://hindsight.local/banks/{bank_id}"}}\n',
                    encoding="utf-8",
                )
                self.assertEqual(
                    run_cli(["hindsight", "--hindsight-action", "enable", "--config-file", str(cfg), "--apply"]),
                    0,
                )
                self.assertEqual(
                    run_cli(["hindsight", "--hindsight-action", "check", "--config-file", str(cfg)]),
                    0,
                )
                self.assertEqual(
                    run_cli(["hindsight", "--hindsight-action", "disable", "--config-file", str(cfg), "--apply"]),
                    0,
                )


if __name__ == "__main__":
    unittest.main()
