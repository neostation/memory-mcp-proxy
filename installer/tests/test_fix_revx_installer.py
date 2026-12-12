from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

INSTALLER_ROOT = Path(__file__).resolve().parents[1]
if str(INSTALLER_ROOT) not in sys.path:
    sys.path.insert(0, str(INSTALLER_ROOT))

from memory_installer.apply import _detect_service_registered  # noqa: E402
from memory_installer.hindsight import inspect_hindsight_status  # noqa: E402
from memory_installer.restore import restore_from_backup, write_restore_artifacts  # noqa: E402


class TestFixRevxInstaller(unittest.TestCase):
    def test_restore_from_backup_restores_acl_backup_json(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX chmod 測試僅於非 Windows 執行")
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            bdir = agents / "backups" / "bk1"
            bdir.mkdir(parents=True)
            cfg = home / ".gemini" / "settings.json"
            cfg.parent.mkdir(parents=True)
            cfg.write_text('{"mcpServers": {}}\n', encoding="utf-8")
            os.chmod(cfg, 0o600)
            (bdir / "acl_backup.json").write_text(
                json.dumps([{"path": str(cfg), "posix_mode": 0o644}]), encoding="utf-8"
            )
            write_restore_artifacts(
                bdir,
                backup_pairs=[],
                agents_home=agents,
            )
            res = restore_from_backup(bdir, agents_home=agents, home_dir=home, apply=True)
            self.assertTrue(res["ok"], res)
            self.assertIn("restore_acl", res["completed_steps"])
            self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o644)

    def test_hindsight_status_reports_error_on_corrupt_outbox_db(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = Path(tmp) / ".agents"
            (agents / "memory").mkdir(parents=True)
            (agents / "memory" / "memory.db").write_bytes(b"not-a-sqlite-db")
            st = inspect_hindsight_status(agents)
            self.assertIsNone(st["outbox_pending"])
            self.assertIn("outbox_error", st)

    def test_restore_from_backup_restores_windows_sddl_via_acl_runner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            bdir = agents / "backups" / "bk_win"
            bdir.mkdir(parents=True)
            cfg = home / ".gemini" / "settings.json"
            cfg.parent.mkdir(parents=True)
            cfg.write_text('{"mcpServers": {}}\n', encoding="utf-8")
            (bdir / "acl_backup.json").write_text(
                json.dumps([{"path": str(cfg), "sddl": "O:SYG:SYD:(A;;FA;;;WD)"}]), encoding="utf-8"
            )
            write_restore_artifacts(bdir, backup_pairs=[], agents_home=agents)
            called: list[str] = []

            import types

            def fake_acl_runner(cmd: list[str]):
                called.append(" ".join(cmd))
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")

            res = restore_from_backup(
                bdir, agents_home=agents, home_dir=home, apply=True, acl_runner=fake_acl_runner
            )
            self.assertTrue(res["ok"], res)
            self.assertIn("restore_acl", res["completed_steps"])
            self.assertTrue(any("SetSecurityDescriptorSddlForm" in c for c in called), called)

            def failing_acl_runner(cmd: list[str]):
                return types.SimpleNamespace(returncode=1, stdout="", stderr="access denied")

            res_fail = restore_from_backup(
                bdir, agents_home=agents, home_dir=home, apply=True, acl_runner=failing_acl_runner
            )
            self.assertFalse(res_fail["ok"])
            self.assertTrue(any("restore_acl" in s for s in res_fail["failed_steps"]), res_fail["failed_steps"])

    def test_detect_service_registered_raises_on_status_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("print('ok')\n", encoding="utf-8")
            with self.assertRaises(RuntimeError):
                _detect_service_registered(
                    home, agents, {}, lambda a, o: {"ok": False, "error": "schtasks failed"}
                )
            with self.assertRaises(RuntimeError):
                _detect_service_registered(
                    home, agents, {}, lambda a, o: (_ for _ in ()).throw(OSError("boom"))
                )


if __name__ == "__main__":
    unittest.main()
