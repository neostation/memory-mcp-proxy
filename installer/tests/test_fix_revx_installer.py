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
                version="1.3.0",
                agents_home=agents,
                home_dir=home,
                backup_files=[],
                created_files=[],
                dir_modes=[],
                service_was_installed=False,
                plist_path=None,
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


if __name__ == "__main__":
    unittest.main()
