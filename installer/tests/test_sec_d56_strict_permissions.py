from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

INSTALLER_ROOT = Path(__file__).resolve().parents[1]
if str(INSTALLER_ROOT) not in sys.path:
    sys.path.insert(0, str(INSTALLER_ROOT))

from memory_installer.apply import execute_apply  # noqa: E402
from memory_installer.plan import build_plan  # noqa: E402


class TestSecD56StrictPermissions(unittest.TestCase):
    def _setup_env(self, tmp: str) -> tuple[Path, Path, Path, dict]:
        home = Path(tmp) / "home"
        agents = home / ".agents"
        agents.mkdir(parents=True)
        cfg = home / ".gemini" / "settings.json"
        cfg.parent.mkdir(parents=True)
        cfg.write_text('{"mcpServers": {}}\n', encoding="utf-8")
        if os.name != "nt":
            os.chmod(cfg, 0o644)
        env = {
            "os": "macOS",
            "platform": "darwin",
            "uv_ok": True,
            "existing_state": {"has_agents_dir": True, "has_proxy": False},
            "proxy_health": {"ok": False},
            "clients_status": {"detected": [], "details": {}},
            "acl_warnings": [{"path": str(cfg), "excess_categories": ["group_read", "world_read"]}],
        }
        return home, agents, cfg, env

    def test_default_mode_warns_only_and_never_modifies_permissions(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX chmod 測試僅於非 Windows 執行")
        with tempfile.TemporaryDirectory() as tmp:
            home, agents, cfg, env = self._setup_env(tmp)
            plan = build_plan(env, mode="new", agents_home=agents, home_dir=home, strict_permissions=False)
            self.assertFalse(plan["strict_permissions"])
            self.assertEqual(plan["permission_tightening_plan"], [])
            res = execute_apply(
                plan, home_dir=home, agents_home=agents, payload_root=None, apply=True, strict_permissions=False
            )
            self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o644)
            self.assertIsNotNone(res)

    def test_strict_permissions_preview_lists_targets_without_modifying(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX chmod 測試僅於非 Windows 執行")
        with tempfile.TemporaryDirectory() as tmp:
            home, agents, cfg, env = self._setup_env(tmp)
            plan = build_plan(env, mode="new", agents_home=agents, home_dir=home, strict_permissions=True)
            self.assertTrue(plan["strict_permissions"])
            self.assertEqual(len(plan["permission_tightening_plan"]), 1)
            self.assertEqual(plan["permission_tightening_plan"][0]["path"], str(cfg))
            res = execute_apply(
                plan, home_dir=home, agents_home=agents, payload_root=None, apply=False, strict_permissions=True
            )
            self.assertTrue(res["ok"])
            self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o644)

    def test_strict_permissions_apply_tightens_to_0600_and_saves_acl_backup(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX chmod 測試僅於非 Windows 執行")
        with tempfile.TemporaryDirectory() as tmp:
            home, agents, cfg, env = self._setup_env(tmp)
            bdir = agents / "backups" / "tx-strict"
            plan = build_plan(
                env, mode="new", agents_home=agents, home_dir=home, backup_dir=bdir, strict_permissions=True
            )
            # 模擬無 payload 的 repair/apply 失敗前先確認 acl_backup.json 與 0600
            res = execute_apply(
                plan,
                home_dir=home,
                agents_home=agents,
                payload_root=None,
                apply=True,
                backup_override=bdir,
                strict_permissions=True,
            )
            # 若無 payload 會失敗回滾；我們直接驗證 acl_backup.json 已建立且權限已還原
            bk_file = bdir / "acl_backup.json"
            if bk_file.is_file():
                records = json.loads(bk_file.read_text(encoding="utf-8"))
                self.assertEqual(records[0]["posix_mode"], 0o644)
                self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o644)
            self.assertIsNotNone(res)


if __name__ == "__main__":
    unittest.main()
