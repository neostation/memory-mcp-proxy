from __future__ import annotations

import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path

INSTALLER_ROOT = Path(__file__).resolve().parents[1]
if str(INSTALLER_ROOT) not in sys.path:
    sys.path.insert(0, str(INSTALLER_ROOT))

from memory_installer import DEFAULT_PROXY_PORT  # noqa: E402
from memory_installer.clients import apply_clients  # noqa: E402
from memory_installer.probe import probe_environment  # noqa: E402


class TestSecD56BRepairDefault(unittest.TestCase):
    def test_repair_default_does_not_tighten_and_strict_tightens_to_0600(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX chmod 測試僅於非 Windows 執行")
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            (agents / "security" / "mcp_proxy.token").write_text(("0" * 64) + "\n", encoding="utf-8")
            cfg = home / ".gemini" / "settings.json"
            cfg.parent.mkdir(parents=True)
            cfg.write_text(
                '{"mcpServers": {"memory-mcp-proxy": {"httpUrl": "http://127.0.0.1:' + str(DEFAULT_PROXY_PORT) + '/mcp", "headers": {"Authorization": "Bearer '
                + ("0" * 64)
                + '"}}}}\n',
                encoding="utf-8",
            )
            os.chmod(cfg, 0o644)

            # 預設不指定 strict_permissions 時，apply=True 也不得收緊 0644
            apply_clients(
                home,
                agents,
                apply=True,
                selected_clients=["gemini"],
                strict_permissions=False,
            )
            self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o644)

            # 指定 strict_permissions=True 時，應收緊為 0600
            apply_clients(
                home,
                agents,
                apply=True,
                selected_clients=["gemini"],
                strict_permissions=True,
            )
            self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o600)

    def test_probe_acl_only_recommends_ok_with_warnings_not_repair(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX chmod 測試僅於非 Windows 執行")
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.3.0"\n', encoding="utf-8")
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("print('ok')\n", encoding="utf-8")
            (agents / "security").mkdir(parents=True)
            (agents / "security" / "mcp_proxy.token").write_text(("0" * 64) + "\n", encoding="utf-8")
            cfg = home / ".gemini" / "settings.json"
            cfg.parent.mkdir(parents=True)
            cfg.write_text(
                '{"mcpServers": {"memory-mcp-proxy": {"httpUrl": "http://127.0.0.1:' + str(DEFAULT_PROXY_PORT) + '/mcp", "headers": {"Authorization": "Bearer '
                + ("0" * 64)
                + '"}}}}\n',
                encoding="utf-8",
            )
            os.chmod(cfg, 0o644)
            # 其他接線皆正常（含 GEMINI.md 政策匯入），只剩權限過寬
            from memory_installer import clients as clients_mod
            gem_text, _ = clients_mod._upsert_policy_import_block("", agents)
            (home / ".gemini" / "GEMINI.md").write_text(gem_text, encoding="utf-8")

            env = probe_environment(
                home_dir=home,
                agents_home=agents,
                payload_version="1.3.0",
                selected_clients=["gemini"],
                health_checker=lambda p: {"ok": True, "version": "1.3.0"},
            )
            self.assertEqual(env["recommended_mode"], "ok_with_warnings")
            self.assertTrue(env["acl_warnings"])


if __name__ == "__main__":
    unittest.main()
