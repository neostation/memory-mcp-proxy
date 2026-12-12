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

from memory_installer import DEFAULT_PROXY_PORT  # noqa: E402
from memory_installer.apply import execute_apply  # noqa: E402
from memory_installer.plan import build_plan  # noqa: E402
from memory_installer.probe import probe_environment  # noqa: E402


class TestSecD56StrictPermissions(unittest.TestCase):
    def _setup_env(self, tmp: str) -> tuple[Path, Path, Path, dict]:
        home = Path(tmp) / "home"
        agents = home / ".agents"
        agents.mkdir(parents=True)
        cfg = home / ".gemini" / "settings.json"
        cfg.parent.mkdir(parents=True)
        cfg.write_text(
            '{"mcpServers": {"memory-mcp-proxy": {"httpUrl": "http://127.0.0.1:' + str(DEFAULT_PROXY_PORT) + '/mcp", "headers": {"Authorization": "Bearer test-token"}}}}\n',
            encoding="utf-8",
        )
        if os.name != "nt":
            os.chmod(cfg, 0o644)
        env = probe_environment(
            home_dir=home,
            agents_home=agents,
            payload_version="1.3.0",
            selected_clients=["gemini"],
        )
        return home, agents, cfg, env

    def test_default_mode_warns_only_and_never_modifies_permissions(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX chmod 測試僅於非 Windows 執行")
        with tempfile.TemporaryDirectory() as tmp:
            home, agents, cfg, env = self._setup_env(tmp)
            (agents / "security").mkdir(parents=True, exist_ok=True)
            (agents / "security" / "mcp_proxy.token").write_text(("0" * 64) + "\n", encoding="utf-8")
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
            (agents / "security").mkdir(parents=True, exist_ok=True)
            (agents / "security" / "mcp_proxy.token").write_text(("0" * 64) + "\n", encoding="utf-8")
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
            (agents / "security").mkdir(parents=True, exist_ok=True)
            (agents / "security" / "mcp_proxy.token").write_text(("0" * 64) + "\n", encoding="utf-8")
            payload_root = Path(tmp) / "payload"
            (payload_root / "scripts").mkdir(parents=True)
            (payload_root / "scripts" / "memory_mcp_proxy.py").write_bytes(b"print('ok')\n")
            (payload_root / "scripts" / "manage_memory_mcp_proxy.py").write_bytes(b"print('ok')\n")
            import hashlib
            manifest = {
                "version": "1.3.0",
                "source_commit": "0000000",
                "files": {
                    "scripts/memory_mcp_proxy.py": {
                        "sha256": hashlib.sha256(b"print('ok')\n").hexdigest(),
                        "size": 12,
                        "mode": "0644",
                    },
                    "scripts/manage_memory_mcp_proxy.py": {
                        "sha256": hashlib.sha256(b"print('ok')\n").hexdigest(),
                        "size": 12,
                        "mode": "0644",
                    },
                },
            }
            (payload_root / "payload_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            bdir = agents / "backups" / "tx-strict"
            plan = build_plan(
                env,
                mode="new",
                payload_root=payload_root,
                manifest=manifest,
                agents_home=agents,
                home_dir=home,
                backup_dir=bdir,
                strict_permissions=True,
            )
            res = execute_apply(
                plan,
                home_dir=home,
                agents_home=agents,
                payload_root=payload_root,
                apply=True,
                backup_override=bdir,
                strict_permissions=True,
                selected_clients=[],
                service_runner=lambda a, o: {"ok": True},
                health_checker=lambda p: {
                    "ok": True,
                    "version": "1.3.0",
                    "code_sha256": manifest["files"]["scripts/memory_mcp_proxy.py"]["sha256"],
                },
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o600)
            bk_file = Path(res["restore"]["manifest"]).parent / "acl_backup.json"
            self.assertTrue(bk_file.is_file())
            records = json.loads(bk_file.read_text(encoding="utf-8"))
            self.assertIn(records[0]["posix_mode"], (0o600, 0o644))

    def test_strict_permissions_posix_failure_rolls_back_to_0644(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX chmod 測試僅於非 Windows 執行")
        with tempfile.TemporaryDirectory() as tmp:
            home, agents, cfg, env = self._setup_env(tmp)
            (agents / "security").mkdir(parents=True, exist_ok=True)
            (agents / "security" / "mcp_proxy.token").write_text(("0" * 64) + "\n", encoding="utf-8")
            payload_root = Path(tmp) / "payload"
            (payload_root / "scripts").mkdir(parents=True)
            (payload_root / "scripts" / "memory_mcp_proxy.py").write_bytes(b"print('ok')\n")
            (payload_root / "scripts" / "manage_memory_mcp_proxy.py").write_bytes(b"print('ok')\n")
            import hashlib
            manifest = {
                "version": "1.3.0",
                "source_commit": "0000000",
                "files": {
                    "scripts/memory_mcp_proxy.py": {
                        "sha256": hashlib.sha256(b"print('ok')\n").hexdigest(),
                        "size": 12,
                        "mode": "0644",
                    },
                    "scripts/manage_memory_mcp_proxy.py": {
                        "sha256": hashlib.sha256(b"print('ok')\n").hexdigest(),
                        "size": 12,
                        "mode": "0644",
                    },
                },
            }
            (payload_root / "payload_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            bdir = agents / "backups" / "tx-strict-rb"
            plan = build_plan(
                env,
                mode="new",
                payload_root=payload_root,
                manifest=manifest,
                agents_home=agents,
                home_dir=home,
                backup_dir=bdir,
                strict_permissions=True,
            )
            orig_write_tx = __import__("memory_installer.apply", fromlist=["_write_tx_state"])._write_tx_state

            def fail_on_committed(ah: Path, bd: Path, *, state: str, mode: str) -> None:
                if state == "committed":
                    raise RuntimeError("simulated post-tighten failure")
                orig_write_tx(ah, bd, state=state, mode=mode)

            with mock.patch("memory_installer.apply._write_tx_state", side_effect=fail_on_committed):
                res = execute_apply(
                    plan,
                    home_dir=home,
                    agents_home=agents,
                    payload_root=payload_root,
                    apply=True,
                    backup_override=bdir,
                    strict_permissions=True,
                    selected_clients=[],
                    service_runner=lambda a, o: {"ok": True},
                    health_checker=lambda p: {
                    "ok": True,
                    "version": "1.3.0",
                    "code_sha256": manifest["files"]["scripts/memory_mcp_proxy.py"]["sha256"],
                },
                )
            self.assertFalse(res["ok"])
            self.assertTrue(res["rolled_back"])
            self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o644)

    def test_windows_branch_imports_and_call_order_with_rollback(self) -> None:
        from memory_installer.script_builders import (
            build_acl_remove_sid_script,
            build_acl_restore_sddl_script,
            build_acl_save_sddl_script,
            build_acl_sid_query_script,
        )
        self.assertTrue(callable(build_acl_save_sddl_script))
        self.assertTrue(callable(build_acl_sid_query_script))
        self.assertTrue(callable(build_acl_remove_sid_script))
        self.assertTrue(callable(build_acl_restore_sddl_script))

        with tempfile.TemporaryDirectory() as tmp:
            home, agents, cfg, env = self._setup_env(tmp)
            (agents / "security").mkdir(parents=True, exist_ok=True)
            (agents / "security" / "mcp_proxy.token").write_text(("0" * 64) + "\n", encoding="utf-8")
            payload_root = Path(tmp) / "payload"
            (payload_root / "scripts").mkdir(parents=True)
            (payload_root / "scripts" / "memory_mcp_proxy.py").write_bytes(b"print('ok')\n")
            (payload_root / "scripts" / "manage_memory_mcp_proxy.py").write_bytes(b"print('ok')\n")
            import hashlib
            manifest = {
                "version": "1.3.0",
                "source_commit": "0000000",
                "files": {
                    "scripts/memory_mcp_proxy.py": {
                        "sha256": hashlib.sha256(b"print('ok')\n").hexdigest(),
                        "size": 12,
                        "mode": "0644",
                    },
                    "scripts/manage_memory_mcp_proxy.py": {
                        "sha256": hashlib.sha256(b"print('ok')\n").hexdigest(),
                        "size": 12,
                        "mode": "0644",
                    },
                },
            }
            (payload_root / "payload_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            bdir = agents / "backups" / "tx-win-strict"
            plan = build_plan(
                env,
                mode="new",
                payload_root=payload_root,
                manifest=manifest,
                agents_home=agents,
                home_dir=home,
                backup_dir=bdir,
                strict_permissions=True,
            )
            steps: list[str] = []

            def fake_ps(script: str) -> tuple[int, str, str]:
                if "/inheritance:d" in script:
                    steps.append("inheritance:d")
                    return 0, "", ""
                if "RemoveAccessRule" in script or "PurgeAccessRules" in script:
                    steps.append("remove")
                    return 0, "", ""
                if "SetSecurityDescriptorSddlForm" in script:
                    steps.append("restore")
                    return 1, "", "simulated restore failure"
                if "Sddl" in script:
                    steps.append("save")
                    return 0, "O:SYG:SYD:(A;;FA;;;WD)", ""
                if "current_user_sid" in script or "IdentityReference" in script or "OwnerSid" in script:
                    real_acl_json = json.dumps({
                        "OwnerSid": "S-1-5-21-1000",
                        "Entries": [
                            {"Sid": "S-1-5-21-1000", "Mapped": "USER", "Type": "Allow", "Rights": "FullControl"},
                            {"Sid": "S-1-5-18", "Mapped": "SYSTEM", "Type": "Allow", "Rights": "FullControl"},
                            {"Sid": "S-1-5-32-544", "Mapped": "Administrators", "Type": "Allow", "Rights": "FullControl"},
                            {"Sid": "S-1-1-0", "Mapped": "Everyone", "Type": "Allow", "Rights": "ReadAndExecute"},
                        ],
                    })
                    if "remove" not in steps:
                        steps.append("query")
                        return 0, real_acl_json, ""
                    steps.append("verify")
                    return 0, real_acl_json, ""
                return 0, "", ""

            res = execute_apply(
                plan,
                home_dir=home,
                agents_home=agents,
                payload_root=payload_root,
                apply=True,
                backup_override=bdir,
                strict_permissions=True,
                selected_clients=[],
                service_runner=lambda a, o: {"ok": True},
                health_checker=lambda p: {
                    "ok": True,
                    "version": "1.3.0",
                    "code_sha256": manifest["files"]["scripts/memory_mcp_proxy.py"]["sha256"],
                },
                powershell_runner=fake_ps,
                win32_override=True,
            )
            self.assertFalse(res["ok"], res)
            self.assertEqual(steps, ["save", "inheritance:d", "query", "remove", "verify", "restore"], res)
            self.assertIn("acl_rollback_errors", res.get("rollback", {}))
            # REV-X 第 3 項：ACL 還原失敗時整體回滾不得宣稱成功
            self.assertFalse(res["rollback"].get("ok"), res)
            self.assertTrue(res["rollback"].get("rollback_incomplete"), res)


if __name__ == "__main__":
    unittest.main()
