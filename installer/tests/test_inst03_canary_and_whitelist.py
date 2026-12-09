from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

INSTALLER_ROOT = Path(__file__).resolve().parents[1]
if str(INSTALLER_ROOT) not in sys.path:
    sys.path.insert(0, str(INSTALLER_ROOT))

from install import run_cli  # noqa: E402
from memory_installer import trigger  # noqa: E402
from memory_installer.hindsight import (  # noqa: E402
    disable_hindsight,
    enable_hindsight,
    init_hindsight_config,
)
from memory_installer.leak_scanner import scan_tree  # noqa: E402
from tools.build_payload import build_payload, map_whitelist_path  # noqa: E402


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
            with mock.patch.dict(os.environ, {"HOME": str(home), "USERPROFILE": str(home)}), mock.patch(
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

    def test_build_payload_aborts_on_canary_and_produces_no_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            repo.mkdir()
            (repo / "scripts").mkdir()
            (repo / "scripts" / "memory_mcp_proxy.py").write_text(
                "TOKEN = 'ghp_1234567890abcdefghijklmnopqrstuvwxyz'\n", encoding="utf-8"
            )
            (repo / "scripts" / "manage_memory_mcp_proxy.py").write_text("print('ok')\n", encoding="utf-8")
            (repo / "installer").mkdir()
            (repo / "installer" / "VERSION").write_text("1.3.0\n", encoding="utf-8")
            subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.email", "test@example.invalid"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "add", "."], cwd=repo, check=True, capture_output=True)
            subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)

            out_dir = Path(tmp) / "payload_out"
            with self.assertRaises(RuntimeError):
                build_payload(repo_root=repo, output_dir=out_dir, commit_ref="HEAD", include_installer=False)
            self.assertFalse(out_dir.exists(), "打包失敗時不得產生 payload 目錄")

    def test_hindsight_config_permissions_are_0600_on_posix(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX 權限測試僅於非 Windows 執行")
        with tempfile.TemporaryDirectory() as tmp:
            agents_home = Path(tmp) / ".agents"
            agents_home.mkdir()
            init_res = init_hindsight_config(agents_home, apply=True)
            self.assertTrue(init_res["ok"])
            cfg = agents_home / "conf" / "hindsight.json"
            self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o600)

            os.chmod(cfg, 0o644)
            src_cfg = Path(tmp) / "src.json"
            src_cfg.write_text(
                '{"enabled": false, "banks": {"main": "main"}, "transport": {"mode": "http", "default_bank_url_template": "https://hindsight.local/banks/{bank_id}"}}\n',
                encoding="utf-8",
            )
            en_res = enable_hindsight(agents_home, config_file=src_cfg, apply=True)
            self.assertTrue(en_res["ok"])
            self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o600)

            dis_res = disable_hindsight(agents_home, apply=True)
            self.assertTrue(dis_res["ok"])
            self.assertEqual(stat.S_IMODE(cfg.stat().st_mode), 0o600)

    def test_init_defaults_enabled_false_and_never_copies_existing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents_home = Path(tmp) / ".agents"
            agents_home.mkdir()
            res = init_hindsight_config(agents_home, apply=True)
            self.assertTrue(res["ok"])
            cfg = agents_home / "conf" / "hindsight.json"
            data = json.loads(cfg.read_text(encoding="utf-8"))
            self.assertIs(data.get("enabled"), False, "init 範本預設 enabled 必須為 False")

            # 既有設定存在時，init 不得覆寫或複製
            cfg.write_text('{"enabled": true, "custom": "keep"}\n', encoding="utf-8")
            res2 = init_hindsight_config(agents_home, apply=True)
            self.assertFalse(res2["ok"])
            self.assertEqual(json.loads(cfg.read_text(encoding="utf-8")).get("custom"), "keep")

    def test_new_dry_run_wires_hindsight_policy_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            with mock.patch.dict(os.environ, {"HOME": str(home), "USERPROFILE": str(home)}):
                rc = run_cli(["new", "--hindsight", "disable"])
                self.assertEqual(rc, 0)

    def test_trigger_block_is_portable_and_mentions_hindsight(self) -> None:
        joined = "\n".join(trigger._TRIGGER_LINES)
        self.assertIn("hindsight", joined)
        self.assertNotIn("/Users/", joined)
        self.assertNotIn("C:\\Users\\", joined)


if __name__ == "__main__":
    unittest.main()
