"""Hindsight 引導式設定：問答流程、金鑰不外洩、保留既有欄位、寫入權限與備份、CLI 行為。"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

INSTALLER_DIR = Path(__file__).resolve().parents[1]
if str(INSTALLER_DIR) not in sys.path:
    sys.path.insert(0, str(INSTALLER_DIR))

from memory_installer.hindsight import (  # noqa: E402
    TEMPLATE_CONFIG,
    inspect_hindsight_status,
    prompt_hindsight_config,
    setup_hindsight,
    validate_hindsight_config,
)

SECRET = "hs-secret-token-ABC123xyz"
CF_SECRET = "cf-secret-value-998877"


def _run(answers, secrets, existing=None):
    a, s, out = iter(answers), iter(secrets), []
    cfg = prompt_hindsight_config(lambda _p: next(a), lambda _p: next(s), out.append, existing)
    return cfg, "\n".join(out)


class TestHindsightPrompt(unittest.TestCase):
    def test_template_matches_proxy_fields_and_stays_invalid(self) -> None:
        self.assertIn("{bank_id}", TEMPLATE_CONFIG["transport"]["default_bank_url_template"])
        self.assertIn("mcp_bearer_token", TEMPLATE_CONFIG["auth"])
        self.assertNotIn("api_key", TEMPLATE_CONFIG["transport"])
        self.assertFalse(validate_hindsight_config(TEMPLATE_CONFIG)[0], "範本值不可被視為有效設定")

    def test_mcp_bearer_flow_with_retries_and_no_secret_in_output(self) -> None:
        cfg, out = _run(
            ["xyz", "mcp", "not-a-url", "https://hs.example.net/mcp/{bank_id}/", "bad name!", "team_bank", "bearer", "y"],
            [SECRET],
        )
        self.assertIsNotNone(cfg)
        self.assertTrue(cfg["enabled"])
        self.assertEqual(cfg["transport"]["api_mode"], "mcp")
        self.assertEqual(cfg["transport"]["default_bank_url_template"], "https://hs.example.net/mcp/{bank_id}/")
        self.assertEqual(cfg["banks"]["shared"], "team_bank")
        self.assertEqual(cfg["auth"]["mcp_bearer_token"], SECRET)
        self.assertNotIn(SECRET, out, "金鑰不可出現在任何提示或預覽輸出")
        self.assertIn("已設定", out)
        self.assertTrue(validate_hindsight_config(cfg)[0])

    def test_rest_cloudflare_requires_both_and_preserves_existing_fields(self) -> None:
        existing = {"banks": {"agent_map": {"codex": "codex_bank"}, "shared": "old"}, "recall": {"timeout_seconds": 20}}
        cfg, out = _run(["rest", "https://hs.example.net/v1", "", "cf", "client-id-1", "y"], [CF_SECRET, ""], existing)
        self.assertEqual(cfg["transport"]["api_base_url"], "https://hs.example.net/v1")
        self.assertEqual(cfg["banks"]["shared"], "old", "直接 Enter 應沿用既有 bank")
        self.assertEqual(cfg["banks"]["agent_map"], {"codex": "codex_bank"})
        self.assertEqual(cfg["recall"], {"timeout_seconds": 20})
        self.assertEqual(cfg["auth"]["cf_access_client_secret"], CF_SECRET)
        self.assertNotIn("mcp_bearer_token", cfg["auth"])
        self.assertNotIn(CF_SECRET, out)
        cfg2, _ = _run(["mcp", "https://hs.example.net/mcp/", "", "cf", "client-id-1"], [""])
        self.assertIsNone(cfg2, "缺 Secret 時必須取消")

    def test_cancel_paths(self) -> None:
        self.assertIsNone(_run(["q"], [])[0])
        self.assertIsNone(_run(["mcp", "q"], [])[0])
        cfg, out = _run(["mcp", "https://hs.example.net/mcp/", "", "none", "n"], [])
        self.assertIsNone(cfg)
        self.assertIn("未寫入", out)
        self.assertIsNone(_run(["mcp", "https://hs.example.net/mcp/", "", "bearer"], [""])[0], "未輸入 token 必須取消")

    def test_none_auth_removes_previous_secrets(self) -> None:
        existing = {"auth": {"mcp_bearer_token": "old", "other": "x"}}
        cfg, _ = _run(["mcp", "https://hs.example.net/mcp/", "", "none", "y"], [], existing)
        self.assertNotIn("mcp_bearer_token", cfg["auth"])
        self.assertEqual(cfg["auth"]["other"], "x")

    def test_bearer_enter_keeps_existing_token(self) -> None:
        existing = {"auth": {"mcp_bearer_token": SECRET}, "transport": {"api_mode": "mcp", "default_bank_url_template": "https://hs.example.net/mcp/"}}
        cfg, _ = _run(["", "", "", "", "y"], [""], existing)
        self.assertEqual(cfg["auth"]["mcp_bearer_token"], SECRET)


class TestHindsightSetupWrite(unittest.TestCase):
    def test_setup_writes_with_permissions_backup_and_no_secret_in_result(self) -> None:
        cfg, _ = _run(["mcp", "https://hs.example.net/mcp/{bank_id}/", "", "bearer", "y"], [SECRET])
        with tempfile.TemporaryDirectory() as tmp:
            agents = Path(tmp) / ".agents"
            (agents / "conf").mkdir(parents=True)
            (agents / "conf" / "hindsight.json").write_text('{"enabled": false}\n', encoding="utf-8")
            preview = setup_hindsight(agents, cfg, apply=False)
            self.assertTrue(preview["dry_run"])
            self.assertEqual(json.loads((agents / "conf" / "hindsight.json").read_text()), {"enabled": False})
            bdir = agents / "backups" / "hs"
            res = setup_hindsight(agents, cfg, apply=True, backup_dir=bdir)
            self.assertTrue(res["ok"])
            self.assertNotIn(SECRET, json.dumps(res))
            written = json.loads((agents / "conf" / "hindsight.json").read_text(encoding="utf-8"))
            self.assertEqual(written["auth"]["mcp_bearer_token"], SECRET)
            self.assertEqual(json.loads((bdir / "hindsight.json").read_text()), {"enabled": False})
            if os.name != "nt":
                self.assertEqual((agents / "conf" / "hindsight.json").stat().st_mode & 0o777, 0o600)
                self.assertEqual((bdir / "hindsight.json").stat().st_mode & 0o777, 0o600)
            self.assertEqual(inspect_hindsight_status(agents)["mode"], "remote")

    def test_setup_rejects_invalid_config(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = setup_hindsight(Path(tmp), dict(TEMPLATE_CONFIG), apply=True)
            self.assertFalse(res["ok"])
            self.assertFalse((Path(tmp) / "conf" / "hindsight.json").exists())


class TestHindsightSetupCli(unittest.TestCase):
    def _cli(self, home: Path, *extra: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(INSTALLER_DIR / "install.py"), "hindsight", "--hindsight-action", "setup",
             "--home-dir", str(home), *extra],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False,
        )

    def test_stdin_redirected_to_null_is_not_interactive(self) -> None:
        """Windows 上 NUL 的 isatty() 為 True；共用判斷必須仍回報非互動。"""
        r = subprocess.run(
            [sys.executable, "-c", "import sys; sys.path.insert(0, sys.argv[1]); from memory_installer.fs_ops import stdin_is_interactive; print(stdin_is_interactive())", str(INSTALLER_DIR)],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, check=True,
        )
        self.assertEqual(r.stdout.strip(), "False")

    def test_without_apply_only_describes_and_non_tty_refuses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            r1 = self._cli(home)
            self.assertEqual(r1.returncode, 0, r1.stderr)
            self.assertIn("dry_run", r1.stdout)
            r2 = self._cli(home, "--apply")
            self.assertEqual(r2.returncode, 2)
            self.assertIn("互動終端機", r2.stdout + r2.stderr)
            self.assertFalse((home / ".agents" / "conf" / "hindsight.json").exists())


if __name__ == "__main__":
    unittest.main()
