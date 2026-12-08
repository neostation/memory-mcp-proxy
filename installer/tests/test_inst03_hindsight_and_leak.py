import contextlib
import io
import json
import os
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from install import run_cli
from memory_installer.leak_scanner import scan_tree


class TestInst03HindsightAndLeak(unittest.TestCase):
    def test_hindsight_init_status_enable_disable_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            home.mkdir(parents=True, exist_ok=True)

            # 1. 初始 status -> local_only
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = run_cli(["hindsight", "--hindsight-action", "status", "--home-dir", str(home), "--agents-home", str(agents), "--json"])
            self.assertEqual(rc, 0)
            st = json.loads(buf.getvalue())
            self.assertEqual(st["mode"], "local_only")
            self.assertFalse(st["config_exists"])

            # 2. init --apply -> 建立範本 (enabled=false)，不覆寫
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = run_cli(["hindsight", "--hindsight-action", "init", "--apply", "--home-dir", str(home), "--agents-home", str(agents), "--json"])
            self.assertEqual(rc, 0)
            cfg_path = agents / "conf" / "hindsight.json"
            self.assertTrue(cfg_path.is_file())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(cfg_path.stat().st_mode), 0o600)

            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                rc2 = run_cli(["hindsight", "--hindsight-action", "init", "--apply", "--home-dir", str(home), "--agents-home", str(agents), "--json"])
            self.assertNotEqual(rc2, 0)

            # 3. 範本狀態下 enable -> 應拒絕（example.com）
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                rc_bad = run_cli(["hindsight", "--hindsight-action", "enable", "--apply", "--home-dir", str(home), "--agents-home", str(agents), "--json"])
            self.assertNotEqual(rc_bad, 0)

            # 4. 以外部設定檔 enable --apply -> remote，且 status 不輸出憑證
            src_cfg = Path(tmp) / "fake_hs.json"
            src_cfg.write_text(json.dumps({
                "enabled": False,
                "transport": {"api_mode": "rest", "api_base_url": "http://127.0.0.1:19999/v1", "api_key": "fake-hs-secret-999"},
                "banks": {"default": "shared"},
            }), encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_en = run_cli(["hindsight", "--hindsight-action", "enable", "--config-file", str(src_cfg), "--apply", "--home-dir", str(home), "--agents-home", str(agents), "--json"])
            self.assertEqual(rc_en, 0)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                run_cli(["hindsight", "--hindsight-action", "status", "--home-dir", str(home), "--agents-home", str(agents), "--json"])
            self.assertNotIn("fake-hs-secret-999", buf.getvalue())
            self.assertEqual(json.loads(buf.getvalue())["mode"], "remote")

            # 5. disable --apply -> enabled=false，保留其餘欄位
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_dis = run_cli(["hindsight", "--hindsight-action", "disable", "--apply", "--home-dir", str(home), "--agents-home", str(agents), "--json"])
            self.assertEqual(rc_dis, 0)
            after_dis = json.loads(cfg_path.read_text(encoding="utf-8"))
            self.assertFalse(after_dis["enabled"])
            self.assertEqual(after_dis["transport"]["api_key"], "fake-hs-secret-999")

    def test_leak_scanner_catches_secrets_dangerous_files_and_pii(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "pkg"
            root.mkdir()
            (root / "hindsight.json").write_text("{}", encoding="utf-8")
            (root / "bad.py").write_text("KEY = '-----BEGIN RSA PRIVATE KEY-----'\nP = '/Users/realperson/x'\n", encoding="utf-8")
            (root / "ok.py").write_text("P = '/Users/dummy/x'\nS = 'sk-123456789012345678901234' # leak-scan: allow\n", encoding="utf-8")

            with patch.dict(os.environ, {"MEMORY_INSTALLER_PII_STRINGS": "secret_pii_canary"}):
                (root / "pii.txt").write_text("hello secret_pii_canary", encoding="utf-8")
                findings = scan_tree(root)
            rules = {f["rule"] for f in findings}
            self.assertIn("dangerous_filename:hindsight.json", rules)
            self.assertIn("private_key", rules)
            self.assertIn("home_path:realperson", rules)
            self.assertIn("env_pii_match", rules)
            self.assertFalse(any(f["path"] == "ok.py" for f in findings))


if __name__ == "__main__":
    unittest.main()
