"""project_scaffold / project_health 的 Herdr 交接檔行為測試（全程使用暫存目錄）。"""
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from scripts.memory_mcp_proxy import HERDR_HANDOFF_TEMPLATE, MemoryProxyService


class TestHerdrScaffold(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.proj = Path(self.temp.name) / "proj"
        self.proj.mkdir()
        self.svc = SimpleNamespace(
            _resolve_project_dir=MemoryProxyService._resolve_project_dir,
            agents_home=Path(self.temp.name) / "agents_home",
        )
        self.svc.agents_home.mkdir()

    def scaffold(self, **args):
        args.setdefault("herdr", True)
        r = MemoryProxyService._tool_project_scaffold(self.svc, {"project_root": str(self.proj), **args})
        return json.loads(r["content"][0]["text"])

    def test_creates_handoff_and_gitignore(self):
        out = self.scaffold()
        self.assertIn(".herdr/handoff.md", out["created"])
        self.assertTrue(out["gitignore_updated"])
        self.assertEqual((self.proj / ".herdr/handoff.md").read_text(encoding="utf-8"), HERDR_HANDOFF_TEMPLATE)
        self.assertEqual((self.proj / ".gitignore").read_text(encoding="utf-8"), ".herdr/\n")

    def test_idempotent_and_never_overwrites(self):
        self.scaffold()
        (self.proj / ".herdr/handoff.md").write_text("custom", encoding="utf-8")
        out = self.scaffold()
        self.assertIn(".herdr/handoff.md", out["existing"])
        self.assertFalse(out["gitignore_updated"])
        self.assertEqual((self.proj / ".herdr/handoff.md").read_text(encoding="utf-8"), "custom")
        self.assertEqual((self.proj / ".gitignore").read_text(encoding="utf-8").count(".herdr/"), 1)

    def test_appends_to_existing_gitignore_without_trailing_newline(self):
        (self.proj / ".gitignore").write_text("*.log", encoding="utf-8")
        self.scaffold()
        self.assertEqual((self.proj / ".gitignore").read_text(encoding="utf-8"), "*.log\n.herdr/\n")

    def test_dry_run_writes_nothing(self):
        out = self.scaffold(dry_run=True)
        self.assertIn(".herdr/handoff.md", out["created"])
        self.assertFalse((self.proj / ".herdr").exists())
        self.assertFalse((self.proj / ".gitignore").exists())

    @unittest.skipIf(os.name == "nt", "符號連結在 Windows 需要特殊權限")
    def test_symlinked_herdr_dir_is_refused(self):
        outside = Path(self.temp.name) / "outside"
        outside.mkdir()
        (self.proj / ".herdr").symlink_to(outside)
        with self.assertRaises(Exception):
            self.scaffold()
        self.assertEqual(list(outside.iterdir()), [])

    def test_without_herdr_flag_nothing_is_created(self):
        out = self.scaffold(herdr=False)
        self.assertNotIn(".herdr/handoff.md", out["created"])
        self.assertFalse(out["gitignore_updated"])
        self.assertFalse((self.proj / ".herdr").exists())
        self.assertFalse((self.proj / ".gitignore").exists())
        r = MemoryProxyService._tool_project_health(self.svc, {"project_root": str(self.proj)})
        self.assertNotIn(".herdr/handoff.md", json.loads(r["content"][0]["text"])["missing"])

    def test_health_reports_missing_handoff(self):
        r = MemoryProxyService._tool_project_health(self.svc, {"project_root": str(self.proj), "herdr": True})
        self.assertIn(".herdr/handoff.md", json.loads(r["content"][0]["text"])["missing"])
        self.scaffold()
        r = MemoryProxyService._tool_project_health(self.svc, {"project_root": str(self.proj), "herdr": True})
        self.assertIn(".herdr/handoff.md", json.loads(r["content"][0]["text"])["present"])


if __name__ == "__main__":
    unittest.main()
