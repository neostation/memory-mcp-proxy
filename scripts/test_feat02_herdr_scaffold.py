"""project_scaffold / project_health 的 Herdr 交接檔行為測試（全程使用暫存目錄）。

規則：交接檔固定為專案的 docs/handoff.md；只有呼叫端傳 herdr=true（Herdr pane 內 HC_TERMINAL_ID 有值）時才建立、
檢查並寫入 .gitignore；從不覆寫既有檔案。
"""
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from scripts.memory_mcp_proxy import (
    HERDR_GITIGNORE_ENTRY,
    HERDR_HANDOFF_REL,
    HERDR_HANDOFF_TEMPLATE,
    HANDOFF_TEMPLATE,
    JSONRPCError,
    MemoryProxyService,
)

REL = "docs/handoff.md"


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

    def health(self, **args):
        r = MemoryProxyService._tool_project_health(self.svc, {"project_root": str(self.proj), **args})
        return json.loads(r["content"][0]["text"])

    def gitignore(self) -> str:
        return (self.proj / ".gitignore").read_text(encoding="utf-8")

    def test_constants_use_docs_handoff(self):
        self.assertEqual(HERDR_HANDOFF_REL, REL)
        self.assertEqual(HERDR_GITIGNORE_ENTRY, REL)

    def test_creates_docs_handoff_and_gitignore(self):
        out = self.scaffold()
        self.assertIn(REL, out["created"])
        self.assertTrue(out["gitignore_updated"])
        self.assertEqual((self.proj / REL).read_text(encoding="utf-8"), HERDR_HANDOFF_TEMPLATE)
        self.assertEqual(self.gitignore(), REL + "\n")
        self.assertFalse((self.proj / ".herdr").exists(), "不得再建立舊的 .herdr 目錄")

    def test_idempotent_and_never_overwrites(self):
        self.scaffold()
        (self.proj / REL).write_text("custom", encoding="utf-8")
        out = self.scaffold()
        self.assertIn(REL, out["existing"])
        self.assertFalse(out["gitignore_updated"])
        self.assertEqual((self.proj / REL).read_text(encoding="utf-8"), "custom")
        self.assertEqual(self.gitignore().count(REL), 1)

    def test_existing_docs_directory_is_kept_untouched(self):
        (self.proj / "docs").mkdir()
        (self.proj / "docs/guide.md").write_text("guide", encoding="utf-8")
        self.scaffold()
        self.assertEqual((self.proj / "docs/guide.md").read_text(encoding="utf-8"), "guide")
        self.assertTrue((self.proj / REL).is_file())

    def test_existing_handoff_is_never_overwritten_or_recreated(self):
        (self.proj / "docs").mkdir()
        (self.proj / REL).write_text("mine", encoding="utf-8")
        out = self.scaffold()
        self.assertIn(REL, out["existing"])
        self.assertNotIn(REL, out["created"])
        self.assertEqual((self.proj / REL).read_text(encoding="utf-8"), "mine")

    def test_appends_to_existing_gitignore_without_trailing_newline(self):
        (self.proj / ".gitignore").write_text("*.log", encoding="utf-8")
        self.scaffold()
        self.assertEqual(self.gitignore(), "*.log\n" + REL + "\n")

    def test_gitignore_equivalent_rules_are_not_duplicated(self):
        for rule in ("docs/handoff.md", "/docs/handoff.md", "docs/", "/docs/", "docs/handoff.md\r"):
            with self.subTest(rule=rule):
                (self.proj / ".gitignore").write_text(f"*.log\n{rule}\n", encoding="utf-8", newline="")
                out = self.scaffold()
                self.assertFalse(out["gitignore_updated"], rule)
                self.assertEqual(self.gitignore().count("handoff.md"), rule.count("handoff.md"))

    def test_old_herdr_entry_does_not_count_as_ignoring_new_path(self):
        (self.proj / ".gitignore").write_text(".herdr/\n", encoding="utf-8")
        out = self.scaffold()
        self.assertTrue(out["gitignore_updated"])
        self.assertEqual(self.gitignore(), ".herdr/\n" + REL + "\n")

    def test_dry_run_writes_nothing(self):
        out = self.scaffold(dry_run=True)
        self.assertIn(REL, out["created"])
        self.assertFalse((self.proj / "docs").exists())
        self.assertFalse((self.proj / ".gitignore").exists())

    @unittest.skipIf(os.name == "nt", "符號連結在 Windows 需要特殊權限")
    def test_symlinked_docs_dir_is_refused(self):
        outside = Path(self.temp.name) / "outside"
        outside.mkdir()
        (self.proj / "docs").symlink_to(outside)
        with self.assertRaises(JSONRPCError):
            self.scaffold()
        self.assertEqual(list(outside.iterdir()), [])
        self.assertFalse((self.proj / ".gitignore").exists(), "拒絕建立時也不得改動 .gitignore")

    @unittest.skipIf(os.name == "nt", "符號連結在 Windows 需要特殊權限")
    def test_symlinked_handoff_file_is_never_overwritten(self):
        (self.proj / "docs").mkdir()
        target = Path(self.temp.name) / "elsewhere.md"
        target.write_text("keep", encoding="utf-8")
        (self.proj / REL).symlink_to(target)
        out = self.scaffold()
        self.assertIn(REL, out["existing"])
        self.assertEqual(target.read_text(encoding="utf-8"), "keep")

    def test_docs_being_a_regular_file_gives_clear_error(self):
        (self.proj / "docs").write_text("not a dir", encoding="utf-8")
        with self.assertRaises(JSONRPCError):
            self.scaffold()
        self.assertEqual((self.proj / "docs").read_text(encoding="utf-8"), "not a dir")

    def test_without_herdr_flag_creates_generic_handoff(self):
        """v1.4.0：交接檔預設建立（通用範本），讓不同 AI 助理互相接手；只把該檔加入 .gitignore。"""
        out = self.scaffold(herdr=False)
        self.assertIn(REL, out["created"])
        self.assertTrue(out["gitignore_updated"])
        self.assertEqual((self.proj / REL).read_text(encoding="utf-8"), HANDOFF_TEMPLATE)
        self.assertEqual(self.gitignore(), REL + "\n")
        self.assertIn(REL, self.health()["present"])

    def test_only_boolean_true_selects_herdr_template(self):
        for value in ("true", 1, "1", None):
            with self.subTest(value=value):
                (self.proj / REL).unlink(missing_ok=True)
                self.scaffold(herdr=value)
                self.assertEqual((self.proj / REL).read_text(encoding="utf-8"), HANDOFF_TEMPLATE)

    def test_health_always_requires_handoff(self):
        self.assertIn(REL, self.health()["missing"])
        self.assertIn(REL, self.health(herdr=True)["missing"])
        self.scaffold()
        self.assertIn(REL, self.health()["present"])

if __name__ == "__main__":
    unittest.main()
