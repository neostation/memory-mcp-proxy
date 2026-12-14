"""skills 模式：盤點分類、只複製獨有、同名相同略過、同名不同阻擋連結、連結與還原。"""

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

from memory_installer.skills import execute_skills, inspect_skills  # noqa: E402


def _skill(root: Path, name: str, body: str) -> None:
    (root / name).mkdir(parents=True, exist_ok=True)
    (root / name / "SKILL.md").write_text(body, encoding="utf-8")


class SkillsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.agents = self.home / ".agents"
        self.shared = self.agents / "skills"
        self.claude = self.home / ".claude" / "skills"
        self.anti = self.home / ".gemini" / "antigravity" / "skills"
        _skill(self.shared, "same", "A")
        _skill(self.shared, "diff", "shared version")
        _skill(self.claude, "same", "A")
        _skill(self.claude, "only_claude", "C")
        _skill(self.anti, "diff", "antigravity version")
        _skill(self.anti, "only_anti", "X")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _agent(self, rep, client):
        return next(a for a in rep["agents"] if a["client"] == client)

    def test_inspect_classifies(self) -> None:
        rep = inspect_skills(self.home, self.agents)
        c = {s["name"]: s["status"] for s in self._agent(rep, "claude")["skills"]}
        self.assertEqual(c, {"only_claude": "only_here", "same": "same"})
        a = {s["name"]: s["status"] for s in self._agent(rep, "antigravity")["skills"]}
        self.assertEqual(a, {"diff": "different", "only_anti": "only_here"})
        self.assertEqual(self._agent(rep, "codex")["state"], "missing")

    def test_preview_changes_nothing(self) -> None:
        res = execute_skills(home_dir=self.home, agents_home=self.agents, apply=False, link=True)
        self.assertTrue(res["dry_run"])
        self.assertEqual(sorted(res["will_copy"]), ["only_anti", "only_claude"])
        self.assertEqual(res["will_link"], ["claude"])
        self.assertEqual(res["link_blocked"], [{"client": "antigravity", "different": ["diff"]}])
        self.assertFalse((self.shared / "only_claude").exists())
        self.assertFalse((self.agents / "backups").exists())

    def test_apply_copy_link_and_restore(self) -> None:
        res = execute_skills(home_dir=self.home, agents_home=self.agents, apply=True, link=True)
        self.assertTrue(res["ok"], res)
        self.assertEqual(sorted(res["copied"]), ["only_anti", "only_claude"])
        self.assertEqual(res["linked"], ["claude"])
        # 衝突不覆蓋、原檔不動
        self.assertEqual((self.shared / "diff" / "SKILL.md").read_text(encoding="utf-8"), "shared version")
        self.assertEqual((self.anti / "diff" / "SKILL.md").read_text(encoding="utf-8"), "antigravity version")
        self.assertTrue((self.anti / "only_anti").is_dir())
        # claude 目錄改為連結且可讀到共用內容
        self.assertEqual(os.path.realpath(self.claude), os.path.realpath(self.shared))
        self.assertTrue((self.claude / "only_anti" / "SKILL.md").is_file())
        # 再執行一次不重複處理
        again = execute_skills(home_dir=self.home, agents_home=self.agents, apply=False, link=True)
        self.assertEqual(again["will_copy"], [])
        self.assertEqual(self._agent(again, "claude")["state"], "linked_shared")
        # 還原
        restore = Path(res["backup_dir"]) / "restore_skills.py"
        proc = subprocess.run([sys.executable, str(restore)], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue(json.loads(proc.stdout)["ok"])
        self.assertFalse(os.path.islink(self.claude))
        self.assertTrue((self.claude / "only_claude" / "SKILL.md").is_file())
        self.assertFalse((self.shared / "only_claude").exists())
        self.assertFalse((self.shared / "only_anti").exists())
        self.assertTrue((self.shared / "same").is_dir())

    def test_same_name_in_two_agents_different_content_is_conflict(self) -> None:
        _skill(self.claude, "dup", "one")
        _skill(self.anti, "dup", "two")
        res = execute_skills(home_dir=self.home, agents_home=self.agents, apply=True, link=False)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["copied"].count("dup"), 1)
        self.assertEqual(res["conflicts"], [{"client": "antigravity", "name": "dup"}])
        self.assertEqual((self.shared / "dup" / "SKILL.md").read_text(encoding="utf-8"), "one")


class SkillsCliTest(unittest.TestCase):
    def test_cli_preview(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            _skill(home / ".codex" / "skills", "x", "1")
            r = subprocess.run([sys.executable, str(INSTALLER_DIR / "install.py"), "skills", "--link", "--home-dir", tmp],
                               stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, r.stderr)
            out = json.loads(r.stdout)
            self.assertEqual(out["will_copy"], ["x"])
            self.assertEqual(out["will_link"], ["codex"])
            self.assertFalse((home / ".agents" / "skills").exists())


if __name__ == "__main__":
    unittest.main()
