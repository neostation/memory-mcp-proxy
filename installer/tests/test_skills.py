"""skills 模式：各助理保留自有 skills，共用 skill 以逐一連結加入；分享、衝突、廠商管理目錄與還原。"""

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


def _real(p: Path) -> str:
    return os.path.normcase(os.path.realpath(p))


class SkillsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.home = Path(self.tmp.name)
        self.agents = self.home / ".agents"
        self.shared = self.agents / "skills"
        self.claude = self.home / ".claude" / "skills"
        self.codex = self.home / ".codex" / "skills"
        self.anti = self.home / ".gemini" / "antigravity" / "skills"
        _skill(self.shared, "common", "S")
        _skill(self.shared, "dup", "same")
        _skill(self.shared, "clash", "shared")
        _skill(self.claude, "mine", "C")
        _skill(self.claude, "dup", "same")
        _skill(self.claude, "clash", "claude")
        self.codex.mkdir(parents=True)
        _skill(self.anti, "builtin", "B")
        (self.anti / ".datacloud_skills_manifest").write_text("{}", encoding="utf-8")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _agent(self, rep, client):
        return next(a for a in rep["agents"] if a["client"] == client)

    def test_inspect(self) -> None:
        rep = inspect_skills(self.home, self.agents)
        c = self._agent(rep, "claude")
        self.assertEqual(c["own_skills"], ["clash", "dup", "mine"])
        self.assertEqual(c["shared_missing"], ["common"])
        self.assertEqual(c["duplicate"], ["dup"])
        self.assertEqual(c["conflict"], ["clash"])
        a = self._agent(rep, "antigravity")
        self.assertTrue(a["managed"])
        self.assertEqual(a["managed_marker"], ".datacloud_skills_manifest")

    def test_link_preview_and_apply_keeps_own_skills(self) -> None:
        prev = execute_skills(home_dir=self.home, agents_home=self.agents, apply=False, link=True)
        self.assertEqual(sorted(prev["will_link"]), ["claude:common", "codex:clash", "codex:common", "codex:dup"])
        self.assertEqual(prev["skipped_managed"], ["antigravity"])
        self.assertFalse((self.claude / "common").exists())

        res = execute_skills(home_dir=self.home, agents_home=self.agents, apply=True, link=True)
        self.assertTrue(res["ok"], res)
        # 自有 skill 保留為一般資料夾，共用 skill 以連結出現
        self.assertFalse(os.path.islink(self.claude))
        self.assertEqual((self.claude / "mine" / "SKILL.md").read_text(encoding="utf-8"), "C")
        self.assertEqual((self.claude / "clash" / "SKILL.md").read_text(encoding="utf-8"), "claude")
        self.assertEqual(_real(self.claude / "common"), _real(self.shared / "common"))
        self.assertEqual(_real(self.codex / "dup"), _real(self.shared / "dup"))
        # 廠商管理目錄未被寫入
        self.assertFalse((self.anti / "common").exists())
        # 再預覽不重複
        again = execute_skills(home_dir=self.home, agents_home=self.agents, apply=False, link=True)
        self.assertEqual(again["will_link"], [])
        # 還原
        proc = subprocess.run([sys.executable, str(Path(res["backup_dir"]) / "restore_skills.py")],
                              capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse(os.path.lexists(self.claude / "common"))
        self.assertFalse(os.path.lexists(self.codex / "common"))
        self.assertTrue((self.shared / "common").is_dir())

    def test_share_moves_into_shared_and_links_back(self) -> None:
        res = execute_skills(home_dir=self.home, agents_home=self.agents, apply=True, link=True,
                             share=["mine"], share_from="claude")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["shared_now"], ["mine"])
        self.assertTrue((self.shared / "mine" / "SKILL.md").is_file())
        self.assertEqual(_real(self.claude / "mine"), _real(self.shared / "mine"))
        self.assertIn("codex:mine", res["linked"])
        proc = subprocess.run([sys.executable, str(Path(res["backup_dir"]) / "restore_skills.py")],
                              capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertFalse(os.path.islink(self.claude / "mine"))
        self.assertEqual((self.claude / "mine" / "SKILL.md").read_text(encoding="utf-8"), "C")
        self.assertFalse((self.shared / "mine").exists())

    def test_share_conflict_and_errors(self) -> None:
        res = execute_skills(home_dir=self.home, agents_home=self.agents, apply=True, share=["clash"], share_from="claude")
        self.assertTrue(res["ok"])
        self.assertEqual(res["share_conflicts"], ["clash"])
        self.assertEqual((self.shared / "clash" / "SKILL.md").read_text(encoding="utf-8"), "shared")
        self.assertFalse(os.path.islink(self.claude / "clash"))
        bad = execute_skills(home_dir=self.home, agents_home=self.agents, share=["nope"], share_from="claude")
        self.assertFalse(bad["ok"])
        managed = execute_skills(home_dir=self.home, agents_home=self.agents, share=["builtin"], share_from="antigravity")
        self.assertFalse(managed["ok"])
        self.assertIn("--include-managed", managed["error"])


class SkillsCliTest(unittest.TestCase):
    def test_cli_preview(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            _skill(home / ".agents" / "skills", "x", "1")
            (home / ".codex" / "skills").mkdir(parents=True)
            r = subprocess.run([sys.executable, str(INSTALLER_DIR / "install.py"), "skills", "--link", "--home-dir", tmp],
                               stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False)
            self.assertEqual(r.returncode, 0, r.stderr)
            out = json.loads(r.stdout)
            self.assertEqual(out["will_link"], ["codex:x"])
            self.assertFalse(os.path.lexists(home / ".codex" / "skills" / "x"))


if __name__ == "__main__":
    unittest.main()
