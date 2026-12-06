"""FEAT-05 補強 B 組：自動標記狀態機 10 項獨立具名單元測試（注入時鐘）。"""

from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mesh.sync_exclude import SyncExcludeManager


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


def _setup_skill(skills: Path, name: str, content: str = "# Skill\n") -> None:
    d = skills / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "SKILL.md").write_text(content, encoding="utf-8")


def _remove_skill(skills: Path, name: str) -> None:
    d = skills / name
    for p in sorted(d.rglob("*"), reverse=True):
        if p.is_file():
            p.unlink()
        elif p.is_dir():
            p.rmdir()
    d.rmdir()


class TestFeat05StateMachine(unittest.TestCase):
    def test_b01_absent_under_120s_not_tombstoned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = Path(tmp) / "agents"
            skills = agents / "skills"
            skills.mkdir(parents=True)
            clock = FakeClock()
            mgr = SyncExcludeManager(agents, clock=clock)
            _setup_skill(skills, "s1")
            mgr.advance_tombstones(skills)
            _remove_skill(skills, "s1")
            mgr.advance_tombstones(skills)
            clock.advance(119.0)
            self.assertEqual(mgr.advance_tombstones(skills), [])
            self.assertFalse(mgr.is_skill_excluded("s1"))

    def test_b02_absent_single_round_not_tombstoned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = Path(tmp) / "agents"
            skills = agents / "skills"
            skills.mkdir(parents=True)
            clock = FakeClock()
            mgr = SyncExcludeManager(agents, clock=clock)
            _setup_skill(skills, "s2")
            mgr.advance_tombstones(skills)
            _remove_skill(skills, "s2")
            clock.advance(300.0)
            self.assertEqual(mgr.advance_tombstones(skills), [])
            self.assertFalse(mgr.is_skill_excluded("s2"))

    def test_b03_never_seen_skill_not_tombstoned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = Path(tmp) / "agents"
            skills = agents / "skills"
            skills.mkdir(parents=True)
            clock = FakeClock()
            mgr = SyncExcludeManager(agents, clock=clock)
            mgr.advance_tombstones(skills)
            clock.advance(300.0)
            self.assertEqual(mgr.advance_tombstones(skills), [])
            self.assertFalse(mgr.is_skill_excluded("never-seen"))

    def test_b04_missing_skills_root_not_tombstoned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = Path(tmp) / "agents"
            skills = agents / "skills"
            skills.mkdir(parents=True)
            clock = FakeClock()
            mgr = SyncExcludeManager(agents, clock=clock)
            _setup_skill(skills, "s4")
            mgr.advance_tombstones(skills)
            missing = Path(tmp) / "missing_skills"
            mgr.advance_tombstones(missing)
            clock.advance(300.0)
            self.assertEqual(mgr.advance_tombstones(missing), [])
            self.assertFalse(mgr.is_skill_excluded("s4"))

    def test_b05_unreadable_skills_root_not_tombstoned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = Path(tmp) / "agents"
            skills = agents / "skills"
            skills.mkdir(parents=True)
            clock = FakeClock()
            mgr = SyncExcludeManager(agents, clock=clock)
            _setup_skill(skills, "s5")
            mgr.advance_tombstones(skills)
            with patch.object(Path, "iterdir", side_effect=PermissionError("denied")):
                self.assertEqual(mgr.advance_tombstones(skills), [])
                clock.advance(300.0)
                self.assertEqual(mgr.advance_tombstones(skills), [])
            self.assertFalse(mgr.is_skill_excluded("s5"))

    def test_b06_empty_shell_dir_not_tombstoned_and_not_seen(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = Path(tmp) / "agents"
            skills = agents / "skills"
            skills.mkdir(parents=True)
            clock = FakeClock()
            mgr = SyncExcludeManager(agents, clock=clock)
            (skills / "shell-only" / "nested").mkdir(parents=True)
            self.assertEqual(mgr.advance_tombstones(skills), [])
            self.assertNotIn("shell-only", mgr._tombstone_data["seen"])
            clock.advance(300.0)
            self.assertEqual(mgr.advance_tombstones(skills), [])
            self.assertFalse(mgr.is_skill_excluded("shell-only"))

    def test_b07_applying_skill_skipped_from_absence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = Path(tmp) / "agents"
            skills = agents / "skills"
            skills.mkdir(parents=True)
            clock = FakeClock()
            mgr = SyncExcludeManager(agents, clock=clock)
            _setup_skill(skills, "s7")
            mgr.advance_tombstones(skills)
            _remove_skill(skills, "s7")
            mgr.advance_tombstones(skills, applying_skills={"s7"})
            clock.advance(300.0)
            self.assertEqual(mgr.advance_tombstones(skills, applying_skills={"s7"}), [])
            self.assertFalse(mgr.is_skill_excluded("s7"))

    def test_b08_reinstall_requires_two_consecutive_stable_rounds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = Path(tmp) / "agents"
            skills = agents / "skills"
            skills.mkdir(parents=True)
            clock = FakeClock()
            mgr = SyncExcludeManager(agents, clock=clock)
            _setup_skill(skills, "keep-skill")
            _setup_skill(skills, "s8")
            mgr.advance_tombstones(skills)
            _remove_skill(skills, "s8")
            mgr.advance_tombstones(skills)
            clock.advance(130.0)
            self.assertEqual(mgr.advance_tombstones(skills), ["s8"])
            _setup_skill(skills, "s8", "# Reinstalled\n")
            mgr.advance_tombstones(skills)
            self.assertTrue(mgr.is_skill_excluded("s8"))
            mgr.advance_tombstones(skills)
            self.assertFalse(mgr.is_skill_excluded("s8"))

    def test_b09_manual_tombstone_not_auto_cleared_on_reinstall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = Path(tmp) / "agents"
            skills = agents / "skills"
            skills.mkdir(parents=True)
            mgr = SyncExcludeManager(agents, clock=FakeClock())
            mgr.add_manual_tombstone("s9", apply=True)
            _setup_skill(skills, "s9")
            mgr.advance_tombstones(skills)
            mgr.advance_tombstones(skills)
            self.assertTrue(mgr.is_skill_excluded("s9"))

    def test_b10_exclude_list_skill_not_auto_cleared_on_reinstall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = Path(tmp) / "agents"
            skills = agents / "skills"
            skills.mkdir(parents=True)
            mgr = SyncExcludeManager(agents, clock=FakeClock())
            mgr.add_exclude("s10", is_path=False, apply=True)
            _setup_skill(skills, "s10")
            mgr.advance_tombstones(skills)
            mgr.advance_tombstones(skills)
            self.assertTrue(mgr.is_skill_excluded("s10"))


if __name__ == "__main__":
    unittest.main()
