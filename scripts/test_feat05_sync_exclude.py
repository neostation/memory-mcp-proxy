"""FEAT-05：技能刪除標記與同步排除清單完整單元與雙機模擬測試。"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mesh.daemon import MeshDaemon, _is_portable_rel_path
from mesh.sync_exclude import SyncExcludeManager, main as cli_main


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


def _init_agents_home(root: Path) -> Path:
    for sub in ("memory", "security", "skills", "conf"):
        (root / sub).mkdir(parents=True, exist_ok=True)
    return root


class TestFeat05SyncExclude(unittest.TestCase):
    def test_d73_state_machine_safety_guards_and_reinstall(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = _init_agents_home(Path(tmp) / "agents")
            skills = agents / "skills"
            clock = FakeClock()
            tombstoned_calls: list[str] = []
            mgr = SyncExcludeManager(agents, clock=clock)

            # 1. 建立技能 demo-a 並記錄 seen
            (skills / "demo-a").mkdir()
            (skills / "demo-a" / "SKILL.md").write_text("# Demo A\n", encoding="utf-8")
            self.assertEqual(mgr.advance_tombstones(skills, on_tombstone=tombstoned_calls.append), [])

            # 2. 從未見過的技能不會被標記；空殼目錄不更新 seen 也不標記
            (skills / "empty-shell" / "sub").mkdir(parents=True)
            self.assertEqual(mgr.advance_tombstones(skills, on_tombstone=tombstoned_calls.append), [])
            self.assertNotIn("empty-shell", mgr._tombstone_data["seen"])

            # 3. 刪除 demo-a：第一輪缺席不標記
            (skills / "demo-a" / "SKILL.md").unlink()
            (skills / "demo-a").rmdir()
            self.assertEqual(mgr.advance_tombstones(skills, on_tombstone=tombstoned_calls.append), [])
            self.assertFalse(mgr.is_skill_excluded("demo-a"))

            # 4. 缺席未滿 120 秒即使第二輪也不標記
            clock.advance(60.0)
            self.assertEqual(mgr.advance_tombstones(skills, on_tombstone=tombstoned_calls.append), [])
            self.assertFalse(mgr.is_skill_excluded("demo-a"))

            # 5. 正在套用中的技能跳過缺席判斷
            clock.advance(120.0)
            self.assertEqual(
                mgr.advance_tombstones(skills, applying_skills={"demo-a"}, on_tombstone=tombstoned_calls.append),
                [],
            )
            self.assertFalse(mgr.is_skill_excluded("demo-a"))

            # 6. 技能根目錄不存在時完全不做標記判斷
            missing_skills = Path(tmp) / "nonexistent_skills"
            self.assertEqual(mgr.advance_tombstones(missing_skills, on_tombstone=tombstoned_calls.append), [])
            self.assertFalse(mgr.is_skill_excluded("demo-a"))

            # 7. 滿 >= 2 輪且 >= 120 秒 -> 自動標記
            res = mgr.advance_tombstones(skills, on_tombstone=tombstoned_calls.append)
            self.assertEqual(res, ["demo-a"])
            self.assertEqual(tombstoned_calls, ["demo-a"])
            self.assertTrue(mgr.is_skill_excluded("demo-a"))

            # 8. 重新安裝（自動標記）：需連續兩輪穩定才解除
            (skills / "demo-a").mkdir()
            (skills / "demo-a" / "SKILL.md").write_text("# Demo A v2\n", encoding="utf-8")
            mgr.advance_tombstones(skills)
            self.assertTrue(mgr.is_skill_excluded("demo-a"))  # 第 1 輪仍標記
            mgr.advance_tombstones(skills)
            self.assertFalse(mgr.is_skill_excluded("demo-a"))  # 第 2 輪解除

            # 9. 手動標記不會因目錄重新出現而自動解除
            mgr.add_manual_tombstone("demo-a", apply=True)
            self.assertTrue(mgr.is_skill_excluded("demo-a"))
            mgr.advance_tombstones(skills)
            mgr.advance_tombstones(skills)
            self.assertTrue(mgr.is_skill_excluded("demo-a"))

    def test_d72_config_fault_tolerance_and_never_synced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = _init_agents_home(Path(tmp) / "agents")
            mgr = SyncExcludeManager(agents)

            # 1. 設定檔不得被同步；agentignore 行為不變
            self.assertFalse(_is_portable_rel_path("conf/sync_exclude.json", include_skills=True))
            self.assertFalse(_is_portable_rel_path("conf/skill_tombstones.json", include_skills=True))
            self.assertTrue(_is_portable_rel_path("agentignore", include_skills=True))

            # 2. 損毀 JSON -> 鎖外重載只暫停不改名，經單一通道寫入才保留 .corrupt 副本
            mgr.exclude_file.write_text("{bad json", encoding="utf-8")
            mgr.reload_if_changed()
            self.assertIn("sync_exclude.json", mgr.last_config_error)
            self.assertTrue(mgr._skills_paused)
            self.assertEqual(mgr.excluded_skills, set())
            self.assertFalse(any(p.name.startswith("sync_exclude.json.corrupt.") for p in mgr.conf_dir.iterdir()))
            mgr.add_exclude("after-corrupt", apply=True)
            self.assertTrue(any(p.name.startswith("sync_exclude.json.corrupt.") for p in mgr.conf_dir.iterdir()))

            # 3. 版本不認得 -> 同樣鎖外唯讀暫停、鎖內寫入時才備份
            mgr.tombstone_file.write_text(json.dumps({"version": 999}), encoding="utf-8")
            mgr.reload_if_changed()
            self.assertIn("skill_tombstones.json", mgr.last_config_error)
            self.assertEqual(mgr.tombstoned_skills, set())
            self.assertFalse(any(p.name.startswith("skill_tombstones.json.corrupt.") for p in mgr.conf_dir.iterdir()))
            mgr.add_manual_tombstone("after-corrupt", apply=True)
            self.assertTrue(any(p.name.startswith("skill_tombstones.json.corrupt.") for p in mgr.conf_dir.iterdir()))

    def test_d75_cli_dry_run_and_apply(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = _init_agents_home(Path(tmp) / "agents")
            # 預設乾跑不寫入
            rc = cli_main(["--agents-home", str(agents), "exclude-add", "secret-skill"])
            self.assertEqual(rc, 0)
            self.assertFalse((agents / "conf" / "sync_exclude.json").exists())

            # --apply 寫入
            rc = cli_main(["--agents-home", str(agents), "--apply", "exclude-add", "secret-skill"])
            self.assertEqual(rc, 0)
            mgr = SyncExcludeManager(agents)
            mgr.reload_if_changed()
            self.assertIn("secret-skill", mgr.excluded_skills)

            # tombstone-clear & status
            mgr.add_manual_tombstone("demo-x", apply=True)
            self.assertEqual(cli_main(["--agents-home", str(agents), "tombstone-list"]), 0)
            self.assertEqual(cli_main(["--agents-home", str(agents), "--apply", "tombstone-clear", "demo-x"]), 0)
            mgr.reload_if_changed()
            self.assertNotIn("demo-x", mgr.tombstoned_skills)

    def test_d74_dual_node_delete_tombstone_and_reinstall_converges_without_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a_home = _init_agents_home(root / "node_a")
            b_home = _init_agents_home(root / "node_b")
            clock_a = FakeClock(1_700_000_000.0)
            clock_b = FakeClock(1_700_000_000.0)

            with patch("mesh.daemon.DevicePairingManager") as mock_pm:
                mock_pm.return_value.local_fingerprint = "AAAA1111"
                daemon_a = MeshDaemon(
                    security_root=a_home / "security",
                    memory_root=a_home / "memory",
                    skills_root=a_home / "skills",
                    agents_root=a_home,
                    cluster_token=b"test-token-0123456789abcdef01234",
                    exclude_clock=clock_a,
                )
                mock_pm.return_value.local_fingerprint = "BBBB2222"
                daemon_b = MeshDaemon(
                    security_root=b_home / "security",
                    memory_root=b_home / "memory",
                    skills_root=b_home / "skills",
                    agents_root=b_home,
                    cluster_token=b"test-token-0123456789abcdef01234",
                    exclude_clock=clock_b,
                )

            # 兩端皆有 skill-x（另加 keep-skill 以免根目錄變空觸發 D77 保護）
            (a_home / "skills" / "keep-skill").mkdir(parents=True, exist_ok=True)
            (a_home / "skills" / "keep-skill" / "SKILL.md").write_text("# Keep\n", encoding="utf-8")
            for d in (a_home, b_home):
                (d / "skills" / "skill-x").mkdir(parents=True, exist_ok=True)
                (d / "skills" / "skill-x" / "SKILL.md").write_text("# Skill X v1\n", encoding="utf-8")

            # 先記錄 seen 與模擬既有 vector clock / merge base
            daemon_a._refresh_sync_exclude_and_tombstones()
            daemon_a._save_vector_clocks({"skills/skill-x/SKILL.md": {"sha256": "abc", "vc": {"AAAA1111": 1}}}, must_exist=False)
            daemon_a._write_merge_base("skills/skill-x/SKILL.md", b"# Skill X v1\n")

            # A 刪除 skill-x，推進兩輪且超過 120 秒 -> A 自動標記並清除 VC 與 merge base（先備份）
            (a_home / "skills" / "skill-x" / "SKILL.md").unlink()
            (a_home / "skills" / "skill-x").rmdir()
            daemon_a._refresh_sync_exclude_and_tombstones()
            clock_a.advance(130.0)
            daemon_a._refresh_sync_exclude_and_tombstones()

            self.assertTrue(daemon_a.sync_exclude.is_skill_excluded("skill-x"))
            self.assertEqual(daemon_a.last_sync_stats["tombstoned_skills"], 1)
            self.assertNotIn("skills/skill-x/SKILL.md", daemon_a._load_vector_clocks())
            self.assertIsNone(daemon_a._read_merge_base("skills/skill-x/SKILL.md"))
            self.assertTrue(any(p.name.startswith("tombstone-") for p in (a_home / "backups").iterdir()))

            # A 不再打包或接收 skill-x，B 的 skill-x 完好
            self.assertIsNone(daemon_a._package_skill("skill-x"))
            pkg_b = daemon_b._package_skill("skill-x")
            self.assertIsNotNone(pkg_b)
            self.assertFalse(daemon_a._unpack_skill("skill-x", pkg_b))
            self.assertFalse((a_home / "skills" / "skill-x").exists())
            self.assertTrue((b_home / "skills" / "skill-x" / "SKILL.md").exists())

            # A 重新安裝（不同內容），兩輪穩定後解除標記並可正常打包
            (a_home / "skills" / "skill-x").mkdir(parents=True)
            (a_home / "skills" / "skill-x" / "SKILL.md").write_text("# Skill X v2\n", encoding="utf-8")
            daemon_a._refresh_sync_exclude_and_tombstones()
            daemon_a._refresh_sync_exclude_and_tombstones()
            self.assertFalse(daemon_a.sync_exclude.is_skill_excluded("skill-x"))
            self.assertIsNotNone(daemon_a._package_skill("skill-x"))
            self.assertFalse(any(".sync-conflict-" in p.name for p in (a_home / "skills" / "skill-x").rglob("*")))


if __name__ == "__main__":
    unittest.main()
