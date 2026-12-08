import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from mesh.sync_exclude import SyncExcludeManager, main as sync_exclude_main
from scripts.test_feat05_fixes_r2 import (
    FakeClock,
    _add_skill,
    _del_skill,
    _init_agents_home,
    _make_daemon,
)


class TestFeat05FixesR5(unittest.TestCase):
    def test_f8_1_corrupt_preserves_previous_snapshot_and_pauses(self) -> None:
        """F8-1：先成功載入有效設定後再損毀，應保留上一份有效快照、暫停技能同步、位元組不變；改回有效後恢復。"""
        with tempfile.TemporaryDirectory() as tmp:
            home = _init_agents_home(Path(tmp) / "f8_1")
            mgr = SyncExcludeManager(home)
            mgr.add_exclude("excl-1", apply=True)
            mgr.add_manual_tombstone("tomb-1", apply=True)
            valid_excl = mgr.exclude_file.read_bytes()
            valid_tomb = mgr.tombstone_file.read_bytes()

            mgr.reload_if_changed()
            self.assertIn("excl-1", mgr.excluded_skills)
            self.assertIn("tomb-1", mgr.tombstoned_skills)
            self.assertFalse(mgr._skills_paused)

            # 損毀排除清單 -> 保留 excl-1 快照且暫停
            corrupt_excl = b"{corrupt excl"
            mgr.exclude_file.write_bytes(corrupt_excl)
            mgr.reload_if_changed()
            self.assertTrue(mgr._skills_paused)
            self.assertIn("excl-1", mgr.excluded_skills)
            self.assertEqual(mgr.exclude_file.read_bytes(), corrupt_excl)

            # 恢復有效排除清單 -> 解除暫停
            mgr.exclude_file.write_bytes(valid_excl)
            mgr.reload_if_changed()
            self.assertFalse(mgr._skills_paused)

            # 損毀標記檔 -> 保留 tomb-1 快照且暫停
            corrupt_tomb = b"{corrupt tomb"
            mgr.tombstone_file.write_bytes(corrupt_tomb)
            mgr.reload_if_changed()
            self.assertTrue(mgr._skills_paused)
            self.assertIn("tomb-1", mgr.tombstoned_skills)
            self.assertEqual(mgr.tombstone_file.read_bytes(), corrupt_tomb)

            # 恢復有效標記檔 -> 解除暫停
            mgr.tombstone_file.write_bytes(valid_tomb)
            mgr.reload_if_changed()
            self.assertFalse(mgr._skills_paused)

    @unittest.skipIf(os.name == "nt", "POSIX directory chmod 0o555 test")
    def test_f8_2_corrupt_backup_failure_refuses_overwrite_real_readonly(self) -> None:
        """F8-2：備份失敗（真實唯讀目錄）時拒絕覆寫損毀檔，原檔位元組不變且 CLI 回傳非零。"""
        with tempfile.TemporaryDirectory() as tmp:
            home = _init_agents_home(Path(tmp) / "f8_2")
            mgr = SyncExcludeManager(home)
            mgr.add_exclude("init", apply=True)
            corrupt_bytes = b"{bad json"
            mgr.exclude_file.write_bytes(corrupt_bytes)

            os.chmod(mgr.conf_dir, 0o555)
            try:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = sync_exclude_main(["--agents-home", str(home), "--apply", "exclude-add", "new-s"])
                self.assertNotEqual(rc, 0)
                self.assertIn("corrupt_backup_failed", buf.getvalue())
                self.assertEqual(mgr.exclude_file.read_bytes(), corrupt_bytes)
                self.assertEqual(list(mgr.conf_dir.glob("*.corrupt*")), [])
            finally:
                os.chmod(mgr.conf_dir, 0o755)

    def test_f8_3_cleanup_skips_when_tombstone_cleared_or_skill_recreated(self) -> None:
        """F8-3：補清理前若標記已解除或技能目錄已重建，應跳過清理並保留同步狀態。"""
        with tempfile.TemporaryDirectory() as tmp:
            home = _init_agents_home(Path(tmp) / "f8_3_skip")
            daemon = _make_daemon(home, "AAAA1111", "BBBB2222", FakeClock())
            base_dir = daemon.sync_base_dir / "skills" / "s1"
            base_dir.mkdir(parents=True, exist_ok=True)
            (base_dir / "SKILL.md").write_text("# Base\n", encoding="utf-8")

            # 1. 未被標記時呼叫 _clear_skill_sync_state -> 跳過
            daemon._clear_skill_sync_state("s1")
            self.assertTrue((base_dir / "SKILL.md").is_file())

            # 2. 雖被標記但技能目錄已重建 -> 跳過
            daemon.sync_exclude.add_manual_tombstone("s1", apply=True)
            _add_skill(daemon.skills_root, "s1", "# Recreated\n")
            daemon._clear_skill_sync_state("s1")
            self.assertTrue((base_dir / "SKILL.md").is_file())

    def test_f8_3_merge_base_backup_failure_preserves_merge_base(self) -> None:
        """F8-3：合併基準備份失敗（真實 OSError）時不得刪除合併基準。"""
        with tempfile.TemporaryDirectory() as tmp:
            home = _init_agents_home(Path(tmp) / "f8_3_fail")
            daemon = _make_daemon(home, "AAAA1111", "BBBB2222", FakeClock())
            daemon.sync_exclude.add_manual_tombstone("s1", apply=True)
            base_dir = daemon.sync_base_dir / "skills" / "s1"
            base_dir.mkdir(parents=True, exist_ok=True)
            (base_dir / "SKILL.md").write_text("# Base\n", encoding="utf-8")

            # 以普通檔案佔據 backups 路徑使 mkdir/copytree 真實失敗
            (home / "backups").write_text("occupied", encoding="utf-8")
            daemon._clear_skill_sync_state("s1")
            self.assertTrue((base_dir / "SKILL.md").is_file())
            self.assertIn("tombstone_base_backup_failed:s1", daemon.sync_exclude.last_warning)

    @unittest.skipIf(os.name == "nt", "POSIX directory chmod 0o555 test")
    def test_f8_4_real_readonly_write_failure_preserves_vc_and_base_then_recovers(self) -> None:
        """F8-4：真實唯讀使標記檔寫入失敗時，向量時鐘與合併基準位元組不變；恢復可寫後下一輪完成標記與補清理。"""
        with tempfile.TemporaryDirectory() as tmp:
            home = _init_agents_home(Path(tmp) / "f8_4")
            clock = FakeClock()
            daemon = _make_daemon(home, "AAAA1111", "BBBB2222", clock)
            _add_skill(daemon.skills_root, "s1", "# S1\n")
            _add_skill(daemon.skills_root, "s2", "# S2\n")
            daemon.sync_exclude.advance_tombstones(daemon.skills_root)

            # 建立向量時鐘與合併基準
            base_dir = daemon.sync_base_dir / "skills" / "s1"
            base_dir.mkdir(parents=True, exist_ok=True)
            (base_dir / "SKILL.md").write_text("# Base\n", encoding="utf-8")
            vc_bytes = daemon.vector_clock_file.read_bytes() if daemon.vector_clock_file.exists() else None

            _del_skill(daemon.skills_root, "s1")
            clock.advance(130.0)
            daemon.sync_exclude.advance_tombstones(daemon.skills_root)
            tomb_bytes = daemon.sync_exclude.tombstone_file.read_bytes()

            clock.advance(130.0)
            os.chmod(daemon.sync_exclude.conf_dir, 0o555)
            try:
                daemon._refresh_sync_exclude_and_tombstones()
            finally:
                os.chmod(daemon.sync_exclude.conf_dir, 0o755)

            if vc_bytes is not None:
                self.assertEqual(daemon.vector_clock_file.read_bytes(), vc_bytes)
            self.assertTrue((base_dir / "SKILL.md").is_file())
            self.assertEqual(daemon.sync_exclude.tombstone_file.read_bytes(), tomb_bytes)

            # 恢復可寫後下一輪完成標記與補清理
            clock.advance(130.0)
            daemon._refresh_sync_exclude_and_tombstones()
            self.assertIn("s1", daemon.sync_exclude.tombstoned_skills)
            self.assertFalse(base_dir.exists())

    def test_f11_1_paused_post_cleanup_skips_in_real_daemon_sync(self) -> None:
        """F11-1：真實 daemon 流程下，標記檔損毀使同步暫停時，補清理必須跳過（向量時鐘與合併基準位元組不變）；恢復後才補清。"""
        with tempfile.TemporaryDirectory() as tmp:
            home = _init_agents_home(Path(tmp) / "f11_1")
            clock = FakeClock()
            daemon = _make_daemon(home, "AAAA1111", "BBBB2222", clock)
            daemon.sync_exclude.add_manual_tombstone("init-tomb", apply=True)
            valid_tomb = daemon.sync_exclude.tombstone_file.read_bytes()

            base_dir = daemon.sync_base_dir / "skills" / "init-tomb"
            base_dir.mkdir(parents=True, exist_ok=True)
            (base_dir / "SKILL.md").write_text("# Base\n", encoding="utf-8")
            vc_bytes = daemon.vector_clock_file.read_bytes() if daemon.vector_clock_file.exists() else None

            # 讓標記檔損毀，直接走真實 daemon._refresh_sync_exclude_and_tombstones()
            daemon.sync_exclude.tombstone_file.write_bytes(b"{bad json")
            daemon._refresh_sync_exclude_and_tombstones()
            self.assertTrue((base_dir / "SKILL.md").is_file())
            if vc_bytes is not None:
                self.assertEqual(daemon.vector_clock_file.read_bytes(), vc_bytes)

            # 恢復有效標記檔後，下一輪才補清
            daemon.sync_exclude.tombstone_file.write_bytes(valid_tomb)
            daemon._refresh_sync_exclude_and_tombstones()
            self.assertFalse(base_dir.exists())


if __name__ == "__main__":
    unittest.main()
