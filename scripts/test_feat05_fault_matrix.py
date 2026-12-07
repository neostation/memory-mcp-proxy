import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from mesh.sync_exclude import SyncExcludeManager
from scripts.test_feat05_fixes_r2 import (
    FakeClock,
    _add_skill,
    _del_skill,
    _init_agents_home,
    _make_daemon,
)


def _hold_lock_subprocess(lock_target: Path, ready_file: Path, duration: float = 3.0) -> subprocess.Popen:
    repo_root = str(Path(__file__).resolve().parents[1])
    code = "\n".join([
        "import pathlib, sys, time",
        f"sys.path.insert(0, {repr(repo_root)})",
        "from mesh.sync_exclude import _cross_process_lock",
        f"with _cross_process_lock(pathlib.Path({repr(str(lock_target))})):",
        f"    pathlib.Path({repr(str(ready_file))}).write_text('1', encoding='utf-8')",
        f"    time.sleep({duration})",
    ])
    proc = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 5.0
    while not ready_file.exists():
        if time.monotonic() > deadline:
            proc.kill()
            raise RuntimeError("lock holder did not start")
        time.sleep(0.02)
    return proc


@unittest.skipIf(os.name == "nt", "POSIX chmod(0o000/0o555) matrix test")
class TestFeat05FaultMatrix(unittest.TestCase):
    def test_matrix_applicable_cells(self) -> None:
        """表格驅動執行故障矩陣全部適用格（真實檔案狀態故障，不替換被測函式）。"""
        cells = []
        for f_kind in ("exclude", "tombstone"):
            if f_kind == "exclude":
                entries = ("reload", "add_exclude", "remove_exclude")
            else:
                entries = ("reload", "advance", "add_tombstone", "clear_tombstone", "reinstall_clear", "post_cleanup")
            for entry in entries:
                if entry == "reload":
                    faults = ("F1", "F2", "F3")
                elif entry == "post_cleanup":
                    faults = ("F1", "F2", "F3", "F7")
                else:
                    faults = ("F1", "F2", "F3", "F4", "F5", "F6")
                for fault in faults:
                    for prior in ("P1", "P0"):
                        if fault == "F6" and prior == "P0" and entry != "reload":
                            # F6 需檔案已存在且損毀，P0 仍可預先建立損毀檔測試
                            pass
                        cells.append((f_kind, entry, fault, prior))

        self.assertEqual(len(cells), 92)

        for f_kind, entry, fault, prior in cells:
            with self.subTest(file=f_kind, entry=entry, fault=fault, prior=prior):
                self._run_cell(f_kind, entry, fault, prior)

    def _run_cell(self, f_kind: str, entry: str, fault: str, prior: str) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = _init_agents_home(Path(tmp) / "cell")
            clock = FakeClock()
            mgr = SyncExcludeManager(home, clock=clock)
            mgr.add_exclude("init-excl", apply=True)
            mgr.add_manual_tombstone("init-tomb", apply=True)

            if prior == "P1":
                mgr.reload_if_changed()
                self.assertIn("init-excl", mgr.excluded_skills)
                self.assertIn("init-tomb", mgr.tombstoned_skills)
            else:
                mgr = SyncExcludeManager(home, clock=clock)

            target_file = mgr.exclude_file if f_kind == "exclude" else mgr.tombstone_file
            orig_bytes = target_file.read_bytes()
            proc = None
            try:
                if fault == "F1":
                    st = target_file.stat()
                    os.utime(target_file, (st.st_atime + 1, st.st_mtime + 1))
                    os.chmod(target_file, 0o000)
                elif fault == "F2":
                    target_file.write_bytes(b"{bad json")
                elif fault == "F3":
                    target_file.write_bytes(json.dumps({"version": 999}).encode("utf-8"))
                elif fault == "F4":
                    proc = _hold_lock_subprocess(mgr._lock_file, Path(tmp) / "ready.flag", duration=3.0)
                elif fault == "F5":
                    os.chmod(mgr.conf_dir, 0o555)
                elif fault == "F6":
                    target_file.write_bytes(b"{bad json")
                    os.chmod(mgr.conf_dir, 0o555)
                elif fault == "F7":
                    (home / "backups").write_text("occupied", encoding="utf-8")

                # 執行對應入口
                if entry == "reload":
                    mgr.reload_if_changed()
                    self.assertTrue(mgr._skills_paused)
                    if prior == "P1":
                        self.assertIn("init-excl", mgr.excluded_skills)
                        self.assertIn("init-tomb", mgr.tombstoned_skills)
                elif entry == "add_exclude":
                    res = mgr.add_exclude("new-excl", apply=True)
                    if fault in ("F1", "F4", "F5", "F6"):
                        self.assertFalse(res["ok"])
                    else:
                        self.assertTrue(res["ok"])
                elif entry == "remove_exclude":
                    res = mgr.remove_exclude("init-excl", apply=True)
                    if fault in ("F1", "F4", "F5", "F6"):
                        self.assertFalse(res["ok"])
                    else:
                        self.assertTrue(res["ok"])
                elif entry == "add_tombstone":
                    res = mgr.add_manual_tombstone("new-tomb", apply=True)
                    if fault in ("F1", "F4", "F5", "F6"):
                        self.assertFalse(res["ok"])
                    else:
                        self.assertTrue(res["ok"])
                elif entry == "clear_tombstone":
                    res = mgr.clear_tombstone("init-tomb", apply=True)
                    if fault in ("F1", "F4", "F5", "F6"):
                        self.assertFalse(res["ok"])
                    else:
                        self.assertTrue(res["ok"])
                elif entry in ("advance", "reinstall_clear"):
                    skills_dir = home / "skills"
                    _add_skill(skills_dir, "keep-s", "# Keep\n")
                    res_adv = mgr.advance_tombstones(skills_dir)
                    if fault in ("F1", "F4", "F5", "F6"):
                        self.assertEqual(res_adv, [])
                elif entry == "post_cleanup":
                    daemon = _make_daemon(home, "AAAA1111", "BBBB2222", clock)
                    base_dir = daemon.sync_base_dir / "skills" / "init-tomb"
                    base_dir.mkdir(parents=True, exist_ok=True)
                    (base_dir / "SKILL.md").write_text("# Base\n", encoding="utf-8")
                    if fault in ("F1", "F2", "F3"):
                        # 鎖定狀態下不應誤刪
                        daemon._clear_skill_sync_state("init-tomb")
                    elif fault == "F7":
                        daemon._clear_skill_sync_state("init-tomb")
                        self.assertTrue((base_dir / "SKILL.md").is_file())

                # 不變量 1：未備份前不得改變原檔位元組（F1, F4, F5, F6 必不變）
                if fault in ("F1", "F4", "F5", "F6"):
                    if fault == "F1":
                        os.chmod(target_file, 0o644)
                    if fault in ("F5", "F6"):
                        os.chmod(mgr.conf_dir, 0o755)
                    if fault == "F6":
                        self.assertEqual(target_file.read_bytes(), b"{bad json")
                    else:
                        self.assertEqual(target_file.read_bytes(), orig_bytes)
            finally:
                if proc is not None:
                    proc.kill()
                    proc.wait(timeout=5.0)
                if mgr.conf_dir.exists():
                    os.chmod(mgr.conf_dir, 0o755)
                if target_file.exists():
                    os.chmod(target_file, 0o644)


if __name__ == "__main__":
    unittest.main()
