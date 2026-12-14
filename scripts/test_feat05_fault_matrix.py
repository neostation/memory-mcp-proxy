import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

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


def _build_matrix_cells() -> List[Dict[str, Any]]:
    """產生完整故障矩陣適用格與每格顯式適用之不變量檢查項目。"""
    cells: List[Dict[str, Any]] = []
    for f_kind in ("exclude", "tombstone"):
        if f_kind == "exclude":
            entries = ("reload", "add_exclude", "remove_exclude", "advance", "post_cleanup")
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
                    if f_kind == "exclude" and entry in ("advance", "post_cleanup") and fault not in ("F1", "F2", "F3"):
                        continue
                    checks = {
                        "bytes_preserved": fault in ("F1", "F4", "F5", "F6") or entry in ("reload", "post_cleanup"),
                        "paused": fault in ("F1", "F6") or (fault in ("F2", "F3") and entry in ("reload", "post_cleanup")),
                        "snapshot_preserved": prior == "P1" and (fault in ("F1", "F6") or (fault in ("F2", "F3") and entry in ("reload", "post_cleanup"))),
                        "honest_result": entry in ("add_exclude", "remove_exclude", "add_tombstone", "clear_tombstone"),
                        "sync_state_preserved": (entry == "advance" and fault in ("F1", "F4", "F5", "F6")) or (entry == "post_cleanup" and fault in ("F1", "F2", "F3", "F7")),
                        "corrupt_backup_matches": fault in ("F2", "F3") and entry in ("add_exclude", "remove_exclude", "add_tombstone", "clear_tombstone"),
                        "recoverable": fault in ("F1", "F4", "F5", "F7"),
                    }
                    cells.append({
                        "file": f_kind, "entry": entry, "fault": fault, "prior": prior, "checks": checks,
                    })
    # F10-5 建議補格：雙重故障 (F1+F4, F2+F6)
    for f_kind, entry, fault in (
        ("exclude", "add_exclude", "F1+F4"),
        ("tombstone", "add_tombstone", "F2+F6"),
    ):
        cells.append({
            "file": f_kind, "entry": entry, "fault": fault, "prior": "P1",
            "checks": {
                "bytes_preserved": True, "paused": (fault == "F2+F6"), "snapshot_preserved": True,
                "honest_result": True, "sync_state_preserved": False,
                "corrupt_backup_matches": False, "recoverable": (fault == "F1+F4"),
            },
        })
    return cells


@unittest.skipIf(os.name == "nt", "POSIX chmod(0o000/0o555) matrix test")
class TestFeat05FaultMatrix(unittest.TestCase):
    def test_matrix_applicable_cells(self) -> None:
        """F10-2/F10-3/F10-4/F10-5：表格驅動執行全部適用格，並共用不變量檢查器。"""
        cells = _build_matrix_cells()
        self.assertGreaterEqual(len(cells), 100)
        for cell in cells:
            with self.subTest(file=cell["file"], entry=cell["entry"], fault=cell["fault"], prior=cell["prior"]):
                self._run_cell(cell)

    def _assert_invariants(
        self,
        cell: Dict[str, Any],
        mgr: SyncExcludeManager,
        target_file: Path,
        pre_fault_bytes: bytes,
        res: Any,
        base_dir: Optional[Path],
        expected_reason: Optional[str],
    ) -> None:
        """F10-2 共用不變量檢查器：依顯式適用項目逐一斷言。"""
        checks = cell["checks"]
        fault = cell["fault"]
        if checks["bytes_preserved"]:
            self.assertEqual(target_file.read_bytes(), pre_fault_bytes, f"{cell} bytes changed")
        if checks["paused"]:
            self.assertTrue(mgr._skills_paused, f"{cell} expected paused")
        if checks["snapshot_preserved"]:
            if cell["file"] == "exclude":
                self.assertIn("init-excl", mgr.excluded_skills)
            else:
                self.assertIn("init-tomb", mgr.tombstoned_skills)
        if checks["honest_result"]:
            if fault in ("F1", "F4", "F5", "F6", "F1+F4", "F2+F6"):
                self.assertFalse(res["ok"], f"{cell} expected failure")
                if expected_reason:
                    self.assertIn(res.get("error"), expected_reason)
            else:
                self.assertTrue(res["ok"], f"{cell} expected success")
        if checks["sync_state_preserved"] and base_dir is not None:
            self.assertTrue((base_dir / "SKILL.md").is_file(), f"{cell} sync_base unexpectedly deleted")
        if checks["corrupt_backup_matches"]:
            backups = list(mgr.conf_dir.glob(f"{target_file.name}.corrupt.*"))
            self.assertEqual(len(backups), 1, f"{cell} missing corrupt backup")
            self.assertEqual(backups[0].read_bytes(), pre_fault_bytes)

    def _run_cell(self, cell: Dict[str, Any]) -> None:
        f_kind, entry, fault, prior = cell["file"], cell["entry"], cell["fault"], cell["prior"]
        with tempfile.TemporaryDirectory() as tmp:
            home = _init_agents_home(Path(tmp) / "cell")
            clock = FakeClock()
            mgr = SyncExcludeManager(home, clock=clock)
            mgr.add_exclude("init-excl", apply=True)
            mgr.add_manual_tombstone("init-tomb", apply=True)

            skills_dir = home / "skills"
            _add_skill(skills_dir, "keep-s", "# Keep\n")

            # F10-3：依入口建立真正的前置情境
            if entry == "advance":
                _add_skill(skills_dir, "adv-s", "# Adv\n")
                mgr.advance_tombstones(skills_dir)
                _del_skill(skills_dir, "adv-s")
                clock.advance(130.0)
                mgr.advance_tombstones(skills_dir)
            elif entry == "reinstall_clear":
                _add_skill(skills_dir, "re-s", "# Re v1\n")
                mgr.advance_tombstones(skills_dir)
                _del_skill(skills_dir, "re-s")
                for _ in range(2):
                    clock.advance(130.0)
                    mgr.advance_tombstones(skills_dir)
                _add_skill(skills_dir, "re-s", "# Re v2\n")
                clock.advance(130.0)
                mgr.advance_tombstones(skills_dir)

            if prior == "P1":
                mgr.reload_if_changed()
            else:
                mgr = SyncExcludeManager(home, clock=clock)

            daemon = _make_daemon(home, "AAAA1111", "BBBB2222", clock) if entry in ("advance", "post_cleanup") else None
            base_dir: Optional[Path] = None
            if entry == "advance" and daemon is not None:
                base_dir = daemon.sync_base_dir / "skills" / "adv-s"
                base_dir.mkdir(parents=True, exist_ok=True)
                (base_dir / "SKILL.md").write_text("# Adv Base\n", encoding="utf-8")
            elif entry == "post_cleanup" and daemon is not None:
                base_dir = daemon.sync_base_dir / "skills" / "init-tomb"
                base_dir.mkdir(parents=True, exist_ok=True)
                (base_dir / "SKILL.md").write_text("# Init Base\n", encoding="utf-8")

            target_file = mgr.exclude_file if f_kind == "exclude" else mgr.tombstone_file
            proc = None
            res: Any = None
            expected_reason: Optional[str] = None
            try:
                if fault in ("F2", "F6", "F2+F6"):
                    target_file.write_bytes(b"{bad json")
                elif fault == "F3":
                    target_file.write_bytes(json.dumps({"version": 999}).encode("utf-8"))
                pre_fault_bytes = target_file.read_bytes()

                if fault in ("F1", "F1+F4"):
                    st = target_file.stat()
                    os.utime(target_file, (st.st_atime + 1, st.st_mtime + 1))
                    os.chmod(target_file, 0o000)
                    expected_reason = "read_error_paused"
                if fault in ("F4", "F1+F4"):
                    proc = _hold_lock_subprocess(mgr._lock_file, Path(tmp) / "ready.flag", duration=30.0)  # 慢速環境（CI）也要在操作期間持有鎖；操作後即強制結束
                    expected_reason = "lock_busy"
                if fault in ("F5", "F6", "F2+F6"):
                    os.chmod(mgr.conf_dir, 0o555)
                    expected_reason = "write_busy" if fault == "F5" else "corrupt_backup_failed"
                if fault == "F7":
                    (home / "backups").write_text("occupied", encoding="utf-8")

                if entry == "reload":
                    mgr.reload_if_changed()
                elif entry == "add_exclude":
                    res = mgr.add_exclude("new-excl", apply=True)
                elif entry == "remove_exclude":
                    res = mgr.remove_exclude("init-excl", apply=True)
                elif entry == "add_tombstone":
                    res = mgr.add_manual_tombstone("new-tomb", apply=True)
                elif entry == "clear_tombstone":
                    res = mgr.clear_tombstone("init-tomb", apply=True)
                elif entry in ("advance", "reinstall_clear"):
                    clock.advance(130.0)
                    on_tomb = daemon._clear_skill_sync_state if (daemon is not None and entry == "advance") else None
                    res = mgr.advance_tombstones(skills_dir, on_tombstone=on_tomb)
                    if entry == "advance" and fault in ("F1", "F4", "F5", "F6"):
                        self.assertNotIn("adv-s", mgr.tombstoned_skills)
                elif entry == "post_cleanup" and daemon is not None:
                    daemon.sync_exclude = mgr
                    daemon._clear_skill_sync_state("init-tomb")

                # 恢復權限以便檢查器讀取位元組
                if mgr.conf_dir.exists():
                    os.chmod(mgr.conf_dir, 0o755)
                if target_file.exists():
                    os.chmod(target_file, 0o644)

                self._assert_invariants(cell, mgr, target_file, pre_fault_bytes, res, base_dir, expected_reason)

                # (g) 可恢復性：解除故障後下一輪恢復
                if cell["checks"]["recoverable"]:
                    if proc is not None:
                        proc.kill()
                        proc.wait(timeout=5.0)
                        proc = None
                    if (home / "backups").is_file():
                        (home / "backups").unlink()
                    mgr.reload_if_changed()
                    self.assertFalse(mgr._skills_paused)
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
