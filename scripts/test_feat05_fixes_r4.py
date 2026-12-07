import base64
import contextlib
import io
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from mesh.sync_exclude import SyncExcludeManager, main as sync_exclude_main
from scripts.test_feat05_fixes_r2 import (
    FakeClock,
    _add_skill,
    _del_skill,
    _init_agents_home,
    _make_daemon,
    _run_sync_round,
)


def _run_two_process_round(agents_home: Path, ops_per_proc: int, *, noop_lock: bool = False) -> tuple[int, int, int, int]:
    """啟動兩個真實子行程同時對 tombstone 與 exclude 執行寫入，回傳 (預期tomb, 實際tomb, 預期excl, 實際excl)。"""
    repo_root = str(Path(__file__).resolve().parents[1])
    patch_line = (
        "import contextlib, mesh.sync_exclude as se; "
        "se._cross_process_lock = lambda *a, **kw: contextlib.nullcontext()"
        if noop_lock
        else "import mesh.sync_exclude as se"
    )
    # 行程 A：反覆推進並手動新增標記 + 新增排除（遇 lock_busy 最多重試 50 次）
    proc_a_code = "\n".join([
        "import pathlib, sys, time",
        f"sys.path.insert(0, {repr(repo_root)})",
        patch_line,
        f"mgr = se.SyncExcludeManager(pathlib.Path({repr(str(agents_home))}))",
        f"for i in range({ops_per_proc}):",
        "    for _ in range(50):",
        "        r1 = mgr.add_manual_tombstone(f'proc-a-{i}', apply=True)",
        "        if r1.get('error') != 'lock_busy': break",
        "        time.sleep(0.01)",
        "    for _ in range(50):",
        "        r2 = mgr.add_exclude(f'excl-a-{i}', apply=True)",
        "        if r2.get('error') != 'lock_busy': break",
        "        time.sleep(0.01)",
    ])
    # 行程 B：反覆透過 CLI 新增排除 + 新增標記（遇 lock_busy 最多重試 50 次）
    proc_b_code = "\n".join([
        "import contextlib, io, pathlib, sys, time",
        f"sys.path.insert(0, {repr(repo_root)})",
        patch_line,
        f"mgr = se.SyncExcludeManager(pathlib.Path({repr(str(agents_home))}))",
        f"for i in range({ops_per_proc}):",
        "    for _ in range(50):",
        "        r1 = mgr.add_manual_tombstone(f'proc-b-{i}', apply=True)",
        "        if r1.get('error') != 'lock_busy': break",
        "        time.sleep(0.01)",
        "    for _ in range(50):",
        "        with contextlib.redirect_stdout(io.StringIO()):",
        f"            rc = se.main(['--agents-home', {repr(str(agents_home))}, '--apply', 'exclude-add', f'excl-b-{{i}}'])",
        "        if rc == 0: break",
        "        time.sleep(0.01)",
    ])
    p1 = subprocess.Popen([sys.executable, "-c", proc_a_code], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    p2 = subprocess.Popen([sys.executable, "-c", proc_b_code], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    rc1 = p1.wait(timeout=60)
    rc2 = p2.wait(timeout=60)
    if rc1 != 0 or rc2 != 0:
        raise RuntimeError(f"subprocess failed: rc1={rc1}, rc2={rc2}")
    mgr = SyncExcludeManager(agents_home)
    mgr.reload_if_changed()
    return ops_per_proc * 2, len(mgr.tombstoned_skills), ops_per_proc * 2, len(mgr.excluded_skills)


class TestFeat05FixesR4(unittest.TestCase):
    def test_d86_two_processes_60_ops_8_rounds_zero_loss(self) -> None:
        """F5-4：兩個真實行程各 60 次寫入（涵蓋標記檔與排除清單檔）、重複 8 輪，零遺失。"""
        for r in range(8):
            with tempfile.TemporaryDirectory() as tmp:
                home = _init_agents_home(Path(tmp) / f"r{r}")
                exp_t, act_t, exp_e, act_e = _run_two_process_round(home, 60, noop_lock=False)
                self.assertEqual(act_t, exp_t, f"round {r} lost tombstones: {act_t} != {exp_t}")
                self.assertEqual(act_e, exp_e, f"round {r} lost excludes: {act_e} != {exp_e}")

    def test_d86_self_check_noop_cross_process_lock_fails(self) -> None:
        """F5-4 自我檢查：停用跨行程鎖後，雙行程並發測試於標記檔與排除清單檔皆必遺失更新。"""
        with tempfile.TemporaryDirectory() as tmp:
            home = _init_agents_home(Path(tmp) / "noop")
            exp_t, act_t, exp_e, act_e = _run_two_process_round(home, 80, noop_lock=True)
            self.assertTrue(act_t < exp_t or act_e < exp_e, "停用跨行程鎖後竟未發生遺失，缺乏鑑別力")

    def test_f5_1_real_read_error_rejects_all_mutating_entries_and_recovers(self) -> None:
        """F5-1：真實 Path.read_text 丟出 OSError 時，所有管理入口皆拒絕寫入、位元組不變、回傳非零或失敗。"""
        with tempfile.TemporaryDirectory() as tmp:
            home = _init_agents_home(Path(tmp) / "cli")
            mgr = SyncExcludeManager(home)
            mgr.add_exclude("keep-excl", apply=True)
            mgr.add_manual_tombstone("keep-tomb", apply=True)
            excl_bytes = mgr.exclude_file.read_bytes()
            tomb_bytes = mgr.tombstone_file.read_bytes()

            orig_read_text = Path.read_text

            def fail_config_read(self_path: Path, *args, **kwargs):
                if self_path.name in ("sync_exclude.json", "skill_tombstones.json"):
                    raise OSError("simulated disk read error")
                return orig_read_text(self_path, *args, **kwargs)

            with patch.object(Path, "read_text", fail_config_read):
                for argv in (
                    ["--agents-home", str(home), "--apply", "exclude-add", "new-s"],
                    ["--agents-home", str(home), "--apply", "exclude-remove", "keep-excl"],
                    ["--agents-home", str(home), "--apply", "tombstone-clear", "keep-tomb"],
                ):
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf):
                        rc = sync_exclude_main(argv)
                    self.assertNotEqual(rc, 0, f"expected non-zero rc for {argv}")
                    self.assertIn("read_error_paused", buf.getvalue())
                    self.assertEqual(mgr.exclude_file.read_bytes(), excl_bytes)
                    self.assertEqual(mgr.tombstone_file.read_bytes(), tomb_bytes)

                res_manual = mgr.add_manual_tombstone("new-tomb", apply=True)
                self.assertFalse(res_manual["ok"])
                self.assertEqual(res_manual.get("error"), "read_error_paused")
                self.assertEqual(mgr.tombstone_file.read_bytes(), tomb_bytes)

            # 解除失敗後，同一指令成功且保留原有項目
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = sync_exclude_main(["--agents-home", str(home), "--apply", "exclude-add", "new-s"])
            self.assertEqual(rc, 0)
            mgr2 = SyncExcludeManager(home)
            mgr2.reload_if_changed()
            self.assertIn("keep-excl", mgr2.excluded_skills)
            self.assertIn("new-s", mgr2.excluded_skills)
            self.assertIn("keep-tomb", mgr2.tombstoned_skills)

    def test_f5_1_reverse_check_ignoring_transient_error_fails(self) -> None:
        """F5-1 反向驗證：若忽略暫時性讀取失敗（回傳 transient=False），則拒絕寫入測試必失敗。"""
        orig_load = SyncExcludeManager._load_json_safe

        def ignore_transient(self_mgr, path, expected_version, empty_factory, prev_data=None):
            data, _transient = orig_load(self_mgr, path, expected_version, empty_factory, prev_data)
            return data, False

        with patch.object(SyncExcludeManager, "_load_json_safe", ignore_transient):
            res = unittest.TextTestRunner(verbosity=0, stream=io.StringIO()).run(
                unittest.TestSuite([TestFeat05FixesR4("test_f5_1_real_read_error_rejects_all_mutating_entries_and_recovers")])
            )
            self.assertFalse(res.wasSuccessful(), "忽略暫時性讀取失敗時，F5-1 測試竟仍通過")

    def test_f5_3_paused_advance_tombstones_skips_and_recovers(self) -> None:
        """F6-1：進入暫停後即使讀取已恢復正常，同一輪內狀態機推進仍不呼叫寫入通道、不新增標記、不改位元組；下一輪重新載入後才恢復推進。"""
        with tempfile.TemporaryDirectory() as tmp:
            home = _init_agents_home(Path(tmp) / "paused_adv")
            skills_dir = home / "skills"
            _add_skill(skills_dir, "s1", "# S1\n")
            _add_skill(skills_dir, "s2", "# S2\n")
            clock = FakeClock()
            mgr = SyncExcludeManager(home, clock=clock)
            mgr.advance_tombstones(skills_dir)
            _del_skill(skills_dir, "s1")
            # 先推進 2 輪使 s1 達門檻邊緣，下一輪本應立即標記
            for _ in range(2):
                clock.advance(130.0)
                mgr.advance_tombstones(skills_dir)
            tomb_bytes = mgr.tombstone_file.read_bytes()
            excl_bytes = mgr.exclude_file.read_bytes() if mgr.exclude_file.exists() else None

            orig_read_text = Path.read_text

            def fail_tomb_read(self_path: Path, *args, **kwargs):
                if self_path.name == "skill_tombstones.json":
                    raise OSError("simulated disk read error")
                return orig_read_text(self_path, *args, **kwargs)

            mgr_paused = SyncExcludeManager(home, clock=clock)
            with patch.object(Path, "read_text", fail_tomb_read):
                mgr_paused.reload_if_changed()
                self.assertTrue(mgr_paused._skills_paused)

            # 解除讀取失敗，但在同一輪內（尚未 reload_if_changed）呼叫 advance_tombstones
            mutate_calls = 0
            orig_mutate = mgr_paused._mutate_config_locked

            def count_mutate(*args, **kwargs):
                nonlocal mutate_calls
                mutate_calls += 1
                return orig_mutate(*args, **kwargs)

            clock.advance(130.0)
            with patch.object(mgr_paused, "reload_if_changed", lambda: None), \
                 patch.object(mgr_paused, "_mutate_config_locked", side_effect=count_mutate):
                self.assertEqual(mgr_paused.advance_tombstones(skills_dir), [])
            self.assertEqual(mutate_calls, 0, "暫停期間不應呼叫寫入通道")
            self.assertEqual(mgr_paused.tombstone_file.read_bytes(), tomb_bytes)
            if excl_bytes is not None:
                self.assertEqual(mgr_paused.exclude_file.read_bytes(), excl_bytes)
            self.assertNotIn("s1", mgr_paused.tombstoned_skills)

            # 下一輪重新載入後恢復推進並新增標記
            mgr_paused.reload_if_changed()
            self.assertFalse(mgr_paused._skills_paused)
            for _ in range(3):
                clock.advance(130.0)
                mgr_paused.advance_tombstones(skills_dir)
            self.assertIn("s1", mgr_paused.tombstoned_skills)

    def test_d78_server_passive_push_marks_skill_applying_and_clears_on_exception(self) -> None:
        """伺服端被動套用推送封包時記錄並清除 _applying_skills（含例外路徑）。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a_home = _init_agents_home(root / "a")
            daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222", FakeClock())

            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("skills/srv-push-s/SKILL.md", "# Server Push\n")
            b64_pkg = base64.b64encode(buf.getvalue()).decode("ascii")

            seen_applying: list[set[str]] = []

            def spy_resolve(rel_posix):
                with daemon_a._applying_skills_lock:
                    seen_applying.append(set(daemon_a._applying_skills))
                raise RuntimeError("simulated unpack failure")

            with patch.object(daemon_a, "_resolve_local_portable_path", side_effect=spy_resolve):
                report = daemon_a._unpack_portable_files_server(b64_pkg, return_details=True)
            self.assertEqual(report["failed_count"], 1)
            self.assertIn({"srv-push-s"}, seen_applying)
            with daemon_a._applying_skills_lock:
                self.assertEqual(len(daemon_a._applying_skills), 0)

    def test_d81_non_skill_portable_files_still_sync_while_skills_paused(self) -> None:
        """暫停技能同步期間（以真實 Path.read_text 丟出 OSError），非技能可攜檔案仍照常雙向同步。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a_home = _init_agents_home(root / "a")
            b_home = _init_agents_home(root / "b")
            (a_home / "rules").mkdir(parents=True, exist_ok=True)
            (b_home / "rules").mkdir(parents=True, exist_ok=True)
            (b_home / "rules" / "shared-rule.md").write_text("# Rule\n", encoding="utf-8")
            _add_skill(b_home / "skills", "peer-only-s", "# Peer Skill\n")

            (a_home / "conf").mkdir(parents=True, exist_ok=True)
            (a_home / "conf" / "skill_tombstones.json").write_text('{"version": 1, "seen": {}, "absent": {}, "reinstall_streak": {}, "tombstones": {}}', encoding="utf-8")

            orig_read_text = Path.read_text

            def fail_a_config(self_path: Path, *args, **kwargs):
                if self_path.name in ("sync_exclude.json", "skill_tombstones.json") and self_path.parent.resolve() == (a_home / "conf").resolve():
                    raise OSError("simulated disk read error")
                return orig_read_text(self_path, *args, **kwargs)

            with patch.object(Path, "read_text", fail_a_config):
                daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222", FakeClock())
                daemon_b = _make_daemon(b_home, "BBBB2222", "AAAA1111", FakeClock())
                self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))
                self.assertTrue(daemon_a.sync_exclude._skills_paused)
            self.assertTrue((a_home / "rules" / "shared-rule.md").is_file())
            self.assertFalse((a_home / "skills" / "peer-only-s").exists())

    def test_f7_1_write_failure_skips_cleanup_and_recovers_next_round(self) -> None:
        """F7-1：標記檔寫入失敗時不清理同步狀態，解除後下一輪成功標記並清理；清理失敗時下一輪冪等補清。"""
        with tempfile.TemporaryDirectory() as tmp:
            home = _init_agents_home(Path(tmp) / "f7_1")
            skills_dir = home / "skills"
            _add_skill(skills_dir, "s1", "# S1\n")
            _add_skill(skills_dir, "s2", "# S2\n")
            clock = FakeClock()
            mgr = SyncExcludeManager(home, clock=clock)
            mgr.advance_tombstones(skills_dir)
            _del_skill(skills_dir, "s1")
            clock.advance(130.0)
            mgr.advance_tombstones(skills_dir)
            tomb_bytes = mgr.tombstone_file.read_bytes()

            cleaned: list[str] = []
            import os
            orig_replace = os.replace

            def fail_tomb_replace(src, dst):
                if Path(dst).name == "skill_tombstones.json":
                    raise PermissionError("simulated write lock")
                return orig_replace(src, dst)

            clock.advance(130.0)
            with patch("mesh.sync_exclude.os.replace", fail_tomb_replace):
                res = mgr.advance_tombstones(skills_dir, on_tombstone=cleaned.append)
            self.assertEqual(res, [])
            self.assertEqual(cleaned, [], "寫入失敗時絕不可清理同步狀態")
            self.assertEqual(mgr.tombstone_file.read_bytes(), tomb_bytes)

            # 解除寫入失敗，但模擬清理回呼失敗 -> 標記已保存，警告有記錄
            def fail_cleanup(_s):
                raise RuntimeError("simulated cleanup error")

            res2: list[str] = []
            for _ in range(3):
                clock.advance(130.0)
                r = mgr.advance_tombstones(skills_dir, on_tombstone=fail_cleanup)
                if r:
                    res2.extend(r)
                    break
            self.assertEqual(res2, ["s1"])
            self.assertIn("s1", mgr.tombstoned_skills)
            self.assertIn("tombstone_cleanup_failed:s1", mgr.last_warning)

    def test_f7_2_corrupt_config_pauses_without_rename_until_locked_write(self) -> None:
        """F7-2：損毀設定檔於鎖外重載只暫停不改名；經單一通道寫入時才於鎖內備份並重建。"""
        with tempfile.TemporaryDirectory() as tmp:
            home = _init_agents_home(Path(tmp) / "f7_2")
            mgr = SyncExcludeManager(home)
            mgr.exclude_file.parent.mkdir(parents=True, exist_ok=True)
            corrupt_bytes = b"{bad json"
            mgr.exclude_file.write_bytes(corrupt_bytes)

            mgr.reload_if_changed()
            self.assertTrue(mgr._skills_paused)
            self.assertEqual(mgr.exclude_file.read_bytes(), corrupt_bytes)
            self.assertEqual(list(mgr.conf_dir.glob("*.corrupt*")), [])

            res = mgr.add_exclude("new-excl", apply=True)
            self.assertTrue(res["ok"])
            backups = list(mgr.conf_dir.glob("sync_exclude.json.corrupt*"))
            self.assertEqual(len(backups), 1)
            self.assertEqual(backups[0].read_bytes(), corrupt_bytes)

    def test_f7_3_lock_busy_aborts_without_writing(self) -> None:
        """F7-3：取不到跨行程鎖時乾淨中止並回報 lock_busy，不寫入設定檔。"""
        with tempfile.TemporaryDirectory() as tmp:
            home = _init_agents_home(Path(tmp) / "f7_3")
            mgr = SyncExcludeManager(home)
            mgr.add_exclude("keep-s", apply=True)
            before = mgr.exclude_file.read_bytes()

            from mesh.sync_exclude import _CrossProcessLockTimeout

            def busy_lock(*args, **kwargs):
                raise _CrossProcessLockTimeout("busy")

            with patch("mesh.sync_exclude._cross_process_lock", busy_lock):
                res = mgr.add_exclude("blocked-s", apply=True)
            self.assertFalse(res["ok"])
            self.assertEqual(res.get("error"), "lock_busy")
            self.assertEqual(mgr.exclude_file.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
