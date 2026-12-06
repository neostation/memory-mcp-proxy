"""FEAT-05 第三次補修測試：D81–D83、跨程序鎖、寫入重試、40 次壓力與鑑別力自證。"""

from __future__ import annotations

import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mesh.daemon import MeshDaemon
from mesh.sync_exclude import SyncExcludeManager, _cross_process_lock
from security.pairing import DevicePairingManager
from scripts.test_feat05_fixes_r2 import TestFeat05FixesR2
from scripts.test_feat05_real_sync import TestFeat05RealSync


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


def _make_daemon(home: Path, fp: str, peer_fp: str, clock: FakeClock) -> MeshDaemon:
    mgr = DevicePairingManager(home / "security", local_fingerprint=fp)
    mgr.approve_device(peer_fp, "peer")
    return MeshDaemon(
        security_root=home / "security",
        memory_root=home / "memory",
        skills_root=home / "skills",
        agents_root=home,
        cluster_token=b"test-token-0123456789abcdef01234",
        pairing_mgr=mgr,
        exclude_clock=clock,
    )


def _run_sync_round(client: MeshDaemon, server: MeshDaemon, server_fp: str) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]

        def serve() -> None:
            conn, addr = srv.accept()
            with conn:
                server._handle_sync_client(conn, addr)

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        ok = client.sync_with_peer("127.0.0.1", port, server_fp)
        t.join(timeout=15)
        return ok


def _add_skill(skills: Path, name: str, content: str = "# Skill\n") -> None:
    d = skills / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "SKILL.md").write_text(content, encoding="utf-8")


class TestFeat05FixesR3(unittest.TestCase):
    def test_d81_startup_transient_read_error_on_tombstone_pauses_skills_and_preserves_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a_home = _init_agents_home(root / "a")
            b_home = _init_agents_home(root / "b")

            # 先由前置程序寫入含標記的 tombstone 檔
            pre_mgr = SyncExcludeManager(a_home)
            pre_mgr.add_manual_tombstone("tomb-s", apply=True)
            tomb_bytes_before = pre_mgr.tombstone_file.read_bytes()

            _add_skill(b_home / "skills", "tomb-s", "# Tomb\n")
            _add_skill(b_home / "skills", "peer-only", "# Peer Only\n")

            # 新程序第一次載入即遇暫時性讀取錯誤
            daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222", FakeClock())
            daemon_b = _make_daemon(b_home, "BBBB2222", "AAAA1111", FakeClock())

            orig_read = Path.read_text

            def flaky_read(self_p: Path, *args, **kwargs):
                if self_p == daemon_a.sync_exclude.tombstone_file:
                    raise PermissionError("startup_locked")
                return orig_read(self_p, *args, **kwargs)

            with patch.object(Path, "read_text", flaky_read):
                self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))

            # 標記檔位元組完全不變、不被改名、技能全部暫停進出、統計回報暫停警告
            self.assertEqual(daemon_a.sync_exclude.tombstone_file.read_bytes(), tomb_bytes_before)
            self.assertFalse(any(".corrupt." in p.name for p in (a_home / "conf").iterdir()))
            self.assertFalse((a_home / "skills" / "tomb-s").exists())
            self.assertFalse((a_home / "skills" / "peer-only").exists())
            self.assertIn("暫停技能同步", daemon_a.last_sync_stats["exclude_warning"])

            # 錯誤解除後下一輪恢復：peer-only 收到、tomb-s 仍被標記而不拉回
            self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))
            self.assertTrue((a_home / "skills" / "peer-only" / "SKILL.md").is_file())
            self.assertFalse((a_home / "skills" / "tomb-s").exists())

    def test_d81_startup_transient_read_error_on_exclude_pauses_skills_and_preserves_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a_home = _init_agents_home(root / "a")
            b_home = _init_agents_home(root / "b")
            pre_mgr = SyncExcludeManager(a_home)
            pre_mgr.add_exclude("excl-s", apply=True)
            excl_bytes_before = pre_mgr.exclude_file.read_bytes()

            _add_skill(b_home / "skills", "excl-s", "# Excl\n")
            _add_skill(b_home / "skills", "normal-s", "# Normal\n")

            daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222", FakeClock())
            daemon_b = _make_daemon(b_home, "BBBB2222", "AAAA1111", FakeClock())
            orig_read = Path.read_text

            def flaky_read(self_p: Path, *args, **kwargs):
                if self_p == daemon_a.sync_exclude.exclude_file:
                    raise PermissionError("startup_locked")
                return orig_read(self_p, *args, **kwargs)

            with patch.object(Path, "read_text", flaky_read):
                self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))

            self.assertEqual(daemon_a.sync_exclude.exclude_file.read_bytes(), excl_bytes_before)
            self.assertFalse((a_home / "skills" / "excl-s").exists())
            self.assertFalse((a_home / "skills" / "normal-s").exists())
            self.assertIn("暫停技能同步", daemon_a.last_sync_stats["exclude_warning"])

    def test_d82_two_threads_15_rounds_stress_40x_zero_loss(self) -> None:
        for run_idx in range(40):
            with tempfile.TemporaryDirectory() as tmp:
                agents = _init_agents_home(Path(tmp) / "agents")
                skills = agents / "skills"
                _add_skill(skills, "shared-s")
                mgr = SyncExcludeManager(agents, clock=FakeClock())
                errors: list[BaseException] = []

                def worker(tid: int) -> None:
                    try:
                        for j in range(15):
                            mgr.advance_tombstones(skills)
                            res = mgr.add_manual_tombstone(f"t-{tid}-{j}", apply=True)
                            if not res.get("ok"):
                                raise AssertionError(f"run={run_idx} res={res}")
                    except BaseException as exc:
                        errors.append(exc)

                t1 = threading.Thread(target=worker, args=(1,))
                t2 = threading.Thread(target=worker, args=(2,))
                t1.start()
                t2.start()
                t1.join(timeout=15)
                t2.join(timeout=15)
                self.assertEqual(errors, [], f"run_idx={run_idx}")
                mgr.reload_if_changed()
                self.assertEqual(len(mgr.tombstoned_skills), 30, f"run_idx={run_idx}")

    def test_d82_two_processes_concurrent_cli_and_daemon_no_lost_updates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = _init_agents_home(Path(tmp) / "agents")
            skills = agents / "skills"
            _add_skill(skills, "s-keep")
            mgr = SyncExcludeManager(agents, clock=FakeClock())
            cli_script = (
                "import sys; sys.path.insert(0, sys.argv[1]); "
                "from pathlib import Path; from mesh.sync_exclude import SyncExcludeManager; "
                "m = SyncExcludeManager(Path(sys.argv[2])); "
                "[m.add_manual_tombstone(f'cli-{i}', apply=True) for i in range(10)]"
            )
            proc = subprocess.Popen([sys.executable, "-c", cli_script, str(REPO_ROOT), str(agents)])
            for i in range(10):
                mgr.advance_tombstones(skills)
                mgr.add_manual_tombstone(f"main-{i}", apply=True)
            self.assertEqual(proc.wait(timeout=15), 0)
            mgr.reload_if_changed()
            self.assertEqual(len(mgr.tombstoned_skills), 20)

    def test_d82_cross_process_lock_busy_aborts_cleanly_without_clobbering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = _init_agents_home(Path(tmp) / "agents")
            mgr = SyncExcludeManager(agents, clock=FakeClock())
            mgr.add_manual_tombstone("orig", apply=True)
            before_bytes = mgr.tombstone_file.read_bytes()

            with patch("mesh.sync_exclude._cross_process_lock", side_effect=OSError("busy")):
                pass
            # 以真實 _CrossProcessLockTimeout 模擬鎖被他程序持有
            from mesh.sync_exclude import _CrossProcessLockTimeout

            with patch("mesh.sync_exclude._cross_process_lock", side_effect=_CrossProcessLockTimeout("busy")):
                res = mgr.add_manual_tombstone("blocked", apply=True)
            self.assertFalse(res["ok"])
            self.assertFalse(res["applied"])
            self.assertEqual(res["error"], "lock_busy")
            self.assertEqual(mgr.tombstone_file.read_bytes(), before_bytes)

    def test_d82_atomic_write_target_locked_retries_and_aborts_cleanly_no_tmp_residual(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = _init_agents_home(Path(tmp) / "agents")
            mgr = SyncExcludeManager(agents, clock=FakeClock())
            orig_replace = os.replace
            calls = {"n": 0}

            def flaky_then_ok(src, dst):
                calls["n"] += 1
                if calls["n"] <= 2:
                    raise PermissionError("locked_briefly")
                return orig_replace(src, dst)

            with patch("mesh.sync_exclude.os.replace", side_effect=flaky_then_ok):
                res1 = mgr.add_exclude("retry-ok", apply=True)
            self.assertTrue(res1["ok"])
            self.assertFalse(any(p.suffix == ".tmp" for p in mgr.conf_dir.iterdir()))

            with patch("mesh.sync_exclude.os.replace", side_effect=PermissionError("always_locked")):
                res2 = mgr.add_exclude("retry-fail", apply=True)
            self.assertFalse(res2["ok"])
            self.assertEqual(res2["error"], "write_busy")
            self.assertFalse(any(p.suffix == ".tmp" for p in mgr.conf_dir.iterdir()))

    def test_d83_discriminative_self_check_all_five_scenarios_fail_when_filtering_disabled(self) -> None:
        """鑑別力自證：僅在測試內停用過濾，證明 5 項核心測試皆會失敗。"""
        targets = [
            (TestFeat05RealSync, "test_real_sync_delete_tombstone_prevents_pullback_across_multiple_rounds"),
            (TestFeat05RealSync, "test_real_sync_manual_exclude_skill_and_path_bidirectional"),
            (TestFeat05FixesR2, "test_legacy_channel_real_sync_delete_tombstone_and_reinstall"),
            (TestFeat05FixesR2, "test_peer_updates_tombstoned_skill_concurrently_without_pullback_or_conflict"),
            (TestFeat05FixesR2, "test_asymmetric_exclude_lists_preserve_each_side_independently"),
        ]
        with patch.object(SyncExcludeManager, "is_skill_excluded", return_value=False), patch.object(
            SyncExcludeManager, "is_rel_excluded", return_value=False
        ), open(os.devnull, "w", encoding="utf-8") as devnull:
            for cls, method_name in targets:
                suite = unittest.TestSuite([cls(method_name)])
                res = unittest.TextTestRunner(stream=devnull).run(suite)
                self.assertFalse(res.wasSuccessful(), f"停用過濾後 {method_name} 竟仍通過，缺乏鑑別力")

    def test_d83_portable_channel_marks_skill_applying_and_clears_on_exception(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a_home = _init_agents_home(Path(tmp) / "a")
            daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222", FakeClock())
            seen_during: list[set[str]] = []

            def spy_inner(*args, **kwargs):
                seen_during.append(daemon_a._snapshot_applying_skills())
                raise RuntimeError("abort_portable_apply")

            with patch.object(daemon_a, "_reconcile_client_portable_inner", side_effect=spy_inner):
                import base64, io, zipfile

                buf = io.BytesIO()
                with zipfile.ZipFile(buf, "w") as zf:
                    zf.writestr("skills/port-s/SKILL.md", "# Port\n")
                pkg = base64.b64encode(buf.getvalue()).decode("ascii")
                with self.assertRaises(RuntimeError):
                    daemon_a._reconcile_client_portable(pkg, {}, {}, "BBBB2222")

            self.assertEqual(seen_during, [{"port-s"}])
            self.assertEqual(daemon_a._snapshot_applying_skills(), set())

    def test_d83_single_skill_deleted_empty_root_triggers_d77_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = _init_agents_home(Path(tmp) / "agents")
            skills = agents / "skills"
            clock = FakeClock()
            mgr = SyncExcludeManager(agents, clock=clock)
            _add_skill(skills, "only-one")
            mgr.advance_tombstones(skills)
            (skills / "only-one" / "SKILL.md").unlink()
            (skills / "only-one").rmdir()
            mgr.advance_tombstones(skills)
            clock.advance(200.0)
            self.assertEqual(mgr.advance_tombstones(skills), [])
            self.assertEqual(mgr.last_warning, "skills_root_empty_suspect_unmounted")
            self.assertFalse(mgr.is_skill_excluded("only-one"))

    def test_d83_both_config_files_unreadable_and_tombstone_missing_with_exclude_present(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = _init_agents_home(Path(tmp) / "agents")
            mgr = SyncExcludeManager(agents, clock=FakeClock())
            mgr.add_exclude("only-excl", apply=True)
            self.assertTrue(mgr.is_skill_excluded("only-excl"))
            self.assertFalse(mgr.tombstone_file.exists())

            mgr2 = SyncExcludeManager(agents, clock=FakeClock())
            mgr2.add_manual_tombstone("t1", apply=True)
            mgr3 = SyncExcludeManager(agents, clock=FakeClock())
            with patch.object(Path, "read_text", side_effect=PermissionError("both_unreadable")):
                mgr3.reload_if_changed()
            self.assertTrue(mgr3._skills_paused)
            self.assertTrue(mgr3.is_skill_excluded("any-skill"))


if __name__ == "__main__":
    unittest.main()
