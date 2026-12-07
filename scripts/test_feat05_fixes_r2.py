"""FEAT-05 補修測試：D77–D80 與審查補強（舊通道真實同步、對端同時更新、兩端排除清單不同）。"""

from __future__ import annotations

import json
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mesh.daemon import MeshDaemon
from mesh.sync_exclude import SyncExcludeManager
from security.pairing import DevicePairingManager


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


def _del_skill(skills: Path, name: str) -> None:
    d = skills / name
    for p in sorted(d.rglob("*"), reverse=True):
        if p.is_file():
            p.unlink()
        elif p.is_dir():
            p.rmdir()
    d.rmdir()


class TestFeat05FixesR2(unittest.TestCase):
    def test_d77_empty_skills_root_with_seen_skips_marking_and_warns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = _init_agents_home(Path(tmp) / "agents")
            skills = agents / "skills"
            clock = FakeClock()
            mgr = SyncExcludeManager(agents, clock=clock)
            _add_skill(skills, "s1")
            _add_skill(skills, "s2")
            mgr.advance_tombstones(skills)

            _del_skill(skills, "s1")
            _del_skill(skills, "s2")
            self.assertEqual(mgr.advance_tombstones(skills), [])
            self.assertEqual(mgr.last_warning, "skills_root_empty_suspect_unmounted")
            clock.advance(200.0)
            self.assertEqual(mgr.advance_tombstones(skills), [])
            self.assertEqual(mgr.tombstoned_skills, set())

    def test_d77_mass_absence_boundary_3_of_6_skips_marking_and_warns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = _init_agents_home(Path(tmp) / "agents")
            skills = agents / "skills"
            clock = FakeClock()
            mgr = SyncExcludeManager(agents, clock=clock)
            for i in range(6):
                _add_skill(skills, f"s{i}")
            mgr.advance_tombstones(skills)

            # 3/6 = 50% 且 >= 3 -> 觸發大量缺席保護，不累加也不標記
            for i in range(3):
                _del_skill(skills, f"s{i}")
            self.assertEqual(mgr.advance_tombstones(skills), [])
            self.assertIn("mass_absence_guard_triggered", mgr.last_warning)
            clock.advance(200.0)
            self.assertEqual(mgr.advance_tombstones(skills), [])
            self.assertEqual(mgr.tombstoned_skills, set())

    def test_d77_two_absent_below_threshold_still_marks_normally(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = _init_agents_home(Path(tmp) / "agents")
            skills = agents / "skills"
            clock = FakeClock()
            mgr = SyncExcludeManager(agents, clock=clock)
            for i in range(4):
                _add_skill(skills, f"s{i}")
            mgr.advance_tombstones(skills)

            # 2/4 = 50% 但 < 3 -> 不觸發大量缺席保護，照常標記
            _del_skill(skills, "s0")
            _del_skill(skills, "s1")
            mgr.advance_tombstones(skills)
            clock.advance(130.0)
            res = mgr.advance_tombstones(skills)
            self.assertEqual(sorted(res), ["s0", "s1"])

    def test_d77_guard_lifts_when_skills_return_and_resumes_normal_marking(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = _init_agents_home(Path(tmp) / "agents")
            skills = agents / "skills"
            clock = FakeClock()
            mgr = SyncExcludeManager(agents, clock=clock)
            for i in range(4):
                _add_skill(skills, f"s{i}")
            mgr.advance_tombstones(skills)

            # 3/4 缺席 -> 觸發保護
            for i in range(3):
                _del_skill(skills, f"s{i}")
            mgr.advance_tombstones(skills)
            self.assertIn("mass_absence_guard_triggered", mgr.last_warning)

            # 恢復 s0, s1 後只剩 s2 缺席 (1/4) -> 保護解除並可正常標記 s2
            _add_skill(skills, "s0")
            _add_skill(skills, "s1")
            mgr.advance_tombstones(skills)
            self.assertEqual(mgr.last_warning, "")
            clock.advance(130.0)
            self.assertEqual(mgr.advance_tombstones(skills), ["s2"])

    def test_d78_real_unpack_skill_populates_and_clears_applying_skills(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a_home = _init_agents_home(root / "a")
            b_home = _init_agents_home(root / "b")
            daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222", FakeClock())
            daemon_b = _make_daemon(b_home, "BBBB2222", "AAAA1111", FakeClock())
            _add_skill(b_home / "skills", "demo-apply")
            pkg = daemon_b._package_skill("demo-apply")
            self.assertIsNotNone(pkg)

            seen_during: list[set[str]] = []
            orig_inner = daemon_a._unpack_skill_inner

            def spy_inner(name: str, b64: str) -> bool:
                seen_during.append(daemon_a._snapshot_applying_skills())
                return orig_inner(name, b64)

            with patch.object(daemon_a, "_unpack_skill_inner", side_effect=spy_inner):
                self.assertTrue(daemon_a._unpack_skill("demo-apply", pkg))
            self.assertEqual(seen_during, [{"demo-apply"}])
            self.assertEqual(daemon_a._snapshot_applying_skills(), set())

    def test_d78_unpack_exception_still_clears_applying_skills(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            a_home = _init_agents_home(Path(tmp) / "a")
            daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222", FakeClock())
            with patch.object(daemon_a, "_unpack_skill_inner", side_effect=RuntimeError("boom")):
                with self.assertRaises(RuntimeError):
                    daemon_a._unpack_skill("demo-err", "AAAA")
            self.assertEqual(daemon_a._snapshot_applying_skills(), set())

    def test_d79_transient_read_error_keeps_last_good_config_and_does_not_rename(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = _init_agents_home(Path(tmp) / "agents")
            mgr = SyncExcludeManager(agents, clock=FakeClock())
            mgr.add_exclude("keep-excluded", apply=True)
            mgr.add_manual_tombstone("keep-tomb", apply=True)

            # 模擬外部修改 mtime/size 觸發重載，但讀取遭遇 PermissionError（暫時性）
            orig_read = Path.read_text

            def flaky_read(self_p: Path, *args, **kwargs):
                if self_p in (mgr.exclude_file, mgr.tombstone_file):
                    raise PermissionError("locked_by_another_process")
                return orig_read(self_p, *args, **kwargs)

            mgr._exclude_cache_key = (0, 0)
            mgr._tombstone_cache_key = (0, 0)
            with patch.object(Path, "read_text", flaky_read):
                mgr.reload_if_changed()

            self.assertTrue(mgr.is_skill_excluded("keep-excluded"))
            self.assertTrue(mgr.is_skill_excluded("keep-tomb"))
            self.assertIn("transient_read_error", mgr.last_config_error)
            self.assertFalse(any(".corrupt." in p.name for p in mgr.conf_dir.iterdir()))

    def test_d80_concurrent_threads_advance_and_write_without_losing_updates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            agents = _init_agents_home(Path(tmp) / "agents")
            skills = agents / "skills"
            _add_skill(skills, "shared-s")
            mgr = SyncExcludeManager(agents, clock=FakeClock())
            errors: list[BaseException] = []

            def worker(idx: int) -> None:
                try:
                    for j in range(10):
                        mgr.advance_tombstones(skills)
                        mgr.add_manual_tombstone(f"t-{idx}-{j}", apply=True)
                except BaseException as exc:
                    errors.append(exc)

            t1 = threading.Thread(target=worker, args=(1,))
            t2 = threading.Thread(target=worker, args=(2,))
            t1.start()
            t2.start()
            t1.join(timeout=10)
            t2.join(timeout=10)
            self.assertEqual(errors, [])
            mgr.reload_if_changed()
            self.assertEqual(len(mgr.tombstoned_skills), 20)

    def test_legacy_channel_real_sync_delete_tombstone_and_reinstall(self) -> None:
        """舊通道（移除回應中之可攜清單欄位）真實迴路同步：對端獨有技能可透過舊通道收到，刪除標記不拉回，重裝後收斂。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a_home = _init_agents_home(root / "a")
            b_home = _init_agents_home(root / "b")
            clock_a = FakeClock()
            daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222", clock_a)
            daemon_b = _make_daemon(b_home, "BBBB2222", "AAAA1111", FakeClock())

            _add_skill(a_home / "skills", "keep-skill", "# Keep\n")
            _add_skill(a_home / "skills", "legacy-s", "# Legacy v1\n")
            _add_skill(b_home / "skills", "legacy-s", "# Legacy v1\n")
            _add_skill(b_home / "skills", "peer-legacy-only", "# Peer Legacy Only\n")

            orig_a_enc = daemon_a.transport.encrypt_payload
            orig_b_enc = daemon_b.transport.encrypt_payload
            intercepted_reqs: list[dict] = []
            intercepted_resps: list[dict] = []
            pre_strip_portable_reqs = 0
            pre_strip_portable_resps = 0

            def legacy_only_a_enc(fp, payload):
                nonlocal pre_strip_portable_reqs
                if isinstance(payload, dict):
                    if payload.get("type") in ("watermark_query", "sync_request", "sync_push"):
                        if "portable_manifest" in payload or "portable_packages" in payload:
                            pre_strip_portable_reqs += 1
                    payload = dict(payload)
                    payload.pop("portable_manifest", None)
                    payload.pop("portable_packages", None)
                    if payload.get("type") in ("watermark_query", "sync_request", "sync_push"):
                        intercepted_reqs.append(dict(payload))
                return orig_a_enc(fp, payload)

            def legacy_only_b_enc(fp, payload):
                nonlocal pre_strip_portable_resps
                if isinstance(payload, dict):
                    if payload.get("type") in ("sync_response", "sync_push"):
                        if "portable_manifest" in payload or "portable_packages" in payload:
                            pre_strip_portable_resps += 1
                    payload = dict(payload)
                    payload.pop("portable_manifest", None)
                    payload.pop("portable_packages", None)
                    if payload.get("type") in ("sync_response", "sync_push"):
                        intercepted_resps.append(dict(payload))
                return orig_b_enc(fp, payload)

            with patch.object(daemon_a.transport, "encrypt_payload", side_effect=legacy_only_a_enc), \
                 patch.object(daemon_b.transport, "encrypt_payload", side_effect=legacy_only_b_enc):
                # 1. 初始同步（第 1 輪，由 B 主動推送）：證明確實透過舊通道收到 peer-legacy-only
                self.assertTrue(_run_sync_round(daemon_b, daemon_a, "AAAA1111"))
                self.assertTrue((a_home / "skills" / "peer-legacy-only" / "SKILL.md").is_file())

                # 2. A 刪除 legacy-s 並推進時鐘，連跑 2 輪舊通道同步（第 2、3 輪）-> A 不得拉回
                _del_skill(a_home / "skills", "legacy-s")
                daemon_a._refresh_sync_exclude_and_tombstones()
                clock_a.advance(130.0)
                for _ in range(2):
                    self.assertTrue(_run_sync_round(daemon_b, daemon_a, "AAAA1111"))
                    self.assertFalse((a_home / "skills" / "legacy-s").exists(), "legacy channel pulled back tombstoned skill")
                    self.assertTrue((b_home / "skills" / "legacy-s" / "SKILL.md").is_file())

                # 3. A 重新安裝並再跑 2 輪（第 4、5 輪）-> 解除標記
                _add_skill(a_home / "skills", "legacy-s", "# Legacy v1\n")
                for _ in range(2):
                    self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))
                self.assertFalse(daemon_a.sync_exclude.is_skill_excluded("legacy-s"))

                # F5-2：先證明移除前確實含可攜欄位，再證明移除後每一輪請求與回應皆不含可攜清單欄位
                self.assertGreater(pre_strip_portable_reqs, 0)
                self.assertGreater(pre_strip_portable_resps, 0)
                self.assertGreaterEqual(len(intercepted_reqs), 2)
                self.assertGreaterEqual(len(intercepted_resps), 2)
                self.assertGreaterEqual(len(intercepted_reqs) + len(intercepted_resps), 4)
                portable_in_reqs = sum(1 for p in intercepted_reqs if "portable_manifest" in p or "portable_packages" in p)
                portable_in_resps = sum(1 for p in intercepted_resps if "portable_manifest" in p or "portable_packages" in p)
                self.assertEqual(portable_in_reqs, 0)
                self.assertEqual(portable_in_resps, 0)

    def test_peer_updates_tombstoned_skill_concurrently_without_pullback_or_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a_home = _init_agents_home(root / "a")
            b_home = _init_agents_home(root / "b")
            clock_a = FakeClock()
            daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222", clock_a)
            daemon_b = _make_daemon(b_home, "BBBB2222", "AAAA1111", FakeClock())

            _add_skill(a_home / "skills", "keep-skill", "# Keep\n")
            _add_skill(a_home / "skills", "skill-u", "# U v1\n")
            _add_skill(b_home / "skills", "skill-u", "# U v1\n")
            self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))

            _del_skill(a_home / "skills", "skill-u")
            daemon_a._refresh_sync_exclude_and_tombstones()
            clock_a.advance(130.0)
            self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))
            self.assertTrue(daemon_a.sync_exclude.is_skill_excluded("skill-u"))

            # B 在 A 標記期間修改舊檔並新增檔案
            (b_home / "skills" / "skill-u" / "SKILL.md").write_text("# U v2 on B\n", encoding="utf-8")
            (b_home / "skills" / "skill-u" / "extra.txt").write_text("extra\n", encoding="utf-8")
            for _ in range(3):
                self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))
                self.assertFalse((a_home / "skills" / "skill-u").exists())
                self.assertTrue((b_home / "skills" / "skill-u" / "extra.txt").is_file())
            self.assertFalse(any(".sync-conflict-" in p.name for p in root.rglob("*")))

    def test_asymmetric_exclude_lists_preserve_each_side_independently(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a_home = _init_agents_home(root / "a")
            b_home = _init_agents_home(root / "b")
            daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222", FakeClock())
            daemon_b = _make_daemon(b_home, "BBBB2222", "AAAA1111", FakeClock())

            daemon_a.sync_exclude.add_exclude("only-b", apply=True)
            daemon_b.sync_exclude.add_exclude("only-a", apply=True)
            _add_skill(a_home / "skills", "only-a", "# A\n")
            _add_skill(b_home / "skills", "only-b", "# B\n")

            for _ in range(2):
                self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))

            self.assertTrue((a_home / "skills" / "only-a" / "SKILL.md").is_file())
            self.assertFalse((a_home / "skills" / "only-b").exists())
            self.assertTrue((b_home / "skills" / "only-b" / "SKILL.md").is_file())
            self.assertFalse((b_home / "skills" / "only-a").exists())


if __name__ == "__main__":
    unittest.main()
