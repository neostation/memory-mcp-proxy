#!/usr/bin/env python3
"""BUG-11 / BUG-12 對抗測試：向量時鐘跨行程並行、故障注入與冷資料庫並行初始化。"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from memory.replay import ReplayEngine
from mesh.daemon import MeshDaemon


class TestBug1112Adversarial(unittest.TestCase):
    def _make_daemon(self, root: Path, *, fp: str = "B1112TST") -> MeshDaemon:
        sec_dir = root / "security"
        mem_dir = root / "memory"
        skills_dir = root / "skills"
        sec_dir.mkdir(parents=True, exist_ok=True)
        mem_dir.mkdir(parents=True, exist_ok=True)
        skills_dir.mkdir(parents=True, exist_ok=True)
        return MeshDaemon(
            cluster_token="test_bug1112_token",
            security_root=sec_dir,
            memory_root=mem_dir,
            skills_root=skills_dir,
            agents_root=root,
            local_fingerprint=fp,
        )

    def test_multiprocess_vector_clock_updates_no_lost_writes(self) -> None:
        """失敗條件：若 _update_vector_clock_record 的讀改寫未受跨行程鎖保護，
        多行程同時寫入不同 rel 的向量時鐘會互相覆蓋而遺失更新。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            # 預先初始化，避免子行程同時冷建 memory.db（冷建另由 BUG-12 測試）
            self._make_daemon(root, fp="INIT0000")

            n_procs = 6
            script = (
                "import sys; from pathlib import Path; "
                "sys.path.insert(0, sys.argv[1]); "
                "from mesh.daemon import MeshDaemon; "
                "root = Path(sys.argv[2]); idx = int(sys.argv[3]); "
                "d = MeshDaemon(cluster_token='test_bug1112_token', "
                "security_root=root/'security', memory_root=root/'memory', "
                "skills_root=root/'skills', agents_root=root, local_fingerprint=f'PROC{idx:04d}'); "
                "d._update_vector_clock_record(f'rules/r{idx}.md', f'data_{idx}'.encode(), {f'FP{idx}': 1})"
            )
            procs = [
                subprocess.Popen(
                    [sys.executable, "-c", script, str(REPO_ROOT), str(root), str(i)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                for i in range(n_procs)
            ]
            for p in procs:
                out, err = p.communicate(timeout=30)
                self.assertEqual(p.returncode, 0, f"子行程失敗: {err or out}")

            vc_file = root / "memory" / "sync_vectors_default.json"
            data = json.loads(vc_file.read_text(encoding="utf-8"))
            for i in range(n_procs):
                self.assertIn(f"rules/r{i}.md", data, f"遺失 rules/r{i}.md 的向量時鐘更新")

    def test_transient_read_permission_error_does_not_wipe_vector_clocks(self) -> None:
        """失敗條件：若 _load_vector_clocks 遇到暫時性 PermissionError 就回傳 {}，
        後續寫入會把既有的向量時鐘全部清空。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            d = self._make_daemon(root)
            vc_file = d.vector_clock_file
            vc_file.write_text(
                json.dumps({"rules/keep.md": {"sha256": "deadbeef", "vc": {"KEEP": 3}}}),
                encoding="utf-8",
            )

            orig_read_text = Path.read_text
            calls = [0]

            def flaky_read_text(path_self: Path, *args, **kwargs) -> str:
                if path_self == vc_file and calls[0] == 0:
                    calls[0] += 1
                    raise PermissionError(13, "transient read denied")
                return orig_read_text(path_self, *args, **kwargs)

            with mock.patch.object(Path, "read_text", autospec=True, side_effect=flaky_read_text):
                try:
                    d._update_vector_clock_record("rules/new.md", b"new_data", {"NEW": 1})
                except PermissionError:
                    pass

            after = json.loads(vc_file.read_text(encoding="utf-8"))
            self.assertIn("rules/keep.md", after, "暫時性讀取失敗不得清空既有向量時鐘")

    def test_corrupt_json_empty_and_non_utf8_vector_clocks(self) -> None:
        """失敗條件（安全失敗規格）：若向量時鐘檔案為損毀 JSON、空檔、非 UTF-8 或型別錯誤，
        寫入端不得以空字典覆蓋重建，必須保留原檔或 .corrupt 備份並報錯。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            d = self._make_daemon(root)
            vc_file = d.vector_clock_file

            for bad_bytes in (b"{not valid json", b"", b"\xff\xfe\x00\x81", b'["not_a_dict"]'):
                vc_file.write_bytes(bad_bytes)
                with self.assertRaises(Exception):
                    d._update_vector_clock_record("rules/ok.md", b"ok", {"OK": 1})
                corrupt_backups = list(vc_file.parent.glob(f"{vc_file.name}*.corrupt*"))
                preserved = (
                    (vc_file.exists() and vc_file.read_bytes() == bad_bytes)
                    or any(p.read_bytes() == bad_bytes for p in corrupt_backups)
                )
                self.assertTrue(preserved, f"損毀檔未保留原檔或 .corrupt 備份: {bad_bytes!r}")
                for p in corrupt_backups:
                    p.unlink()

    def test_interrupted_atomic_write_preserves_old_file(self) -> None:
        """失敗條件：若 _save_vector_clocks 未使用暫存檔原子替換，寫入中途失敗會毀損舊檔。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            d = self._make_daemon(root)
            initial = {"rules/old.md": {"sha256": "1111", "vc": {"OLD": 2}}}
            d._save_vector_clocks(initial)

            with mock.patch("mesh.daemon.os.replace", side_effect=OSError("simulated crash")):
                with self.assertRaises(OSError):
                    d._save_vector_clocks({"rules/new.md": {"sha256": "2222", "vc": {"NEW": 1}}})

            preserved = json.loads(d.vector_clock_file.read_text(encoding="utf-8"))
            self.assertEqual(preserved, initial)

    def test_cold_db_concurrent_replay_engine_init(self) -> None:
        """失敗條件：若 ReplayEngine._init_db_schema 未序列化或未重試 database is locked，
        多執行緒同時建立冷資料庫會拋出 OperationalError。"""
        with tempfile.TemporaryDirectory() as td:
            mem_dir = Path(td).resolve() / "memory"
            mem_dir.mkdir(parents=True, exist_ok=True)
            errors: list[Exception] = []
            barrier = threading.Barrier(8)

            def _init_worker() -> None:
                try:
                    barrier.wait(timeout=5)
                    ReplayEngine(memory_root=mem_dir)
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=_init_worker) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)
            self.assertEqual(errors, [])

    def test_already_initialized_db_reinit_succeeds(self) -> None:
        """失敗條件：若已初始化資料庫的重複初始化未正確處理，重複建立 ReplayEngine 會失敗。"""
        with tempfile.TemporaryDirectory() as td:
            mem_dir = Path(td).resolve() / "memory"
            e1 = ReplayEngine(memory_root=mem_dir)
            e2 = ReplayEngine(memory_root=mem_dir)
            self.assertEqual(e1.db_path, e2.db_path)

    def test_stale_manifest_snapshot_does_not_overwrite_newer_disk_and_vc(self) -> None:
        """失敗條件：若過期掃描快照在取得向量時鐘鎖後仍被當成最新狀態寫入，
        會把舊 sha 覆蓋到磁碟已更新為 v3 的向量時鐘上（在 d70ba34 上失敗）。"""
        import hashlib
        import mesh.daemon as mesh_daemon

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            agents_md = root / "AGENTS.md"
            agents_md.write_text("v1\n", encoding="utf-8")
            d1 = self._make_daemon(root, fp="D1111111")
            d2 = self._make_daemon(root, fp="D2222222")
            d1._get_local_portable_manifest(include_skills=False)

            agents_md.write_text("v2\n", encoding="utf-8")
            entered_load = threading.Event()
            release_load = threading.Event()
            orig_load = d1._load_vector_clocks

            def paused_load():
                entered_load.set()
                release_load.wait(timeout=10)
                return orig_load()

            err: list[Exception] = []

            def run_stale() -> None:
                try:
                    with mock.patch.object(d1, "_load_vector_clocks", side_effect=paused_load):
                        d1._get_local_portable_manifest(include_skills=False)
                except Exception as exc:
                    err.append(exc)

            t = threading.Thread(target=run_stale)
            t.start()
            self.assertTrue(entered_load.wait(timeout=5))

            agents_md.write_text("v3\n", encoding="utf-8")
            mesh_daemon.invalidate_manifest_cache(root)
            d2._get_local_portable_manifest(include_skills=False)
            release_load.set()
            t.join(timeout=10)
            self.assertEqual(err, [])

            expected_sha = hashlib.sha256(b"v3\n").hexdigest()[:16]
            saved = json.loads(d1.vector_clock_file.read_text(encoding="utf-8"))
            self.assertEqual(saved["AGENTS.md"]["sha256"], expected_sha)

    def test_duplicate_json_keys_in_vector_clock_triggers_corrupt(self) -> None:
        """失敗條件：若解析向量時鐘 JSON 未拒絕重複鍵，json.loads 會靜默取後者
        導致 vc 倒退且未報 vector_clock_corrupt（在 d70ba34 上失敗）。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "AGENTS.md").write_text("# dup\n", encoding="utf-8")
            d = self._make_daemon(root)
            d.vector_clock_file.write_text(
                '{"AGENTS.md": {"sha256": "1111", "vc": {"A": 9, "A": 1}}}',
                encoding="utf-8",
            )
            with self.assertRaises(Exception) as ctx:
                d._get_local_portable_manifest(include_skills=False)
            self.assertIn("vector_clock_corrupt", str(ctx.exception))

    def test_different_sha_vector_clocks_never_false_join(self) -> None:
        """失敗條件：若不同內容 sha 的向量時鐘仍做 max 合併，會產生偽因果
        {A:5, B:1}（在 d70ba34 上失敗）。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            d = self._make_daemon(root)
            d._save_vector_clocks({"rules/a.md": {"sha256": "aaaa1111bbbb2222", "vc": {"A": 5}}})

            d._update_vector_clock_record("rules/a.md", b"remote_different_content", {"B": 1})
            saved = json.loads(d.vector_clock_file.read_text(encoding="utf-8"))
            self.assertEqual(saved["rules/a.md"]["vc"], {"B": 1})

    def test_manifest_unstable_never_silently_omits_file(self) -> None:
        """失敗條件：若檔案持續變動導致重試用盡，_get_local_portable_manifest 不得靜默略過該檔並回傳成功，
        必須拋出錯誤（在 c0675de 上失敗）。"""
        import mesh.daemon as mesh_daemon

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            agents_md = root / "AGENTS.md"
            agents_md.write_text("v0\n", encoding="utf-8")
            d = self._make_daemon(root)

            counter = [0]
            orig_stat = Path.stat

            def mutating_stat(path_self: Path, *args, **kwargs):
                if path_self == agents_md:
                    counter[0] += 1
                    # 每次檢查都讓內容/大小變動，模擬持續競爭
                    agents_md.write_bytes(f"v{counter[0]}_{'x' * (counter[0] % 5)}\n".encode("utf-8"))
                    mesh_daemon.invalidate_manifest_cache(root)
                return orig_stat(path_self, *args, **kwargs)

            with mock.patch.object(Path, "stat", autospec=True, side_effect=mutating_stat):
                with self.assertRaises(Exception):
                    d._get_local_portable_manifest(include_skills=False)

    def test_crash_between_portable_replace_and_vc_commit_recovers_via_pending(self) -> None:
        """失敗條件：若檔案 replace 後、時鐘轉正前子行程 os._exit(1) 崩潰，
        重掃不得把遠端內容當本機新變更而遞增本機 VC（在 c0675de 上失敗）。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "rules").mkdir(parents=True, exist_ok=True)
            dest = root / "rules" / "c.md"
            dest.write_text("old_local\n", encoding="utf-8")
            d = self._make_daemon(root, fp="LOCAL111")
            d._get_local_portable_manifest(include_skills=True)

            # 子行程在替換檔案後、時鐘寫入前以 os._exit(1) 強制終止
            child_code = (
                "import os, sys; from pathlib import Path; from unittest import mock; "
                "sys.path.insert(0, sys.argv[1]); "
                "from mesh.daemon import MeshDaemon; "
                "root = Path(sys.argv[2]); "
                "d = MeshDaemon(cluster_token='test_bug1112_token', security_root=root/'security', "
                "memory_root=root/'memory', skills_root=root/'skills', agents_root=root, local_fingerprint='LOCAL111'); "
                "dest = root / 'rules' / 'c.md'; "
                "old_rec = d._load_vector_clocks().get('rules/c.md'); "
                "def crash_after_replace(replace_fn): replace_fn(); os._exit(1)\n"
                "d._apply_portable_with_clock('rules/c.md', b'remote_v2\\n', {'PEER2222': 5}, old_rec, dest, b'remote_v2\\n', crash_after_replace)"
            )
            proc = subprocess.Popen(
                [sys.executable, "-c", child_code, str(REPO_ROOT), str(root)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            proc.communicate(timeout=20)
            self.assertNotEqual(proc.returncode, 0)
            self.assertEqual(dest.read_text(encoding="utf-8"), "remote_v2\n")

            # 父行程重掃後，rules/c.md 的 vc 應收斂為 {'PEER2222': 5}，不應多出 LOCAL111 遞增
            mf = d._get_local_portable_manifest(include_skills=True)
            self.assertEqual(mf["rules/c.md"]["vc"], {"PEER2222": 5})

    def test_passive_compat_packet_without_updated_vcs_respects_cas(self) -> None:
        """失敗條件：若對端相容封包缺少 updated_vcs 時繞過 CAS，
        本地已更新的檔案會被舊遠端內容覆蓋（在 c0675de 上失敗）。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "rules").mkdir(parents=True, exist_ok=True)
            dest = root / "rules" / "p.md"
            dest.write_text("newer_local\n", encoding="utf-8")
            d = self._make_daemon(root, fp="SRV11111")
            d._get_local_portable_manifest(include_skills=True)

            # 模擬缺少 updated_vcs 時，不得以 _CLOCK_EXPECTED_UNSET 繞過 CAS 直接覆蓋
            with self.assertRaises(Exception):
                d._update_vector_clock_record("rules/p.md", b"stale_remote\n", {"CLI22222": 1})

    def test_post_replace_stat_permission_error_preserves_pending_and_remote_vc(self) -> None:
        """失敗條件：若 _apply_portable_with_clock 成功 replace 後 dest_file.stat() 拋 PermissionError，
        卻清除 pending 並恢復舊時鐘，重掃會把遠端內容當本機新變更而遺失遠端 VC（在 8070cee 上失敗）。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "rules").mkdir(parents=True, exist_ok=True)
            dest = root / "rules" / "statfail.md"
            dest.write_text("old_local\n", encoding="utf-8")
            d = self._make_daemon(root, fp="LOCAL111")
            d._get_local_portable_manifest(include_skills=True)
            old_rec = d._load_vector_clocks().get("rules/statfail.md")

            orig_stat = Path.stat
            inject_armed = [False]
            injected = [False]

            def flaky_stat(path_self: Path, *args, **kwargs):
                if inject_armed[0] and not injected[0] and path_self == dest:
                    injected[0] = True
                    raise PermissionError(13, "simulated post-replace stat denied")
                return orig_stat(path_self, *args, **kwargs)

            def checked_apply(replace_fn):
                replace_fn()
                inject_armed[0] = True

            with mock.patch.object(Path, "stat", autospec=True, side_effect=flaky_stat):
                try:
                    d._apply_portable_with_clock(
                        "rules/statfail.md", b"remote_v2\n", {"PEER2222": 5}, old_rec, dest, b"remote_v2\n", checked_apply
                    )
                except PermissionError:
                    pass

            self.assertEqual(dest.read_text(encoding="utf-8"), "remote_v2\n")
            mf = d._get_local_portable_manifest(include_skills=True)
            self.assertEqual(mf["rules/statfail.md"]["vc"], {"PEER2222": 5})

    def test_apply_portable_systematic_fault_sweep(self) -> None:
        """系統性逐次故障模擬掃描（k=1..N 單次故障與 (k, k+1) 連續兩次故障）：
        攔截 _apply_portable_with_clock 期間對目標檔與時鐘檔的 Path.stat 與 os.replace，
        驗證任何故障點後磁碟完整且重掃後 VC 不遺失也不倒退（在 8070cee 上必敗）。"""
        import mesh.daemon as mesh_daemon

        def run_case(fail_steps: set[int]) -> int:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                (root / "rules").mkdir(parents=True, exist_ok=True)
                dest = root / "rules" / "sweep.md"
                dest.write_text("old_local\n", encoding="utf-8")
                d = self._make_daemon(root, fp="LOCAL111")
                d._get_local_portable_manifest(include_skills=True)
                old_rec = d._load_vector_clocks().get("rules/sweep.md")

                orig_stat = Path.stat
                orig_replace = mesh_daemon.os.replace
                seq = [0]

                def hook_stat(path_self: Path, *args, **kwargs):
                    if path_self in (dest, d.vector_clock_file):
                        seq[0] += 1
                        if seq[0] in fail_steps:
                            raise PermissionError(13, f"fault at stat #{seq[0]}")
                    return orig_stat(path_self, *args, **kwargs)

                def hook_replace(src, dst, *args, **kwargs):
                    dst_p = Path(dst)
                    if dst_p in (dest, d.vector_clock_file):
                        seq[0] += 1
                        if seq[0] in fail_steps:
                            raise PermissionError(13, f"fault at replace #{seq[0]}")
                    return orig_replace(src, dst, *args, **kwargs)

                with (
                    mock.patch.object(Path, "stat", autospec=True, side_effect=hook_stat),
                    mock.patch.object(mesh_daemon.os, "replace", side_effect=hook_replace),
                ):
                    try:
                        d._apply_portable_with_clock(
                            "rules/sweep.md",
                            b"remote_v2\n",
                            {"PEER2222": 5},
                            old_rec,
                            dest,
                            b"remote_v2\n",
                            lambda fn: fn(),
                        )
                    except (PermissionError, OSError, mesh_daemon.VectorClockConflictError):
                        pass

                disk_content = dest.read_text(encoding="utf-8")
                self.assertIn(disk_content, ("old_local\n", "remote_v2\n"), f"fail_steps={fail_steps}")
                mf = d._get_local_portable_manifest(include_skills=True)
                if disk_content == "remote_v2\n":
                    self.assertEqual(mf["rules/sweep.md"]["vc"], {"PEER2222": 5}, f"fail_steps={fail_steps}")
                else:
                    self.assertEqual(mf["rules/sweep.md"]["vc"], {"LOCAL111": 1}, f"fail_steps={fail_steps}")
                return seq[0]

        total_calls = run_case(set())
        self.assertGreater(total_calls, 2)
        for k in range(1, total_calls + 1):
            run_case({k})
        for k in range(1, total_calls):
            run_case({k, k + 1})

    def test_apply_portable_ambiguous_fault_sweep(self) -> None:
        """結果不明故障模擬掃描（單次與連續 2～3 次混合故障，含「呼叫已生效但仍回報失敗」）：
        不變條件：任何時刻，磁碟與時鐘不一致時必有 pending 可恢復。
        攔截 _apply_portable_with_clock 期間對目標檔與時鐘檔的 os.replace、Path.stat、os.unlink/Path.unlink，
        驗證在「呼叫前失敗」(before) 與「呼叫已生效但仍回報失敗」(after) 的單次及 2～3 次混合序列下，
        磁碟內容完整、不一致時必有 pending、且重掃後 VC 收斂正確（在 254671f 上必敗）。"""
        import hashlib
        import mesh.daemon as mesh_daemon

        def run_case(fault_plan: dict[int, str]) -> int:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                (root / "rules").mkdir(parents=True, exist_ok=True)
                dest = root / "rules" / "ambiguous.md"
                dest.write_text("old_local\n", encoding="utf-8")
                d = self._make_daemon(root, fp="LOCAL111")
                d._get_local_portable_manifest(include_skills=True)
                old_rec = d._load_vector_clocks().get("rules/ambiguous.md")

                orig_stat = Path.stat
                orig_replace = mesh_daemon.os.replace
                orig_os_unlink = mesh_daemon.os.unlink
                orig_path_unlink = Path.unlink
                seq = [0]

                def maybe_fault(op_name: str, fn, *args, **kwargs):
                    seq[0] += 1
                    idx = seq[0]
                    mode = fault_plan.get(idx)
                    if mode == "before":
                        raise PermissionError(13, f"before fault at {op_name} #{idx}")
                    res = fn(*args, **kwargs)
                    if mode == "after":
                        raise OSError(5, f"after-effect fault at {op_name} #{idx}")
                    return res

                def hook_stat(path_self: Path, *args, **kwargs):
                    if path_self in (dest, d.vector_clock_file):
                        return maybe_fault("stat", orig_stat, path_self, *args, **kwargs)
                    return orig_stat(path_self, *args, **kwargs)

                def hook_replace(src, dst, *args, **kwargs):
                    dst_p = Path(dst)
                    if dst_p in (dest, d.vector_clock_file):
                        return maybe_fault("replace", orig_replace, src, dst, *args, **kwargs)
                    return orig_replace(src, dst, *args, **kwargs)

                def hook_os_unlink(path, *args, **kwargs):
                    if Path(path) in (dest, d.vector_clock_file):
                        return maybe_fault("os.unlink", orig_os_unlink, path, *args, **kwargs)
                    return orig_os_unlink(path, *args, **kwargs)

                def hook_path_unlink(path_self: Path, *args, **kwargs):
                    if path_self in (dest, d.vector_clock_file):
                        return maybe_fault("Path.unlink", orig_path_unlink, path_self, *args, **kwargs)
                    return orig_path_unlink(path_self, *args, **kwargs)

                with (
                    mock.patch.object(Path, "stat", autospec=True, side_effect=hook_stat),
                    mock.patch.object(mesh_daemon.os, "replace", side_effect=hook_replace),
                    mock.patch.object(mesh_daemon.os, "unlink", side_effect=hook_os_unlink),
                    mock.patch.object(Path, "unlink", autospec=True, side_effect=hook_path_unlink),
                ):
                    try:
                        d._apply_portable_with_clock(
                            "rules/ambiguous.md",
                            b"remote_v2\n",
                            {"PEER2222": 5},
                            old_rec,
                            dest,
                            b"remote_v2\n",
                            lambda fn: fn(),
                        )
                    except (PermissionError, OSError, mesh_daemon.VectorClockConflictError):
                        pass

                disk_bytes = dest.read_bytes()
                disk_content = disk_bytes.decode("utf-8")
                self.assertIn(disk_content, ("old_local\n", "remote_v2\n"), f"fault_plan={fault_plan}")

                # 不變條件檢查：任何時刻，磁碟與時鐘不一致時必有 pending 可恢復
                disk_sha = hashlib.sha256(disk_bytes).hexdigest()[:16]
                clocks = d._load_vector_clocks()
                rec = clocks.get("rules/ambiguous.md") or {}
                if rec.get("sha256") != disk_sha:
                    self.assertIn("pending", rec, f"磁碟與時鐘不一致卻無 pending: fault_plan={fault_plan}, rec={rec}")

                mf = d._get_local_portable_manifest(include_skills=True)
                if disk_content == "remote_v2\n":
                    self.assertEqual(mf["rules/ambiguous.md"]["vc"], {"PEER2222": 5}, f"fault_plan={fault_plan}")
                else:
                    self.assertEqual(mf["rules/ambiguous.md"]["vc"], {"LOCAL111": 1}, f"fault_plan={fault_plan}")
                return seq[0]

        total_calls = run_case({})
        self.assertGreater(total_calls, 2)

        for k in range(1, total_calls + 1):
            run_case({k: "before"})
            run_case({k: "after"})

        for k in range(1, total_calls + 1):
            for j in range(k + 1, total_calls + 6):
                for m1, m2 in (
                    ("after", "before"),
                    ("after", "after"),
                    ("before", "after"),
                    ("before", "before"),
                ):
                    run_case({k: m1, j: m2})

        for k in range(1, total_calls + 1):
            for m1, m2, m3 in (
                ("after", "before", "before"),
                ("after", "after", "before"),
                ("after", "before", "after"),
                ("before", "after", "before"),
            ):
                run_case({k: m1, k + 1: m2, k + 2: m3})


if __name__ == "__main__":
    unittest.main()
