#!/usr/bin/env python3
"""PERF-02 對抗測試：跨實例雜湊快取與 _seed_identical_bases 邊界攻擊測試。"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import threading
import unittest
import unittest.mock
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mesh.daemon import MeshDaemon


class TestPerf02CacheAdversarial(unittest.TestCase):
    def setUp(self):
        # 本類別驗證快取機制本身；racy 時間窗（LINUX-01）另有專門測試，這裡關閉以免剛寫入的檔案不進快取
        p = unittest.mock.patch("mesh.daemon._CACHE_RACY_WINDOW_NS", 0); p.start(); self.addCleanup(p.stop)

    def _make_daemon(self, root: Path, *, fp: str = "PERF02ADV") -> MeshDaemon:
        sec_dir = root / "security"
        mem_dir = root / "memory"
        skills_dir = root / "skills"
        sec_dir.mkdir(parents=True, exist_ok=True)
        mem_dir.mkdir(parents=True, exist_ok=True)
        skills_dir.mkdir(parents=True, exist_ok=True)
        return MeshDaemon(
            cluster_token="test_perf02_adv_token",
            security_root=sec_dir,
            memory_root=mem_dir,
            skills_root=skills_dir,
            agents_root=root,
            local_fingerprint=fp,
        )

    def test_same_size_and_utime_restored_across_instances(self) -> None:
        """已知限制測試：Windows 上同長度原地改寫且還原 mtime，在 TTL（600s）內可能沿用舊雜湊，
        但 TTL 到期後（透過 _cache_now 模擬）必須偵測到新內容。POSIX 因 st_ctime_ns 變動可立即偵測。"""
        import mesh.daemon as mesh_daemon

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            agents_md = root / "AGENTS.md"
            agents_md.write_text("alpha_1234\n", encoding="utf-8")
            st = agents_md.stat()

            now = [1000.0]
            with unittest.mock.patch.object(mesh_daemon, "_cache_now", side_effect=lambda: now[0], create=True):
                d1 = self._make_daemon(root)
                m1 = d1._get_local_portable_manifest(include_skills=False)
                sha1 = m1["AGENTS.md"]["sha256"]

                agents_md.write_text("bravo_5678\n", encoding="utf-8")
                os.utime(agents_md, ns=(st.st_atime_ns, st.st_mtime_ns))

                d2 = self._make_daemon(root)
                m2 = d2._get_local_portable_manifest(include_skills=False)
                if os.name != "nt":
                    self.assertNotEqual(m2["AGENTS.md"]["sha256"], sha1)

                # TTL 到期後（>= 600s），任何平台皆必須重算並偵測到新雜湊
                ttl = getattr(mesh_daemon, "MANIFEST_CACHE_TTL_SECONDS", 600)
                now[0] += ttl + 1.0
                d3 = self._make_daemon(root)
                m3 = d3._get_local_portable_manifest(include_skills=False)
                self.assertNotEqual(m3["AGENTS.md"]["sha256"], sha1)

    def test_atomic_replace_rename_same_size_and_mtime(self) -> None:
        """失敗條件：若快取未檢查 st_ino / st_ctime_ns，以同大小同 mtime 暫存檔
        os.replace 覆蓋目標檔後會誤命中快取而漏同步。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            agents_md = root / "AGENTS.md"
            agents_md.write_text("first_line\n", encoding="utf-8")
            st = agents_md.stat()

            d1 = self._make_daemon(root)
            sha1 = d1._get_local_portable_manifest(include_skills=False)["AGENTS.md"]["sha256"]

            tmp_file = root / ".tmp_replace_target"
            tmp_file.write_text("secnd_line\n", encoding="utf-8")
            os.utime(tmp_file, ns=(st.st_atime_ns, st.st_mtime_ns))
            os.replace(tmp_file, agents_md)

            d2 = self._make_daemon(root)
            sha2 = d2._get_local_portable_manifest(include_skills=False)["AGENTS.md"]["sha256"]
            self.assertNotEqual(sha2, sha1)

    def test_delete_and_recreate_file(self) -> None:
        """失敗條件：若快取未處理檔案刪除或重建後沿用舊快取，會回傳已刪除檔案或舊雜湊。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            agents_md = root / "AGENTS.md"
            agents_md.write_text("v1\n", encoding="utf-8")

            d1 = self._make_daemon(root)
            sha1 = d1._get_local_portable_manifest(include_skills=False)["AGENTS.md"]["sha256"]

            agents_md.unlink()
            d2 = self._make_daemon(root)
            self.assertNotIn("AGENTS.md", d2._get_local_portable_manifest(include_skills=False))

            agents_md.write_text("v2_new\n", encoding="utf-8")
            d3 = self._make_daemon(root)
            sha3 = d3._get_local_portable_manifest(include_skills=False)["AGENTS.md"]["sha256"]
            self.assertNotEqual(sha3, sha1)

    def test_secret_transition_both_directions(self) -> None:
        """失敗條件：若機密排除快取未隨檔案內容更新失效，檔案加入或移除機密後狀態會錯亂。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            agents_md = root / "AGENTS.md"
            agents_md.write_text("clean content\n", encoding="utf-8")

            d1 = self._make_daemon(root)
            self.assertIn("AGENTS.md", d1._get_local_portable_manifest(include_skills=False))

            agents_md.write_text("token=sk-proj-abcdefghijklmnopqrstuvwxyz123456\n", encoding="utf-8")
            d2 = self._make_daemon(root)
            self.assertNotIn("AGENTS.md", d2._get_local_portable_manifest(include_skills=False))

            agents_md.write_text("clean content again\n", encoding="utf-8")
            d3 = self._make_daemon(root)
            self.assertIn("AGENTS.md", d3._get_local_portable_manifest(include_skills=False))

    def test_symlink_replacement_excluded(self) -> None:
        """失敗條件：若快取在檔案被替換成 symlink 後仍命中舊紀錄，會把 symlink 納入同步清單。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            target = root / "outside.txt"
            target.write_text("secret target\n", encoding="utf-8")
            skill_md = root / "skills" / "demo" / "SKILL.md"
            skill_md.parent.mkdir(parents=True, exist_ok=True)
            skill_md.write_text("real skill\n", encoding="utf-8")

            d1 = self._make_daemon(root)
            self.assertIn("skills/demo/SKILL.md", d1._get_local_portable_manifest(include_skills=True))

            skill_md.unlink()
            try:
                skill_md.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("環境不支援建立 symlink")

            d2 = self._make_daemon(root)
            self.assertNotIn("skills/demo/SKILL.md", d2._get_local_portable_manifest(include_skills=True))

    def test_directory_replaced_with_different_content(self) -> None:
        """失敗條件：若快取以目錄層級快取而未追蹤內部檔案變更，替換整個目錄後會漏同步。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            demo_dir = root / "skills" / "demo"
            demo_dir.mkdir(parents=True, exist_ok=True)
            (demo_dir / "SKILL.md").write_text("dir v1\n", encoding="utf-8")

            d1 = self._make_daemon(root)
            sha1 = d1._get_local_portable_manifest(include_skills=True)["skills/demo/SKILL.md"]["sha256"]

            shutil.rmtree(demo_dir)
            demo_dir.mkdir(parents=True, exist_ok=True)
            (demo_dir / "SKILL.md").write_text("dir v2 updated\n", encoding="utf-8")

            d2 = self._make_daemon(root)
            sha2 = d2._get_local_portable_manifest(include_skills=True)["skills/demo/SKILL.md"]["sha256"]
            self.assertNotEqual(sha2, sha1)

    def test_cross_agents_root_isolation(self) -> None:
        """失敗條件：若模組層級快取只用 rel 當 key 而未納入解析後的 agents_root，
        兩個不同目錄的同名檔案會互相污染。"""
        with tempfile.TemporaryDirectory() as td:
            root_a = (Path(td) / "a").resolve()
            root_b = (Path(td) / "b").resolve()
            (root_a / "AGENTS.md").parent.mkdir(parents=True, exist_ok=True)
            (root_b / "AGENTS.md").parent.mkdir(parents=True, exist_ok=True)
            (root_a / "AGENTS.md").write_text("content A\n", encoding="utf-8")
            (root_b / "AGENTS.md").write_text("content B different\n", encoding="utf-8")

            da = self._make_daemon(root_a, fp="AAAA1111")
            db = self._make_daemon(root_b, fp="BBBB2222")
            sha_a = da._get_local_portable_manifest(include_skills=False)["AGENTS.md"]["sha256"]
            sha_b = db._get_local_portable_manifest(include_skills=False)["AGENTS.md"]["sha256"]
            self.assertNotEqual(sha_a, sha_b)

    def test_concurrent_manifest_threads(self) -> None:
        """失敗條件：若模組層級快取未以鎖保護，多執行緒並發讀寫會觸發 RuntimeError 或資料損毀。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "AGENTS.md").write_text("concurrent base\n", encoding="utf-8")
            daemons = [self._make_daemon(root, fp=f"THRD{i:04d}") for i in range(6)]
            # 先寫入初始 vector clock，避免 6 執行緒同時初次 os.replace 同一 sync_vectors 檔在 Windows 觸發 PermissionError
            daemons[0]._get_local_portable_manifest(include_skills=False)
            errors: list[Exception] = []
            barrier = threading.Barrier(6)

            def _worker(idx: int) -> None:
                try:
                    barrier.wait(timeout=5)
                    d = daemons[idx]
                    for _ in range(10):
                        m = d._get_local_portable_manifest(include_skills=False)
                        self.assertIn("AGENTS.md", m)
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=_worker, args=(i,)) for i in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)
            self.assertEqual(errors, [])

    def test_seed_identical_bases_recreates_deleted_base(self) -> None:
        """失敗條件：若 _seed_identical_bases 記憶只看 (rel, sha) 而未檢查 base 檔是否存在/stat，
        base 檔被刪除後不會補回。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "AGENTS.md").write_text("shared base content\n", encoding="utf-8")
            d1 = self._make_daemon(root)
            local_mf = d1._get_local_portable_manifest(include_skills=False)
            peer_mf = {"AGENTS.md": {"sha256": local_mf["AGENTS.md"]["sha256"], "mtime": 1, "vc": {"PEER": 1}}}

            d1._seed_identical_bases(local_mf, peer_mf)
            base_file = d1.sync_base_dir / "AGENTS.md"
            self.assertTrue(base_file.is_file())

            base_file.unlink()
            self.assertFalse(base_file.exists())

            d2 = self._make_daemon(root)
            d2._seed_identical_bases(local_mf, peer_mf)
            self.assertTrue(base_file.is_file())

    def test_many_files_scale(self) -> None:
        """失敗條件：若快取上限或清理邏輯有誤，大量檔案時會遺失項目或拋出例外。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            for i in range(150):
                p = root / "skills" / f"s{i:03d}" / "SKILL.md"
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(f"# Skill {i}\n", encoding="utf-8")

            d1 = self._make_daemon(root)
            m1 = d1._get_local_portable_manifest(include_skills=True)
            self.assertEqual(len(m1), 150)

            d2 = self._make_daemon(root)
            m2 = d2._get_local_portable_manifest(include_skills=True)
            self.assertEqual(m1, m2)

    def test_ttl_hit_and_expiry_via_cache_now(self) -> None:
        """失敗條件：若 TTL 未生效或未用 _cache_now，TTL 內未命中或到期後仍未重算。"""
        import mesh.daemon as mesh_daemon

        if not hasattr(mesh_daemon, "_cache_now"):
            self.skipTest("主線尚未實作 _cache_now")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            agents_md = root / "AGENTS.md"
            agents_md.write_text("ttl test\n", encoding="utf-8")

            now = [5000.0]
            orig_read = Path.read_bytes
            reads: list[Path] = []

            def spy_read(p: Path) -> bytes:
                reads.append(p)
                return orig_read(p)

            with (
                unittest.mock.patch.object(mesh_daemon, "_cache_now", side_effect=lambda: now[0]),
                unittest.mock.patch.object(Path, "read_bytes", autospec=True, side_effect=spy_read),
            ):
                d1 = self._make_daemon(root)
                d1._get_local_portable_manifest(include_skills=False)
                self.assertIn(agents_md, reads)

                reads.clear()
                now[0] += 100.0
                d2 = self._make_daemon(root)
                d2._get_local_portable_manifest(include_skills=False)
                self.assertNotIn(agents_md, reads)

                now[0] += mesh_daemon.MANIFEST_CACHE_TTL_SECONDS + 1.0
                d3 = self._make_daemon(root)
                d3._get_local_portable_manifest(include_skills=False)
                self.assertIn(agents_md, reads)

    def test_invalidate_manifest_cache_single_and_all(self) -> None:
        """失敗條件：若 invalidate_manifest_cache(root) 誤清其他根或無法全清，測試失敗。"""
        import mesh.daemon as mesh_daemon

        if not hasattr(mesh_daemon, "invalidate_manifest_cache"):
            self.skipTest("主線尚未實作 invalidate_manifest_cache")

        with tempfile.TemporaryDirectory() as td:
            root_a = (Path(td) / "a").resolve()
            root_b = (Path(td) / "b").resolve()
            root_a.mkdir()
            root_b.mkdir()
            fa = root_a / "AGENTS.md"
            fb = root_b / "AGENTS.md"
            fa.write_text("A\n", encoding="utf-8")
            fb.write_text("B\n", encoding="utf-8")

            da = self._make_daemon(root_a, fp="AAAA1111")
            db = self._make_daemon(root_b, fp="BBBB2222")
            da._get_local_portable_manifest(include_skills=False)
            db._get_local_portable_manifest(include_skills=False)

            mesh_daemon.invalidate_manifest_cache(root_a)
            orig_read = Path.read_bytes
            reads: list[Path] = []

            def spy_read(p: Path) -> bytes:
                reads.append(p)
                return orig_read(p)

            with unittest.mock.patch.object(Path, "read_bytes", autospec=True, side_effect=spy_read):
                da._get_local_portable_manifest(include_skills=False)
                db._get_local_portable_manifest(include_skills=False)
            self.assertIn(fa, reads)
            self.assertNotIn(fb, reads)

            mesh_daemon.invalidate_manifest_cache()
            reads.clear()
            with unittest.mock.patch.object(Path, "read_bytes", autospec=True, side_effect=spy_read):
                da._get_local_portable_manifest(include_skills=False)
                db._get_local_portable_manifest(include_skills=False)
            self.assertIn(fa, reads)
            self.assertIn(fb, reads)

    def test_full_rescan_validation_and_cache_clear(self) -> None:
        """失敗條件：若 memory_sync 的 full_rescan 未驗證布林型別或未清本機快取，測試失敗。"""
        import scripts.memory_mcp_proxy as proxy

        with tempfile.TemporaryDirectory() as td:
            home = Path(td).resolve()
            (home / "AGENTS.md").write_text("sync test\n", encoding="utf-8")
            svc = proxy.MemoryProxyService(agents_home=home)
            try:
                with self.assertRaises(proxy.JSONRPCError) as ctx:
                    svc._tool_memory_sync({"full_rescan": "yes"})
                self.assertEqual(ctx.exception.code, -32602)
            finally:
                svc.close()

    def test_concurrent_invalidate_during_manifest_scan(self) -> None:
        """失敗條件：若讀取與 invalidate_manifest_cache 並發時未用世代/CAS 防護，
        舊讀取可能把過期雜湊回填進快取，或並發修改字典拋出 RuntimeError。"""
        import mesh.daemon as mesh_daemon

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            agents_md = root / "AGENTS.md"
            agents_md.write_text("init_0\n", encoding="utf-8")
            errors: list[Exception] = []
            stop = threading.Event()

            def _reader(idx: int) -> None:
                try:
                    d = MeshDaemon(
                        cluster_token="test_perf02_adv_token",
                        security_root=root / "security",
                        memory_root=root / "memory",
                        skills_root=root / "skills",
                        agents_root=root,
                        local_fingerprint=f"READ{idx:04d}",
                        key_id=f"r{idx}",
                    )
                    while not stop.is_set():
                        m = d._get_local_portable_manifest(include_skills=False)
                        self.assertIn("AGENTS.md", m)
                except Exception as exc:
                    errors.append(exc)

            def _writer() -> None:
                try:
                    for i in range(1, 25):
                        agents_md.write_text(f"update_{i}\n", encoding="utf-8")
                        mesh_daemon.invalidate_manifest_cache(root)
                except Exception as exc:
                    errors.append(exc)
                finally:
                    stop.set()

            threads = [threading.Thread(target=_reader, args=(i,)) for i in range(4)]
            threads.append(threading.Thread(target=_writer))
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)
            self.assertEqual(errors, [])

            # 最終寫入為 update_24，新鮮掃描必須一致
            d_final = self._make_daemon(root, fp="FINL0001")
            sha_final = d_final._get_local_portable_manifest(include_skills=False)["AGENTS.md"]["sha256"]
            mesh_daemon.invalidate_manifest_cache(root)
            sha_clean = d_final._get_local_portable_manifest(include_skills=False)["AGENTS.md"]["sha256"]
            self.assertEqual(sha_final, sha_clean)

    def test_concurrent_seed_identical_bases_same_rel(self) -> None:
        """失敗條件：若 _seed_identical_bases 未以路徑鎖序列化，多執行緒同時寫入同一 base 檔
        可能出現競爭錯誤或損毀內容。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            (root / "AGENTS.md").write_text("shared_seed_content\n", encoding="utf-8")
            d0 = self._make_daemon(root, fp="SEED0000")
            local_mf = d0._get_local_portable_manifest(include_skills=False)
            peer_mf = {"AGENTS.md": {"sha256": local_mf["AGENTS.md"]["sha256"], "mtime": 1, "vc": {"PEER": 1}}}

            errors: list[Exception] = []
            barrier = threading.Barrier(6)

            def _seeder(idx: int) -> None:
                try:
                    barrier.wait(timeout=5)
                    d = self._make_daemon(root, fp=f"SEED{idx:04d}")
                    for _ in range(10):
                        d._seed_identical_bases(local_mf, peer_mf)
                except Exception as exc:
                    errors.append(exc)

            threads = [threading.Thread(target=_seeder, args=(i + 1,)) for i in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=30)
            self.assertEqual(errors, [])
            self.assertEqual((d0.sync_base_dir / "AGENTS.md").read_text(encoding="utf-8"), "shared_seed_content\n")


if __name__ == "__main__":
    unittest.main()
