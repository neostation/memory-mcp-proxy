#!/usr/bin/env python3
"""BUG-13 並行狀態獨立對抗測試（不依賴實作細節，依契約驗證執行緒隔離與無死結）。"""

from __future__ import annotations

import hashlib
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mesh.daemon import MeshDaemon


def _make_node(root: Path, fp: str) -> MeshDaemon:
    sec = root / "security"
    mem = root / "memory"
    skills = root / "skills"
    for p in (sec, mem, skills):
        p.mkdir(parents=True, exist_ok=True)
    return MeshDaemon(
        cluster_token=b"test_bug13_concurrency_token",
        security_root=sec,
        memory_root=mem,
        skills_root=skills,
        agents_root=root,
        local_fingerprint=fp,
    )


class TestBug13ConcurrencyAdversarial(unittest.TestCase):
    def test_concurrent_manifest_scans_isolated_per_thread(self) -> None:
        """(a) ≥8 個執行緒同時呼叫 _get_local_portable_manifest，各自對不同不可讀檔，結果必須完全隔離。"""
        n_threads = 8
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            root = Path(td).resolve()
            rules = root / "rules"
            rules.mkdir(parents=True, exist_ok=True)
            files = []
            for i in range(n_threads):
                p = rules / f"t_{i}.md"
                p.write_bytes(f"body_{i}\n".encode("utf-8"))
                files.append(p)
            d = _make_node(root, "CONC1111")

            tid_to_file: dict[int, Path] = {}
            barrier = threading.Barrier(n_threads)
            orig_read_bytes = Path.read_bytes

            def guarded_read(path_self: Path):
                target = tid_to_file.get(threading.get_ident())
                if target is not None and path_self == target:
                    raise PermissionError(13, "thread-specific denied")
                return orig_read_bytes(path_self)

            errors: list[BaseException] = []
            results: dict[int, dict] = {}

            def worker(idx: int) -> None:
                try:
                    tid = threading.get_ident()
                    tid_to_file[tid] = files[idx]
                    barrier.wait(timeout=10)
                    d._get_local_portable_manifest(include_skills=False)
                    results[idx] = d.thread_scan_result()
                except BaseException as exc:
                    errors.append(exc)

            with mock.patch.object(Path, "read_bytes", autospec=True, side_effect=guarded_read):
                d._force_manifest_rescan = True
                threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_threads)]
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(15)

            self.assertEqual(errors, [], f"並行掃描出現例外: {errors}")
            for i in range(n_threads):
                res = results[i]
                self.assertEqual(res.get("source_unreadable"), 1, f"thread {i} 計數錯誤: {res}")
                expected_hash = hashlib.sha256(f"rules/t_{i}.md".encode("utf-8")).hexdigest()
                got_hashes = [item.get("path_hash") for item in res.get("source_unreadable_files", [])]
                self.assertEqual(got_hashes, [expected_hash], f"thread {i} 隔離失敗: {res}")

    def test_interleaved_scan_and_package_isolated(self) -> None:
        """(b) 掃描與打包在不同執行緒交錯執行時，_last_package_skipped_paths 不得互相覆蓋。"""
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            root = Path(td).resolve()
            rules = root / "rules"
            rules.mkdir(parents=True, exist_ok=True)
            f1 = rules / "pkg_fail.md"
            f2 = rules / "scan_ok.md"
            f1.write_bytes(b"pkg\n")
            f2.write_bytes(b"scan\n")
            d = _make_node(root, "CONC1111")

            orig_read_bytes = Path.read_bytes
            pkg_tid: list[int] = []
            barrier = threading.Barrier(2)
            pkg_skipped: list[set[str]] = []
            scan_skipped: list[set[str]] = []

            def guarded_read(path_self: Path):
                if pkg_tid and threading.get_ident() == pkg_tid[0] and path_self == f1:
                    raise PermissionError(13, "pkg read denied")
                return orig_read_bytes(path_self)

            def pkg_worker() -> None:
                pkg_tid.append(threading.get_ident())
                barrier.wait(timeout=10)
                d._package_portable_files(["rules/pkg_fail.md"])
                pkg_skipped.append(set(d._last_package_skipped_paths))

            def scan_worker() -> None:
                barrier.wait(timeout=10)
                d._get_local_portable_manifest(include_skills=False)
                scan_skipped.append(set(d._last_package_skipped_paths))

            with mock.patch.object(Path, "read_bytes", autospec=True, side_effect=guarded_read):
                t1 = threading.Thread(target=pkg_worker)
                t2 = threading.Thread(target=scan_worker)
                t1.start()
                t2.start()
                t1.join(15)
                t2.join(15)

            self.assertEqual(pkg_skipped, [{"rules/pkg_fail.md"}])
            self.assertEqual(scan_skipped, [set()])

    def test_bidirectional_simultaneous_sync_no_deadlock(self) -> None:
        """(c) 兩台 daemon 同時互相同步（各自同時當 client 與 server）不得死結。"""
        with tempfile.TemporaryDirectory() as td_a, tempfile.TemporaryDirectory() as td_b:
            root_a = Path(td_a).resolve()
            root_b = Path(td_b).resolve()
            (root_a / "rules").mkdir(parents=True, exist_ok=True)
            (root_b / "rules").mkdir(parents=True, exist_ok=True)
            (root_a / "rules" / "from_a.md").write_bytes(b"a\n")
            (root_b / "rules" / "from_b.md").write_bytes(b"b\n")

            node_a = _make_node(root_a, "NODEA111")
            node_b = _make_node(root_b, "NODEB222")
            node_a.pairing_mgr.approve_device("NODEB222", "peer-b")
            node_b.pairing_mgr.approve_device("NODEA111", "peer-a")

            la = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            lb = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            la.bind(("127.0.0.1", 0))
            lb.bind(("127.0.0.1", 0))
            la.listen()
            lb.listen()
            pa = la.getsockname()[1]
            pb = lb.getsockname()[1]

            def serve(srv: MeshDaemon, sock: socket.socket) -> None:
                conn, addr = sock.accept()
                try:
                    srv._handle_sync_client(conn, addr)
                finally:
                    sock.close()

            sa = threading.Thread(target=serve, args=(node_a, la), daemon=True)
            sb = threading.Thread(target=serve, args=(node_b, lb), daemon=True)
            sa.start()
            sb.start()

            barrier = threading.Barrier(2)
            res: list[bool] = []

            def client(cli: MeshDaemon, port: int, fp: str) -> None:
                barrier.wait(timeout=10)
                res.append(bool(cli.sync_with_peer("127.0.0.1", port, fp)))

            ca = threading.Thread(target=client, args=(node_a, pb, "NODEB222"))
            cb = threading.Thread(target=client, args=(node_b, pa, "NODEA111"))
            ca.start()
            cb.start()
            ca.join(15)
            cb.join(15)
            sa.join(15)
            sb.join(15)

            self.assertFalse(ca.is_alive() or cb.is_alive(), "雙向互相同步發生死結")
            self.assertEqual(res, [True, True])

    def test_last_sync_stats_snapshot_atomic_during_concurrent_scans(self) -> None:
        """(d) 掃描中途讀取 last_sync_stats 不得出現計數與清單長度不一致的中間狀態。"""
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            root = Path(td).resolve()
            rules = root / "rules"
            rules.mkdir(parents=True, exist_ok=True)
            for i in range(6):
                (rules / f"s_{i}.md").write_bytes(f"s_{i}\n".encode("utf-8"))
            d = _make_node(root, "ATOM1111")

            stop = threading.Event()
            inconsistent: list[tuple[int, int]] = []
            orig_read_bytes = Path.read_bytes
            tid_limit: dict[int, int] = {}

            def guarded_read(path_self: Path):
                lim = tid_limit.get(threading.get_ident(), 0)
                if path_self.parent == rules and int(path_self.stem.split("_")[1]) < lim:
                    raise PermissionError(13, "denied")
                return orig_read_bytes(path_self)

            def scanner(lim: int) -> None:
                tid_limit[threading.get_ident()] = lim
                for _ in range(15):
                    if stop.is_set():
                        break
                    d._get_local_portable_manifest(include_skills=False)

            def observer() -> None:
                while not stop.is_set():
                    snap = dict(d.last_sync_stats)
                    cnt = snap.get("source_unreadable", 0)
                    files_len = len(snap.get("source_unreadable_files", []))
                    if cnt != files_len:
                        inconsistent.append((cnt, files_len))

            with mock.patch.object(Path, "read_bytes", autospec=True, side_effect=guarded_read):
                obs = threading.Thread(target=observer, daemon=True)
                obs.start()
                workers = [threading.Thread(target=scanner, args=((i % 4) + 1,)) for i in range(6)]
                for w in workers:
                    w.start()
                for w in workers:
                    w.join(20)
                stop.set()
                obs.join(5)

            self.assertEqual(inconsistent, [], f"觀察到不一致中間狀態: {inconsistent[:5]}")

    def test_concurrent_scans_preserve_perf02_cache_and_pending_recovery(self) -> None:
        """(e) 多執行緒並行掃描下，BUG-11 pending 恢復與 PERF-02 快取仍正確運作。"""
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            root = Path(td).resolve()
            rules = root / "rules"
            rules.mkdir(parents=True, exist_ok=True)
            p = rules / "pend.md"
            p.write_bytes(b"pending_ok\n")
            d = _make_node(root, "PERF1111")
            sha = hashlib.sha256(b"pending_ok\n").hexdigest()[:16]
            d._save_vector_clocks(
                {"rules/pend.md": {"sha256": "", "vc": {}, "pending": {"sha256": sha, "vc": {"PEER2222": 4}, "previous_missing": True}}},
                must_exist=False,
            )

            barrier = threading.Barrier(4)
            mfs: list[dict] = []

            def worker() -> None:
                barrier.wait(timeout=10)
                mfs.append(d._get_local_portable_manifest(include_skills=False))

            threads = [threading.Thread(target=worker) for _ in range(4)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(15)

            self.assertEqual(len(mfs), 4)
            for mf in mfs:
                self.assertEqual(mf["rules/pend.md"]["vc"], {"PEER2222": 4})


if __name__ == "__main__":
    unittest.main()
