#!/usr/bin/env python3
"""BUG-14 方案 A 不覆蓋安裝測試：四種外部寫入情境、子行程崩潰恢復、新檔不覆蓋與 Windows WinError 32。"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import mesh.daemon as mesh_daemon
from mesh.daemon import MeshDaemon, VectorClockConflictError


def _make_daemon(root: Path, fp: str = "LOCAL111") -> MeshDaemon:
    sec = root / "security"
    mem = root / "memory"
    skills = root / "skills"
    for p in (sec, mem, skills):
        p.mkdir(parents=True, exist_ok=True)
    return MeshDaemon(
        cluster_token=b"test_bug14_token",
        security_root=sec,
        memory_root=mem,
        skills_root=skills,
        agents_root=root,
        local_fingerprint=fp,
    )


class TestBug14NoClobber(unittest.TestCase):
    def test_inplace_write_after_check_preserves_user_and_writes_conflict(self) -> None:
        """情境 1：檢查後、displace 前使用者原地寫入，不得覆蓋使用者內容且遠端存為衝突副本。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            dest = root / "rules" / "a.md"
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(b"v0\n")
            d = _make_daemon(root)
            d._get_local_portable_manifest(include_skills=False)
            old_rec = d._load_vector_clocks()["rules/a.md"]

            def apply_with_inplace(fn):
                with open(dest, "r+b") as f:
                    f.seek(0)
                    f.write(b"user_inplace\n")
                    f.truncate()
                fn()

            with self.assertRaises(VectorClockConflictError):
                d._apply_portable_with_clock(
                    "rules/a.md", b"remote\n", {"PEER2222": 2}, old_rec, dest, b"remote\n", apply_with_inplace
                )
            self.assertEqual(dest.read_bytes(), b"user_inplace\n")

    def test_atomic_rename_after_check_preserves_user(self) -> None:
        """情境 2：檢查後、displace 前使用者原子改名儲存，不得覆蓋使用者內容。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            dest = root / "rules" / "b.md"
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(b"v0\n")
            d = _make_daemon(root)
            d._get_local_portable_manifest(include_skills=False)
            old_rec = d._load_vector_clocks()["rules/b.md"]

            def apply_with_atomic(fn):
                u_tmp = root / "rules" / ".u_tmp"
                u_tmp.write_bytes(b"user_atomic\n")
                os.replace(u_tmp, dest)
                fn()

            with self.assertRaises(VectorClockConflictError):
                d._apply_portable_with_clock(
                    "rules/b.md", b"remote\n", {"PEER2222": 2}, old_rec, dest, b"remote\n", apply_with_atomic
                )
            self.assertEqual(dest.read_bytes(), b"user_atomic\n")

    @unittest.skipIf(sys.platform == "win32", "Windows 不允許對已開啟控制代碼的檔案執行 os.replace")
    def test_open_handle_writes_to_displaced_before_unlink_preserves_user(self) -> None:
        """情境 3：經已開啟的檔案控制代碼寫入 disp（刪除 disp 前被改動），必須保留使用者內容。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            dest = root / "rules" / "c.md"
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(b"v0\n")
            d = _make_daemon(root)
            d._get_local_portable_manifest(include_skills=False)
            old_rec = d._load_vector_clocks()["rules/c.md"]

            orig_link = mesh_daemon._link_no_clobber

            with open(dest, "r+b") as open_fh:
                def write_during_link(src, dst):
                    orig_link(src, dst)
                    if Path(dst) == dest:
                        open_fh.seek(0)
                        open_fh.write(b"user_via_fd\n")
                        open_fh.truncate()
                        open_fh.flush()

                with mock.patch.object(mesh_daemon, "_link_no_clobber", side_effect=write_during_link):
                    d._apply_portable_with_clock(
                        "rules/c.md", b"remote\n", {"PEER2222": 2}, old_rec, dest, b"remote\n", lambda fn: fn()
                    )

            preserved = (
                [p for p in (root / "rules").glob("c.sync-conflict-*") if p.read_bytes() == b"user_via_fd\n"]
                + [p for p in (root / "memory" / "backups" / "displaced").rglob("*") if p.is_file() and p.read_bytes() == b"user_via_fd\n"]
            )
            self.assertTrue(preserved or dest.read_bytes() == b"user_via_fd\n", "經控制代碼寫入 disp 的內容必須在保留區或衝突副本找回")

    def test_normal_apply_moves_old_content_to_backups_displaced(self) -> None:
        """正常套用後，舊版內容必須出現在 memory_root/backups/displaced/ 且目標目錄無殘留 disp。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            dest = root / "rules" / "norm.md"
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(b"old_version\n")
            d = _make_daemon(root)
            d._get_local_portable_manifest(include_skills=False)
            old_rec = d._load_vector_clocks()["rules/norm.md"]

            d._apply_portable_with_clock(
                "rules/norm.md", b"new_version\n", {"PEER2222": 2}, old_rec, dest, b"new_version\n", lambda fn: fn()
            )
            self.assertEqual(dest.read_bytes(), b"new_version\n")
            self.assertEqual(list((root / "rules").glob("*.mesh-disp-*")), [])
            displaced_files = [
                p for p in (root / "memory" / "backups" / "displaced").rglob("*")
                if p.is_file() and p.read_bytes() == b"old_version\n"
            ]
            self.assertTrue(displaced_files, "舊版內容應出現在 memory_root/backups/displaced/")

    def test_new_file_created_in_gap_not_overwritten(self) -> None:
        """情境 4：遠端新檔安裝前，使用者先於該路徑建立新檔，os.link 遇 FileExistsError 不得覆蓋。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            dest = root / "rules" / "new_one.md"
            dest.parent.mkdir(parents=True, exist_ok=True)
            d = _make_daemon(root)

            def user_creates_first(fn):
                dest.write_bytes(b"user_new\n")
                fn()

            with self.assertRaises(VectorClockConflictError):
                d._apply_portable_with_clock(
                    "rules/new_one.md", b"remote_new\n", {"PEER2222": 1}, None, dest, b"remote_new\n", user_creates_first
                )
            self.assertEqual(dest.read_bytes(), b"user_new\n")

    def test_crash_after_displace_and_after_link_recovers_cleanly(self) -> None:
        """子行程 os._exit(1) 崩潰於移走後與安裝後，下次掃描必須恢復正確且無殘留 disp。"""
        for stage in ("after_displace", "after_link"):
            with self.subTest(stage=stage), tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                dest = root / "rules" / "crash.md"
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(b"old_local\n")
                d = _make_daemon(root)
                d._get_local_portable_manifest(include_skills=False)

                marker = root / f"crashed_{stage}.flag"
                hook_target = "os.replace" if stage == "after_displace" else "mesh.daemon._link_no_clobber"
                orig_expr = "os.replace" if stage == "after_displace" else "md._link_no_clobber"
                child = "\n".join([
                    "import os, sys",
                    "from pathlib import Path",
                    "from unittest import mock",
                    f"sys.path.insert(0, {str(REPO_ROOT)!r})",
                    "import mesh.daemon as md",
                    f"root = Path({str(root)!r})",
                    "d = md.MeshDaemon(",
                    "    cluster_token=b'test_bug14_token',",
                    "    security_root=root / 'security',",
                    "    memory_root=root / 'memory',",
                    "    skills_root=root / 'skills',",
                    "    agents_root=root,",
                    "    local_fingerprint='LOCAL111',",
                    ")",
                    "old_rec = d._load_vector_clocks()['rules/crash.md']",
                    "dest = root / 'rules' / 'crash.md'",
                    f"marker = Path({str(marker)!r})",
                    f"orig = {orig_expr}",
                    "def crash_fn(src, dst, *a, **kw):",
                    "    res = orig(src, dst, *a, **kw)",
                    f"    hit = (Path(src) == dest) if {stage == 'after_displace'!r} else (Path(dst) == dest)",
                    "    if hit:",
                    "        marker.write_bytes(b'1')",
                    "        os._exit(42)",
                    "    return res",
                    f"with mock.patch({hook_target!r}, side_effect=crash_fn):",
                    "    d._apply_portable_with_clock(",
                    "        'rules/crash.md', b'remote_v2\\n', {'PEER2222': 5}, old_rec, dest, b'remote_v2\\n', lambda fn: fn()",
                    "    )",
                ])
                proc = subprocess.run([sys.executable, "-c", child], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 42, f"stderr={proc.stderr}")
                self.assertTrue(marker.exists(), "子行程未觸發預期崩潰掛點")
                self.assertNotIn("Traceback", proc.stderr)
                self.assertNotIn("SyntaxError", proc.stderr)

                mf = d._get_local_portable_manifest(include_skills=False)
                leftover_disp = list((root / "rules").glob("*.mesh-disp-*"))
                self.assertEqual(leftover_disp, [], f"不應殘留 disp 檔: {leftover_disp}")
                if stage == "after_displace":
                    self.assertEqual(dest.read_bytes(), b"old_local\n")
                    self.assertEqual(mf["rules/crash.md"]["vc"], {"LOCAL111": 1})
                else:
                    self.assertEqual(dest.read_bytes(), b"remote_v2\n")
                    self.assertEqual(mf["rules/crash.md"]["vc"], {"PEER2222": 5})

    @unittest.skipUnless(sys.platform == "win32", "WinError 32 僅適用於 Windows")
    def test_windows_open_file_sharing_violation_leaves_dest_untouched(self) -> None:
        """Windows：另一行程開啟 dest 時，套用失敗且 dest 內容未被改動。"""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            dest = root / "rules" / "win_open.md"
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(b"win_local\n")
            d = _make_daemon(root)
            d._get_local_portable_manifest(include_skills=False)
            old_rec = d._load_vector_clocks()["rules/win_open.md"]

            holder = subprocess.Popen(
                [sys.executable, "-c", "import sys, time; f=open(sys.argv[1], 'rb'); print('READY', flush=True); time.sleep(5)", str(dest)],
                stdout=subprocess.PIPE,
                text=True,
            )
            try:
                assert holder.stdout is not None
                holder.stdout.readline()
                with self.assertRaises((PermissionError, VectorClockConflictError)):
                    d._apply_portable_with_clock(
                        "rules/win_open.md", b"remote\n", {"PEER2222": 3}, old_rec, dest, b"remote\n", lambda fn: fn()
                    )
                self.assertEqual(dest.read_bytes(), b"win_local\n")
            finally:
                holder.terminate()
                holder.wait(timeout=5)


if __name__ == "__main__":
    unittest.main()
