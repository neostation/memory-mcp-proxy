#!/usr/bin/env python3
"""BUG-14 五原語故障掃描與子行程全崩潰點掃描測試。"""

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
from mesh.daemon import MeshDaemon


def _make_daemon(root: Path, fp: str = "LOCAL111") -> MeshDaemon:
    sec = root / "security"
    mem = root / "memory"
    skills = root / "skills"
    for p in (sec, mem, skills):
        p.mkdir(parents=True, exist_ok=True)
    return MeshDaemon(
        cluster_token=b"test_bug14_sweep_token",
        security_root=sec,
        memory_root=mem,
        skills_root=skills,
        agents_root=root,
        local_fingerprint=fp,
    )


def _check_pre_recovery_invariant(
    tc: unittest.TestCase,
    root: Path,
    dest: Path,
    d: MeshDaemon,
    rel: str,
    allowed_contents: tuple[bytes, ...],
    ctx: str,
) -> None:
    clocks = d._load_vector_clocks()
    rec = clocks.get(rel) or {}
    if dest.exists():
        pre_disk = dest.read_bytes()
    else:
        disps = list(dest.parent.glob(f".{dest.name}.mesh-disp-*.tmp"))
        if not disps:
            # 新檔尚未安裝前若崩潰，目標與 disp 皆不存在，此時應無已生效 sha 或有 pending
            tc.assertTrue(rec.get("sha256", "") == "" or "pending" in rec, f"{ctx}: 目標與 disp 皆不存在卻有已生效 sha: {rec}")
            return
        tc.assertEqual(len(disps), 1, f"{ctx}: 發現多個 disp: {disps}")
        pre_disk = disps[0].read_bytes()
    tc.assertIn(pre_disk, allowed_contents, f"{ctx}: pre_disk={pre_disk!r}")
    if "pending" not in rec:
        tc.assertEqual(rec.get("sha256"), hashlib.sha256(pre_disk).hexdigest()[:16], f"{ctx}: rec={rec}")


class TestBug14CrashSweep(unittest.TestCase):
    def test_five_primitives_before_after_fault_sweep(self) -> None:
        """涵蓋 _link_no_clobber / os.replace / os.unlink / _fsync_dir / os.link 的逐次 before/after/混合故障掃描。"""
        def run_case(fault_plan: dict[int, str]) -> tuple[int, int]:
            with tempfile.TemporaryDirectory() as td:
                root = Path(td).resolve()
                dest = root / "AGENTS.md"
                dest.write_bytes(b"old\n")
                d = _make_daemon(root)
                before = d._get_local_portable_manifest(include_skills=False)["AGENTS.md"]
                old_rec = {"sha256": before["sha256"], "vc": dict(before["vc"])}

                orig_link_nc = mesh_daemon._link_no_clobber
                orig_replace = os.replace
                orig_unlink = os.unlink
                orig_fsync_dir = mesh_daemon._fsync_dir
                orig_os_link = os.link
                seq = [0]
                triggered = [0]

                def wrap(fn):
                    def wrapped(*args, **kwargs):
                        seq[0] += 1
                        idx = seq[0]
                        mode = fault_plan.get(idx)
                        if mode == "before":
                            triggered[0] += 1
                            raise OSError(5, f"before fault #{idx}")
                        res = fn(*args, **kwargs)
                        if mode == "after":
                            triggered[0] += 1
                            raise OSError(5, f"after fault #{idx}")
                        return res
                    return wrapped

                with (
                    mock.patch.object(mesh_daemon, "_link_no_clobber", side_effect=wrap(orig_link_nc)),
                    mock.patch.object(os, "replace", side_effect=wrap(orig_replace)),
                    mock.patch.object(os, "unlink", side_effect=wrap(orig_unlink)),
                    mock.patch.object(mesh_daemon, "_fsync_dir", side_effect=wrap(orig_fsync_dir)),
                    mock.patch.object(os, "link", side_effect=wrap(orig_os_link)),
                ):
                    try:
                        d._apply_portable_with_clock(
                            "AGENTS.md", b"remote\n", {"LOCAL111": 1, "PEER": 5}, old_rec, dest, b"remote\n", lambda fn: fn()
                        )
                    except (OSError, RuntimeError):
                        pass

                _check_pre_recovery_invariant(self, root, dest, d, "AGENTS.md", (b"old\n", b"remote\n"), f"fault_plan={fault_plan}")
                mf = d._get_local_portable_manifest(include_skills=False)
                disk = dest.read_bytes()
                self.assertIn(disk, (b"old\n", b"remote\n"), f"fault_plan={fault_plan}")
                self.assertEqual(list(root.glob(".AGENTS.md.mesh-disp-*.tmp")), [])
                expected_vc = {"LOCAL111": 1, "PEER": 5} if disk == b"remote\n" else before["vc"]
                self.assertEqual(mf["AGENTS.md"]["vc"], expected_vc, f"fault_plan={fault_plan}")
                return seq[0], triggered[0]

        total, _ = run_case({})
        self.assertGreater(total, 4)
        for k in range(1, total + 1):
            for mode in ("before", "after"):
                _, trig = run_case({k: mode})
                self.assertGreater(trig, 0, f"k={k}, mode={mode} 未觸發")
        for k in range(1, total):
            for m1, m2 in (("after", "before"), ("before", "after"), ("after", "after")):
                _, trig = run_case({k: m1, k + 1: m2})
                self.assertGreater(trig, 0, f"k={k}, modes={(m1, m2)} 未觸發")

    def test_subprocess_full_crash_point_sweep_existing_and_new(self) -> None:
        """子行程全崩潰點掃描：對五原語合併計數，第 k 次呼叫後 os._exit(42)（涵蓋既有檔與新檔）。"""
        for scenario in ("existing", "new"):
            k = 1
            while True:
                with self.subTest(scenario=scenario, k=k), tempfile.TemporaryDirectory() as td:
                    root = Path(td).resolve()
                    dest = root / "AGENTS.md"
                    d = _make_daemon(root)
                    if scenario == "existing":
                        dest.write_bytes(b"old\n")
                        before = d._get_local_portable_manifest(include_skills=False)["AGENTS.md"]
                        old_rec = {"sha256": before["sha256"], "vc": dict(before["vc"])}
                        allowed = (b"old\n", b"remote\n")
                    else:
                        old_rec = None
                        allowed = (b"remote\n",)

                    marker = root / f"crash_{scenario}_{k}.flag"
                    child_script = "\n".join([
                        "import os, sys",
                        "from pathlib import Path",
                        "from unittest import mock",
                        f"sys.path.insert(0, {str(REPO_ROOT)!r})",
                        "import mesh.daemon as md",
                        f"root = Path({str(root)!r})",
                        "d = md.MeshDaemon(",
                        "    cluster_token=b'test_bug14_sweep_token',",
                        "    security_root=root / 'security',",
                        "    memory_root=root / 'memory',",
                        "    skills_root=root / 'skills',",
                        "    agents_root=root,",
                        "    local_fingerprint='LOCAL111',",
                        ")",
                        f"old_rec = {old_rec!r}",
                        "dest = root / 'AGENTS.md'",
                        f"marker = Path({str(marker)!r})",
                        f"target_k = {k}",
                        "seq = [0]",
                        "def wrap(fn):",
                        "    def inner(*a, **kw):",
                        "        res = fn(*a, **kw)",
                        "        seq[0] += 1",
                        "        if seq[0] == target_k:",
                        "            marker.write_bytes(b'1')",
                        "            os._exit(42)",
                        "        return res",
                        "    return inner",
                        "with (",
                        "    mock.patch.object(md, '_link_no_clobber', side_effect=wrap(md._link_no_clobber)),",
                        "    mock.patch.object(os, 'replace', side_effect=wrap(os.replace)),",
                        "    mock.patch.object(os, 'unlink', side_effect=wrap(os.unlink)),",
                        "    mock.patch.object(md, '_fsync_dir', side_effect=wrap(md._fsync_dir)),",
                        "    mock.patch.object(os, 'link', side_effect=wrap(os.link)),",
                        "):",
                        "    d._apply_portable_with_clock('AGENTS.md', b'remote\\n', {'LOCAL111': 1, 'PEER': 5}, old_rec, dest, b'remote\\n', lambda fn: fn())",
                    ])
                    proc = subprocess.run([sys.executable, "-c", child_script], capture_output=True, text=True)
                    if not marker.exists():
                        self.assertEqual(proc.returncode, 0, f"未觸發掛點卻失敗: stderr={proc.stderr}")
                        self.assertGreater(k, 4, f"{scenario} 至少應有 >4 個崩潰點")
                        break

                    self.assertEqual(proc.returncode, 42, f"stderr={proc.stderr}")
                    self.assertNotIn("Traceback", proc.stderr)
                    _check_pre_recovery_invariant(self, root, dest, d, "AGENTS.md", allowed, f"{scenario} k={k}")
                    mf = d._get_local_portable_manifest(include_skills=False)
                    self.assertEqual(list(root.glob(".AGENTS.md.mesh-disp-*.tmp")), [])
                    if dest.exists():
                        disk = dest.read_bytes()
                        self.assertIn(disk, allowed)
                        if disk == b"remote\n":
                            self.assertEqual(mf["AGENTS.md"]["vc"], {"LOCAL111": 1, "PEER": 5})
                        else:
                            self.assertEqual(mf["AGENTS.md"]["vc"], {"LOCAL111": 1})
                    if scenario == "existing":
                        old_in_dest = dest.exists() and dest.read_bytes() == b"old\n"
                        old_in_backup = any(
                            p.is_file() and p.read_bytes() == b"old\n"
                            for p in (root / "memory" / "backups" / "displaced").rglob("*")
                        )
                        old_in_conflict = any(
                            p.is_file() and p.read_bytes() == b"old\n"
                            for p in root.glob("AGENTS.sync-conflict-*-LOCAL*")
                        )
                        self.assertTrue(
                            old_in_dest or old_in_backup or old_in_conflict,
                            f"{scenario} k={k}: 舊版內容遺失",
                        )
                k += 1


if __name__ == "__main__":
    unittest.main()
