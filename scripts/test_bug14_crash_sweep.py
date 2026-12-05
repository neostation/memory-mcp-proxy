#!/usr/bin/env python3
"""BUG-14 五原語故障掃描（既有檔/新檔/回滾）與子行程全崩潰點掃描測試。"""

from __future__ import annotations

import hashlib
import json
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


def _assert_existing_preserved(
    tc: unittest.TestCase,
    root: Path,
    dest: Path,
    old_bytes: bytes,
    ctx: str,
) -> None:
    """獨立斷言既有檔保全：舊版內容必須存在於目標檔、backups/displaced 或 LOCAL 衝突副本。"""
    old_in_dest = dest.exists() and dest.read_bytes() == old_bytes
    old_in_backup = any(
        p.is_file() and p.read_bytes() == old_bytes
        for p in (root / "memory" / "backups" / "displaced").rglob("*")
    )
    old_in_conflict = any(
        p.is_file() and p.read_bytes() == old_bytes
        for p in root.glob("AGENTS.sync-conflict-*-LOCAL*")
    )
    tc.assertTrue(
        old_in_dest or old_in_backup or old_in_conflict,
        f"{ctx}: 既有檔舊版內容遺失（目標、保留區、LOCAL 衝突副本皆無）",
    )


def _assert_strict_clock_contract(
    tc: unittest.TestCase,
    d: MeshDaemon,
    dest: Path,
    rel: str,
    ctx: str,
    *,
    require_settled: bool = False,
    allowed_contents: tuple[bytes, ...] | None = None,
    allow_missing: bool = False,
) -> None:
    """統一嚴格不變條件（僅適用無外部同時編輯的受控案例；所有受控案例無條件執行、不得提前返回）：
    - 若 disp 存在，則必有 pending
    - 若 require_settled=True（恢復後），必無 disp 且必無 pending
    - 無 pending：
      - 若 allow_missing=False（既有檔）：目標檔與時鐘紀錄必須同時存在，不得雙雙遺失
      - 若 allow_missing=True（新檔）：(時鐘有 rel 紀錄) ⇔ (目標檔存在)
      - 存在時：若指定 allowed_contents 則磁碟內容必須屬於 allowed_contents，且紀錄 sha256 == normalize(磁碟內容)[:16]
    - 有 pending：磁碟／disp 內容必須屬於 allowed_contents（若有指定）且 sha ∈ {紀錄 sha（previous_missing 為真時改為「檔案不存在」）, pending.sha256}
    """
    vc_data = (
        json.loads(d.vector_clock_file.read_text(encoding="utf-8"))
        if d.vector_clock_file.exists()
        else {}
    )
    has_rec = rel in vc_data
    rec = vc_data.get(rel) or {}
    disps = list(dest.parent.glob(f".{dest.name}.mesh-disp-*.tmp"))
    if disps:
        tc.assertIn("pending", rec, f"{ctx}: disp 存在但時鐘無 pending: disps={disps}, rec={rec}")
    if require_settled:
        tc.assertEqual(disps, [], f"{ctx}: 恢復後不得殘留 disp: {disps}")
        tc.assertNotIn("pending", rec, f"{ctx}: 恢復後不得殘留 pending: {rec}")

    def _norm_sha(raw: bytes) -> str:
        return hashlib.sha256(mesh_daemon._normalize_portable_bytes_for_sync(rel, raw)).hexdigest()[:16]

    if "pending" not in rec:
        if not allow_missing:
            tc.assertTrue(dest.exists(), f"{ctx}: 既有檔無 pending 時目標檔不得遺失")
            tc.assertTrue(has_rec, f"{ctx}: 既有檔無 pending 時時鐘紀錄不得遺失")
        else:
            tc.assertEqual(
                has_rec,
                dest.exists(),
                f"{ctx}: 無 pending 時 (時鐘有紀錄={has_rec}) != (目標檔存在={dest.exists()})",
            )
        if dest.exists():
            raw = dest.read_bytes()
            if allowed_contents is not None:
                tc.assertIn(raw, allowed_contents, f"{ctx}: 無 pending 時磁碟內容不在允許集合: {raw!r}")
            disk_sha = _norm_sha(raw)
            tc.assertEqual(rec.get("sha256"), disk_sha, f"{ctx}: 無 pending 但 sha 不符: rec={rec}, disk_sha={disk_sha}")
        return

    pend = rec["pending"]
    prev_missing = bool(pend.get("previous_missing"))
    allowed_shas = {pend.get("sha256")} if prev_missing else {rec.get("sha256"), pend.get("sha256")}
    if dest.exists():
        raw = dest.read_bytes()
        if allowed_contents is not None:
            tc.assertIn(raw, allowed_contents, f"{ctx}: 有 pending 時磁碟內容不在允許集合: {raw!r}")
        disk_sha = _norm_sha(raw)
        tc.assertIn(disk_sha, allowed_shas, f"{ctx}: 有 pending 但磁碟 sha={disk_sha} 不在允許集合 {allowed_shas}")
    elif disps:
        tc.assertEqual(len(disps), 1, f"{ctx}: 發現多個 disp: {disps}")
        disp_raw = disps[0].read_bytes()
        if allowed_contents is not None:
            tc.assertIn(disp_raw, allowed_contents, f"{ctx}: 有 pending 時 disp 內容不在允許集合: {disp_raw!r}")
        disp_sha = _norm_sha(disp_raw)
        tc.assertIn(disp_sha, allowed_shas, f"{ctx}: 有 pending 但 disp sha={disp_sha} 不在允許集合 {allowed_shas}")
    else:
        tc.assertTrue(
            prev_missing and allow_missing,
            f"{ctx}: 有 pending 且目標與 disp 皆不存在，但非合法新檔前狀態: prev_missing={prev_missing}, allow_missing={allow_missing}",
        )


class TestBug14CrashSweep(unittest.TestCase):
    def test_five_primitives_before_after_fault_sweep(self) -> None:
        """涵蓋五原語對「既有檔」與「新檔」的逐次 before/after/混合故障掃描，並斷言每次注入皆失敗且未回報成功。"""
        for scenario in ("existing", "new"):
            def run_case(fault_plan: dict[int, str], sc: str = scenario) -> tuple[int, set[int], set[int]]:
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td).resolve()
                    dest = root / "AGENTS.md"
                    d = _make_daemon(root)
                    if sc == "existing":
                        dest.write_bytes(b"old\n")
                        before = d._get_local_portable_manifest(include_skills=False)["AGENTS.md"]
                        old_rec = {"sha256": before["sha256"], "vc": dict(before["vc"])}
                        allowed = (b"old\n", b"remote\n")
                    else:
                        old_rec = None
                        allowed = (b"remote\n",)

                    orig_link_nc = mesh_daemon._link_no_clobber
                    orig_replace = os.replace
                    orig_unlink = os.unlink
                    orig_fsync_dir = mesh_daemon._fsync_dir
                    orig_os_link = os.link
                    seq = [0]
                    first_triggered = [False]
                    post_first_indices: set[int] = set()
                    triggered_keys: set[int] = set()

                    def wrap(fn):
                        def wrapped(*args, **kwargs):
                            seq[0] += 1
                            idx = seq[0]
                            if first_triggered[0]:
                                post_first_indices.add(idx)
                            mode = fault_plan.get(idx)
                            if mode == "before":
                                triggered_keys.add(idx)
                                first_triggered[0] = True
                                raise OSError(5, f"before fault #{idx}")
                            res = fn(*args, **kwargs)
                            if mode == "after":
                                triggered_keys.add(idx)
                                first_triggered[0] = True
                                raise OSError(5, f"after fault #{idx}")
                            return res
                        return wrapped

                    raised = False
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
                            raised = True

                    if fault_plan:
                        self.assertTrue(raised, f"{sc} fault_plan={fault_plan} 注入失敗卻未拋出")
                    _assert_strict_clock_contract(
                        self, d, dest, "AGENTS.md", f"{sc} fault_plan={fault_plan} pre",
                        allowed_contents=allowed, allow_missing=(sc == "new"),
                    )
                    mf = d._get_local_portable_manifest(include_skills=False)
                    _assert_strict_clock_contract(
                        self, d, dest, "AGENTS.md", f"{sc} fault_plan={fault_plan} post",
                        require_settled=True, allowed_contents=allowed, allow_missing=(sc == "new"),
                    )
                    if sc == "existing":
                        _assert_existing_preserved(self, root, dest, b"old\n", f"{sc} fault_plan={fault_plan}")
                    self.assertEqual(list(root.glob(".AGENTS.md.mesh-disp-*.tmp")), [])
                    if dest.exists():
                        disk = dest.read_bytes()
                        self.assertIn(disk, allowed, f"{sc} fault_plan={fault_plan}")
                        expected_vc = {"LOCAL111": 1, "PEER": 5} if disk == b"remote\n" else {"LOCAL111": 1}
                        self.assertEqual(mf["AGENTS.md"]["vc"], expected_vc, f"{sc} fault_plan={fault_plan}")
                    return seq[0], triggered_keys, post_first_indices

            total, _, _ = run_case({})
            self.assertGreater(total, 3)
            for k in range(1, total + 1):
                for mode in ("before", "after"):
                    _, trig, _ = run_case({k: mode})
                    self.assertEqual(trig, {k}, f"{scenario} k={k}, mode={mode} 未觸發")

            reachable_pairs = 0
            unreachable_pairs = 0
            for i in range(1, total):
                for m1 in ("before", "after"):
                    _, _, post_first = run_case({i: m1})
                    for j in range(i + 1, total + 1):
                        for m2 in ("before", "after"):
                            if j in post_first:
                                reachable_pairs += 1
                                _, trig, _ = run_case({i: m1, j: m2})
                                self.assertEqual(
                                    trig,
                                    {i, j},
                                    f"{scenario} 可達組合 i={i}, j={j}, modes={(m1, m2)} 未兩點皆觸發: {trig}",
                                )
                            else:
                                unreachable_pairs += 1
                                with self.subTest(
                                    scenario=scenario,
                                    i=i,
                                    j=j,
                                    modes=(m1, m2),
                                    skipped_unreachable=True,
                                ):
                                    pass
            expected_total_pairs = (total * (total - 1) // 2) * 4
            self.assertEqual(reachable_pairs + unreachable_pairs, expected_total_pairs)
            self.assertGreater(reachable_pairs, 0, f"{scenario} 至少應有一組可達混合故障")

    def test_rollback_path_fault_and_crash_sweep(self) -> None:
        """驅動回滾路徑（replace 後拋錯），對既有檔與新檔逐點注入回滾原語故障與子行程崩潰。"""
        for scenario in ("existing", "new"):
            # 先量測觸發 rollback 時共有幾次原語呼叫
            def run_rb(fail_at: int | None, mode: str = "before", sc: str = scenario) -> int:
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td).resolve()
                    dest = root / "AGENTS.md"
                    d = _make_daemon(root)
                    if sc == "existing":
                        dest.write_bytes(b"old\n")
                        before = d._get_local_portable_manifest(include_skills=False)["AGENTS.md"]
                        old_rec = {"sha256": before["sha256"], "vc": dict(before["vc"])}
                        allowed = (b"old\n", b"remote\n")
                    else:
                        old_rec = None
                        allowed = (b"remote\n",)

                    orig_link_nc = mesh_daemon._link_no_clobber
                    orig_replace = os.replace
                    orig_unlink = os.unlink
                    orig_fsync_dir = mesh_daemon._fsync_dir
                    orig_os_link = os.link
                    in_rb = [False]
                    seq = [0]
                    rb_injected_count = [0]

                    def wrap(fn):
                        def wrapped(*args, **kwargs):
                            if in_rb[0]:
                                seq[0] += 1
                                if fail_at is not None and seq[0] == fail_at:
                                    rb_injected_count[0] += 1
                                    if mode == "before":
                                        raise OSError(5, f"rb_injected_fault before #{fail_at}")
                                    res = fn(*args, **kwargs)
                                    raise OSError(5, f"rb_injected_fault after #{fail_at}")
                            return fn(*args, **kwargs)
                        return wrapped

                    def checked_apply(fn):
                        fn()
                        in_rb[0] = True
                        raise OSError(5, "force_rollback_trigger")

                    caught_exc: Exception | None = None
                    with (
                        mock.patch.object(mesh_daemon, "_link_no_clobber", side_effect=wrap(orig_link_nc)),
                        mock.patch.object(os, "replace", side_effect=wrap(orig_replace)),
                        mock.patch.object(os, "unlink", side_effect=wrap(orig_unlink)),
                        mock.patch.object(mesh_daemon, "_fsync_dir", side_effect=wrap(orig_fsync_dir)),
                        mock.patch.object(os, "link", side_effect=wrap(orig_os_link)),
                    ):
                        try:
                            d._apply_portable_with_clock(
                                "AGENTS.md", b"remote\n", {"LOCAL111": 1, "PEER": 5}, old_rec, dest, b"remote\n", checked_apply
                            )
                        except (OSError, RuntimeError) as exc:
                            caught_exc = exc

                    self.assertIsNotNone(caught_exc, f"rb {sc} fail_at={fail_at} 應拋出例外")
                    if fail_at is not None:
                        self.assertEqual(rb_injected_count[0], 1, f"rb {sc} fail_at={fail_at} 回滾注入點應觸發 1 次")
                        self.assertIn("rb_injected_fault", str(caught_exc), f"rb {sc} fail_at={fail_at} 應觀察到回滾注入例外，實際={caught_exc!r}")
                    else:
                        self.assertIn("force_rollback_trigger", str(caught_exc))
                    _assert_strict_clock_contract(
                        self, d, dest, "AGENTS.md", f"rb {sc} fail_at={fail_at} pre",
                        allowed_contents=allowed, allow_missing=(sc == "new"),
                    )
                    d._get_local_portable_manifest(include_skills=False)
                    _assert_strict_clock_contract(
                        self, d, dest, "AGENTS.md", f"rb {sc} fail_at={fail_at} post",
                        require_settled=True, allowed_contents=allowed, allow_missing=(sc == "new"),
                    )
                    if sc == "existing":
                        _assert_existing_preserved(self, root, dest, b"old\n", f"rb {sc} fail_at={fail_at}")
                    self.assertEqual(list(root.glob(".AGENTS.md.mesh-disp-*.tmp")), [])
                    return seq[0]

            rb_total = run_rb(None)
            self.assertGreater(rb_total, 0)
            for k in range(1, rb_total + 1):
                for mode in ("before", "after"):
                    run_rb(k, mode)

            # 回滾路徑子行程崩潰掃描：強制進入 rollback 後，僅對 rollback 階段原語計數並 os._exit(42)
            k = 1
            while True:
                with self.subTest(rb_crash_scenario=scenario, k=k), tempfile.TemporaryDirectory() as td:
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

                    marker = root / f"rb_crash_{scenario}_{k}.flag"
                    child_script = "\n".join([
                        "import os, sys",
                        "from pathlib import Path",
                        "from unittest import mock",
                        f"sys.path.insert(0, {str(REPO_ROOT)!r})",
                        "import mesh.daemon as md",
                        f"root = Path({str(root)!r})",
                        "d = md.MeshDaemon(",
                        "    cluster_token=b'test_bug14_rb_sweep_token',",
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
                        "in_rb = [False]",
                        "seq = [0]",
                        "def wrap(fn):",
                        "    def inner(*a, **kw):",
                        "        res = fn(*a, **kw)",
                        "        if in_rb[0]:",
                        "            seq[0] += 1",
                        "            if seq[0] == target_k:",
                        "                marker.write_bytes(b'rollback')",
                        "                os._exit(42)",
                        "        return res",
                        "    return inner",
                        "def checked_apply(fn):",
                        "    fn()",
                        "    in_rb[0] = True",
                        "    raise OSError(5, 'force_rollback_trigger')",
                        "with (",
                        "    mock.patch.object(md, '_link_no_clobber', side_effect=wrap(md._link_no_clobber)),",
                        "    mock.patch.object(os, 'replace', side_effect=wrap(os.replace)),",
                        "    mock.patch.object(os, 'unlink', side_effect=wrap(os.unlink)),",
                        "    mock.patch.object(md, '_fsync_dir', side_effect=wrap(md._fsync_dir)),",
                        "    mock.patch.object(os, 'link', side_effect=wrap(os.link)),",
                        "):",
                        "    try:",
                        "        d._apply_portable_with_clock('AGENTS.md', b'remote\\n', {'LOCAL111': 1, 'PEER': 5}, old_rec, dest, b'remote\\n', checked_apply)",
                        "    except OSError:",
                        "        pass",
                    ])
                    proc = subprocess.run([sys.executable, "-c", child_script], capture_output=True, text=True, timeout=30)
                    if not marker.exists():
                        self.assertEqual(proc.returncode, 0, f"rb_crash 最後一個 k={k} 應正常結束: stderr={proc.stderr}")
                        self.assertGreater(k, 1, f"rb_crash {scenario} 至少應有 >=1 個回滾崩潰點")
                        _assert_strict_clock_contract(
                            self, d, dest, "AGENTS.md", f"rb_crash end {scenario} k={k} pre",
                            allowed_contents=allowed, allow_missing=(scenario == "new"),
                        )
                        d._get_local_portable_manifest(include_skills=False)
                        _assert_strict_clock_contract(
                            self, d, dest, "AGENTS.md", f"rb_crash end {scenario} k={k} post",
                            require_settled=True, allowed_contents=allowed, allow_missing=(scenario == "new"),
                        )
                        if scenario == "existing":
                            _assert_existing_preserved(self, root, dest, b"old\n", f"rb_crash end {scenario} k={k}")
                        self.assertEqual(list(root.glob(".AGENTS.md.mesh-disp-*.tmp")), [])
                        break

                    self.assertEqual(proc.returncode, 42, f"stderr={proc.stderr}")
                    self.assertEqual(marker.read_bytes(), b"rollback")
                    self.assertNotIn("Traceback", proc.stderr)
                    _assert_strict_clock_contract(
                        self, d, dest, "AGENTS.md", f"rb_crash {scenario} k={k} pre",
                        allowed_contents=allowed, allow_missing=(scenario == "new"),
                    )
                    d._get_local_portable_manifest(include_skills=False)
                    _assert_strict_clock_contract(
                        self, d, dest, "AGENTS.md", f"rb_crash {scenario} k={k} post",
                        require_settled=True, allowed_contents=allowed, allow_missing=(scenario == "new"),
                    )
                    self.assertEqual(list(root.glob(".AGENTS.md.mesh-disp-*.tmp")), [])
                    if scenario == "existing":
                        _assert_existing_preserved(self, root, dest, b"old\n", f"rb_crash {scenario} k={k}")
                k += 1

    def test_subprocess_full_crash_point_sweep_existing_and_new(self) -> None:
        """子行程全崩潰點掃描：對五原語合併計數，第 k 次呼叫後 os._exit(42)，最後一個 k 正常結束。"""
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
                    proc = subprocess.run([sys.executable, "-c", child_script], capture_output=True, text=True, timeout=30)
                    if not marker.exists():
                        # 最後一個 k：未觸發掛點，子行程必須正常結束且結果正確
                        self.assertEqual(proc.returncode, 0, f"最後一個 k={k} 應正常結束: stderr={proc.stderr}")
                        self.assertEqual(dest.read_bytes(), b"remote\n")
                        _assert_strict_clock_contract(
                            self, d, dest, "AGENTS.md", f"crash end {scenario} k={k} pre",
                            allowed_contents=allowed, allow_missing=(scenario == "new"),
                        )
                        mf = d._get_local_portable_manifest(include_skills=False)
                        _assert_strict_clock_contract(
                            self, d, dest, "AGENTS.md", f"crash end {scenario} k={k} post",
                            require_settled=True, allowed_contents=allowed, allow_missing=(scenario == "new"),
                        )
                        if scenario == "existing":
                            _assert_existing_preserved(self, root, dest, b"old\n", f"crash end {scenario} k={k}")
                        self.assertEqual(mf["AGENTS.md"]["vc"], {"LOCAL111": 1, "PEER": 5})
                        self.assertEqual(list(root.glob(".AGENTS.md.mesh-disp-*.tmp")), [])
                        self.assertGreater(k, 4, f"{scenario} 至少應有 >4 個崩潰點")
                        break

                    self.assertEqual(proc.returncode, 42, f"stderr={proc.stderr}")
                    self.assertNotIn("Traceback", proc.stderr)
                    _assert_strict_clock_contract(
                        self, d, dest, "AGENTS.md", f"{scenario} k={k} pre",
                        allowed_contents=allowed, allow_missing=(scenario == "new"),
                    )
                    mf = d._get_local_portable_manifest(include_skills=False)
                    _assert_strict_clock_contract(
                        self, d, dest, "AGENTS.md", f"{scenario} k={k} post",
                        require_settled=True, allowed_contents=allowed, allow_missing=(scenario == "new"),
                    )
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

    def test_sync_entry_per_point_and_rollback_failure_reporting(self) -> None:
        """透過同步入口 _unpack_portable_files_server 逐點注入安裝路徑與回滾路徑故障，斷言失敗回報與時鐘安全。"""
        import base64
        import hashlib
        import io
        import json
        import zipfile

        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AGENTS.md", b"remote\n")
        b64_pkg = base64.b64encode(buf.getvalue()).decode("ascii")
        new_sha = hashlib.sha256(b"remote\n").hexdigest()[:16]

        for scenario in ("existing", "new"):
            allowed = (b"old\n", b"remote\n") if scenario == "existing" else (b"remote\n",)

            def run_entry_install(fail_at: int | None, mode: str = "before") -> tuple[int, set[int]]:
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td).resolve()
                    dest = root / "AGENTS.md"
                    d = _make_daemon(root)
                    if scenario == "existing":
                        dest.write_bytes(b"old\n")
                        d._get_local_portable_manifest(include_skills=False)

                    orig_link_nc = mesh_daemon._link_no_clobber
                    orig_replace = os.replace
                    orig_unlink = os.unlink
                    orig_fsync_dir = mesh_daemon._fsync_dir
                    orig_os_link = os.link
                    seq = [0]
                    triggered: set[int] = set()

                    def wrap(fn):
                        def wrapped(*args, **kwargs):
                            seq[0] += 1
                            idx = seq[0]
                            if fail_at is not None and idx == fail_at:
                                triggered.add(idx)
                                if mode == "before":
                                    raise OSError(5, f"entry install before #{idx}")
                                res = fn(*args, **kwargs)
                                raise OSError(5, f"entry install after #{idx}")
                            return fn(*args, **kwargs)
                        return wrapped

                    with (
                        mock.patch.object(mesh_daemon, "_link_no_clobber", side_effect=wrap(orig_link_nc)),
                        mock.patch.object(os, "replace", side_effect=wrap(orig_replace)),
                        mock.patch.object(os, "unlink", side_effect=wrap(orig_unlink)),
                        mock.patch.object(mesh_daemon, "_fsync_dir", side_effect=wrap(orig_fsync_dir)),
                        mock.patch.object(os, "link", side_effect=wrap(orig_os_link)),
                    ):
                        report = d._unpack_portable_files_server(
                            b64_pkg,
                            updated_vcs={"AGENTS.md": {"LOCAL111": 1, "PEER": 5}},
                            return_details=True,
                        )

                    if fail_at is not None:
                        self.assertEqual(triggered, {fail_at}, f"entry {scenario} fail_at={fail_at} mode={mode} 未觸發")
                        self.assertEqual(report["applied"], 0, f"entry {scenario} fail_at={fail_at} 不應 applied")
                        self.assertEqual(report["failed_count"], 1, f"entry {scenario} fail_at={fail_at} 應 failed_count=1")
                        _assert_strict_clock_contract(
                            self,
                            d,
                            dest,
                            "AGENTS.md",
                            ctx=f"entry {scenario} k={fail_at} pre",
                            allowed_contents=allowed,
                            allow_missing=(scenario == "new"),
                        )
                        d._get_local_portable_manifest(include_skills=False)
                        _assert_strict_clock_contract(
                            self,
                            d,
                            dest,
                            "AGENTS.md",
                            ctx=f"entry {scenario} k={fail_at} post",
                            require_settled=True,
                            allowed_contents=allowed,
                            allow_missing=(scenario == "new"),
                        )
                        if scenario == "existing":
                            _assert_existing_preserved(self, root, dest, b"old\n", f"entry {scenario} k={fail_at}")
                        self.assertEqual(list(root.glob(".AGENTS.md.mesh-disp-*.tmp")), [])
                    else:
                        self.assertEqual(report["applied"], 1)
                        self.assertEqual(report["failed_count"], 0)
                        _assert_strict_clock_contract(
                            self,
                            d,
                            dest,
                            "AGENTS.md",
                            ctx=f"entry {scenario} baseline post",
                            require_settled=True,
                            allowed_contents=allowed,
                            allow_missing=(scenario == "new"),
                        )
                        if scenario == "existing":
                            _assert_existing_preserved(self, root, dest, b"old\n", f"entry {scenario} baseline")
                    return seq[0], triggered

            total, _ = run_entry_install(None)
            self.assertGreater(total, 3)
            for k in range(1, total + 1):
                for mode in ("before", "after"):
                    run_entry_install(k, mode)

            def run_entry_rb(fail_at: int | None, mode: str = "before") -> int:
                with tempfile.TemporaryDirectory() as td:
                    root = Path(td).resolve()
                    dest = root / "AGENTS.md"
                    d = _make_daemon(root)
                    if scenario == "existing":
                        dest.write_bytes(b"old\n")
                        d._get_local_portable_manifest(include_skills=False)

                    orig_link_nc = mesh_daemon._link_no_clobber
                    orig_replace = os.replace
                    orig_unlink = os.unlink
                    orig_fsync_dir = mesh_daemon._fsync_dir
                    orig_os_link = os.link
                    orig_apply_clock = d._apply_portable_with_clock
                    in_rb = [False]
                    seq = [0]
                    rb_injected = [0]

                    def wrap(fn):
                        def wrapped(*args, **kwargs):
                            if in_rb[0]:
                                seq[0] += 1
                                if fail_at is not None and seq[0] == fail_at:
                                    rb_injected[0] += 1
                                    if mode == "before":
                                        raise OSError(5, f"entry rb_injected before #{fail_at}")
                                    res = fn(*args, **kwargs)
                                    raise OSError(5, f"entry rb_injected after #{fail_at}")
                            return fn(*args, **kwargs)
                        return wrapped

                    def apply_with_forced_rb(rel, normalized, vc, expected_record, dest_file, final_bytes, checked_apply):
                        def forced_checked_apply(fn):
                            checked_apply(fn)
                            in_rb[0] = True
                            raise OSError(5, "force_rollback_trigger")
                        return orig_apply_clock(rel, normalized, vc, expected_record, dest_file, final_bytes, forced_checked_apply)

                    with (
                        mock.patch.object(d, "_apply_portable_with_clock", side_effect=apply_with_forced_rb),
                        mock.patch.object(mesh_daemon, "_link_no_clobber", side_effect=wrap(orig_link_nc)),
                        mock.patch.object(os, "replace", side_effect=wrap(orig_replace)),
                        mock.patch.object(os, "unlink", side_effect=wrap(orig_unlink)),
                        mock.patch.object(mesh_daemon, "_fsync_dir", side_effect=wrap(orig_fsync_dir)),
                        mock.patch.object(os, "link", side_effect=wrap(orig_os_link)),
                    ):
                        report = d._unpack_portable_files_server(
                            b64_pkg,
                            updated_vcs={"AGENTS.md": {"LOCAL111": 1, "PEER": 5}},
                            return_details=True,
                        )

                    self.assertEqual(report["applied"], 0, f"entry rb {scenario} fail_at={fail_at} 不應 applied")
                    self.assertEqual(report["failed_count"], 1, f"entry rb {scenario} fail_at={fail_at} 應 failed_count=1")
                    if fail_at is not None:
                        self.assertEqual(rb_injected[0], 1, f"entry rb {scenario} fail_at={fail_at} 未觸發回滾注入")
                    _assert_strict_clock_contract(
                        self,
                        d,
                        dest,
                        "AGENTS.md",
                        ctx=f"entry rb {scenario} k={fail_at} pre",
                        allowed_contents=allowed,
                        allow_missing=(scenario == "new"),
                    )
                    d._get_local_portable_manifest(include_skills=False)
                    _assert_strict_clock_contract(
                        self,
                        d,
                        dest,
                        "AGENTS.md",
                        ctx=f"entry rb {scenario} k={fail_at} post",
                        require_settled=True,
                        allowed_contents=allowed,
                        allow_missing=(scenario == "new"),
                    )
                    if scenario == "existing":
                        _assert_existing_preserved(self, root, dest, b"old\n", f"entry rb {scenario} k={fail_at}")
                    self.assertEqual(list(root.glob(".AGENTS.md.mesh-disp-*.tmp")), [])
                    return seq[0]

            rb_total = run_entry_rb(None)
            self.assertGreater(rb_total, 0)
            for k in range(1, rb_total + 1):
                for mode in ("before", "after"):
                    run_entry_rb(k, mode)

    def test_clock_new_sha_without_pending_self_check(self) -> None:
        """反向自我測試：驗證無 pending sha 不符、無 pending 紀錄存在而檔案不存在、有 pending 磁碟兩者皆非，皆須失敗。"""
        old_sha = hashlib.sha256(b"old\n").hexdigest()[:16]
        new_sha = hashlib.sha256(b"remote\n").hexdigest()[:16]

        # 1. 無 pending 但 sha 不符
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            dest = root / "AGENTS.md"
            dest.write_bytes(b"old\n")
            d = _make_daemon(root)
            d.vector_clock_file.parent.mkdir(parents=True, exist_ok=True)
            d.vector_clock_file.write_text(
                json.dumps({"AGENTS.md": {"sha256": new_sha, "vc": {"LOCAL111": 2}}}),
                encoding="utf-8",
            )
            with self.assertRaises(AssertionError):
                _assert_strict_clock_contract(self, d, dest, "AGENTS.md", "self_check_sha_mismatch")

        # 2. 無 pending 但紀錄存在而檔案不存在
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            dest = root / "AGENTS.md"
            d = _make_daemon(root)
            d.vector_clock_file.parent.mkdir(parents=True, exist_ok=True)
            d.vector_clock_file.write_text(
                json.dumps({"AGENTS.md": {"sha256": old_sha, "vc": {"LOCAL111": 1}}}),
                encoding="utf-8",
            )
            with self.assertRaises(AssertionError):
                _assert_strict_clock_contract(self, d, dest, "AGENTS.md", "self_check_record_without_file")

        # 3. 有 pending 但磁碟內容兩者皆非
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            dest = root / "AGENTS.md"
            dest.write_bytes(b"corrupted\n")
            d = _make_daemon(root)
            d.vector_clock_file.parent.mkdir(parents=True, exist_ok=True)
            d.vector_clock_file.write_text(
                json.dumps({
                    "AGENTS.md": {
                        "sha256": old_sha,
                        "vc": {"LOCAL111": 1},
                        "pending": {"sha256": new_sha, "vc": {"LOCAL111": 1, "PEER": 5}, "previous_missing": False},
                    }
                }),
                encoding="utf-8",
            )
            with self.assertRaises(AssertionError):
                _assert_strict_clock_contract(self, d, dest, "AGENTS.md", "self_check_pending_bad_disk")

        # 4. 既有檔（allow_missing=False）無 pending 且紀錄與目標皆不存在 → 必敗
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            dest = root / "AGENTS.md"
            d = _make_daemon(root)
            with self.assertRaises(AssertionError):
                _assert_strict_clock_contract(
                    self,
                    d,
                    dest,
                    "AGENTS.md",
                    "self_check_existing_both_missing",
                    allowed_contents=(b"old\n", b"remote\n"),
                    allow_missing=False,
                )

        # 5. 有 pending 但磁碟為非允許第三種內容（即使在 allowed_contents 檢查下）→ 必敗
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            dest = root / "AGENTS.md"
            dest.write_bytes(b"third\n")
            d = _make_daemon(root)
            d.vector_clock_file.parent.mkdir(parents=True, exist_ok=True)
            d.vector_clock_file.write_text(
                json.dumps({"AGENTS.md": {"sha256": old_sha, "vc": {"LOCAL111": 1}}}),
                encoding="utf-8",
            )
            with self.assertRaises(AssertionError):
                _assert_strict_clock_contract(
                    self,
                    d,
                    dest,
                    "AGENTS.md",
                    "self_check_disallowed_content",
                    allowed_contents=(b"old\n", b"remote\n"),
                    allow_missing=False,
                )

    def test_concurrent_external_edit_during_pending_contract(self) -> None:
        """獨立契約測試：pending 期間外部同時編輯改為第三種內容，恢復後必保留使用者內容且時鐘與磁碟一致（無 pending/disp）。"""
        # 1. pending 期間外部改寫目標檔為第三種內容
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            dest = root / "AGENTS.md"
            dest.write_bytes(b"old\n")
            d = _make_daemon(root)
            mf_before = d._get_local_portable_manifest(include_skills=False)["AGENTS.md"]
            old_sha = mf_before["sha256"]
            new_sha = hashlib.sha256(b"remote\n").hexdigest()[:16]
            clocks = d._load_vector_clocks()
            clocks["AGENTS.md"] = {
                "sha256": old_sha,
                "vc": dict(mf_before["vc"]),
                "pending": {"sha256": new_sha, "vc": {"LOCAL111": 1, "PEER": 5}, "previous_missing": False},
            }
            d._save_vector_clocks(clocks)
            user_bytes = b"user_concurrent_edit\n"
            dest.write_bytes(user_bytes)

            d._get_local_portable_manifest(include_skills=False)
            _assert_strict_clock_contract(self, d, dest, "AGENTS.md", "concurrent_dest_edit post", require_settled=True)
            preserved = (dest.exists() and dest.read_bytes() == user_bytes) or any(
                p.is_file() and p.read_bytes() == user_bytes
                for p in list((root / "memory" / "backups" / "displaced").rglob("*")) + list(root.glob("AGENTS.sync-conflict-*-LOCAL*"))
            )
            self.assertTrue(preserved, "pending 期間外部改寫目標檔之內容未保留")

        # 2. pending 期間 disp 存在且外部改寫 disp 為第三種內容
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            dest = root / "AGENTS.md"
            dest.write_bytes(b"old\n")
            d = _make_daemon(root)
            mf_before = d._get_local_portable_manifest(include_skills=False)["AGENTS.md"]
            old_sha = mf_before["sha256"]
            new_sha = hashlib.sha256(b"remote\n").hexdigest()[:16]
            clocks = d._load_vector_clocks()
            clocks["AGENTS.md"] = {
                "sha256": old_sha,
                "vc": dict(mf_before["vc"]),
                "pending": {"sha256": new_sha, "vc": {"LOCAL111": 1, "PEER": 5}, "previous_missing": False},
            }
            d._save_vector_clocks(clocks)
            disp = mesh_daemon._disp_path(dest, new_sha)
            user_disp_bytes = b"user_concurrent_disp_edit\n"
            disp.write_bytes(user_disp_bytes)
            dest.write_bytes(b"remote\n")

            d._get_local_portable_manifest(include_skills=False)
            _assert_strict_clock_contract(self, d, dest, "AGENTS.md", "concurrent_disp_edit post", require_settled=True)
            preserved = (dest.exists() and dest.read_bytes() == user_disp_bytes) or any(
                p.is_file() and p.read_bytes() == user_disp_bytes
                for p in list((root / "memory" / "backups" / "displaced").rglob("*")) + list(root.glob("AGENTS.sync-conflict-*-LOCAL*"))
            )
            self.assertTrue(preserved, "pending 期間外部改寫 disp 之內容未保留")


if __name__ == "__main__":
    unittest.main()
