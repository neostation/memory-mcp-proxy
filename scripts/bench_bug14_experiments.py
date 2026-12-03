#!/usr/bin/env python3
"""BUG-14 設計驗證實驗腳本：實測方案 A / B / C 在 macOS 與 Windows 的微基準與行為。"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import tempfile
import time


def _pct(values: list[float], p: float) -> float:
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(len(s) * p)))
    return s[idx]


def exp1_plan_a_gap_and_900_files() -> dict:
    """實驗 1：方案 A 空檔（dest 不存在時間）500 次量測與 900 檔耗時（vs 基準 os.replace）。"""
    gaps_us: list[float] = []
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        for i in range(500):
            dest = root / f"g_{i}.md"
            tmp = root / f".g_{i}.tmp"
            disp = root / f".g_{i}.disp"
            dest.write_bytes(b"old_content\n")
            tmp.write_bytes(b"new_content\n")
            t0 = time.perf_counter_ns()
            os.replace(dest, disp)
            _ = hashlib.sha256(disp.read_bytes()).hexdigest()[:16]
            os.link(tmp, dest)
            t1 = time.perf_counter_ns()
            os.unlink(disp)
            os.unlink(tmp)
            gaps_us.append((t1 - t0) / 1000.0)

        # 900 檔基準 os.replace vs 方案 A
        base_dir = root / "b900"
        base_dir.mkdir()
        for i in range(900):
            (base_dir / f"f_{i}.md").write_bytes(b"old\n")
            (base_dir / f".f_{i}.tmp").write_bytes(b"new\n")
        t_b0 = time.perf_counter()
        for i in range(900):
            os.replace(base_dir / f".f_{i}.tmp", base_dir / f"f_{i}.md")
        base_ms = (time.perf_counter() - t_b0) * 1000.0

        a_dir = root / "a900"
        a_dir.mkdir()
        for i in range(900):
            (a_dir / f"f_{i}.md").write_bytes(b"old\n")
            (a_dir / f".f_{i}.tmp").write_bytes(b"new\n")
        t_a0 = time.perf_counter()
        for i in range(900):
            dest = a_dir / f"f_{i}.md"
            tmp = a_dir / f".f_{i}.tmp"
            disp = a_dir / f".f_{i}.disp"
            os.replace(dest, disp)
            _ = hashlib.sha256(disp.read_bytes()).hexdigest()[:16]
            os.link(tmp, dest)
            os.unlink(disp)
            os.unlink(tmp)
        plan_a_ms = (time.perf_counter() - t_a0) * 1000.0

    return {
        "gap_p50_us": round(statistics.median(gaps_us), 1),
        "gap_p95_us": round(_pct(gaps_us, 0.95), 1),
        "gap_p99_us": round(_pct(gaps_us, 0.99), 1),
        "gap_max_us": round(max(gaps_us), 1),
        "baseline_900_ms": round(base_ms, 1),
        "plan_a_900_ms": round(plan_a_ms, 1),
    }


def exp2_open_handle_and_os_link() -> dict:
    """實驗 2：另一行程開啟 dest 時 os.replace(dest, disp) 的結果；os.link 成功與 FileExistsError。"""
    results: dict[str, str] = {}
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        for mode in ("rb", "r+b"):
            dest = root / f"held_{mode.replace('+', 'p')}.md"
            disp = root / f"held_{mode.replace('+', 'p')}.disp"
            dest.write_bytes(b"hello\n")
            child = subprocess.Popen(
                [sys.executable, "-c", "import sys, time; f=open(sys.argv[1], sys.argv[2]); print('READY', flush=True); time.sleep(5)", str(dest), mode],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                assert child.stdout is not None
                child.stdout.readline()
                try:
                    os.replace(dest, disp)
                    results[f"replace_while_open_{mode}"] = "OK"
                except Exception as exc:
                    results[f"replace_while_open_{mode}"] = f"{type(exc).__name__}: {getattr(exc, 'winerror', getattr(exc, 'errno', ''))}"
            finally:
                child.terminate()
                child.wait(timeout=5)

        tmp = root / "tmp.md"
        dst = root / "dst.md"
        tmp.write_bytes(b"new\n")
        os.link(tmp, dst)
        results["os_link_fresh"] = "OK" if dst.read_bytes() == b"new\n" else "MISMATCH"
        tmp2 = root / "tmp2.md"
        tmp2.write_bytes(b"new2\n")
        try:
            os.link(tmp2, dst)
            results["os_link_existing"] = "UNEXPECTED_OK"
        except FileExistsError:
            results["os_link_existing"] = "FileExistsError"
    return results


def exp3_user_edit_interleaving() -> dict:
    """實驗 3：方案 A 面對原地寫入與原子改名儲存於各介入點的保護結果。"""
    out: dict[str, str] = {}
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        # 1) 檢查後、displace 前：原地寫入
        dest = root / "inplace_before_disp.md"
        disp = root / ".inplace_before_disp.disp"
        dest.write_bytes(b"v0\n")
        expected_sha = hashlib.sha256(b"v0\n").hexdigest()[:16]
        # 外部原地寫入
        with open(dest, "r+b") as f:
            f.seek(0)
            f.write(b"user_edit\n")
            f.truncate()
        os.replace(dest, disp)
        if hashlib.sha256(disp.read_bytes()).hexdigest()[:16] != expected_sha:
            os.replace(disp, dest)
            out["inplace_before_displace"] = f"PRESERVED:{dest.read_bytes().decode().strip()}"
        else:
            out["inplace_before_displace"] = "LOST"

        # 2) displace 後、link 前：原地寫入（若檔案被移走，原地 r+b 會 FileNotFoundError；若是新建 w/原子改名則重建 dest）
        dest2 = root / "atomic_during_gap.md"
        disp2 = root / ".atomic_during_gap.disp"
        tmp2 = root / ".atomic_during_gap.tmp"
        dest2.write_bytes(b"v0\n")
        tmp2.write_bytes(b"remote\n")
        os.replace(dest2, disp2)
        # 使用者原子改名儲存
        u_tmp = root / ".user_tmp"
        u_tmp.write_bytes(b"user_atomic\n")
        os.replace(u_tmp, dest2)
        try:
            os.link(tmp2, dest2)
            out["atomic_during_gap"] = "LOST"
        except FileExistsError:
            os.unlink(disp2)
            os.unlink(tmp2)
            out["atomic_during_gap"] = f"PRESERVED:{dest2.read_bytes().decode().strip()}"
    return out


def exp4_crash_states() -> dict:
    """實驗 4：子行程 os._exit(1) 崩潰在各步驟之間時，磁碟上各檔案狀態。"""
    out: dict[str, dict[str, bool]] = {}
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        for stage in ("after_displace", "after_link"):
            sub = root / stage
            sub.mkdir()
            dest = sub / "f.md"
            disp = sub / ".f.disp"
            tmp = sub / ".f.tmp"
            dest.write_bytes(b"old\n")
            tmp.write_bytes(b"new\n")
            code = (
                "import os, sys; from pathlib import Path; "
                "d, p, t = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]); "
                "os.replace(d, p); "
                + ("os._exit(1)" if stage == "after_displace" else "os.link(t, d); os._exit(1)")
            )
            proc = subprocess.run([sys.executable, "-c", code, str(dest), str(disp), str(tmp)])
            out[stage] = {
                "rc": proc.returncode,
                "dest_exists": dest.exists(),
                "disp_exists": disp.exists(),
                "tmp_exists": tmp.exists(),
            }
    return out


def exp5_plan_b_window() -> dict:
    """實驗 5：方案 B「緊鄰替換前檢查」的視窗 500 次量測。"""
    windows_us: list[float] = []
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        for i in range(500):
            dest = root / f"b_{i}.md"
            tmp = root / f".b_{i}.tmp"
            dest.write_bytes(b"old\n")
            tmp.write_bytes(b"new\n")
            t0 = time.perf_counter_ns()
            _ = dest.stat()
            os.replace(tmp, dest)
            t1 = time.perf_counter_ns()
            windows_us.append((t1 - t0) / 1000.0)
    return {
        "win_p50_us": round(statistics.median(windows_us), 1),
        "win_p95_us": round(_pct(windows_us, 0.95), 1),
        "win_p99_us": round(_pct(windows_us, 0.99), 1),
        "win_max_us": round(max(windows_us), 1),
    }


def main() -> None:
    report = {
        "platform": platform.system(),
        "python": platform.python_version(),
        "exp1_plan_a": exp1_plan_a_gap_and_900_files(),
        "exp2_handles_and_link": exp2_open_handle_and_os_link(),
        "exp3_interleaving": exp3_user_edit_interleaving(),
        "exp4_crash_states": exp4_crash_states(),
        "exp5_plan_b": exp5_plan_b_window(),
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
