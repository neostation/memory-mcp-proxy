#!/usr/bin/env python3
"""PERF-01 去敏診斷日誌報表工具（僅使用 Python 標準函式庫）。"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import math
import sys
from pathlib import Path
from typing import Any, Iterable, Optional


def _to_valid_float(val: Any, *, min_val: float, max_val: float) -> Optional[float]:
    if type(val) not in (int, float):
        return None
    try:
        f = float(val)
        if not math.isfinite(f) or f < min_val or f > max_val:
            return None
        return f
    except (OverflowError, ValueError, TypeError):
        return None


def _to_valid_optional_int(val: Any) -> Optional[int]:
    if type(val) is not int:
        return None
    if val < 0 or val > 10**12:
        return None
    return val


def load_perf_events(paths: Iterable[Path]) -> tuple[list[dict[str, Any]], int]:
    """讀取一或多個 perf_diag.jsonl 檔案，容忍任何壞行並依 ts 排序。"""
    events: list[dict[str, Any]] = []
    bad_lines = 0
    for path in paths:
        if not path.is_file():
            continue
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                    if not isinstance(obj, dict):
                        bad_lines += 1
                        continue
                    side = obj.get("side")
                    step = obj.get("step")
                    if (
                        side not in ("client", "server")
                        or type(step) is not str
                        or not step
                        or len(step) > 64
                        or any(ord(ch) < 32 for ch in step)
                    ):
                        bad_lines += 1
                        continue
                    ts = _to_valid_float(obj.get("ts"), min_val=0.0, max_val=4102444800.0)
                    ms = _to_valid_float(obj.get("ms"), min_val=0.0, max_val=86400000.0)
                    if ts is None or ms is None:
                        bad_lines += 1
                        continue
                    dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc)
                    events.append(
                        {
                            "ts": ts,
                            "pid": _to_valid_optional_int(obj.get("pid")),
                            "side": side,
                            "step": step,
                            "ms": ms,
                            "n": _to_valid_optional_int(obj.get("n")),
                            "bytes": _to_valid_optional_int(obj.get("bytes")),
                        }
                    )
                except Exception:
                    bad_lines += 1
                    continue
    events.sort(key=lambda e: e["ts"])
    return events, bad_lines


def _split_side_sessions(events: list[dict[str, Any]], side: str) -> list[list[dict[str, Any]]]:
    """依指定 side 的 total 事件切分每次同步。"""
    sessions: list[list[str | Any]] = []
    current: list[dict[str, Any]] = []
    for ev in events:
        if ev["side"] != side:
            continue
        # TOOL-01：管理層的 replay 在 daemon 記下 total 之後才發生；緊接在 total 後、下一次同步
        # 開始前的 replay 屬於上一次同步，不得自成一段（否則 --last N 會把它當成最新一次同步）
        if not current and sessions and ev["step"] == "replay":
            sessions[-1].append(ev)
            continue
        current.append(ev)
        if ev["step"] == "total":
            sessions.append(current)
            current = []
    if current:
        sessions.append(current)
    return sessions


def split_sync_sessions(
    events: list[dict[str, Any]], *, last_n: Optional[int] = None
) -> list[tuple[list[dict[str, Any]], list[dict[str, Any]]]]:
    """以 client total 切分同步次數，並配對時間最接近的 server 同步紀錄。"""
    client_sessions = _split_side_sessions(events, "client")
    server_sessions = _split_side_sessions(events, "server")

    if not client_sessions and server_sessions:
        paired = [([], srv) for srv in server_sessions]
        return paired[-last_n:] if last_n and last_n > 0 else paired

    used_server: set[int] = set()
    paired: list[tuple[list[dict[str, Any]], list[dict[str, Any]]]] = []
    for cli in client_sessions:
        c_start = cli[0]["ts"]
        c_end = cli[-1]["ts"]
        best_idx: Optional[int] = None
        best_dist = float("inf")
        for idx, srv in enumerate(server_sessions):
            if idx in used_server:
                continue
            s_end = srv[-1]["ts"]
            # 容許跨機時鐘些微偏差（±10 秒），優先選落在 client 區間內或最接近者
            if c_start - 10.0 <= s_end <= c_end + 10.0:
                dist = 0.0 if c_start <= s_end <= c_end else min(abs(s_end - c_start), abs(s_end - c_end))
                if dist < best_dist:
                    best_dist = dist
                    best_idx = idx
        if best_idx is not None:
            used_server.add(best_idx)
            paired.append((cli, server_sessions[best_idx]))
        else:
            paired.append((cli, []))

    if last_n is not None and last_n > 0:
        paired = paired[-last_n:]
    return paired


_CLIENT_NESTED_STEPS = frozenset({"seed_bases", "reconcile", "package_portable"})


def _format_side_table(title: str, events: list[dict[str, Any]]) -> list[str]:
    """依耗時降冪排列單端步驟表，並標出最大耗時步驟（排除 total）。"""
    lines = [f"  [{title}]"]
    if not events:
        lines.append("    (無資料)")
        return lines

    non_total = [e for e in events if e["step"] != "total"]
    max_ms = max((e["ms"] for e in non_total), default=None)
    ordered = sorted(events, key=lambda e: (-e["ms"], e["step"]))

    lines.append(f"    {'step':<22} {'ms':>10} {'n':>8} {'bytes':>10}  note")
    lines.append(f"    {'-' * 22} {'-' * 10} {'-' * 8} {'-' * 10}  ----")
    for ev in ordered:
        n_str = "-" if ev["n"] is None else str(ev["n"])
        b_str = "-" if ev["bytes"] is None else str(ev["bytes"])
        notes: list[str] = []
        if ev["step"] != "total" and max_ms is not None and ev["ms"] == max_ms and max_ms > 0:
            notes.append("[MAX]")
        if title == "client" and ev["step"] in _CLIENT_NESTED_STEPS:
            notes.append("[nested]")
        note = " ".join(notes)
        lines.append(f"    {ev['step']:<22} {ev['ms']:>10.2f} {n_str:>8} {b_str:>10}  {note}".rstrip())
    return lines


_SERVER_PROCESS_STEPS = frozenset({
    "decrypt_query",
    "own_mf_checkpoints",
    "own_mf_event_ids",
    "own_mf_skills",
    "own_mf_portable",
    "seed_bases",
    "select_package_portable",
    "compute_deltas",
    "encrypt_response",
    "send_response",
})
_SERVER_REQUIRED_STEPS = _SERVER_PROCESS_STEPS | {"recv_query"}


def _compute_server_process_ms(srv: list[dict[str, Any]]) -> Optional[float]:
    """計算 server_process 耗時；必須具備全部必要步驟（含 recv_query），背景服務路徑的 export_observations 在 recv_query 之後才計入。"""
    recv_idx = next((i for i, e in enumerate(srv) if e["step"] == "recv_query"), None)
    seen_required: set[str] = set()
    total = 0.0
    for idx, ev in enumerate(srv):
        step = ev["step"]
        if step in _SERVER_REQUIRED_STEPS:
            seen_required.add(step)
        if step in _SERVER_PROCESS_STEPS:
            total += ev["ms"]
        elif step == "export_observations" and recv_idx is not None and idx > recv_idx:
            total += ev["ms"]
    if seen_required != _SERVER_REQUIRED_STEPS:
        return None
    return total


def format_report(
    events: list[dict[str, Any]],
    *,
    last_n: Optional[int] = None,
    bad_lines: int = 0,
) -> str:
    """產生完整文字報表。"""
    sessions = split_sync_sessions(events, last_n=last_n)
    if not sessions:
        return f"無可用診斷紀錄（已略過 {bad_lines} 行無效紀錄）。"

    out: list[str] = []
    for idx, (cli, srv) in enumerate(sessions, start=1):
        ref_ts = cli[-1]["ts"] if cli else srv[-1]["ts"]
        ts_str = dt.datetime.fromtimestamp(ref_ts, tz=dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        out.append(f"=== Sync #{idx} ({ts_str}, ts={ref_ts:.3f}) ===")
        out.extend(_format_side_table("client", cli))
        out.extend(_format_side_table("server", srv))

        recv_ev = next((e for e in cli if e["step"] == "recv_response"), None)
        server_process_ms = _compute_server_process_ms(srv)
        if recv_ev is not None and server_process_ms is not None:
            net_ms = recv_ev["ms"] - server_process_ms
            out.append(
                f"  殘差（網路＋等待＋未計時處理，含診斷 I/O、背景 daemon 建立／鎖等待）: "
                f"{net_ms:.2f} ms ({recv_ev['ms']:.2f} - {server_process_ms:.2f})"
                "（可能略負，屬時鐘與往返誤差）"
            )
        else:
            out.append("  殘差（網路＋等待＋未計時處理）: 不完整／N/A（缺少必要步驟）")
        out.append("")

    out.append("限制說明：同端並行同步會混段，診斷時請序列執行；client 的 replay 可能巢狀在 apply_in。")
    if bad_lines > 0:
        out.append(f"（已略過 {bad_lines} 行無效紀錄）")

    return "\n".join(out).rstrip() + "\n"


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="PERF-01 去敏診斷日誌報表工具")
    parser.add_argument("paths", nargs="+", type=Path, help="perf_diag.jsonl 檔案路徑（可多個）")
    parser.add_argument("--last", type=int, default=None, help="只顯示最近 N 次同步（以 client total 切分）")
    args = parser.parse_args(argv)

    events, bad_lines = load_perf_events(args.paths)
    sys.stdout.write(format_report(events, last_n=args.last, bad_lines=bad_lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
