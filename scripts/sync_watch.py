#!/usr/bin/env python3
"""終端機即時顯示記憶同步進度（FEAT-04）。

用途：在任何終端機執行，持續讀取本機 memory-mcp-proxy 的 GET /sync-status 並重繪一條 ASCII 進度條，
      同步結束後自動離開。只用標準函式庫，不需要權杖（該路由唯讀且不含 IP／指紋）。
前置：memory-mcp-proxy 已啟動（預設 http://127.0.0.1:49210）；僅允許連本機位址。
輸入：--url 服務位址、--interval 輪詢秒數、--wait 等待新同步開始的秒數（0=不等待）、--width 進度條寬度。
輸出／結束碼：0=同步完成或目前無同步、1=同步失敗或部分未完成、2=無法連線或位址不合法。
失敗處理：連不上服務時印出原因並以 2 結束，不重試。
驗證：python3 -m unittest scripts.test_feat04_sync_watch；實測請另開終端機說「記憶同步」後觀察。
還原：這是獨立腳本，刪除即可，不影響服務。
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

_LOOPBACK = {"127.0.0.1", "localhost", "::1"}
_TERMINAL = ("done", "failed", "partial")


def _pct(value) -> int:
    try:
        return max(0, min(100, int(value)))
    except (TypeError, ValueError, OverflowError):
        return 0


def format_line(snap, width: int = 20) -> str:
    """把 /sync-status 的快照轉成一行文字；壞資料不拋例外。"""
    snap = snap if isinstance(snap, dict) else {}
    pct = _pct(snap.get("percent"))
    filled = width * pct // 100
    bar = f"[{'#' * filled}{'-' * (width - filled)}] {pct:3d}%"
    label = snap.get("stage_label") or snap.get("stage") or ""
    state = snap.get("state")
    tail = {"done": "完成", "failed": f"失敗（{snap.get('error')}）",
            "partial": f"部分未完成（{snap.get('error')}）"}.get(state, "")
    try:
        peer = f"  對端 {int(snap.get('peer_index', 0)) + 1}/{int(snap.get('peer_total', 1))}" if state == "running" else ""
    except (TypeError, ValueError):
        peer = ""
    try:
        elapsed = f"  {float(snap.get('elapsed_s', 0)):.1f}s"
    except (TypeError, ValueError, OverflowError):
        elapsed = ""
    return f"{bar}  {label}{peer}{('  ' + tail) if tail else ''}{elapsed}".rstrip()


def _fetch(base: str, timeout: float = 3.0):
    with urllib.request.urlopen(base.rstrip("/") + "/sync-status", timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def watch(base: str, *, interval: float = 0.3, out=None, tty=None, wait: float = 30.0, width: int = 20) -> int:
    out = out or sys.stdout
    tty = out.isatty() if tty is None else tty
    host = urllib.parse.urlsplit(base).hostname
    if host not in _LOOPBACK:
        print("僅允許本機位址（127.0.0.1／localhost／::1）", file=out)
        return 2
    deadline = time.time() + max(0.0, wait)
    seen_running = False
    first_run_id = None
    last_line = ""
    last_len = 0

    def show(line: str, final: bool = False) -> None:
        nonlocal last_line, last_len
        if tty:
            out.write("\r" + line.ljust(last_len))
            last_len = max(last_len, len(line))
            if final:
                out.write("\n")
        elif line != last_line or final:
            out.write(line + "\n")
        last_line = line
        out.flush()

    while True:
        try:
            snap = _fetch(base)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            if tty and last_len:
                out.write("\n")
            print(f"無法連線到 {base}：{exc}", file=out)
            return 2
        state = snap.get("state") if isinstance(snap, dict) else None
        run_id = snap.get("run_id") if isinstance(snap, dict) else None
        if first_run_id is None:
            first_run_id = run_id
        if state == "running":
            seen_running = True
            show(format_line(snap, width))
        elif state in _TERMINAL and (seen_running or run_id != first_run_id or time.time() >= deadline):
            show(format_line(snap, width), final=True)
            return 0 if state == "done" else 1
        elif time.time() >= deadline:
            if state in _TERMINAL:
                show(format_line(snap, width), final=True)
                return 0 if state == "done" else 1
            if tty and last_len:
                out.write("\n")
            print("目前沒有進行中的同步", file=out)
            return 0
        time.sleep(interval)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="即時顯示記憶同步進度")
    ap.add_argument("--url", default="http://127.0.0.1:49210")
    ap.add_argument("--interval", type=float, default=0.3)
    ap.add_argument("--wait", type=float, default=30.0, help="等待新同步開始的秒數，0 表示不等待")
    ap.add_argument("--width", type=int, default=20)
    a = ap.parse_args(argv)
    return watch(a.url, interval=max(0.05, a.interval), wait=a.wait, width=max(10, min(60, a.width)))


if __name__ == "__main__":
    sys.exit(main())
