#!/usr/bin/env python3
"""memory_mcp_proxy 合成基準測試。

前置條件：Python 3.11+；不需外部依賴。
輸入：可選參數 --sizes（預設 1000,10000,50000）。
輸出：retain 路徑的 replay 耗時，以及 recall 在最大筆數下的查詢耗時（stdout）。
隔離：所有資料寫入暫存目錄，並把 HOME 指向暫存目錄，不會讀寫 ~/.agents 的真實資料。
失敗處理：任何例外都會直接中止並印出 traceback；暫存目錄會自動清除。
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent


def _bench_size(proxy, n: int, with_recall: bool) -> None:
    with tempfile.TemporaryDirectory() as td:
        svc = proxy.MemoryProxyService(Path(td) / ".agents", start_worker=False)
        try:
            jm = svc._journal_cls(memory_root=svc.memory_root)
            jm.append_event(
                project_namespace="p", action="memory_retain", payload={"content": "最舊 needle_xyz 記憶"}
            )
            for i in range(n):
                jm.append_event(
                    project_namespace="p", action="memory_retain", payload={"content": f"filler 內容 {i}"}
                )
            svc._replay_cls(memory_root=svc.memory_root).replay_all_journals()

            # 模擬 retain：追加一筆後重新建立 ReplayEngine 並重播（與 _tool_memory_retain 相同路徑）
            rounds = 20
            t = time.perf_counter()
            for _ in range(rounds):
                jm.append_event(project_namespace="p", action="memory_retain", payload={"content": "new"})
                svc._replay_cls(memory_root=svc.memory_root).replay_all_journals()
            retain_ms = (time.perf_counter() - t) / rounds * 1000
            print(f"N={n:>6}  retain 路徑 replay：{retain_ms:7.1f} ms")

            if with_recall:
                for q in ("needle_xyz", "最舊", "filler"):
                    t = time.perf_counter()
                    for _ in range(10):
                        hits = svc._search_local_db(q, "p", 10)
                    ms = (time.perf_counter() - t) / 10 * 1000
                    print(f"          recall {q!r:14} 命中 {len(hits):2}：{ms:6.1f} ms")
        finally:
            svc.close()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--sizes", default="1000,10000,50000", help="逗號分隔的事件筆數")
    args = ap.parse_args()
    sizes = [int(s) for s in args.sizes.split(",") if s.strip()]

    with tempfile.TemporaryDirectory() as fake_home:
        os.environ["HOME"] = fake_home  # 隔離 Path.home()，避免讀到真實 ~/.agents
        sys.path.insert(0, str(ROOT / "scripts"))
        import memory_mcp_proxy as proxy  # noqa: E402

        for i, n in enumerate(sizes):
            _bench_size(proxy, n, with_recall=(i == len(sizes) - 1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
