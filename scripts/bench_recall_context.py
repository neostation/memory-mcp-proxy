#!/usr/bin/env python3
"""memory_recall 上下文大小基準測試：比較「整批筆記放進上下文」與「只取 memory_recall 回應」的字元數。

前置：Python 3.11+；不需網路、不需 Hindsight。
隔離：HOME 指向暫存目錄、所有資料寫入暫存目錄，不會讀寫 ~/.agents 的真實資料。
輸入：--notes（合成筆記數，預設 200）、--limit（recall 取回筆數，預設 5）、--seed（亂數種子）。
輸出：精確查詢（唯一標記）與主題查詢（一般關鍵字，通常填滿 limit 筆）的命中與回應字元數，以及彙總（中位數、命中率、延遲 p50/p95）。
量法：
  - 基線＝把全部合成筆記內容串接後的字元數（代表「每次都把筆記整批貼進上下文」）。
  - recall＝`memory_recall` 工具回應中 content 文字的完整字元數（即實際進入助理上下文的內容）。
  - 估算 token＝字元數 ÷ 4（英文文字的常用近似；不同模型的 tokenizer 會有差異）。
限制：合成語料；只量單次查詢的回應大小與延遲，不代表任務品質或所有使用情境。
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import random
import statistics
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent.parent

TOPICS = [
    ("sync", "peer-to-peer sync between the laptop and the desktop"),
    ("installer", "the installer upgrade path and preserved config files"),
    ("receipt", "memory gateway receipts and Hindsight operation IDs"),
    ("compaction", "journal compaction and the compaction ledger"),
    ("ci", "CI runs on macOS, Windows and Linux runners"),
    ("windows", "remote PowerShell sessions on the Windows host"),
    ("handoff", "the handoff file and agent dispatch rules"),
    ("security", "agentignore rules and secret scanning before commits"),
    ("release", "release bundles, SHA256SUMS and tags"),
    ("vacuum", "SQLite VACUUM and database size after cleanup"),
]
FILLER = (
    "Decision recorded after review. Context: {ctx}. Outcome: the change was verified with "
    "the relevant tests, a rollback path was documented, and follow-up items were noted for "
    "the next session. Detail {i}: keep the change small, reuse existing conventions, and "
    "report remaining risks clearly."
)


def _content(resp: dict) -> str:
    return "".join(c.get("text", "") for c in resp.get("content", []) if isinstance(c, dict))


def run(proxy, notes: int, limit: int, seed: int) -> int:
    rng = random.Random(seed)
    with tempfile.TemporaryDirectory() as td:
        svc = proxy.MemoryProxyService(Path(td) / ".agents", start_worker=False)
        try:
            corpus: list[str] = []
            targets: dict[str, str] = {}
            for i in range(notes):
                key, ctx = TOPICS[i % len(TOPICS)]
                text = FILLER.format(ctx=ctx, i=i)
                if i < len(TOPICS):  # 每個主題一筆帶唯一標記的目標筆記
                    marker = f"target_{key}_{rng.randrange(10**6):06d}"
                    targets[key] = marker
                    text = f"{marker} {text}"
                corpus.append(text)
                svc._tool_memory_retain({"content": text, "project_id": "bench", "local_only": True})
            baseline = sum(len(t) for t in corpus)

            sizes, lat, hits = [], [], 0
            for key, marker in targets.items():
                t = time.perf_counter()
                resp = svc._tool_memory_recall({"query": marker, "project_id": "bench", "limit": limit})
                lat.append((time.perf_counter() - t) * 1000)
                text = _content(resp)
                hit = marker in text
                hits += hit
                sizes.append(len(text))
                print(f"query={key:<10} hit={'yes' if hit else 'no ':<3} recall_chars={len(text):>6}")

            # 主題查詢：用一般關鍵字查詢，通常會填滿 limit 筆，作為較保守（較大）的回應大小
            topic_sizes = []
            for key, ctx in TOPICS:
                q = " ".join(ctx.split()[-2:])
                t = time.perf_counter()
                resp = svc._tool_memory_recall({"query": q, "project_id": "bench", "limit": limit})
                lat.append((time.perf_counter() - t) * 1000)
                text = _content(resp)
                topic_sizes.append(len(text))
                print(f"topic={q!r:<28} recall_chars={len(text):>6}")

            med = statistics.median(sizes)
            tmed = statistics.median(topic_sizes)
            lat.sort()
            p95 = lat[min(len(lat) - 1, int(round(0.95 * (len(lat) - 1))))]
            print("---")
            print(f"notes={notes} baseline_chars={baseline} (~{baseline // 4} tokens)")
            print(f"recall_limit={limit} median_recall_chars={int(med)} (~{int(med) // 4} tokens)")
            print(f"reduction={(1 - med / baseline) * 100:.1f}% hit_rate={hits}/{len(targets)}")
            print(f"topic_queries median_recall_chars={int(tmed)} (~{int(tmed) // 4} tokens) reduction={(1 - tmed / baseline) * 100:.1f}%")
            print(f"latency_ms p50={statistics.median(lat):.1f} p95={p95:.1f}")
        finally:
            svc.close()
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--notes", type=int, default=200)
    ap.add_argument("--limit", type=int, default=5)
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()
    with tempfile.TemporaryDirectory() as fake_home:
        os.environ["HOME"] = fake_home  # 隔離 Path.home()，避免讀到真實 ~/.agents
        sys.path.insert(0, str(ROOT / "scripts"))
        import memory_mcp_proxy as proxy  # noqa: E402

        return run(proxy, args.notes, args.limit, args.seed)


if __name__ == "__main__":
    raise SystemExit(main())
