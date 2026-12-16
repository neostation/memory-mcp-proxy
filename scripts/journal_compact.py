#!/usr/bin/env python3
"""FEAT-170：日誌壓縮命令列工具。

前置條件：Python 3.11+；本機 ~/.agents/memory（或 --memory-root 指定的目錄）。
輸入：--rule（第一版僅 turn_checkpoint）；--apply 搭配 --confirm <規則名稱> 才實際刪除；--vacuum 選用執行 SQLite VACUUM。
輸出：JSON 摘要（筆數、位元組、各 journal 筆數、備份目錄與提醒），不輸出事件內容或 ID。
失敗處理：任何例外結束碼非 0；重寫或刪 DB 前已完整備份，備份目錄內附 restore.py（合併還原）。
注意：已從資料庫邏輯刪除；不保證 SSD、快照或其他副本的物理抹除。含原文的備份目錄可在驗證後刪除；compaction_ledger.jsonl 與 compacted_event_hashes.json 不含原文，切勿刪除。
驗證：再次乾跑應為 0 筆；memory_status 正常；記憶同步兩輪不回填。
還原：停止服務後執行 `python3 <備份目錄>/restore.py --apply`。
每台設備須各自執行並由使用者確認；不會自動套用到其他設備。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from memory import compaction  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="日誌壓縮（預設只乾跑）")
    ap.add_argument("--memory-root", type=Path, default=Path.home() / ".agents" / "memory")
    ap.add_argument("--rule", default=compaction.RULE_TURN_CHECKPOINT, choices=compaction.SUPPORTED_RULES)
    ap.add_argument("--apply", action="store_true", help="實際刪除（需同時給 --confirm）")
    ap.add_argument("--repair-set", action="store_true", help="依壓縮紀錄 compaction_ledger.jsonl 重建損毀的已壓縮集合（需同時給 --confirm repair-set）")
    ap.add_argument("--confirm", default="", help="再次輸入規則名稱（或 repair-set）以確認套用")
    ap.add_argument("--vacuum", action="store_true", help="清理 DB 後執行 SQLite VACUUM（選用）")
    args = ap.parse_args(argv)

    if args.repair_set:
        if args.confirm != "repair-set":
            print("拒絕修復：需加上 --confirm repair-set", file=sys.stderr)
            return 2
        result = compaction.repair_compacted_set(args.memory_root, args.rule, confirm=True)
    elif args.apply:
        if args.confirm != args.rule:
            print(f"拒絕套用：需加上 --confirm {args.rule}", file=sys.stderr)
            return 2
        result = compaction.apply(args.memory_root, args.rule, confirm=True, vacuum=args.vacuum)
    else:
        result = compaction.plan(args.memory_root, args.rule)
    for j in result.get("journals", {}).values():
        j.pop("event_ids", None)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
