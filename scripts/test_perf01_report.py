#!/usr/bin/env python3
"""PERF-01 報表工具單元測試（scripts/perf_diag_report.py）。"""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.perf_diag_report import format_report, load_perf_events, main, split_sync_sessions


class TestPerfDiagReport(unittest.TestCase):
    def test_multi_file_merge_sort_max_and_network_estimate(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            mac_log = Path(td) / "mac_perf_diag.jsonl"
            win_log = Path(td) / "win_perf_diag.jsonl"

            mac_rows = [
                {"ts": 1000.1, "pid": 10, "side": "client", "step": "mf_portable", "ms": 120.5, "n": 50, "bytes": None},
                {"ts": 1000.2, "pid": 10, "side": "client", "step": "recv_response", "ms": 8500.0, "n": None, "bytes": 4096},
                {"ts": 1000.9, "pid": 10, "side": "client", "step": "total", "ms": 8700.0, "n": None, "bytes": None},
            ]
            win_rows = [
                {"ts": 1000.3, "pid": 20, "side": "server", "step": "recv_query", "ms": 1.0, "n": None, "bytes": None},
                {"ts": 1000.31, "pid": 20, "side": "server", "step": "decrypt_query", "ms": 10.0, "n": None, "bytes": None},
                {"ts": 1000.32, "pid": 20, "side": "server", "step": "own_mf_checkpoints", "ms": 10.0, "n": 1, "bytes": None},
                {"ts": 1000.33, "pid": 20, "side": "server", "step": "own_mf_event_ids", "ms": 10.0, "n": 1, "bytes": None},
                {"ts": 1000.34, "pid": 20, "side": "server", "step": "own_mf_skills", "ms": 10.0, "n": 1, "bytes": None},
                {"ts": 1000.35, "pid": 20, "side": "server", "step": "own_mf_portable", "ms": 8040.25, "n": 60, "bytes": None},
                {"ts": 1000.36, "pid": 20, "side": "server", "step": "seed_bases", "ms": 10.0, "n": 1, "bytes": None},
                {"ts": 1000.37, "pid": 20, "side": "server", "step": "select_package_portable", "ms": 10.0, "n": 1, "bytes": None},
                {"ts": 1000.4, "pid": 20, "side": "server", "step": "compute_deltas", "ms": 80.0, "n": 10, "bytes": None},
                {"ts": 1000.5, "pid": 20, "side": "server", "step": "encrypt_response", "ms": 10.0, "n": None, "bytes": 100},
                {"ts": 1000.6, "pid": 20, "side": "server", "step": "send_response", "ms": 9.75, "n": None, "bytes": 100},
                {"ts": 1000.8, "pid": 20, "side": "server", "step": "total", "ms": 9500.0, "n": None, "bytes": None},
            ]
            mac_log.write_text("\n".join(json.dumps(r) for r in mac_rows) + "\n", encoding="utf-8")
            win_log.write_text("\n".join(json.dumps(r) for r in win_rows) + "\n", encoding="utf-8")

            events, bad = load_perf_events([mac_log, win_log])
            self.assertEqual(bad, 0)
            report = format_report(events)

            self.assertIn("Sync #1", report)
            self.assertIn("recv_response", report)
            self.assertIn("[MAX]", report)
            self.assertIn("殘差（網路＋等待＋未計時處理", report)
            self.assertIn("300.00 ms", report)
            self.assertIn("限制說明：", report)

    def test_tolerates_bad_lines_and_missing_steps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_file = Path(td) / "perf_diag.jsonl"
            log_file.write_text(
                "\n"
                "{not valid json\n"
                '{"ts": 2000.0, "side": "unknown", "step": "x", "ms": 1.0}\n'
                '{"ts": 1e100, "pid": 1, "side": "client", "step": "total", "ms": 1.0}\n'
                '{"ts": 2000.1, "pid": 1, "side": "client", "step": "total", "ms": NaN}\n'
                '{"ts": "2000.2", "pid": 1, "side": "client", "step": "total", "ms": 1.0}\n'
                '{"ts": 2000.3, "pid": 1, "side": "client", "step": "total", "ms": -5.0}\n'
                '{"ts": 2000.5, "pid": 1, "side": "client", "step": "discover", "ms": 15.2, "n": 1, "bytes": null}\n'
                '{"ts": 2000.6, "pid": 1, "side": "client", "step": "total", "ms": 20.0, "n": null, "bytes": null}\n',
                encoding="utf-8",
            )
            events, bad = load_perf_events([log_file])
            self.assertEqual(bad, 6)
            report = format_report(events, bad_lines=bad)
            self.assertIn("已略過 6 行無效紀錄", report)
            self.assertIn("不完整／N/A", report)

    def test_last_n_splits_by_client_total(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_file = Path(td) / "perf_diag.jsonl"
            rows = [
                {"ts": 100.0, "pid": 1, "side": "client", "step": "discover", "ms": 10.0, "n": 1, "bytes": None},
                {"ts": 100.1, "pid": 1, "side": "client", "step": "total", "ms": 12.0, "n": None, "bytes": None},
                {"ts": 200.0, "pid": 1, "side": "client", "step": "discover", "ms": 20.0, "n": 1, "bytes": None},
                {"ts": 200.1, "pid": 1, "side": "client", "step": "total", "ms": 22.0, "n": None, "bytes": None},
            ]
            log_file.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            events, _ = load_perf_events([log_file])
            sessions = split_sync_sessions(events, last_n=1)
            self.assertEqual(len(sessions), 1)
            self.assertEqual(sessions[0][0][-1]["ts"], 200.1)
            self.assertEqual(main([str(log_file), "--last", "1"]), 0)

    def test_trailing_management_replay_belongs_to_previous_sync(self) -> None:
        """TOOL-01：total 之後的管理層 replay 歸回該次同步；daemon 內巢狀的 replay 維持原段。"""
        with tempfile.TemporaryDirectory() as td:
            log_file = Path(td) / "perf_diag.jsonl"
            rows = [
                {"ts": 100.0, "pid": 1, "side": "client", "step": "discover", "ms": 10.0},
                {"ts": 100.1, "pid": 1, "side": "client", "step": "total", "ms": 12.0},
                {"ts": 100.2, "pid": 1, "side": "client", "step": "replay", "ms": 3.0},
                {"ts": 200.0, "pid": 1, "side": "client", "step": "discover", "ms": 20.0},
                {"ts": 200.05, "pid": 1, "side": "client", "step": "replay", "ms": 1.0},
                {"ts": 200.1, "pid": 1, "side": "client", "step": "total", "ms": 22.0},
                {"ts": 200.2, "pid": 1, "side": "client", "step": "replay", "ms": 4.0},
            ]
            log_file.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            events, _ = load_perf_events([log_file])
            sessions = split_sync_sessions(events)
            self.assertEqual(len(sessions), 2, "尾端 replay 不得自成一次同步")
            self.assertEqual([e["step"] for e in sessions[0][0]], ["discover", "total", "replay"])
            self.assertEqual([e["step"] for e in sessions[1][0]], ["discover", "replay", "total", "replay"])
            last = split_sync_sessions(events, last_n=1)
            self.assertEqual(last[0][0][0]["ts"], 200.0, "--last 1 應為最新一次完整同步")

    def test_server_process_export_order_and_client_nested(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_file = Path(td) / "perf_diag.jsonl"
            rows = [
                {"ts": 300.0, "pid": 1, "side": "client", "step": "seed_bases", "ms": 5.0, "n": 1, "bytes": None},
                {"ts": 300.1, "pid": 1, "side": "client", "step": "apply_in", "ms": 15.0, "n": 1, "bytes": None},
                {"ts": 300.2, "pid": 1, "side": "client", "step": "recv_response", "ms": 100.0, "n": None, "bytes": None},
                {"ts": 300.9, "pid": 1, "side": "client", "step": "total", "ms": 120.0, "n": None, "bytes": None},
                # daemon 被動路徑：export_observations 在 recv_query 之前，不計入 server_process
                {"ts": 300.3, "pid": 2, "side": "server", "step": "export_observations", "ms": 50.0, "n": 0, "bytes": None},
                {"ts": 300.4, "pid": 2, "side": "server", "step": "recv_query", "ms": 1.0, "n": None, "bytes": None},
                {"ts": 300.41, "pid": 2, "side": "server", "step": "decrypt_query", "ms": 2.0, "n": None, "bytes": None},
                {"ts": 300.42, "pid": 2, "side": "server", "step": "own_mf_checkpoints", "ms": 2.0, "n": 1, "bytes": None},
                {"ts": 300.43, "pid": 2, "side": "server", "step": "own_mf_event_ids", "ms": 2.0, "n": 1, "bytes": None},
                {"ts": 300.44, "pid": 2, "side": "server", "step": "own_mf_skills", "ms": 2.0, "n": 1, "bytes": None},
                {"ts": 300.45, "pid": 2, "side": "server", "step": "own_mf_portable", "ms": 2.0, "n": 1, "bytes": None},
                {"ts": 300.5, "pid": 2, "side": "server", "step": "seed_bases", "ms": 10.0, "n": 1, "bytes": None},
                {"ts": 300.6, "pid": 2, "side": "server", "step": "select_package_portable", "ms": 20.0, "n": 1, "bytes": None},
                {"ts": 300.65, "pid": 2, "side": "server", "step": "compute_deltas", "ms": 2.0, "n": 1, "bytes": None},
                {"ts": 300.66, "pid": 2, "side": "server", "step": "encrypt_response", "ms": 2.0, "n": None, "bytes": 10},
                {"ts": 300.67, "pid": 2, "side": "server", "step": "send_response", "ms": 2.0, "n": None, "bytes": 10},
                {"ts": 300.8, "pid": 2, "side": "server", "step": "total", "ms": 90.0, "n": None, "bytes": None},
            ]
            log_file.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            events, _ = load_perf_events([log_file])
            report = format_report(events)
            self.assertIn("[nested]", report)
            # server_process = 2+2+2+2+2+10+20+2+2+2 = 46.00 (不含 recv_query 前的 export_observations 50.0)
            self.assertIn("54.00 ms (100.00 - 46.00)", report)

    def test_extreme_bad_inputs_and_incomplete_server_steps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            log_file = Path(td) / "perf_diag.jsonl"
            big_400 = "1" + "0" * 399
            big_5000 = "9" * 5000
            deep_json = "[" * 2000 + "]" * 2000
            lines = [
                f'{{"ts": {big_400}, "side": "client", "step": "total", "ms": 1.0}}',
                f'{{"ts": {big_5000}, "side": "client", "step": "total", "ms": 1.0}}',
                deep_json,
                '["not", "a", "dict"]',
                '{"ts": true, "side": "client", "step": "total", "ms": 1.0}',
                '{"ts": 400.0, "side": "client", "step": "bad\\nstep", "ms": 1.0}',
                # 有效但 n/bytes 為 bool 或超大整數，應安全降級為 None 不崩潰
                '{"ts": 400.1, "pid": true, "side": "client", "step": "recv_response", "ms": 50.0, "n": true, "bytes": -1}',
                '{"ts": 400.9, "pid": 1, "side": "client", "step": "total", "ms": 60.0}',
                # server 缺 seed_bases / select_package_portable / recv_query -> 必須輸出不完整／N/A
                '{"ts": 400.2, "pid": 2, "side": "server", "step": "decrypt_query", "ms": 1.0}',
                '{"ts": 400.3, "pid": 2, "side": "server", "step": "own_mf_checkpoints", "ms": 1.0}',
                '{"ts": 400.4, "pid": 2, "side": "server", "step": "own_mf_event_ids", "ms": 1.0}',
                '{"ts": 400.5, "pid": 2, "side": "server", "step": "own_mf_skills", "ms": 1.0}',
                '{"ts": 400.6, "pid": 2, "side": "server", "step": "own_mf_portable", "ms": 1.0}',
                '{"ts": 400.7, "pid": 2, "side": "server", "step": "compute_deltas", "ms": 1.0}',
                '{"ts": 400.75, "pid": 2, "side": "server", "step": "encrypt_response", "ms": 1.0}',
                '{"ts": 400.78, "pid": 2, "side": "server", "step": "send_response", "ms": 1.0}',
                '{"ts": 400.8, "pid": 2, "side": "server", "step": "total", "ms": 8.0}',
            ]
            log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
            events, bad = load_perf_events([log_file])
            self.assertEqual(bad, 6)
            report = format_report(events, bad_lines=bad)
            self.assertIn("已略過 6 行無效紀錄", report)
            self.assertIn("不完整／N/A", report)


if __name__ == "__main__":
    unittest.main()
