"""R5 Group A 阻擋修復驗證測試（D26–D27：客戶端／token 即時雜湊記錄與回滾分類）。"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from typing import Any, Dict

INSTALLER_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INSTALLER_DIR))

from memory_installer.apply import execute_apply  # noqa: E402
from memory_installer.payload import load_and_verify_manifest  # noqa: E402
from memory_installer.plan import build_plan  # noqa: E402
from memory_installer.probe import probe_environment  # noqa: E402
from memory_installer.restore import restore_from_backup  # noqa: E402


def _make_payload(base: Path, *, version: str = "1.3.0") -> Path:
    pdir = base / f"payload_{version}"
    files = {
        "scripts/memory_mcp_proxy.py": f'#!/usr/bin/env python3\nPROXY_VERSION = "{version}"\n',
        "scripts/manage_memory_mcp_proxy.py": "#!/usr/bin/env python3\nprint('ok')\n",
        "mesh/daemon.py": f"# daemon {version}\n",
        "memory/journal.py": f"# journal {version}\n",
    }
    mfiles: Dict[str, Any] = {}
    for rel, text in files.items():
        dst = pdir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        raw = text.encode("utf-8")
        dst.write_bytes(raw)
        mfiles[rel] = {"sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw), "mode": "0755"}
    (pdir / "payload_manifest.json").write_text(
        json.dumps({"version": version, "source_commit": "abc", "files": mfiles}),
        encoding="utf-8",
    )
    return pdir


class TestR5GroupA(unittest.TestCase):
    def test_client_mid_loop_symlink_failure_rolls_back_all_prior_created_client_files(self) -> None:
        """D26：多客戶端中途遇符號連結失敗時，先前新建的客戶端指令檔必須全數回滾刪除，exit_code=1。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            home.mkdir()
            (home / ".claude").mkdir()
            (home / ".codex").mkdir()
            (home / ".gemini").mkdir()
            sym_target = root / "outside.md"
            sym_target.write_text("# outside\n", encoding="utf-8")
            (home / ".gemini" / "GEMINI.md").symlink_to(sym_target)

            payload = _make_payload(root)
            fake_uv = root / "uv"
            fake_uv.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_uv.chmod(0o755)

            def runner(action: str, opts: Dict[str, Any]) -> Dict[str, Any]:
                if action == "ensure-token":
                    sec = agents / "security"
                    sec.mkdir(parents=True, exist_ok=True)
                    (sec / "mcp_proxy.token").write_text(("ab" * 32) + "\n", encoding="utf-8")
                return {"ok": True, "action": action}

            manifest = load_and_verify_manifest(payload)
            os.environ["INST01_DISABLE_CLAUDE_CLI"] = "1"
            try:
                probe = probe_environment(home_dir=home, payload_version="1.3.0", manifest=manifest, health_checker=lambda _: {"ok": True}, uv_finder=lambda _: str(fake_uv))
                plan = build_plan(probe, mode="new", payload_root=payload, manifest=manifest)
                res = execute_apply(
                    plan,
                    home_dir=home,
                    agents_home=agents,
                    payload_root=payload,
                    service_runner=runner,
                    health_checker=lambda _p: {"ok": True},
                    apply=True,
                )
            finally:
                os.environ.pop("INST01_DISABLE_CLAUDE_CLI", None)
            self.assertFalse(res["ok"])
            self.assertTrue(res["rolled_back"])
            self.assertFalse(res["rollback_incomplete"])
            self.assertEqual(res["exit_code"], 1)
            self.assertFalse((home / ".claude" / "CLAUDE.md").exists())
            self.assertFalse((home / ".codex" / "AGENTS.md").exists())
            self.assertFalse((agents / "security" / "mcp_proxy.token").exists())
            self.assertEqual(sym_target.read_text(encoding="utf-8"), "# outside\n")

    def test_ensure_token_creates_file_then_fails_removes_token_on_rollback(self) -> None:
        """D26：ensure-token 建立 token 後即使回報失敗，仍須先記錄雜湊並於回滾時刪除 token。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            home.mkdir()
            payload = _make_payload(root)
            fake_uv = root / "uv"
            fake_uv.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_uv.chmod(0o755)

            def runner(action: str, opts: Dict[str, Any]) -> Dict[str, Any]:
                if action == "ensure-token":
                    sec = agents / "security"
                    sec.mkdir(parents=True, exist_ok=True)
                    (sec / "mcp_proxy.token").write_text("fake-tok-partial\n", encoding="utf-8")
                    return {"ok": False, "error": "simulated ensure-token failure after write"}
                return {"ok": True, "action": action}

            manifest = load_and_verify_manifest(payload)
            os.environ["INST01_DISABLE_CLAUDE_CLI"] = "1"
            try:
                probe = probe_environment(home_dir=home, payload_version="1.3.0", manifest=manifest, health_checker=lambda _: {"ok": True}, uv_finder=lambda _: str(fake_uv))
                plan = build_plan(probe, mode="new", payload_root=payload, manifest=manifest)
                res = execute_apply(
                    plan,
                    home_dir=home,
                    agents_home=agents,
                    payload_root=payload,
                    service_runner=runner,
                    health_checker=lambda _p: {"ok": True},
                    apply=True,
                )
            finally:
                os.environ.pop("INST01_DISABLE_CLAUDE_CLI", None)
            self.assertFalse(res["ok"])
            self.assertTrue(res["rolled_back"])
            self.assertFalse(res["rollback_incomplete"])
            self.assertEqual(res["exit_code"], 1)
            self.assertFalse((agents / "security" / "mcp_proxy.token").exists())

    def test_user_modified_new_file_before_failure_is_kept_with_attention_and_exit_1(self) -> None:
        """D27：使用者於失敗前修改新建檔時，雜湊不符證實為使用者修改，保留並列入需人工留意、exit_code=1。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            home.mkdir()
            payload = _make_payload(root)
            fake_uv = root / "uv"
            fake_uv.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_uv.chmod(0o755)

            policy_file = agents / "memory" / "privacy_policy.json"

            def hook(stage: str) -> None:
                if stage == "before_health":
                    policy_file.write_text('{"custom_user_edit": true}\n', encoding="utf-8")
                    raise RuntimeError("simulated failure after user edit")

            manifest = load_and_verify_manifest(payload)
            probe = probe_environment(home_dir=home, payload_version="1.3.0", manifest=manifest, health_checker=lambda _: {"ok": True}, uv_finder=lambda _: str(fake_uv))
            plan = build_plan(probe, mode="new", payload_root=payload, manifest=manifest)
            res = execute_apply(
                plan,
                home_dir=home,
                agents_home=agents,
                payload_root=payload,
                service_runner=lambda a, _o: {"ok": True, "action": a},
                health_checker=lambda _p: {"ok": True},
                apply=True,
                fault_hook=hook,
            )
            self.assertFalse(res["ok"])
            self.assertTrue(res["rolled_back"])
            self.assertFalse(res["rollback_incomplete"])
            self.assertEqual(res["exit_code"], 1)
            self.assertTrue(policy_file.is_file())
            attn = res["rollback"]["attention_needed"]
            self.assertTrue(any(item["path"] == str(policy_file) for item in attn))

    def test_missing_hash_created_file_deletes_when_fresh_and_marks_incomplete_when_stale(self) -> None:
        """D27：缺少雜湊紀錄時，mtime 不早於交易開始者刪除；若 mtime 早於交易開始則保留且判定回滾未完成（exit_code=3）。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (home / ".claude").mkdir(parents=True)
            payload = _make_payload(root)
            fake_uv = root / "uv"
            fake_uv.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_uv.chmod(0o755)

            def runner_ok(action: str, _opts: Dict[str, Any]) -> Dict[str, Any]:
                if action == "ensure-token":
                    sec = agents / "security"
                    sec.mkdir(parents=True, exist_ok=True)
                    (sec / "mcp_proxy.token").write_text(("cd" * 32) + "\n", encoding="utf-8")
                return {"ok": True, "action": action}

            manifest = load_and_verify_manifest(payload)
            probe = probe_environment(home_dir=home, payload_version="1.3.0", manifest=manifest, health_checker=lambda _: {"ok": True}, uv_finder=lambda _: str(fake_uv))
            plan = build_plan(probe, mode="new", payload_root=payload, manifest=manifest)
            res = execute_apply(
                plan,
                home_dir=home,
                agents_home=agents,
                payload_root=payload,
                service_runner=runner_ok,
                health_checker=lambda _p: {"ok": True},
                claude_cli_finder=lambda: None,
                apply=True,
            )
            self.assertTrue(res["ok"])
            bdir = Path(res["restore"]["manifest"]).parent
            claude_md = home / ".claude" / "CLAUDE.md"
            self.assertTrue(claude_md.is_file())

            # 移除 tx.log 中 .claude/CLAUDE.md 的雜湊紀錄，模擬寫入與記錄之間中斷
            tx_log = bdir / "tx.log"
            filtered_lines = [
                ln for ln in tx_log.read_text(encoding="utf-8").splitlines()
                if "CLAUDE.md" not in ln
            ]
            tx_log.write_text("\n".join(filtered_lines) + "\n", encoding="utf-8")

            # 情況一：mtime 不早於交易開始 -> 依 D27 刪除，回滾成功
            r1 = restore_from_backup(
                bdir,
                agents_home=agents,
                home_dir=home,
                apply=True,
                service_runner=lambda a, _o: {"ok": True, "action": a},
                health_checker=lambda _p: {"ok": True},
                claude_cli_finder=lambda: None,
            )
            self.assertTrue(r1["ok"], r1)
            self.assertFalse(claude_md.exists())

            # 情況二：重建該檔但把 mtime 設早於交易開始 -> 保留並標記 rollback_incomplete=True, exit_code=3
            claude_md.write_text("stale file\n", encoding="utf-8")
            old_ts = time.time() - 120.0
            os.utime(claude_md, (old_ts, old_ts))
            r2 = restore_from_backup(
                bdir,
                agents_home=agents,
                home_dir=home,
                apply=True,
                service_runner=lambda a, _o: {"ok": True, "action": a},
                health_checker=lambda _p: {"ok": True},
                claude_cli_finder=lambda: None,
            )
            self.assertFalse(r2["ok"])
            self.assertTrue(r2["rollback_incomplete"])
            self.assertEqual(r2["exit_code"], 3)
            self.assertTrue(claude_md.is_file())

    def test_restore_does_not_compensate_claude_when_claude_not_touched_and_runner_isolates_userprofile(self) -> None:
        """A1 回歸：未動到 Claude 的交易還原時不得進入補償路徑；且 _default_claude_runner 隔離 USERPROFILE/AppData。"""
        from unittest import mock
        from memory_installer.clients import _default_claude_runner

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (home / ".codex").mkdir(parents=True)
            payload = _make_payload(root)
            fake_uv = root / "uv"
            fake_uv.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_uv.chmod(0o755)

            def runner_ok(action: str, _opts: Dict[str, Any]) -> Dict[str, Any]:
                if action == "ensure-token":
                    sec = agents / "security"
                    sec.mkdir(parents=True, exist_ok=True)
                    (sec / "mcp_proxy.token").write_text(("ef" * 32) + "\n", encoding="utf-8")
                return {"ok": True, "action": action}

            manifest = load_and_verify_manifest(payload)
            probe = probe_environment(home_dir=home, payload_version="1.3.0", manifest=manifest, health_checker=lambda _: {"ok": True}, uv_finder=lambda _: str(fake_uv))
            plan = build_plan(probe, mode="new", payload_root=payload, manifest=manifest, selected_clients=["codex"])
            res = execute_apply(
                plan,
                home_dir=home,
                agents_home=agents,
                payload_root=payload,
                selected_clients=["codex"],
                service_runner=runner_ok,
                health_checker=lambda _p: {"ok": True},
                apply=True,
            )
            self.assertTrue(res["ok"])
            bdir = Path(res["restore"]["manifest"]).parent
            self.assertFalse((bdir / "claude_mcp_snapshot.json").exists())

            # 若還原誤觸發 Claude 補償，將因 claude_runner 拋錯或失敗而顯現
            r_ok = restore_from_backup(
                bdir,
                agents_home=agents,
                home_dir=home,
                apply=True,
                service_runner=lambda a, _o: {"ok": True, "action": a},
                health_checker=lambda _p: {"ok": True},
                claude_cli_finder=lambda: "/nonexistent/claude",
            )
            self.assertTrue(r_ok["ok"], r_ok)
            self.assertEqual(r_ok.get("failed_steps", []), [])

            # 驗證 _default_claude_runner 會一併隔離 USERPROFILE / APPDATA / LOCALAPPDATA
            captured_env: Dict[str, str] = {}
            with mock.patch("memory_installer.clients.subprocess.run") as mrun:
                mrun.return_value = mock.Mock(returncode=0, stdout="", stderr="")
                _default_claude_runner(["claude", "mcp", "get", "x"], home_dir=home)
                captured_env = mrun.call_args.kwargs["env"]
            self.assertEqual(captured_env["HOME"], str(home))
            self.assertEqual(captured_env["USERPROFILE"], str(home))
            self.assertEqual(captured_env["APPDATA"], str(home / "AppData" / "Roaming"))
            self.assertEqual(captured_env["LOCALAPPDATA"], str(home / "AppData" / "Local"))


if __name__ == "__main__":
    unittest.main()
