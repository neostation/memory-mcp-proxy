"""Group B 交易日誌、硬中斷復原、回滾誠實性與結束碼測試（D3、D4、D5；發現 3–6、10）。"""

from __future__ import annotations

import hashlib
import http.server
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from typing import Any, Dict

INSTALLER_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INSTALLER_DIR))

from memory_installer.apply import execute_apply  # noqa: E402
from memory_installer.payload import load_and_verify_manifest  # noqa: E402
from memory_installer.plan import build_plan  # noqa: E402
from memory_installer.probe import probe_environment  # noqa: E402


def _make_payload(
    base: Path,
    *,
    version: str = "1.3.0",
    mgr_script: str = "#!/usr/bin/env python3\nimport json, sys\nprint(json.dumps({'ok': True}))\n",
) -> Path:
    pdir = base / f"payload_{version}"
    files = {
        "scripts/memory_mcp_proxy.py": f'#!/usr/bin/env python3\nPROXY_VERSION = "{version}"\n',
        "scripts/manage_memory_mcp_proxy.py": mgr_script,
        "mesh/daemon.py": f"# daemon {version}\n",
    }
    manifest_files: Dict[str, Any] = {}
    for rel, text in files.items():
        dst = pdir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        raw = text.encode("utf-8")
        dst.write_bytes(raw)
        manifest_files[rel] = {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "size": len(raw),
            "mode": "0755" if rel.startswith("scripts/") else "0644",
        }
    manifest = {"version": version, "source_commit": "abc123", "files": manifest_files}
    (pdir / "payload_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return pdir


class TestTransactionsAndRollback(unittest.TestCase):
    def test_rollback_incomplete_returns_exit_code_3_and_honest_message(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.2.0"\n', encoding="utf-8")
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("# old mgr\n", encoding="utf-8")

            payload = _make_payload(root, version="1.3.0")
            manifest = load_and_verify_manifest(payload)

            # start 永遠失敗（包含回滾時重啟舊版也失敗）
            def _always_fail_start(action: str, opts: Dict[str, Any]) -> Dict[str, Any]:
                if action == "status":
                    return {"ok": True, "installed": True, "pid_running": True}
                if action == "start":
                    return {"ok": False, "error": "service daemon crashed"}
                return {"ok": True}

            env = probe_environment(home_dir=home, payload_version="1.3.0", health_checker=lambda _: {"ok": True}, uv_finder=lambda _: "/bin/uv")
            res = execute_apply(
                build_plan(env, payload_root=payload, manifest=manifest),
                home_dir=home,
                agents_home=agents,
                payload_root=payload,
                apply=True,
                service_runner=_always_fail_start,
                health_checker=lambda _: {"ok": True},
            )
            self.assertFalse(res["ok"])
            self.assertFalse(res["rolled_back"])
            self.assertTrue(res["rollback_incomplete"])
            self.assertEqual(res["exit_code"], 3)
            self.assertIn("回滾未完成", res["error"])
            self.assertNotIn("已回滾", json.dumps(res, ensure_ascii=False))

    def test_same_second_two_executions_create_distinct_backups(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.2.0"\n', encoding="utf-8")
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("# old\n", encoding="utf-8")

            payload = _make_payload(root, version="1.3.0")
            manifest = load_and_verify_manifest(payload)
            svc = lambda action, opts: {"ok": True}
            hc = lambda port: {"ok": True}

            env1 = probe_environment(home_dir=home, payload_version="1.3.0", health_checker=hc, uv_finder=lambda _: "/bin/uv")
            res1 = execute_apply(build_plan(env1, mode="update", payload_root=payload, manifest=manifest), home_dir=home, agents_home=agents, payload_root=payload, apply=True, service_runner=svc, health_checker=hc, wait_health_seconds=0.1)
            res2 = execute_apply(build_plan(env1, mode="update", payload_root=payload, manifest=manifest), home_dir=home, agents_home=agents, payload_root=payload, apply=True, service_runner=svc, health_checker=hc, wait_health_seconds=0.1)

            self.assertTrue(res1["ok"])
            self.assertTrue(res2["ok"])
            b1 = Path(res1["restore"]["manifest"]).parent
            b2 = Path(res2["restore"]["manifest"]).parent
            self.assertNotEqual(b1, b2)
            self.assertTrue(b1.is_dir())
            self.assertTrue(b2.is_dir())

    def test_repair_rollback_restores_first_client_and_deletes_created_file(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX chmod 0o555 test")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            (agents / "security").mkdir(parents=True)
            (agents / "security" / "mcp_proxy.token").write_text(("ee" * 32) + "\n", encoding="utf-8")
            (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.3.0"\n', encoding="utf-8")
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("# mgr\n", encoding="utf-8")

            # 第一個客戶端（claude）已存在 CLAUDE.md；第二個客戶端（codex）目錄唯讀導致寫入失敗
            (home / ".claude").mkdir(parents=True)
            claude_md = home / ".claude" / "CLAUDE.md"
            claude_md.write_text("# Original Claude\n", encoding="utf-8")
            codex_dir = home / ".codex"
            codex_dir.mkdir(parents=True)
            os.chmod(codex_dir, 0o555)
            try:
                env = probe_environment(home_dir=home, payload_version="1.3.0", health_checker=lambda _: {"ok": True}, uv_finder=lambda _: "/bin/uv")
                plan = build_plan(env, mode="repair")
                res = execute_apply(plan, home_dir=home, agents_home=agents, payload_root=None, apply=True)
                self.assertFalse(res["ok"])
                self.assertTrue(res["rolled_back"])
                self.assertEqual(res["exit_code"], 1)
                self.assertEqual(claude_md.read_text(encoding="utf-8"), "# Original Claude\n")
                self.assertFalse((codex_dir / "AGENTS.md").exists())
            finally:
                os.chmod(codex_dir, 0o755)

    def test_hard_interrupt_by_sigkill_blocks_retry_and_recovers_via_restore(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX SIGKILL test")

        # 替身 manage_memory_mcp_proxy.py：status 只回報狀態；其餘動作依計數器在第 N 次呼叫時對父行程送出 SIGKILL
        killer_mgr = (
            "#!/usr/bin/env python3\n"
            "import json, os, signal, sys\n"
            "from pathlib import Path\n"
            "action = sys.argv[1]\n"
            "if action == 'status':\n"
            "    print(json.dumps({'ok': True, 'installed': True, 'pid_running': True}))\n"
            "    sys.exit(0)\n"
            "cnt_file = Path(os.environ['TEST_CALL_COUNT_FILE'])\n"
            "kill_on = int(os.environ.get('TEST_KILL_ON_CALL', '0'))\n"
            "n = int(cnt_file.read_text()) + 1 if cnt_file.exists() else 1\n"
            "cnt_file.write_text(str(n))\n"
            "if kill_on and n == kill_on:\n"
            "    os.kill(os.getppid(), signal.SIGKILL)\n"
            "print(json.dumps({'ok': True}))\n"
        )

        class _HealthHandler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                body = b'{"ok": true, "version": "1.2.0"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:
                return

        srv = http.server.HTTPServer(("127.0.0.1", 0), _HealthHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            for kill_on in (1, 2, 3, 4):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    home = root / "home"
                    agents = home / ".agents"
                    (agents / "scripts").mkdir(parents=True)
                    old_proxy = 'PROXY_VERSION = "1.2.0"\n'
                    (agents / "scripts" / "memory_mcp_proxy.py").write_text(old_proxy, encoding="utf-8")
                    (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text(killer_mgr, encoding="utf-8")

                    payload = _make_payload(root, version="1.3.0", mgr_script=killer_mgr)
                    count_file = root / "call_count.txt"
                    fake_site = root / "fake_site"
                    (fake_site / "cryptography").mkdir(parents=True)
                    (fake_site / "cryptography" / "__init__.py").write_text("", encoding="utf-8")
                    env_vars = {
                        **os.environ,
                        "PYTHONPATH": str(fake_site),
                        "TEST_CALL_COUNT_FILE": str(count_file),
                        "TEST_KILL_ON_CALL": str(kill_on),
                    }

                    # 1. 獨立程序執行 update --apply，途中被 SIGKILL
                    proc = subprocess.run(
                        [
                            sys.executable,
                            str(INSTALLER_DIR / "install.py"),
                            "update",
                            "--apply",
                            "--home-dir",
                            str(home),
                            "--payload",
                            str(payload),
                            "--python",
                            sys.executable,
                            "--port",
                            str(port),
                        ],
                        env=env_vars,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        check=False,
                    )
                    import signal as _signal
                    self.assertEqual(proc.returncode, -_signal.SIGKILL, f"kill_on={kill_on} 應被 SIGKILL 終止")

                    # 2. 未提交的交易日誌必須阻止再次安裝（exit_code 2）
                    env_clean = {**os.environ, "TEST_CALL_COUNT_FILE": str(count_file), "TEST_KILL_ON_CALL": "0"}
                    retry = subprocess.run(
                        [
                            sys.executable,
                            str(INSTALLER_DIR / "install.py"),
                            "update",
                            "--apply",
                            "--home-dir",
                            str(home),
                            "--payload",
                            str(payload),
                            "--port",
                            str(port),
                        ],
                        env=env_clean,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(retry.returncode, 2)
                    self.assertIn("上次安裝被中斷", retry.stdout)

                    # 3. 執行 restore --apply 復原至安裝前狀態
                    restored = subprocess.run(
                        [
                            sys.executable,
                            str(INSTALLER_DIR / "install.py"),
                            "restore",
                            "--apply",
                            "--home-dir",
                            str(home),
                            "--port",
                            str(port),
                        ],
                        env=env_clean,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(restored.returncode, 0, restored.stdout + restored.stderr)
                    self.assertEqual((agents / "scripts" / "memory_mcp_proxy.py").read_text(encoding="utf-8"), old_proxy)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_snapshot_rollback_for_three_service_starting_states(self) -> None:
        for state_name, was_reg, was_run in (
            ("unregistered", False, False),
            ("registered_stopped", True, False),
            ("registered_running", True, True),
        ):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                home = root / "home"
                agents = home / ".agents"
                (agents / "scripts").mkdir(parents=True)
                (agents / "conf").mkdir(parents=True)
                if os.name != "nt":
                    os.chmod(agents / "conf", 0o750)
                old_proxy = 'PROXY_VERSION = "1.2.0"\n'
                (agents / "scripts" / "memory_mcp_proxy.py").write_text(old_proxy, encoding="utf-8")
                (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("# old mgr\n", encoding="utf-8")
                payload = _make_payload(root, version="1.3.0")
                manifest = load_and_verify_manifest(payload)

                calls: list[str] = []
                state = {"registered": was_reg, "running": was_run}

                def _runner(action: str, opts: Dict[str, Any]) -> Dict[str, Any]:
                    calls.append(action)
                    if action == "status":
                        return {"ok": True, "installed": state["registered"], "pid_running": state["running"]}
                    if action == "install":
                        state["registered"] = True
                    elif action == "uninstall":
                        state["registered"] = False
                        state["running"] = False
                    elif action == "stop":
                        state["running"] = False
                    elif action == "start":
                        state["running"] = True
                    return {"ok": True}

                def _health(port: int) -> Dict[str, Any]:
                    # 僅在第一輪新服務啟動後回報不健康以觸發回滾；回滾後回報健康
                    install_count = len([c for c in calls if c == "install"])
                    start_count = len([c for c in calls if c == "start"])
                    if install_count == 1 and start_count == 1 and state["running"]:
                        return {"ok": False, "error": "new version unhealthy"}
                    return {"ok": state["running"]}

                env = probe_environment(home_dir=home, payload_version="1.3.0", health_checker=lambda _: {"ok": was_run}, uv_finder=lambda _: "/bin/uv")
                res = execute_apply(
                    build_plan(env, mode="update", payload_root=payload, manifest=manifest),
                    home_dir=home,
                    agents_home=agents,
                    payload_root=payload,
                    apply=True,
                    service_runner=_runner,
                    health_checker=_health,
                    wait_health_seconds=0.05,
                )
                self.assertFalse(res["ok"], state_name)
                self.assertTrue(res["rolled_back"], state_name)
                self.assertEqual(state["registered"], was_reg, state_name)
                self.assertEqual(state["running"], was_run, state_name)
                self.assertEqual((agents / "scripts" / "memory_mcp_proxy.py").read_text(encoding="utf-8"), old_proxy)
                if os.name != "nt":
                    self.assertEqual((agents / "conf").lstat().st_mode & 0o777, 0o750)


if __name__ == "__main__":
    unittest.main()
