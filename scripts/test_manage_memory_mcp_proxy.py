#!/usr/bin/env python3
"""Unit tests for manage_memory_mcp_proxy.py (isolated temp dirs + mocked service calls)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import plistlib
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import manage_memory_mcp_proxy as mgr


class TestManageMemoryMcpProxy(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name).resolve()
        self.home = self.root / "home"
        self.agents = self.home / ".agents"
        (self.home / "Library" / "LaunchAgents").mkdir(parents=True, exist_ok=True)
        (self.agents / "scripts").mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _run_cli(self, argv: list[str]) -> tuple[int, dict]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = mgr.main(argv)
        return rc, json.loads(buf.getvalue())

    def test_ensure_token_creates_and_never_prints(self) -> None:
        rc_dry, out_dry = self._run_cli([
            "ensure-token", "--home-dir", str(self.home), "--agents-home", str(self.agents), "--dry-run"
        ])
        self.assertEqual(rc_dry, 0)
        self.assertEqual(out_dry["status"], "would_create")
        tok_path = self.agents / "security" / "mcp_proxy.token"
        self.assertFalse(tok_path.exists())

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = mgr.main(["ensure-token", "--home-dir", str(self.home), "--agents-home", str(self.agents)])
        self.assertEqual(rc, 0)
        raw_stdout = buf.getvalue()
        out = json.loads(raw_stdout)
        self.assertEqual(out["status"], "created")
        self.assertTrue(tok_path.is_file())
        token_val = tok_path.read_text(encoding="utf-8").strip()
        self.assertGreaterEqual(len(token_val), 32)
        self.assertNotIn(token_val, raw_stdout)
        if os.name != "nt":
            self.assertEqual(tok_path.stat().st_mode & 0o777, 0o600)

        # Idempotent second call preserves same token
        rc2, out2 = self._run_cli(["ensure-token", "--home-dir", str(self.home), "--agents-home", str(self.agents)])
        self.assertEqual(rc2, 0)
        self.assertEqual(out2["status"], "existing")
        self.assertEqual(tok_path.read_text(encoding="utf-8").strip(), token_val)

    def test_ensure_token_refuses_symlink(self) -> None:
        (self.agents / "security").mkdir(parents=True, exist_ok=True)
        real_file = self.root / "real.txt"
        real_file.write_text("abc", encoding="utf-8")
        (self.agents / "security" / "mcp_proxy.token").symlink_to(real_file)
        with self.assertRaises(RuntimeError):
            mgr.ensure_token(self.agents)

    def test_macos_install_backs_up_existing_plist_and_writes_restore(self) -> None:
        plist_path = self.home / "Library" / "LaunchAgents" / f"{mgr.SERVICE_LABEL}.plist"
        plist_path.write_bytes(b"old-plist-content")

        rc_dry, out_dry = self._run_cli([
            "install", "--platform", "darwin", "--home-dir", str(self.home),
            "--agents-home", str(self.agents), "--port", "49215", "--python", "/usr/bin/python3", "--dry-run"
        ])
        self.assertEqual(rc_dry, 0)
        self.assertEqual(out_dry["mode"], "dry-run")
        self.assertEqual(plist_path.read_bytes(), b"old-plist-content")

        rc, out = self._run_cli([
            "install", "--platform", "darwin", "--home-dir", str(self.home),
            "--agents-home", str(self.agents), "--port", "49215", "--python", "/usr/bin/python3"
        ])
        self.assertEqual(rc, 0)
        self.assertTrue(out["ok"])
        restore_sh = Path(out["restore_script"])
        self.assertTrue(restore_sh.is_file())
        backup_plist = Path(out["backup_dir"]) / plist_path.name
        self.assertEqual(backup_plist.read_bytes(), b"old-plist-content")

        parsed = plistlib.loads(plist_path.read_bytes())
        self.assertEqual(parsed["Label"], mgr.SERVICE_LABEL)
        self.assertTrue(parsed["RunAtLoad"])
        self.assertTrue(parsed["KeepAlive"])
        self.assertEqual(
            parsed["ProgramArguments"],
            [
                "/usr/bin/python3",
                str(self.agents / "scripts" / "memory_mcp_proxy.py"),
                "--transport",
                "http",
                "--port",
                "49215",
                "--agents-home",
                str(self.agents),
            ],
        )
        self.assertEqual(parsed["StandardOutPath"], str(self.agents / "logs" / "memory_mcp_proxy.log"))
        self.assertIn(str(backup_plist), restore_sh.read_text(encoding="utf-8"))

    def test_windows_pythonw_resolution_without_junction_resolve(self) -> None:
        win_py_dir = self.root / "scoop_python"
        win_py_dir.mkdir(parents=True, exist_ok=True)
        py_exe = win_py_dir / "python.exe"
        pyw_exe = win_py_dir / "pythonw.exe"
        py_exe.write_text("", encoding="utf-8")
        pyw_exe.write_text("", encoding="utf-8")
        self.assertEqual(mgr.resolve_windows_pythonw(str(py_exe)), str(pyw_exe))

        py_only_dir = self.root / "py_only"
        py_only_dir.mkdir(parents=True, exist_ok=True)
        py_only = py_only_dir / "python.exe"
        py_only.write_text("", encoding="utf-8")
        self.assertEqual(mgr.resolve_windows_pythonw(str(py_only)), str(py_only))

    def test_windows_install_and_start_detached_mocked(self) -> None:
        win_py_dir = self.root / "winpy"
        win_py_dir.mkdir(parents=True, exist_ok=True)
        py_exe = win_py_dir / "python.exe"
        pyw_exe = win_py_dir / "pythonw.exe"
        py_exe.write_text("", encoding="utf-8")
        pyw_exe.write_text("", encoding="utf-8")

        calls: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            calls.append(list(cmd))
            if cmd[:2] == ["schtasks", "/Query"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="<Task>existing</Task>", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="SUCCESS", stderr="")

        with mock.patch("manage_memory_mcp_proxy.subprocess.run", side_effect=fake_run):
            res = mgr.cmd_install(
                home_dir=self.home,
                agents_home=self.agents,
                port=49210,
                python_exe=str(py_exe),
                dry_run=False,
                platform_override="win32",
            )
        self.assertTrue(res["ok"])
        self.assertTrue(res["task_settings_updated"])
        self.assertIn("pythonw.exe", res["task_command"])
        self.assertTrue(Path(res["restore_script"]).is_file())
        create_call = [c for c in calls if "/Create" in c][0]
        self.assertIn("/SC", create_call)
        self.assertIn("ONLOGON", create_call)

        # Case A: Scheduled task exists -> start prefers schtasks /Run
        health_seq_sched = [
            {"ok": False, "reachable": False},
            {"ok": True, "reachable": True, "http_status": 200, "health": {"status": "ok", "db_ready": True}},
        ]
        sched_calls: list[list[str]] = []

        def fake_sched_run(cmd, **kwargs):
            sched_calls.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="SUCCESS", stderr="")

        with (
            mock.patch("manage_memory_mcp_proxy.query_health", side_effect=health_seq_sched),
            mock.patch("manage_memory_mcp_proxy.subprocess.run", side_effect=fake_sched_run),
        ):
            sched_start = mgr.cmd_start(
                home_dir=self.home,
                agents_home=self.agents,
                port=49210,
                python_exe=str(py_exe),
                dry_run=False,
                wait_seconds=2.0,
                platform_override="win32",
            )
        self.assertTrue(sched_start["ok"])
        self.assertEqual(sched_start["launch_method"], "scheduled_task")
        self.assertTrue(any("/Run" in c for c in sched_calls))

        # Case B: Scheduled task missing -> fallback to detached Popen
        fake_proc = mock.MagicMock()
        fake_proc.pid = 43210
        popen_calls: list[tuple] = []

        def fake_popen(cmd, **kwargs):
            popen_calls.append((cmd, kwargs))
            return fake_proc

        health_seq = [
            {"ok": False, "reachable": False},
            {"ok": True, "reachable": True, "http_status": 200, "health": {"status": "ok", "db_ready": True}},
        ]
        with (
            mock.patch("manage_memory_mcp_proxy.query_health", side_effect=health_seq),
            mock.patch("manage_memory_mcp_proxy.subprocess.run", return_value=subprocess.CompletedProcess([], 1, "", "missing")),
            mock.patch("manage_memory_mcp_proxy.subprocess.Popen", side_effect=fake_popen),
        ):
            start_res = mgr.cmd_start(
                home_dir=self.home,
                agents_home=self.agents,
                port=49210,
                python_exe=str(py_exe),
                dry_run=False,
                wait_seconds=2.0,
                platform_override="win32",
            )
        self.assertTrue(start_res["ok"])
        self.assertEqual(start_res["launch_method"], "detached_popen")
        self.assertEqual(start_res["pid"], 43210)
        self.assertEqual((self.agents / "logs" / "memory_mcp_proxy.pid").read_text(encoding="utf-8").strip(), "43210")
        cmd_used, kw_used = popen_calls[0]
        self.assertEqual(cmd_used[0], str(pyw_exe))
        self.assertTrue(kw_used["close_fds"])
        self.assertEqual(kw_used["stdin"], subprocess.DEVNULL)
        expected_flags = (
            getattr(subprocess, "DETACHED_PROCESS", 0x00000008)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
            | getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x01000000)
        )
        self.assertEqual(kw_used["creationflags"], expected_flags)

    def test_macos_start_stop_uninstall_mocked(self) -> None:
        # Start fails if not installed
        with mock.patch("manage_memory_mcp_proxy.query_health", return_value={"ok": False, "reachable": False}):
            missing_res = mgr.cmd_start(
                home_dir=self.home,
                agents_home=self.agents,
                port=49210,
                python_exe=sys.executable,
                dry_run=False,
                wait_seconds=1.0,
                platform_override="darwin",
            )
        self.assertFalse(missing_res["ok"])

        # Install, then start with mocked launchctl
        mgr.cmd_install(
            home_dir=self.home,
            agents_home=self.agents,
            port=49210,
            python_exe=sys.executable,
            dry_run=False,
            platform_override="darwin",
        )
        launchctl_cmds: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            launchctl_cmds.append(list(cmd))
            if cmd[:2] == ["launchctl", "print"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="state = running\npid = 98765\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        health_seq = [
            {"ok": False, "reachable": False},
            {"ok": True, "reachable": True, "http_status": 200, "health": {"status": "ok", "db_ready": True}},
        ]
        with (
            mock.patch("manage_memory_mcp_proxy.query_health", side_effect=health_seq),
            mock.patch("manage_memory_mcp_proxy.subprocess.run", side_effect=fake_run),
        ):
            start_res = mgr.cmd_start(
                home_dir=self.home,
                agents_home=self.agents,
                port=49210,
                python_exe=sys.executable,
                dry_run=False,
                wait_seconds=2.0,
                platform_override="darwin",
            )
        self.assertTrue(start_res["ok"])
        self.assertEqual(start_res["pid"], 98765)
        self.assertTrue(any("bootstrap" in c for c in launchctl_cmds))

        # Already running shortcut
        with mock.patch("manage_memory_mcp_proxy.query_health", return_value={"ok": True, "health": {"status": "ok"}}):
            already = mgr.cmd_start(
                home_dir=self.home,
                agents_home=self.agents,
                port=49210,
                python_exe=sys.executable,
                dry_run=False,
                wait_seconds=1.0,
                platform_override="darwin",
            )
        self.assertEqual(already["status"], "already_running")

        # Uninstall cleans plist & pid
        with (
            mock.patch("manage_memory_mcp_proxy.subprocess.run", return_value=subprocess.CompletedProcess([], 0, "", "")),
            mock.patch("manage_memory_mcp_proxy._is_pid_running", return_value=False),
        ):
            un_res = mgr.cmd_uninstall(
                home_dir=self.home,
                agents_home=self.agents,
                dry_run=False,
                platform_override="darwin",
            )
        self.assertTrue(un_res["plist_removed"])
        self.assertFalse((self.agents / "logs" / "memory_mcp_proxy.pid").exists())


if __name__ == "__main__":
    unittest.main()
