"""Group E 進階對抗測試（全階段 SIGKILL 硬中斷、真實入口結束碼 1/2/3、固定時間同秒雙備份、第二組預設唯讀夾具）。"""

from __future__ import annotations

import datetime as dt
import hashlib
import http.server
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
from typing import Any, Dict, Tuple

INSTALLER_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INSTALLER_DIR))

from memory_installer.apply import execute_apply  # noqa: E402
from memory_installer.payload import load_and_verify_manifest  # noqa: E402
from memory_installer.plan import build_plan  # noqa: E402
from memory_installer.probe import probe_environment  # noqa: E402


def _make_payload(base: Path, *, version: str = "1.3.0", mgr_script: str = "#!/usr/bin/env python3\nimport json\nprint(json.dumps({'ok': True}))\n") -> Path:
    pdir = base / f"payload_{version}"
    files = {
        "scripts/memory_mcp_proxy.py": f'#!/usr/bin/env python3\nPROXY_VERSION = "{version}"\n',
        "scripts/manage_memory_mcp_proxy.py": mgr_script,
        "mesh/daemon.py": f"# daemon {version}\n",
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


def _full_fs_snapshot(root: Path) -> Dict[str, Tuple[str, str, int]]:
    snap: Dict[str, Tuple[str, str, int]] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        st = p.lstat()
        perm = st.st_mode & 0o777
        if p.is_symlink():
            snap[rel] = ("symlink", os.readlink(p), perm)
        elif p.is_dir():
            snap[rel] = ("dir", "", perm)
        else:
            snap[rel] = ("file", hashlib.sha256(p.read_bytes()).hexdigest(), perm)
    return snap


class TestAdversarialE2E(unittest.TestCase):
    def test_real_entry_exit_codes_1_2_3(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX subprocess test")

        class _H(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                body = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:
                return

        srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                home = root / "home"
                agents = home / ".agents"
                (agents / "scripts").mkdir(parents=True)
                (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.2.0"\n', encoding="utf-8")

                # 1. 結束碼 2：前置不足（指定不具 cryptography 的 --python）
                bad_py = root / "bad_py.sh"
                bad_py.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
                os.chmod(bad_py, 0o755)
                p2 = _make_payload(root, version="1.3.0")
                r2 = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "update", "--apply", "--home-dir", str(home), "--payload", str(p2), "--python", str(bad_py), "--port", str(port)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                self.assertEqual(r2.returncode, 2)

                # 2. 結束碼 1：新服務 start 失敗一次，回滾重啟舊版成功
                fail_once_mgr = (
                    "#!/usr/bin/env python3\n"
                    "import json, os, sys\n"
                    "from pathlib import Path\n"
                    "action = sys.argv[1]\n"
                    "if action == 'status':\n"
                    "    print(json.dumps({'ok': True, 'installed': True, 'pid_running': True})); sys.exit(0)\n"
                    "flag = Path(os.environ['TEST_FAIL_ONCE_FLAG'])\n"
                    "if action == 'start' and not flag.exists():\n"
                    "    flag.write_text('1')\n"
                    "    print(json.dumps({'ok': False, 'error': 'new start failed'})); sys.exit(1)\n"
                    "print(json.dumps({'ok': True}))\n"
                )
                (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text(fail_once_mgr, encoding="utf-8")
                p1 = _make_payload(root, version="1.3.1", mgr_script=fail_once_mgr)
                r1 = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "update", "--apply", "--home-dir", str(home), "--payload", str(p1), "--port", str(port)],
                    env={**os.environ, "TEST_FAIL_ONCE_FLAG": str(root / "once.flag")},
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                self.assertEqual(r1.returncode, 1, r1.stdout + r1.stderr)
                self.assertTrue(json.loads(r1.stdout)["rolled_back"])

                # 3. 結束碼 3：回滾時舊服務啟動也失敗 -> 回滾未完成
                always_fail_mgr = (
                    "#!/usr/bin/env python3\n"
                    "import json, sys\n"
                    "action = sys.argv[1]\n"
                    "if action == 'status':\n"
                    "    print(json.dumps({'ok': True, 'installed': True, 'pid_running': True})); sys.exit(0)\n"
                    "if action == 'start':\n"
                    "    print(json.dumps({'ok': False, 'error': 'start broken'})); sys.exit(1)\n"
                    "print(json.dumps({'ok': True}))\n"
                )
                (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text(always_fail_mgr, encoding="utf-8")
                p3 = _make_payload(root, version="1.3.2", mgr_script=always_fail_mgr)
                r3 = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "update", "--apply", "--home-dir", str(home), "--payload", str(p3), "--port", str(port)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                self.assertEqual(r3.returncode, 3, r3.stdout + r3.stderr)
                self.assertIn("回滾未完成", r3.stdout)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_hard_interrupt_across_fs_ops_and_restores_exact_tx_backup_not_newer_decoy(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX SIGKILL test")

        class _H(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                body = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: Any) -> None:
                return

        srv = http.server.HTTPServer(("127.0.0.1", 0), _H)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            # 掃描 fs_ops 寫入操作第 1..6 次呼叫時的 SIGKILL 中斷
            for kill_at in range(1, 7):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    home = root / "home"
                    agents = home / ".agents"
                    (agents / "scripts").mkdir(parents=True)
                    old_proxy = 'PROXY_VERSION = "1.2.0"\n'
                    mgr_code = "#!/usr/bin/env python3\nimport json, sys\nprint(json.dumps({'ok': True, 'installed': True, 'pid_running': True}))\n"
                    (agents / "scripts" / "memory_mcp_proxy.py").write_text(old_proxy, encoding="utf-8")
                    (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text(mgr_code, encoding="utf-8")
                    payload = _make_payload(root, version="1.3.0", mgr_script=mgr_code)

                    # 以獨立子行程在匯入 install 前掛載 fs_ops.atomic_write_bytes 計數器，在第 kill_at 次呼叫送出 SIGKILL
                    runner_code = (
                        "import os, signal, sys\n"
                        f"sys.path.insert(0, {str(INSTALLER_DIR)!r})\n"
                        "from memory_installer import fs_ops\n"
                        "orig = fs_ops.atomic_write_bytes\n"
                        "cnt = [0]\n"
                        f"target_k = {kill_at}\n"
                        "def wrapped(*a, **kw):\n"
                        "    cnt[0] += 1\n"
                        "    if cnt[0] == target_k:\n"
                        "        os.kill(os.getpid(), signal.SIGKILL)\n"
                        "    return orig(*a, **kw)\n"
                        "fs_ops.atomic_write_bytes = wrapped\n"
                        "import install\n"
                        "raise SystemExit(install.run_cli(sys.argv[1:]))\n"
                    )
                    proc = subprocess.run(
                        [sys.executable, "-c", runner_code, "update", "--apply", "--home-dir", str(home), "--payload", str(payload), "--port", str(port)],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, -signal.SIGKILL, f"kill_at={kill_at} 應為 SIGKILL 終止")

                    # 若已進入交易（active_transaction.json 存在），建立一個較新的誘餌備份目錄，驗證 restore 仍用交易日誌指定的那份
                    tx_file = agents / "backups" / "active_transaction.json"
                    if tx_file.is_file():
                        decoy = agents / "backups" / "installer-9.9.9-20990101T000000000000Z-1-decoy"
                        decoy.mkdir(parents=True)
                        (decoy / "backup_manifest.json").write_text("{}", encoding="utf-8")
                        os.utime(decoy, (4000000000, 4000000000))

                        retry = subprocess.run(
                            [sys.executable, str(INSTALLER_DIR / "install.py"), "update", "--apply", "--home-dir", str(home), "--payload", str(payload), "--port", str(port)],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(retry.returncode, 2)

                        restored = subprocess.run(
                            [sys.executable, str(INSTALLER_DIR / "install.py"), "restore", "--apply", "--home-dir", str(home), "--port", str(port)],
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

    def test_fixed_same_second_two_executions_both_restore_independently(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            v1 = 'PROXY_VERSION = "1.1.0"\n'
            v2 = 'PROXY_VERSION = "1.2.0"\n'
            (agents / "scripts" / "memory_mcp_proxy.py").write_text(v1, encoding="utf-8")
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("# mgr\n", encoding="utf-8")

            p12 = _make_payload(root, version="1.2.0")
            p13 = _make_payload(root, version="1.3.0")
            m12 = load_and_verify_manifest(p12)
            m13 = load_and_verify_manifest(p13)
            svc = lambda a, o: {"ok": True}
            hc = lambda p: {"ok": True}

            class _FrozenDT(dt.datetime):
                @classmethod
                def now(cls, tz=None):  # type: ignore[override]
                    return cls(2026, 12, 6, 0, 0, 0, 123456, tzinfo=dt.timezone.utc)

            with mock.patch("memory_installer.restore.dt.datetime", _FrozenDT):
                e1 = probe_environment(home_dir=home, payload_version="1.2.0", manifest=m12, health_checker=hc, uv_finder=lambda _: "/bin/uv")
                r1 = execute_apply(build_plan(e1, mode="update", payload_root=p12, manifest=m12), home_dir=home, agents_home=agents, payload_root=p12, apply=True, service_runner=svc, health_checker=hc, wait_health_seconds=0.05)
                e2 = probe_environment(home_dir=home, payload_version="1.3.0", manifest=m13, health_checker=hc, uv_finder=lambda _: "/bin/uv")
                r2 = execute_apply(build_plan(e2, mode="update", payload_root=p13, manifest=m13), home_dir=home, agents_home=agents, payload_root=p13, apply=True, service_runner=svc, health_checker=hc, wait_health_seconds=0.05)

            self.assertTrue(r1["ok"])
            self.assertTrue(r2["ok"])
            b1 = Path(r1["restore"]["manifest"]).parent
            b2 = Path(r2["restore"]["manifest"]).parent
            self.assertNotEqual(b1, b2)

            # 以第二份備份還原回 1.2.0
            res_b2 = execute_apply({"effective_mode": "restore"}, home_dir=home, agents_home=agents, payload_root=None, apply=True, backup_override=b2, service_runner=svc, health_checker=hc)
            self.assertTrue(res_b2["ok"])
            self.assertIn("1.2.0", (agents / "scripts" / "memory_mcp_proxy.py").read_text(encoding="utf-8"))

            # 再以第一份備份還原回 1.1.0
            res_b1 = execute_apply({"effective_mode": "restore"}, home_dir=home, agents_home=agents, payload_root=None, apply=True, backup_override=b1, service_runner=svc, health_checker=hc)
            self.assertTrue(res_b1["ok"])
            self.assertEqual((agents / "scripts" / "memory_mcp_proxy.py").read_text(encoding="utf-8"), v1)

    def test_second_dry_run_fixture_with_symlinks_backups_and_plist(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX symlink test")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            (agents / "backups" / "installer-1.2.0-t1").mkdir(parents=True)
            (agents / "backups" / "installer-1.2.0-t2").mkdir(parents=True)
            (home / "Library" / "LaunchAgents").mkdir(parents=True)
            (home / "Library" / "LaunchAgents" / "com.agents.memory-mcp-proxy.plist").write_text("<plist/>", encoding="utf-8")
            (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.3.0"\n', encoding="utf-8")
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("# mgr\n", encoding="utf-8")
            (agents / "extra_link").symlink_to("scripts/memory_mcp_proxy.py")

            payload = _make_payload(root, version="1.3.0")
            before = _full_fs_snapshot(home)
            for mode in ("auto", "new", "upgrade", "update", "repair", "ok", "restore", "status"):
                proc = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), mode, "--home-dir", str(home), "--payload", str(payload)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0)
            after = _full_fs_snapshot(home)
            self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
