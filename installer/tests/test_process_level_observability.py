"""R3 Group D 程序層級可觀測性與對抗測試（系統呼叫 SIGKILL 全掃、程序級 token 讀取偵測、真實程序全檔掃描）。"""

from __future__ import annotations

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
from typing import Any, Dict

INSTALLER_DIR = Path(__file__).resolve().parents[1]


def _make_payload(base: Path, *, version: str = "1.3.0", mgr_script: str) -> Path:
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


class TestProcessLevelObservability(unittest.TestCase):
    def test_n1_process_level_open_hook_confirms_zero_token_reads_in_preview_and_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            (agents / "scripts").mkdir(parents=True)
            (agents / "security" / "mcp_proxy.token").write_text("n1_process_level_secret_token_999\n", encoding="utf-8")
            (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.3.0"\n', encoding="utf-8")
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("# mgr\n", encoding="utf-8")

            open_log = root / "opened_paths.log"
            preload = (
                "import builtins, os, sys\n"
                f"log_path = {str(open_log)!r}\n"
                "orig_os_open = os.open\n"
                "orig_open = builtins.open\n"
                "def _rec(p):\n"
                "    try:\n"
                "        s = os.fspath(p)\n"
                "        if 'mcp_proxy.token' in str(s):\n"
                "            with orig_open(log_path, 'a', encoding='utf-8') as f: f.write(str(s) + '\\n')\n"
                "    except Exception:\n"
                "        pass\n"
                "def w_os_open(path, flags, *a, **kw):\n"
                "    _rec(path)\n"
                "    return orig_os_open(path, flags, *a, **kw)\n"
                "def w_open(file, *a, **kw):\n"
                "    _rec(file)\n"
                "    return orig_open(file, *a, **kw)\n"
                "os.open = w_os_open\n"
                "builtins.open = w_open\n"
                f"sys.path.insert(0, {str(INSTALLER_DIR)!r})\n"
                "import install\n"
                "raise SystemExit(install.run_cli(sys.argv[1:]))\n"
            )

            for mode in ("status", "auto", "new", "update", "repair", "restore"):
                proc = subprocess.run(
                    [sys.executable, "-c", preload, mode, "--home-dir", str(home)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertFalse(open_log.exists(), f"預覽或狀態模式不應開啟 token 檔: {open_log.read_text() if open_log.exists() else ''}")

    def test_process_level_syscall_sigkill_sweep_and_full_recovery(self) -> None:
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
            mgr_code = "#!/usr/bin/env python3\nimport json, sys\nprint(json.dumps({'ok': True, 'installed': True, 'pid_running': True}))\n"
            # 先量測完整一次 update --apply 的狀態變更系統呼叫總數
            with tempfile.TemporaryDirectory() as tmp0:
                r0 = Path(tmp0)
                h0 = r0 / "home"
                a0 = h0 / ".agents"
                (a0 / "scripts").mkdir(parents=True)
                (a0 / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.2.0"\n', encoding="utf-8")
                (a0 / "scripts" / "manage_memory_mcp_proxy.py").write_text(mgr_code, encoding="utf-8")
                p0 = _make_payload(r0, version="1.3.0", mgr_script=mgr_code)
                cnt_file0 = r0 / "total.txt"
                counter_code = (
                    "import os, subprocess, sys\n"
                    f"cf = {str(cnt_file0)!r}\n"
                    "n = [0]\n"
                    "def _bump():\n"
                    "    n[0] += 1\n"
                    "for fn_name in ('mkdir', 'chmod', 'replace', 'unlink', 'rmdir', 'fsync'):\n"
                    "    orig = getattr(os, fn_name)\n"
                    "    def _mk(o):\n"
                    "        def w(*a, **kw):\n"
                    "            _bump()\n"
                    "            return o(*a, **kw)\n"
                    "        return w\n"
                    "    setattr(os, fn_name, _mk(orig))\n"
                    "orig_sub = subprocess.run\n"
                    "def w_sub(*a, **kw):\n"
                    "    _bump()\n"
                    "    return orig_sub(*a, **kw)\n"
                    "subprocess.run = w_sub\n"
                    f"sys.path.insert(0, {str(INSTALLER_DIR)!r})\n"
                    "import install\n"
                    "rc = install.run_cli(sys.argv[1:])\n"
                    "open(cf, 'w').write(str(n[0]))\n"
                    "raise SystemExit(rc)\n"
                )
                probe_proc = subprocess.run(
                    [sys.executable, "-c", counter_code, "update", "--apply", "--home-dir", str(h0), "--payload", str(p0), "--port", str(port)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                self.assertEqual(probe_proc.returncode, 0, probe_proc.stderr)
                total_calls = int(cnt_file0.read_text())

            # 抽樣並涵蓋前段(快照建置)、中段(寫入與日誌)、後段(服務與提交)：步長 4 掃描全程（含第 1, 2, 3 與最後階段）
            targets = sorted(set(list(range(1, min(8, total_calls + 1))) + list(range(8, total_calls + 1, 5)) + [total_calls - 1]))
            for kill_at in targets:
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    home = root / "home"
                    agents = home / ".agents"
                    (agents / "scripts").mkdir(parents=True)
                    old_proxy = 'PROXY_VERSION = "1.2.0"\n'
                    (agents / "scripts" / "memory_mcp_proxy.py").write_text(old_proxy, encoding="utf-8")
                    (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text(mgr_code, encoding="utf-8")
                    payload = _make_payload(root, version="1.3.0", mgr_script=mgr_code)

                    killer_code = (
                        "import os, signal, subprocess, sys\n"
                        f"target_k = {kill_at}\n"
                        "n = [0]\n"
                        "def _bump():\n"
                        "    n[0] += 1\n"
                        "    if n[0] == target_k:\n"
                        "        os.kill(os.getpid(), signal.SIGKILL)\n"
                        "for fn_name in ('mkdir', 'chmod', 'replace', 'unlink', 'rmdir', 'fsync'):\n"
                        "    orig = getattr(os, fn_name)\n"
                        "    def _mk(o):\n"
                        "        def w(*a, **kw):\n"
                        "            _bump()\n"
                        "            return o(*a, **kw)\n"
                        "        return w\n"
                        "    setattr(os, fn_name, _mk(orig))\n"
                        "orig_sub = subprocess.run\n"
                        "def w_sub(*a, **kw):\n"
                        "    _bump()\n"
                        "    return orig_sub(*a, **kw)\n"
                        "subprocess.run = w_sub\n"
                        f"sys.path.insert(0, {str(INSTALLER_DIR)!r})\n"
                        "import install\n"
                        "raise SystemExit(install.run_cli(sys.argv[1:]))\n"
                    )
                    proc = subprocess.run(
                        [sys.executable, "-c", killer_code, "update", "--apply", "--home-dir", str(home), "--payload", str(payload), "--port", str(port)],
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, -signal.SIGKILL, f"kill_at={kill_at} 應被 SIGKILL 終止")

                    tx_file = agents / "backups" / "active_transaction.json"
                    is_uncommitted = False
                    if tx_file.is_file():
                        try:
                            is_uncommitted = json.loads(tx_file.read_text(encoding="utf-8")).get("state") not in ("committed", "rolled_back")
                        except Exception:
                            is_uncommitted = True
                    if is_uncommitted:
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
                    else:
                        # 日誌寫入前中斷（半成品快照）：第二次執行必須忽略半成品並成功完成
                        retry_ok = subprocess.run(
                            [sys.executable, str(INSTALLER_DIR / "install.py"), "update", "--apply", "--home-dir", str(home), "--payload", str(payload), "--port", str(port)],
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(retry_ok.returncode, 0, retry_ok.stdout + retry_ok.stderr)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_real_subprocess_channel_leak_scan_across_all_files(self) -> None:
        local_tok = "tok_real_proc_local_776655"
        stdout_tok = "Bearer stdout_only_bearer_112233"
        stderr_tok = "secret=stderr_only_kv_445566"
        leaky_mgr = (
            "#!/usr/bin/env python3\n"
            "import json, sys\n"
            "action = sys.argv[1]\n"
            "if action == 'status':\n"
            "    print(json.dumps({'ok': True, 'installed': True, 'pid_running': True}))\n"
            "    sys.exit(0)\n"
            "if action == 'ensure-token':\n"
            f"    print(json.dumps({{'ok': True, 'msg': '{stdout_tok}'}}))\n"
            "    sys.exit(0)\n"
            "if action == 'start':\n"
            f"    print('{stderr_tok} {local_tok}', file=sys.stderr)\n"
            f"    print(json.dumps({{'ok': False, 'error': 'failed {stderr_tok}'}}))\n"
            "    sys.exit(1)\n"
            "print(json.dumps({'ok': True}))\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            (agents / "security").mkdir(parents=True)
            (agents / "security" / "mcp_proxy.token").write_text(local_tok + "\n", encoding="utf-8")
            (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.2.0"\n', encoding="utf-8")
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text(leaky_mgr, encoding="utf-8")
            payload = _make_payload(root, version="1.3.0", mgr_script=leaky_mgr)

            proc = subprocess.run(
                [sys.executable, str(INSTALLER_DIR / "install.py"), "update", "--apply", "--home-dir", str(home), "--payload", str(payload)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            scan_blob = proc.stdout + "\n" + proc.stderr
            for f in home.rglob("*"):
                if f.is_file() and not f.is_symlink() and f.name not in ("mcp_proxy.token", "manage_memory_mcp_proxy.py"):
                    scan_blob += "\n" + f.read_text(encoding="utf-8", errors="ignore")
            for forbidden in (local_tok, "stdout_only_bearer_112233", "stderr_only_kv_445566"):
                self.assertNotIn(forbidden, scan_blob)


if __name__ == "__main__":
    unittest.main()
