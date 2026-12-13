"""R3 Group D 程序層級可觀測性與對抗測試（系統呼叫 SIGKILL 全掃、程序級 token 讀取偵測、真實程序全檔掃描）。"""

from __future__ import annotations

import concurrent.futures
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
import time
import unittest
from typing import Any, Dict, Tuple

INSTALLER_DIR = Path(__file__).resolve().parents[1]


def _full_home_tree(home: Path, *, include_backups: bool = True) -> Dict[str, Tuple[str, str, int]]:
    snap: Dict[str, Tuple[str, str, int]] = {}
    for p in sorted(home.rglob("*")):
        rel = p.relative_to(home).as_posix()
        if not include_backups and (rel == ".agents/backups" or rel.startswith(".agents/backups/")):
            continue
        # Windows 隔離家目錄下外部 CLI（如 claude / pwsh）執行期間會自動建立 AppData 執行期目錄，
        # 非本工具寫入目標；其餘家目錄所有檔案與目錄仍須逐項完全一致。
        if not include_backups and os.name == "nt" and (rel == "AppData" or rel.startswith("AppData/")):
            continue
        st = p.lstat()
        perm = st.st_mode & 0o777
        if p.is_symlink():
            snap[rel] = ("symlink", os.readlink(p), perm)
        elif p.is_dir():
            snap[rel] = ("dir", "", perm)
        else:
            snap[rel] = ("file", hashlib.sha256(p.read_bytes()).hexdigest(), perm)
    return snap


def _is_orphan_tmp_rel(rel: str) -> bool:
    name = Path(rel).name
    return name.startswith(".") and name.endswith(".tmp")


def _is_allowed_pre_tx_diff_rel(rel: str, home: Path) -> bool:
    rel_norm = rel.replace("\\", "/")
    if _is_orphan_tmp_rel(rel_norm):
        return True
    if os.name == "nt" and (rel_norm == "AppData" or rel_norm.startswith("AppData/")):
        return True
    if rel_norm == ".agents/backups":
        return True
    if rel_norm.startswith(".agents/backups/"):
        parts = Path(rel_norm).parts
        if len(parts) >= 3 and parts[2].startswith("installer-"):
            bdir = home / ".agents" / "backups" / parts[2]
            has_complete = (bdir / "SNAPSHOT_COMPLETE").is_file()
            has_tx_log = (bdir / "tx.log").is_file()
            return (not has_complete) or (not has_tx_log)
    return False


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


def _start_health_server():
    class _H(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = json.dumps({"status": "ok", "version": "1.3.0", "code_sha256": hashlib.sha256(b'#!/usr/bin/env python3\nPROXY_VERSION = "1.3.0"\n').hexdigest()}).encode("utf-8")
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
    return srv, port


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
                "import builtins, os, pathlib, sys\n"
                f"log_path = {str(open_log)!r}\n"
                "orig_os_open = os.open\n"
                "orig_open = builtins.open\n"
                "orig_path_open = pathlib.Path.open\n"
                "orig_path_rb = pathlib.Path.read_bytes\n"
                "orig_path_rt = pathlib.Path.read_text\n"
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
                "def w_path_open(self, *a, **kw):\n"
                "    _rec(self)\n"
                "    return orig_path_open(self, *a, **kw)\n"
                "def w_path_rb(self, *a, **kw):\n"
                "    _rec(self)\n"
                "    return orig_path_rb(self, *a, **kw)\n"
                "def w_path_rt(self, *a, **kw):\n"
                "    _rec(self)\n"
                "    return orig_path_rt(self, *a, **kw)\n"
                "os.open = w_os_open\n"
                "builtins.open = w_open\n"
                "pathlib.Path.open = w_path_open\n"
                "pathlib.Path.read_bytes = w_path_rb\n"
                "pathlib.Path.read_text = w_path_rt\n"
                f"sys.path.insert(0, {str(INSTALLER_DIR)!r})\n"
                "import install\n"
                "raise SystemExit(install.run_cli(sys.argv[1:]))\n"
            )

            dummy_kf = root / "dummy_pair.key"
            dummy_kf.write_text("dummy_secret_for_preview_test\n", encoding="utf-8")
            preview_cmds = [
                ["status", "--home-dir", str(home)],
                ["auto", "--home-dir", str(home)],
                ["new", "--home-dir", str(home)],
                ["upgrade", "--home-dir", str(home)],
                ["update", "--home-dir", str(home)],
                ["repair", "--home-dir", str(home)],
                ["restore", "--home-dir", str(home)],
                ["pair", "--key-file", str(dummy_kf), "--home-dir", str(home)],
                ["shim", "--home-dir", str(home)],
                ["trigger", "--home-dir", str(home)],
            ]
            for args in preview_cmds:
                proc = subprocess.run(
                    [sys.executable, "-c", preload, *args],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"{args}: {proc.stderr}")
            self.assertFalse(open_log.exists(), f"所有子指令預覽與狀態模式皆不應開啟 token 檔: {open_log.read_text() if open_log.exists() else ''}")

            # N1：套用路徑中寫入交易日誌的步驟（_write_tx_state）不得開啟 token 檔
            tx_log_token_log = root / "tx_log_token_opens.log"
            preload_apply = (
                "import builtins, os, sys, traceback\n"
                f"log_path = {str(tx_log_token_log)!r}\n"
                "orig_os_open = os.open\n"
                "orig_open = builtins.open\n"
                "def _rec(p):\n"
                "    try:\n"
                "        s = os.fspath(p)\n"
                "        if 'mcp_proxy.token' in str(s):\n"
                "            stk = ''.join(traceback.format_stack())\n"
                "            if '_write_tx_state' in stk:\n"
                "                with orig_open(log_path, 'a', encoding='utf-8') as f: f.write(stk + '\\n---\\n')\n"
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
            payload_n1 = _make_payload(
                root,
                version="1.3.0",
                mgr_script="#!/usr/bin/env python3\nimport json\nprint(json.dumps({'ok': True, 'installed': True, 'pid_running': True}))\n",
            )
            # 使用測試自有的健康替身連接埠，避免觸及本機正式服務的預設連接埠
            n1_srv, n1_port = _start_health_server()
            self.addCleanup(n1_srv.shutdown)
            proc_apply = subprocess.run(
                [sys.executable, "-c", preload_apply, "update", "--apply", "--home-dir", str(home), "--payload", str(payload_n1), "--port", str(n1_port)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(proc_apply.returncode, 0, proc_apply.stderr)
            self.assertFalse(tx_log_token_log.exists(), f"套用路徑寫日誌步驟不應開啟 token 檔: {tx_log_token_log.read_text() if tx_log_token_log.exists() else ''}")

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
            mgr_code = (
                "#!/usr/bin/env python3\n"
                "import json, pathlib, sys\n"
                "action = sys.argv[1]\n"
                "if action == 'ensure-token' and '--agents-home' in sys.argv:\n"
                "    ah = pathlib.Path(sys.argv[sys.argv.index('--agents-home') + 1])\n"
                "    sec = ah / 'security'\n"
                "    sec.mkdir(parents=True, exist_ok=True)\n"
                "    tok = sec / 'mcp_proxy.token'\n"
                "    if not tok.exists():\n"
                "        tok.write_text(('a1' * 32) + '\\n', encoding='utf-8')\n"
                "print(json.dumps({'ok': True, 'installed': True, 'pid_running': True}))\n"
            )
            write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
            # 先量測完整一次 update --apply 的狀態變更系統呼叫總數（含客戶端目錄與流程建立 token）
            with tempfile.TemporaryDirectory() as tmp0:
                r0 = Path(tmp0)
                h0 = r0 / "home"
                a0 = h0 / ".agents"
                (a0 / "scripts").mkdir(parents=True)
                (h0 / ".claude").mkdir()
                (h0 / ".codex").mkdir()
                (h0 / ".codex" / "AGENTS.md").write_text("# existing codex\n", encoding="utf-8")
                (a0 / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.2.0"\n', encoding="utf-8")
                (a0 / "scripts" / "manage_memory_mcp_proxy.py").write_text(mgr_code, encoding="utf-8")
                p0 = _make_payload(r0, version="1.3.0", mgr_script=mgr_code)
                cnt_file0 = r0 / "total.txt"
                counter_code = (
                    "import os, subprocess, sys\n"
                    f"cf = {str(cnt_file0)!r}\n"
                    f"wf = {write_flags}\n"
                    "n = [0]\n"
                    "def _bump():\n"
                    "    n[0] += 1\n"
                    "orig_open = os.open\n"
                    "def w_open(path, flags, *a, **kw):\n"
                    "    if flags & wf:\n"
                    "        _bump()\n"
                    "    return orig_open(path, flags, *a, **kw)\n"
                    "os.open = w_open\n"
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
                    "orig_open_builtin = open\n"
                    "with orig_open_builtin(cf, 'w') as fh: fh.write(str(n[0]))\n"
                    "raise SystemExit(rc)\n"
                )
                probe_proc = subprocess.run(
                    [sys.executable, "-c", counter_code, "update", "--apply", "--home-dir", str(h0), "--payload", str(p0), "--port", str(port)],
                    env={**os.environ, "INST01_DISABLE_CLAUDE_CLI": "1"},
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                self.assertEqual(probe_proc.returncode, 0, probe_proc.stderr)
                total_calls = int(cnt_file0.read_text())

            exhaustive = os.environ.get("INST01_EXHAUSTIVE_SWEEP") == "1"
            targets = list(range(1, total_calls + 1)) if exhaustive else sorted(
                set(list(range(1, min(10, total_calls + 1))) + list(range(10, total_calls + 1, 6)) + [total_calls - 1, total_calls])
            )

            def _run_one_kill(kill_at: int) -> None:
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    home = root / "home"
                    agents = home / ".agents"
                    (agents / "scripts").mkdir(parents=True)
                    (home / ".claude").mkdir()
                    (home / ".codex").mkdir()
                    (home / ".codex" / "AGENTS.md").write_text("# existing codex\n", encoding="utf-8")
                    old_proxy = 'PROXY_VERSION = "1.2.0"\n'
                    (agents / "scripts" / "memory_mcp_proxy.py").write_text(old_proxy, encoding="utf-8")
                    (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text(mgr_code, encoding="utf-8")
                    payload = _make_payload(root, version="1.3.0", mgr_script=mgr_code)
                    before_tree_no_bak = _full_home_tree(home, include_backups=False)
                    before_tree_full = _full_home_tree(home, include_backups=True)

                    killer_code = (
                        "import os, signal, subprocess, sys\n"
                        f"target_k = {kill_at}\n"
                        f"wf = {write_flags}\n"
                        "n = [0]\n"
                        "def _bump():\n"
                        "    n[0] += 1\n"
                        "    if n[0] == target_k:\n"
                        "        os.kill(os.getpid(), signal.SIGKILL)\n"
                        "orig_open = os.open\n"
                        "def w_open(path, flags, *a, **kw):\n"
                        "    if flags & wf:\n"
                        "        _bump()\n"
                        "    return orig_open(path, flags, *a, **kw)\n"
                        "os.open = w_open\n"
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
                        env={**os.environ, "INST01_DISABLE_CLAUDE_CLI": "1"},
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, -signal.SIGKILL, f"kill_at={kill_at} 應被 SIGKILL 終止")

                    tx_file = agents / "backups" / "active_transaction.json"
                    tx_logs = list((agents / "backups").glob("installer-*/tx.log"))
                    tx_state = None
                    if tx_file.is_file():
                        try:
                            tx_state = json.loads(tx_file.read_text(encoding="utf-8")).get("state")
                        except Exception:
                            tx_state = None
                    is_committed = (tx_state == "committed") or any(
                        "committed" in p.read_text(encoding="utf-8", errors="ignore") for p in tx_logs
                    )
                    is_uncommitted = tx_file.is_file() and tx_state not in ("committed", "rolled_back")

                    no_claude_env = {**os.environ, "INST01_DISABLE_CLAUDE_CLI": "1"}
                    if is_uncommitted:
                        retry = subprocess.run(
                            [sys.executable, str(INSTALLER_DIR / "install.py"), "update", "--apply", "--home-dir", str(home), "--payload", str(payload), "--port", str(port)],
                            env=no_claude_env,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(retry.returncode, 2, f"kill_at={kill_at}")
                        restored = subprocess.run(
                            [sys.executable, str(INSTALLER_DIR / "install.py"), "restore", "--apply", "--home-dir", str(home), "--port", str(port)],
                            env=no_claude_env,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(restored.returncode, 0, f"kill_at={kill_at}: {restored.stdout}{restored.stderr}")
                        self.assertEqual(_full_home_tree(home, include_backups=False), before_tree_no_bak, f"kill_at={kill_at} 還原後整棵樹應一致")
                    elif not tx_file.exists() and not is_committed:
                        # 尚未寫入交易日誌：含備份目錄整棵樹比對，僅允許未完成/未使用備份目錄與暫存檔
                        after_tree_full = _full_home_tree(home, include_backups=True)
                        for rel, val in before_tree_full.items():
                            self.assertEqual(after_tree_full.get(rel), val, f"kill_at={kill_at} 日誌前中斷改動既有路徑 {rel}")
                        for rel in set(after_tree_full) - set(before_tree_full):
                            self.assertTrue(
                                _is_allowed_pre_tx_diff_rel(rel, home),
                                f"kill_at={kill_at} 日誌前中斷出現允許清單外差異: {rel}",
                            )
                        # 殘留對下一次執行須為惰性：status 如實列出未完成備份（若有）且下一次 update 成功
                        st_proc = subprocess.run(
                            [sys.executable, str(INSTALLER_DIR / "install.py"), "status", "--home-dir", str(home), "--payload", str(payload)],
                            env={**os.environ, "INST01_DISABLE_CLAUDE_CLI": "1"},
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(st_proc.returncode, 0, st_proc.stderr)
                        st_json = json.loads(st_proc.stdout)
                        incomplete_baks = [
                            p for p in (agents / "backups").glob("installer-*")
                            if p.is_dir() and not (p / "SNAPSHOT_COMPLETE").is_file()
                        ] if (agents / "backups").is_dir() else []
                        self.assertEqual(
                            len(st_json["environment"]["existing_state"]["incomplete_backups"]),
                            len(incomplete_baks),
                            f"kill_at={kill_at} status 應如實列出未完成備份",
                        )
                        retry_ok = subprocess.run(
                            [sys.executable, str(INSTALLER_DIR / "install.py"), "update", "--apply", "--home-dir", str(home), "--payload", str(payload), "--port", str(port)],
                            env={**os.environ, "INST01_DISABLE_CLAUDE_CLI": "1"},
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(retry_ok.returncode, 0, retry_ok.stdout + retry_ok.stderr)
                    else:
                        # 提交之後才被終止：狀態須為完整已提交，且可使用還原功能完整復原
                        self.assertTrue(is_committed, f"kill_at={kill_at} 應為已提交狀態")
                        st_proc = subprocess.run(
                            [sys.executable, str(INSTALLER_DIR / "install.py"), "status", "--home-dir", str(home), "--payload", str(payload)],
                            env={**os.environ, "INST01_DISABLE_CLAUDE_CLI": "1"},
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(st_proc.returncode, 0, st_proc.stderr)
                        st_json = json.loads(st_proc.stdout)
                        self.assertTrue(st_json["environment"]["existing_state"]["files_match_manifest"])
                        restored = subprocess.run(
                            [sys.executable, str(INSTALLER_DIR / "install.py"), "restore", "--apply", "--home-dir", str(home), "--port", str(port)],
                            env=no_claude_env,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                            check=False,
                        )
                        self.assertEqual(restored.returncode, 0, restored.stdout + restored.stderr)
                        self.assertEqual(_full_home_tree(home, include_backups=False), before_tree_no_bak, f"kill_at={kill_at} 提交後還原應一致")

            t0 = time.monotonic()
            with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                futs = [pool.submit(_run_one_kill, k) for k in targets]
                for fut in futs:
                    fut.result()
            elapsed = time.monotonic() - t0
            if exhaustive:
                print(f"\n[EXHAUSTIVE_SWEEP] total_calls={total_calls} swept={len(targets)} elapsed={elapsed:.2f}s", flush=True)
        finally:
            srv.shutdown()
            srv.server_close()

    def _run_hard_interrupt_sweep_scenario(
        self,
        name: str,
        setup_fn,
        *,
        terminate_import: str,
        terminate_stmt: str,
        expected_rc: int,
        hook_fn_names: Tuple[str, ...],
        exhaustive: bool,
    ) -> None:
        """D52：跨平台共用硬中斷掃描引擎與完整斷言（已提交／未提交／事前白名單／無備份目錄）。"""
        write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
        with tempfile.TemporaryDirectory() as tmp0:
            r0 = Path(tmp0)
            h0 = r0 / "home"
            cli_args0, env0 = setup_fn(r0, h0)
            cnt_file0 = r0 / "total.txt"
            counter_code = (
                "import os, subprocess, sys\n"
                f"cf = {str(cnt_file0)!r}\n"
                f"wf = {write_flags}\n"
                "n = [0]\n"
                "def _bump():\n"
                "    n[0] += 1\n"
                "orig_open = os.open\n"
                "def w_open(path, flags, *a, **kw):\n"
                "    if flags & wf:\n"
                "        _bump()\n"
                "    return orig_open(path, flags, *a, **kw)\n"
                "os.open = w_open\n"
                f"for fn_name in {hook_fn_names!r}:\n"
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
                "orig_open_builtin = open\n"
                "with orig_open_builtin(cf, 'w', encoding='utf-8') as fh: fh.write(str(n[0]))\n"
                "raise SystemExit(rc)\n"
            )
            probe_proc = subprocess.run(
                [sys.executable, "-c", counter_code, *cli_args0],
                env=env0,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            self.assertEqual(probe_proc.returncode, 0, f"{name}: {probe_proc.stderr}")
            total_calls = int(cnt_file0.read_text(encoding="utf-8"))
            self.assertGreater(total_calls, 0, name)

        targets = list(range(1, total_calls + 1)) if exhaustive else sorted(
            set(list(range(1, min(8, total_calls + 1))) + list(range(8, total_calls + 1, 5)) + [total_calls])
        )

        def _run_kill(kill_at: int) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                home = root / "home"
                agents = home / ".agents"
                cli_args, env_map = setup_fn(root, home)
                before_no_bak = _full_home_tree(home, include_backups=False)
                before_full = _full_home_tree(home, include_backups=True)

                killer_code = (
                    f"{terminate_import}\n"
                    f"target_k = {kill_at}\n"
                    f"wf = {write_flags}\n"
                    "n = [0]\n"
                    "def _bump():\n"
                    "    n[0] += 1\n"
                    "    if n[0] == target_k:\n"
                    f"        {terminate_stmt}\n"
                    "orig_open = os.open\n"
                    "def w_open(path, flags, *a, **kw):\n"
                    "    if flags & wf:\n"
                    "        _bump()\n"
                    "    return orig_open(path, flags, *a, **kw)\n"
                    "os.open = w_open\n"
                    f"for fn_name in {hook_fn_names!r}:\n"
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
                    [sys.executable, "-c", killer_code, *cli_args],
                    env=env_map,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=False,
                )
                self.assertEqual(proc.returncode, expected_rc, f"{name} kill_at={kill_at} rc={proc.returncode}")

                tx_file = agents / "backups" / "active_transaction.json"
                tx_logs = list((agents / "backups").glob("installer-*/tx.log")) if (agents / "backups").is_dir() else []
                tx_state = None
                if tx_file.is_file():
                    try:
                        tx_state = json.loads(tx_file.read_text(encoding="utf-8")).get("state")
                    except Exception:
                        tx_state = None
                is_committed = (tx_state == "committed") or any(
                    "committed" in p.read_text(encoding="utf-8", errors="ignore") for p in tx_logs
                )
                is_uncommitted = tx_file.is_file() and tx_state not in ("committed", "rolled_back")

                if is_uncommitted or is_committed:
                    restored = subprocess.run(
                        [sys.executable, str(INSTALLER_DIR / "install.py"), "restore", "--apply", "--home-dir", str(home)],
                        env=env_map,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        check=False,
                    )
                    self.assertEqual(restored.returncode, 0, f"{name} kill_at={kill_at}: {restored.stdout}{restored.stderr}")
                    self.assertEqual(_full_home_tree(home, include_backups=False), before_no_bak, f"{name} kill_at={kill_at}")
                else:
                    after_full = _full_home_tree(home, include_backups=True)
                    for rel, val in before_full.items():
                        self.assertEqual(after_full.get(rel), val, f"{name} kill_at={kill_at} 改動既有路徑 {rel}")
                    for rel in set(after_full) - set(before_full):
                        self.assertTrue(_is_allowed_pre_tx_diff_rel(rel, home), f"{name} kill_at={kill_at} 允許清單外差異: {rel}")

        t0 = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            futs = [pool.submit(_run_kill, k) for k in targets]
            for fut in futs:
                fut.result()
        elapsed = time.monotonic() - t0
        if exhaustive:
            print(f"[EXHAUSTIVE_SWEEP:{name}] total_calls={total_calls} swept={len(targets)} elapsed={elapsed:.2f}s", flush=True)

    def test_stage2_commands_exhaustive_sigkill_sweep(self) -> None:
        """D 組：窮盡硬中斷掃描擴充至配對（新建／取代）、捷徑（新建／取代）、觸發（插入／移除）。"""
        if os.name == "nt":
            self.skipTest("POSIX SIGKILL test")

        exhaustive = os.environ.get("INST01_EXHAUSTIVE_SWEEP") == "1"

        def _sweep_scenario(name: str, setup_fn) -> None:
            self._run_hard_interrupt_sweep_scenario(
                name,
                setup_fn,
                terminate_import="import os, signal, subprocess, sys",
                terminate_stmt="os.kill(os.getpid(), signal.SIGKILL)",
                expected_rc=-signal.SIGKILL,
                hook_fn_names=("mkdir", "chmod", "replace", "unlink", "rmdir", "fsync"),
                exhaustive=exhaustive,
            )

        def _setup_pair(replace: bool):
            def _fn(root: Path, home: Path):
                agents = home / ".agents"
                (agents / "scripts").mkdir(parents=True)
                (agents / "security").mkdir(parents=True)
                mgr_stub = (
                    "#!/usr/bin/env python3\n"
                    "import json, pathlib, sys\n"
                    "cmd = sys.argv[1]\n"
                    "ah = pathlib.Path(sys.argv[sys.argv.index('--agents-home') + 1])\n"
                    "if cmd == 'pair-info':\n"
                    "    out = {'ok': True, 'fingerprint': '11223344', 'group': 'g_sw', 'key_id': 'kid1'}\n"
                    "    if '--peer' in sys.argv:\n"
                    "        out['peer'] = sys.argv[sys.argv.index('--peer') + 1]\n"
                    "        out['sas'] = '111 222'\n"
                    "    print(json.dumps(out))\n"
                    "elif cmd == 'pair-approve':\n"
                    "    print(json.dumps({'ok': True, 'peer': sys.argv[sys.argv.index('--peer') + 1], 'status': 'approved'}))\n"
                )
                (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text(mgr_stub, encoding="utf-8")
                if replace:
                    (agents / "conf").mkdir(parents=True)
                    (agents / "conf" / "g_sw.key").write_text("OLD_KEY_SECRET\n", encoding="utf-8")
                kf = root / "g_sw.key"
                kf.write_text("NEW_KEY_SECRET\n", encoding="utf-8")
                bdir = root / "bin"
                bdir.mkdir()
                uv_w = bdir / "uv"
                uv_w.write_text("#!/bin/sh\nshift 2\nexec python3 \"$@\"\n", encoding="utf-8")
                uv_w.chmod(0o755)
                (bdir / "python3").symlink_to(sys.executable)
                args = ["pair", "--apply", "--key-file", str(kf), "--peer", "AABBCCDD", "--sas", "111222", "--home-dir", str(home)]
                if replace:
                    args.append("--replace-key")
                return args, {"HOME": str(home), "PATH": f"{bdir}:/usr/bin:/bin"}
            return _fn

        def _setup_shim(replace: bool):
            def _fn(root: Path, home: Path):
                (home / ".agents").mkdir(parents=True)
                if replace:
                    (home / ".local" / "bin").mkdir(parents=True)
                    (home / ".local" / "bin" / "memory-installer").write_text("#!/bin/sh\necho old\n", encoding="utf-8")
                args = ["shim", "--apply", "--home-dir", str(home), "--platform", "posix"]
                if replace:
                    args.append("--replace-shim")
                return args, {"HOME": str(home), "PATH": "/usr/bin:/bin"}
            return _fn

        def _setup_trigger(remove: bool):
            def _fn(root: Path, home: Path):
                agents = home / ".agents"
                agents.mkdir(parents=True)
                md = agents / "AGENTS.md"
                if remove:
                    md.write_text("# Header\n", encoding="utf-8")
                    subprocess.run(
                        [sys.executable, str(INSTALLER_DIR / "install.py"), "trigger", "--apply", "--home-dir", str(home)],
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True,
                    )
                    # 清除前置夾具安裝留下的 backups，避免影響本次 remove 掃描的 tx.log 判定
                    import shutil
                    broot = agents / "backups"
                    if broot.exists():
                        shutil.rmtree(broot)
                else:
                    md.write_text("# Header\n", encoding="utf-8")
                args = ["trigger", "--apply", "--home-dir", str(home)]
                if remove:
                    args.append("--remove")
                return args, {"HOME": str(home), "PATH": "/usr/bin:/bin"}
            return _fn

        def _setup_repair_macos():
            def _fn(root: Path, home: Path):
                agents = home / ".agents"
                (agents / "scripts").mkdir(parents=True)
                (agents / "security").mkdir(parents=True)
                (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.3.0"\n', encoding="utf-8")
                (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("# mgr\n", encoding="utf-8")
                (agents / "security" / "mcp_proxy.token").write_text(("11" * 32) + "\n", encoding="utf-8")
                (home / ".codex").mkdir()
                (home / ".codex" / "config.toml").write_text('model = "gpt-5"\n', encoding="utf-8")
                (home / ".gemini" / "config").mkdir(parents=True)
                (home / ".gemini" / "settings.json").write_text('{"theme": "dark"}\n', encoding="utf-8")
                (home / ".gemini" / "config" / "mcp_config.json").write_text('{"mcpServers": {}}\n', encoding="utf-8")
                (home / ".gemini" / "antigravity").mkdir()
                (home / ".gemini" / "antigravity" / "mcp_config.json").symlink_to(home / ".gemini" / "config" / "mcp_config.json")
                (home / ".gemini" / "antigravity-ide").mkdir()
                (home / ".gemini" / "antigravity-ide" / "mcp_config.json").write_bytes(b"")
                return ["repair", "--apply", "--clients", "codex,gemini,antigravity", "--home-dir", str(home)], {**os.environ, "INST01_DISABLE_CLAUDE_CLI": "1"}
            return _fn

        def _setup_repair_win_style():
            def _fn(root: Path, home: Path):
                agents = home / ".agents"
                (agents / "scripts").mkdir(parents=True)
                (agents / "security").mkdir(parents=True)
                (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.3.0"\n', encoding="utf-8")
                (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text(
                    "#!/usr/bin/env python3\nimport json\nprint(json.dumps({'ok': True}))\n",
                    encoding="utf-8",
                )
                (agents / "security" / "mcp_proxy.token").write_text(("22" * 32) + "\n", encoding="utf-8")
                (home / ".claude").mkdir()
                (home / ".claude.json").write_text('{"numStartups": 5}\n', encoding="utf-8")
                bdir = root / "bin_claude"
                bdir.mkdir()
                fake_cl = bdir / "claude"
                fake_cl.write_text(
                    "#!/usr/bin/env python3\n"
                    "import json, os, pathlib, sys\n"
                    "cjson = pathlib.Path(os.environ['HOME']) / '.claude.json'\n"
                    "data = json.loads(cjson.read_text(encoding='utf-8')) if cjson.is_file() else {}\n"
                    "servers = data.setdefault('mcpServers', {})\n"
                    "sub = sys.argv[2]\n"
                    "if sub == 'get':\n"
                    "    name = sys.argv[3]\n"
                    "    if name in servers:\n"
                    "        print(json.dumps(servers[name]))\n"
                    "        sys.exit(0)\n"
                    "    sys.exit(1)\n"
                    "elif sub == 'add':\n"
                    "    name = sys.argv[7]\n"
                    "    url = sys.argv[8]\n"
                    "    hdr = {}\n"
                    "    if '--header' in sys.argv:\n"
                    "        hv = sys.argv[sys.argv.index('--header') + 1]\n"
                    "        k, v = hv.split(':', 1)\n"
                    "        hdr[k.strip()] = v.strip()\n"
                    "    servers[name] = {'url': url, 'headers': hdr}\n"
                    "    cjson.write_text(json.dumps(data), encoding='utf-8')\n"
                    "    sys.exit(0)\n"
                    "elif sub == 'remove':\n"
                    "    servers.pop(sys.argv[-1], None)\n"
                    "    cjson.write_text(json.dumps(data), encoding='utf-8')\n"
                    "    sys.exit(0)\n",
                    encoding="utf-8",
                )
                fake_cl.chmod(0o755)
                fake_uv = bdir / "uv"
                fake_uv.write_text("#!/bin/sh\nshift 2\nexec python3 \"$@\"\n", encoding="utf-8")
                fake_uv.chmod(0o755)
                (bdir / "python3").symlink_to(sys.executable)
                (home / ".codex").mkdir()
                (home / ".gemini" / "config").mkdir(parents=True)
                (home / ".gemini" / "config" / "mcp_config.json").write_text('{"mcpServers": {}}\n', encoding="utf-8")
                return ["repair", "--apply", "--home-dir", str(home)], {"HOME": str(home), "PATH": f"{bdir}:/usr/bin:/bin"}
            return _fn

        for sc_name, fn in (
            ("pair_new_key", _setup_pair(False)),
            ("pair_replace_key", _setup_pair(True)),
            ("shim_new", _setup_shim(False)),
            ("shim_replace", _setup_shim(True)),
            ("trigger_insert", _setup_trigger(False)),
            ("trigger_remove", _setup_trigger(True)),
            ("repair_macos_clients", _setup_repair_macos()),
            ("repair_win_clients", _setup_repair_win_style()),
        ):
            _sweep_scenario(sc_name, fn)

    def test_real_subprocess_channel_leak_scan_across_all_files(self) -> None:
        local_tok = "tok_real_proc_local_776655"
        # 替身腳本從環境變數讀取假密鑰，確保暫存家目錄內除 mcp_proxy.token 本身外不應有任何檔案含假密鑰
        leaky_mgr = (
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "action = sys.argv[1]\n"
            "scenario = os.environ.get('TEST_LEAK_SCENARIO', 'stdout')\n"
            "sec = os.environ['TEST_FAKE_SECRET']\n"
            "if action == 'status':\n"
            "    print(json.dumps({'ok': True, 'installed': True, 'pid_running': True}))\n"
            "    sys.exit(0)\n"
            "if action == 'ensure-token' and scenario == 'stdout':\n"
            "    print(json.dumps({'ok': True, 'msg': f'Bearer {sec}'}))\n"
            "    sys.exit(0)\n"
            "if action == 'start':\n"
            "    if scenario == 'stderr':\n"
            "        print(f'secret={sec}', file=sys.stderr)\n"
            "        print(json.dumps({'ok': False, 'error': 'failed'}))\n"
            "        sys.exit(1)\n"
            "    if scenario == 'exception':\n"
            "        print(json.dumps({'ok': False, 'error': f'exception Bearer {sec} password={sec}'}))\n"
            "        sys.exit(1)\n"
            "    if scenario == 'log':\n"
            "        svc_log = os.environ.get('TEST_SERVICE_LOG')\n"
            "        if svc_log:\n"
            "            with open(svc_log, 'a', encoding='utf-8') as lf:\n"
            "                lf.write(f'service_log_leak token={sec} Bearer {sec}\\n')\n"
            "        print(json.dumps({'ok': False, 'error': f'log_leak log={svc_log} token={sec}'}))\n"
            "        sys.exit(1)\n"
            "print(json.dumps({'ok': True}))\n"
        )

        for scenario, sec_val in (
            ("stdout", "stdout_only_secret_112233"),
            ("stderr", "stderr_only_secret_445566"),
            ("exception", "exc_only_secret_778899"),
            ("log", "log_only_secret_001122"),
        ):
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

                svc_log_path = root / "service_external.log"
                proc = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "update", "--apply", "--home-dir", str(home), "--payload", str(payload)],
                    env={
                        **os.environ,
                        "TEST_LEAK_SCENARIO": scenario,
                        "TEST_FAKE_SECRET": sec_val,
                        "TEST_SERVICE_LOG": str(svc_log_path),
                    },
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                if scenario == "log":
                    self.assertTrue(svc_log_path.is_file())
                scan_blob = proc.stdout + "\n" + proc.stderr
                for f in home.rglob("*"):
                    # 唯一可排除的是 token 檔本身（security/mcp_proxy.token 必然儲存本機 token）
                    if f.is_file() and not f.is_symlink() and f.name != "mcp_proxy.token":
                        scan_blob += "\n" + f.read_text(encoding="utf-8", errors="ignore")
                for forbidden in (local_tok, sec_val):
                    self.assertNotIn(forbidden, scan_blob, f"scenario={scenario} 洩漏 {forbidden}")

    def test_d50_windows_hard_interrupt_terminate_process_sweep(self) -> None:
        """D50/D52：Windows 版硬中斷掃描（TerminateProcess 立即終止，共用平台無關掃描引擎）。"""
        if os.name != "nt":
            self.skipTest("Windows TerminateProcess test")

        exhaustive = os.environ.get("INST01_EXHAUSTIVE_SWEEP") == "1"

        def _base_win_env(home: Path, bdir: Optional[Path] = None) -> Dict[str, str]:
            env = {
                k: v for k, v in os.environ.items()
                if k.upper() in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "PATH", "PYTHONUTF8", "TEMP", "TMP")
            }
            if bdir is not None:
                env["PATH"] = f"{bdir};{env.get('PATH', '')}"
            env["HOME"] = str(home)
            env["USERPROFILE"] = str(home)
            env["APPDATA"] = str(home / "AppData" / "Roaming")
            env["LOCALAPPDATA"] = str(home / "AppData" / "Local")
            env["INST01_DISABLE_CLAUDE_CLI"] = "1"
            # 回滾時的舊服務健康確認須指向本測試自有的健康替身（d52 同理），不得落到預設連接埠或假埠
            env["MEMORY_MCP_PROXY_PORT"] = str(port)
            return env

        srv, port = _start_health_server()
        try:
            def _setup_update(r: Path, home: Path):
                agents = home / ".agents"
                (agents / "scripts").mkdir(parents=True)
                (agents / "security").mkdir(parents=True)
                (agents / "security" / "mcp_proxy.token").write_text(("12" * 32) + "\n", encoding="utf-8")
                mgr_code = "import json, sys\nprint(json.dumps({'ok': True, 'installed': True, 'pid_running': True}))\n"
                (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.2.0"\n', encoding="utf-8")
                (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text(mgr_code, encoding="utf-8")
                bdir = r / "bin"
                bdir.mkdir()
                (bdir / "uv_stub.py").write_text(
                    "import subprocess, sys\nraise SystemExit(subprocess.run([sys.executable, *sys.argv[3:]], check=False).returncode)\n",
                    encoding="utf-8",
                )
                (bdir / "uv.cmd").write_text(f'@echo off\r\n"{sys.executable}" "%~dp0uv_stub.py" %*\r\n', encoding="utf-8")
                payload = _make_payload(r, version="1.3.0", mgr_script=mgr_code)
                return ["update", "--apply", "--home-dir", str(home), "--payload", str(payload), "--port", str(port)], _base_win_env(home, bdir)

            def _setup_pair(r: Path, home: Path):
                agents = home / ".agents"
                (agents / "scripts").mkdir(parents=True)
                (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("print('{}')\n", encoding="utf-8")
                bdir = r / "bin"
                bdir.mkdir()
                (bdir / "uv.cmd").write_text('@echo off\r\necho {"ok": true}\r\nexit /b 0\r\n', encoding="utf-8")
                return ["pair", "--apply", "--generate-key", "--group", "win_grp", "--home-dir", str(home)], _base_win_env(home, bdir)

            def _setup_shim(r: Path, home: Path):
                (home / ".agents").mkdir(parents=True, exist_ok=True)
                return ["shim", "--apply", "--home-dir", str(home), "--platform", "win32"], _base_win_env(home)

            def _setup_trigger(r: Path, home: Path):
                (home / ".agents").mkdir(parents=True, exist_ok=True)
                (home / ".claude").mkdir(parents=True, exist_ok=True)
                (home / ".claude" / "CLAUDE.md").write_text("# user\r\n", encoding="utf-8")
                return ["trigger", "--apply", "--home-dir", str(home)], _base_win_env(home)

            def _setup_repair_win(r: Path, home: Path):
                agents = home / ".agents"
                (agents / "security").mkdir(parents=True, exist_ok=True)
                (agents / "security" / "mcp_proxy.token").write_text(("34" * 32) + "\n", encoding="utf-8")
                (home / ".claude.json").write_text('{"numStartups": 1}\r\n', encoding="utf-8")
                (home / ".codex").mkdir(parents=True)
                (home / ".codex" / "config.toml").write_text('model = "gpt-5"\r\n', encoding="utf-8")
                (home / ".gemini").mkdir(parents=True)
                (home / ".gemini" / "settings.json").write_text('{"theme": "dark"}\r\n', encoding="utf-8")
                (home / ".gemini" / "config").mkdir(parents=True)
                (home / ".gemini" / "config" / "mcp_config.json").write_text('{"mcpServers": {}}\r\n', encoding="utf-8")
                return ["repair", "--apply", "--home-dir", str(home)], _base_win_env(home)

            for sc_name, fn in (
                ("win_update", _setup_update),
                ("win_pair_new_key", _setup_pair),
                ("win_shim_new", _setup_shim),
                ("win_trigger_insert", _setup_trigger),
                ("win_repair_clients", _setup_repair_win),
            ):
                self._run_hard_interrupt_sweep_scenario(
                    sc_name,
                    fn,
                    terminate_import="import ctypes, os, subprocess, sys",
                    terminate_stmt=(
                        "k32 = ctypes.windll.kernel32; "
                        "k32.GetCurrentProcess.restype = ctypes.c_void_p; "
                        "k32.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint]; "
                        "k32.TerminateProcess.restype = ctypes.c_int; "
                        "k32.TerminateProcess(k32.GetCurrentProcess(), 137)"
                    ),
                    expected_rc=137,
                    hook_fn_names=("mkdir", "chmod", "replace", "unlink", "rmdir"),
                    exhaustive=exhaustive,
                )
        finally:
            srv.shutdown()
            srv.server_close()

    def test_d52_shared_sweep_logic_simulated_windows_termination_on_macos(self) -> None:
        """D52：於 macOS 以立即終止 os._exit(137) 模擬 Windows 終止機制，驗證共用掃描流程與五情境斷言。"""
        if os.name == "nt":
            self.skipTest("macOS/POSIX simulation of Windows termination flow")

        srv, port = _start_health_server()
        try:
            def _env_for(home: Path, bdir: Optional[Path] = None) -> Dict[str, str]:
                p = f"{bdir}:/usr/bin:/bin" if bdir else "/usr/bin:/bin"
                # 回滾時的舊服務健康確認須指向本測試自有的健康替身，不得落到預設連接埠
                return {"HOME": str(home), "PATH": p, "INST01_DISABLE_CLAUDE_CLI": "1", "MEMORY_MCP_PROXY_PORT": str(port)}

            def _setup_update(r: Path, home: Path):
                agents = home / ".agents"
                (agents / "scripts").mkdir(parents=True)
                (agents / "security").mkdir(parents=True)
                (agents / "security" / "mcp_proxy.token").write_text(("12" * 32) + "\n", encoding="utf-8")
                mgr_code = "#!/usr/bin/env python3\nimport json\nprint(json.dumps({'ok': True, 'installed': True, 'pid_running': True}))\n"
                (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.2.0"\n', encoding="utf-8")
                (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text(mgr_code, encoding="utf-8")
                bdir = r / "bin"
                bdir.mkdir()
                uv_w = bdir / "uv"
                uv_w.write_text("#!/bin/sh\nshift 2\nexec python3 \"$@\"\n", encoding="utf-8")
                uv_w.chmod(0o755)
                (bdir / "python3").symlink_to(sys.executable)
                payload = _make_payload(r, version="1.3.0", mgr_script=mgr_code)
                return ["update", "--apply", "--home-dir", str(home), "--payload", str(payload), "--port", str(port)], _env_for(home, bdir)

            def _setup_pair(r: Path, home: Path):
                agents = home / ".agents"
                (agents / "scripts").mkdir(parents=True)
                (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("print('{}')\n", encoding="utf-8")
                bdir = r / "bin"
                bdir.mkdir()
                uv_w = bdir / "uv"
                uv_w.write_text("#!/bin/sh\nprintf '{\"ok\": true}\\n'\n", encoding="utf-8")
                uv_w.chmod(0o755)
                return ["pair", "--apply", "--generate-key", "--group", "sim_grp", "--home-dir", str(home)], _env_for(home, bdir)

            def _setup_shim(r: Path, home: Path):
                (home / ".agents").mkdir(parents=True, exist_ok=True)
                return ["shim", "--apply", "--home-dir", str(home), "--platform", "win32"], _env_for(home)

            def _setup_trigger(r: Path, home: Path):
                (home / ".agents").mkdir(parents=True, exist_ok=True)
                (home / ".claude").mkdir(parents=True, exist_ok=True)
                (home / ".claude" / "CLAUDE.md").write_text("# user\r\n", encoding="utf-8")
                return ["trigger", "--apply", "--home-dir", str(home)], _env_for(home)

            def _setup_repair_win(r: Path, home: Path):
                agents = home / ".agents"
                (agents / "security").mkdir(parents=True, exist_ok=True)
                (agents / "security" / "mcp_proxy.token").write_text(("34" * 32) + "\n", encoding="utf-8")
                (home / ".claude.json").write_text('{"numStartups": 1}\r\n', encoding="utf-8")
                (home / ".codex").mkdir(parents=True)
                (home / ".codex" / "config.toml").write_text('model = "gpt-5"\r\n', encoding="utf-8")
                (home / ".gemini").mkdir(parents=True)
                (home / ".gemini" / "settings.json").write_text('{"theme": "dark"}\r\n', encoding="utf-8")
                (home / ".gemini" / "config").mkdir(parents=True)
                (home / ".gemini" / "config" / "mcp_config.json").write_text('{"mcpServers": {}}\r\n', encoding="utf-8")
                return ["repair", "--apply", "--home-dir", str(home)], _env_for(home)

            for sc_name, fn in (
                ("sim_win_update", _setup_update),
                ("sim_win_pair_new_key", _setup_pair),
                ("sim_win_shim_new", _setup_shim),
                ("sim_win_trigger_insert", _setup_trigger),
                ("sim_win_repair_clients", _setup_repair_win),
            ):
                self._run_hard_interrupt_sweep_scenario(
                    sc_name,
                    fn,
                    terminate_import="import os, subprocess, sys",
                    terminate_stmt="os._exit(137)",
                    expected_rc=137,
                    hook_fn_names=("mkdir", "chmod", "replace", "unlink", "rmdir"),
                    exhaustive=False,
                )
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
