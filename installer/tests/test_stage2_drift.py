"""階段 2 丁：版本漂移偵測（D32）四種狀態與零讀取 token 測試。"""

from __future__ import annotations

import hashlib
import http.server
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from typing import Any, Dict

INSTALLER_DIR = Path(__file__).resolve().parents[1]


def _make_payload(base: Path, *, version: str = "1.3.0") -> tuple[Path, bytes, bytes]:
    pdir = base / f"payload_{version}"
    proxy_bytes = f'#!/usr/bin/env python3\nPROXY_VERSION = "{version}"\n'.encode("utf-8")
    mgr_bytes = b"#!/usr/bin/env python3\nprint('ok')\n"
    files = {
        "scripts/memory_mcp_proxy.py": proxy_bytes,
        "scripts/manage_memory_mcp_proxy.py": mgr_bytes,
    }
    mfiles: Dict[str, Any] = {}
    for rel, raw in files.items():
        dst = pdir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(raw)
        mfiles[rel] = {"sha256": hashlib.sha256(raw).hexdigest(), "size": len(raw), "mode": "0755"}
    (pdir / "payload_manifest.json").write_text(
        json.dumps({"version": version, "source_commit": "abc", "files": mfiles}),
        encoding="utf-8",
    )
    return pdir, proxy_bytes, mgr_bytes


class TestStage2VersionDrift(unittest.TestCase):
    def test_four_version_drift_states_and_auto_behavior_via_real_cli(self) -> None:
        health_payload: Dict[str, Any] = {"ok": True, "version": "1.3.0"}

        class _H(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                body = json.dumps(health_payload).encode("utf-8")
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
                (agents / "security").mkdir(parents=True)
                (agents / "security" / "mcp_proxy.token").write_text("drift_secret_tok_999\n", encoding="utf-8")

                payload, proxy_130, mgr_bytes = _make_payload(root, version="1.3.0")
                (agents / "scripts" / "manage_memory_mcp_proxy.py").write_bytes(mgr_bytes)

                # 1) 一致：磁碟 1.3.0、服務 1.3.0
                (agents / "scripts" / "memory_mcp_proxy.py").write_bytes(proxy_130)
                health_payload.clear()
                health_payload.update({"ok": True, "version": "1.3.0"})
                st_ok = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "status", "--home-dir", str(home), "--payload", str(payload), "--port", str(port)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
                )
                self.assertEqual(st_ok.returncode, 0, st_ok.stderr)
                env_ok = json.loads(st_ok.stdout)["environment"]
                self.assertEqual(env_ok["version_drift"]["status"], "consistent")
                self.assertEqual(env_ok["recommended_mode"], "ok")

                # 2) 新檔案舊服務：磁碟 1.3.0、服務 1.2.0 -> drift, auto --apply 不自動套用 (exit 2)
                health_payload.clear()
                health_payload.update({"ok": True, "version": "1.2.0"})
                st_new_old = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "status", "--home-dir", str(home), "--payload", str(payload), "--port", str(port)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
                )
                self.assertEqual(st_new_old.returncode, 0, st_new_old.stderr)
                env_no = json.loads(st_new_old.stdout)["environment"]
                self.assertEqual(env_no["version_drift"]["status"], "drift")
                self.assertEqual(env_no["version_drift"]["recommended_action"], "update_and_restart")
                self.assertEqual(env_no["recommended_mode"], "indeterminate")

                auto_no = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "auto", "--apply", "--home-dir", str(home), "--payload", str(payload), "--port", str(port)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
                )
                self.assertEqual(auto_no.returncode, 2)

                # 3) 舊檔案新服務：磁碟 1.2.0、服務 1.3.0 -> drift, auto --apply 不自動套用 (exit 2)
                (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.2.0"\n', encoding="utf-8")
                health_payload.clear()
                health_payload.update({"ok": True, "version": "1.3.0"})
                st_old_new = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "status", "--home-dir", str(home), "--payload", str(payload), "--port", str(port)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
                )
                self.assertEqual(st_old_new.returncode, 0, st_old_new.stderr)
                env_on = json.loads(st_old_new.stdout)["environment"]
                self.assertEqual(env_on["version_drift"]["status"], "drift")
                self.assertEqual(env_on["recommended_mode"], "indeterminate")

                auto_on = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "auto", "--apply", "--home-dir", str(home), "--payload", str(payload), "--port", str(port)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
                )
                self.assertEqual(auto_on.returncode, 2)

                # 4) 無法取得執行中版本（health 缺 version 欄位）-> indeterminate（不是 ok）
                (agents / "scripts" / "memory_mcp_proxy.py").write_bytes(proxy_130)
                health_payload.clear()
                health_payload.update({"ok": True})
                st_unk = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "status", "--home-dir", str(home), "--payload", str(payload), "--port", str(port)],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
                )
                self.assertEqual(st_unk.returncode, 0, st_unk.stderr)
                env_unk = json.loads(st_unk.stdout)["environment"]
                self.assertEqual(env_unk["version_drift"]["status"], "indeterminate")
                self.assertEqual(env_unk["recommended_mode"], "indeterminate")

                # 5) D32 程序層級開檔觀測：漂移情境下 status 與 auto 乾跑零次讀取 token 檔
                health_payload.clear()
                health_payload.update({"ok": True, "version": "1.2.0"})
                open_log = root / "drift_token_opens.log"
                preload = (
                    "import builtins, os, sys\n"
                    f"lp = {str(open_log)!r}\n"
                    "o_open, o_bopen = os.open, builtins.open\n"
                    "def _rec(p):\n"
                    "    if 'mcp_proxy.token' in str(os.fspath(p)):\n"
                    "        with o_bopen(lp, 'a', encoding='utf-8') as f: f.write(str(p) + '\\n')\n"
                    "os.open = lambda p, fl, *a, **kw: (_rec(p), o_open(p, fl, *a, **kw))[1]\n"
                    "builtins.open = lambda f, *a, **kw: (_rec(f), o_bopen(f, *a, **kw))[1]\n"
                    f"sys.path.insert(0, {str(INSTALLER_DIR)!r})\n"
                    "import install\n"
                    "raise SystemExit(install.run_cli(sys.argv[1:]))\n"
                )
                for cmd in ("status", "auto"):
                    p = subprocess.run(
                        [sys.executable, "-c", preload, cmd, "--home-dir", str(home), "--payload", str(payload), "--port", str(port)],
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
                    )
                    self.assertEqual(p.returncode, 0, p.stderr)
                self.assertFalse(open_log.exists(), "版本漂移偵測不應開啟 token 檔")
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
