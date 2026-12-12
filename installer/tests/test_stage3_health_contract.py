"""INST-02 A 組：健康檢查契約測試與真實 degraded/ok 回應驅動測試（D36）。"""

from __future__ import annotations

import ast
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

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALLER_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INSTALLER_DIR))

from memory_installer.probe import evaluate_health_payload  # noqa: E402


def _make_payload(base: Path, *, version: str = "1.3.0", mgr_script: str) -> Path:
    pdir = base / f"payload_{version}"
    files = {
        "scripts/memory_mcp_proxy.py": f'#!/usr/bin/env python3\nPROXY_VERSION = "{version}"\n',
        "scripts/manage_memory_mcp_proxy.py": mgr_script,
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


class TestStage3HealthContract(unittest.TestCase):
    def test_contract_real_proxy_health_summary_schema(self) -> None:
        """契約測試：靜態讀取真實 memory_mcp_proxy.py 的 health_summary 欄位與 status 值，比對安裝器判定。"""
        proxy_src = (REPO_ROOT / "scripts" / "memory_mcp_proxy.py").read_text(encoding="utf-8")
        tree = ast.parse(proxy_src)
        health_fn = None
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == "health_summary":
                health_fn = node
                break
        self.assertIsNotNone(health_fn, "scripts/memory_mcp_proxy.py 缺少 health_summary")
        assert health_fn is not None
        ret_dicts = [n for n in ast.walk(health_fn) if isinstance(n, ast.Return) and isinstance(n.value, ast.Dict)]
        self.assertTrue(ret_dicts)
        keys = {k.value for k in ret_dicts[-1].value.keys if isinstance(k, ast.Constant) and isinstance(k.value, str)}
        self.assertTrue({"status", "version", "db_ready"}.issubset(keys), f"health_summary 欄位漂移: {keys}")
        self.assertNotIn("ok", keys, "真實服務 health_summary 不含 ok 欄位")

        src_segment = ast.get_source_segment(proxy_src, ret_dicts[-1]) or ""
        self.assertIn('"ok"', src_segment)
        self.assertIn('"degraded"', src_segment)

        self.assertTrue(evaluate_health_payload({"status": "ok", "version": "1.3.0", "db_ready": True})["ok"])
        self.assertFalse(evaluate_health_payload({"status": "degraded", "version": "1.3.0", "db_ready": False})["ok"])
        self.assertFalse(evaluate_health_payload({"status": "ok", "version": "1.3.0", "db_ready": False})["ok"])
        for bad_db in ("false", "true", 0, 1, None):
            self.assertFalse(evaluate_health_payload({"status": "ok", "version": "1.3.0", "db_ready": bad_db})["ok"], f"db_ready={bad_db!r} 非布林應判非健康")
        self.assertFalse(evaluate_health_payload({"version": "1.3.0"})["ok"])
        self.assertTrue(evaluate_health_payload({"ok": True, "version": "1.3.0"})["ok"])

    def test_real_cli_degraded_health_rolls_back_and_ok_succeeds(self) -> None:
        """以真實 /health 回應結構（不含 ok 欄位）驅動真實入口：degraded 必失敗並回滾，ok 才成功。"""
        current_health: Dict[str, Any] = {"status": "degraded", "version": "1.3.0", "db_ready": False}

        class _H(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                body = json.dumps(current_health).encode("utf-8")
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
                old_proxy = 'PROXY_VERSION = "1.2.0"\n'
                mgr_stub = "#!/usr/bin/env python3\nimport json\nprint(json.dumps({'ok': True, 'installed': True, 'pid_running': True}))\n"
                (agents / "scripts" / "memory_mcp_proxy.py").write_text(old_proxy, encoding="utf-8")
                (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text(mgr_stub, encoding="utf-8")
                payload = _make_payload(root, version="1.3.0", mgr_script=mgr_stub)

                bdir = root / "bin"
                bdir.mkdir()
                if os.name == "nt":
                    (bdir / "uv_stub.py").write_text(
                        "import subprocess, sys\nraise SystemExit(subprocess.run([sys.executable, *sys.argv[3:]], check=False).returncode)\n",
                        encoding="utf-8",
                    )
                    (bdir / "uv.cmd").write_text(
                        f'@echo off\r\n"{sys.executable}" "%~dp0uv_stub.py" %*\r\n',
                        encoding="utf-8",
                    )
                    path_val = f"{bdir};{os.environ.get('PATH', '')}"
                else:
                    uv_w = bdir / "uv"
                    uv_w.write_text("#!/bin/sh\nshift 2\nexec python3 \"$@\"\n", encoding="utf-8")
                    uv_w.chmod(0o755)
                    (bdir / "python3").symlink_to(sys.executable)
                    path_val = f"{bdir}:/usr/bin:/bin"
                env = {
                    k: v for k, v in os.environ.items()
                    if k.upper() in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP")
                }
                env.update({
                    "HOME": str(home),
                    "USERPROFILE": str(home),
                    "APPDATA": str(home / "AppData" / "Roaming"),
                    "LOCALAPPDATA": str(home / "AppData" / "Local"),
                    "PATH": path_val,
                    "PYTHONUTF8": "1",
                    "INST01_DISABLE_CLAUDE_CLI": "1",
                })

                # 1) degraded -> status 不判為 ok，且 update --apply 必須失敗並回滾回 1.2.0
                st_deg = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "status", "--home-dir", str(home), "--payload", str(payload), "--port", str(port)],
                    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", check=False,
                )
                self.assertEqual(st_deg.returncode, 0, st_deg.stderr)
                self.assertFalse(json.loads(st_deg.stdout)["environment"]["proxy_health"]["ok"])

                upd_deg = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "update", "--apply", "--wait-health", "0.2", "--home-dir", str(home), "--payload", str(payload), "--port", str(port)],
                    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", check=False,
                )
                self.assertEqual(upd_deg.returncode, 1, upd_deg.stdout + upd_deg.stderr)
                upd_json = json.loads(upd_deg.stdout or upd_deg.stderr)
                self.assertFalse(upd_json["ok"])
                self.assertTrue(upd_json["rolled_back"])
                self.assertEqual((agents / "scripts" / "memory_mcp_proxy.py").read_text(encoding="utf-8"), old_proxy)

                # 2) 真實 ok（status=='ok', db_ready=True，無 ok 欄位）-> update --apply 成功
                current_health.clear()
                current_health.update({"status": "ok", "version": "1.3.0", "db_ready": True,
                                       "code_sha256": hashlib.sha256((payload / "scripts" / "memory_mcp_proxy.py").read_bytes()).hexdigest()})
                upd_ok = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "update", "--apply", "--wait-health", "0.5", "--home-dir", str(home), "--payload", str(payload), "--port", str(port)],
                    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
                )
                self.assertEqual(upd_ok.returncode, 0, upd_ok.stdout + upd_ok.stderr)
                self.assertTrue(json.loads(upd_ok.stdout)["ok"])
                self.assertIn("1.3.0", (agents / "scripts" / "memory_mcp_proxy.py").read_text(encoding="utf-8"))
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
