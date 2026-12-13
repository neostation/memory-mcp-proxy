from __future__ import annotations

import hashlib
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

INSTALLER_ROOT = Path(__file__).resolve().parents[1]
if str(INSTALLER_ROOT) not in sys.path:
    sys.path.insert(0, str(INSTALLER_ROOT))

from install import run_cli  # noqa: E402
from memory_installer.apply import default_service_runner, execute_apply  # noqa: E402
from memory_installer.plan import build_plan  # noqa: E402


def _make_min_payload(payload_root: Path, version: str = "1.3.0") -> dict:
    (payload_root / "scripts").mkdir(parents=True, exist_ok=True)
    proxy_bytes = b"print('proxy v1.3.0')\n"
    mgr_bytes = b"print('mgr v1.3.0')\n"
    (payload_root / "scripts" / "memory_mcp_proxy.py").write_bytes(proxy_bytes)
    (payload_root / "scripts" / "manage_memory_mcp_proxy.py").write_bytes(mgr_bytes)
    manifest = {
        "version": version,
        "source_commit": "0000000",
        "files": {
            "scripts/memory_mcp_proxy.py": {
                "sha256": hashlib.sha256(proxy_bytes).hexdigest(),
                "size": len(proxy_bytes),
                "mode": "0644",
            },
            "scripts/manage_memory_mcp_proxy.py": {
                "sha256": hashlib.sha256(mgr_bytes).hexdigest(),
                "size": len(mgr_bytes),
                "mode": "0644",
            },
        },
    }
    (payload_root / "payload_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return manifest


class TestInst04Fixes(unittest.TestCase):
    def test_update_fails_and_rolls_back_when_old_process_holds_port(self) -> None:
        # 真實監聽一個本機連接埠模擬舊行程未釋放連接埠
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(128)
        port = srv.getsockname()[1]
        try:
            with tempfile.TemporaryDirectory() as tmp:
                home = Path(tmp) / "home"
                agents = home / ".agents"
                (agents / "scripts").mkdir(parents=True)
                (agents / "scripts" / "memory_mcp_proxy.py").write_bytes(b"old\n")
                mgr_script = (
                    "import json, sys\n"
                    "act = sys.argv[1] if len(sys.argv) > 1 else ''\n"
                    "print(json.dumps({'ok': True, 'installed': True, 'stopped_pid': 99999, 'action': act}))\n"
                )
                (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text(mgr_script, encoding="utf-8")
                payload_root = Path(tmp) / "payload"
                manifest = _make_min_payload(payload_root)
                # 讓 payload 的 manage_memory_mcp_proxy.py 也回傳 ok
                # 以位元組寫入：Windows 上 write_text 會把 \n 轉成 \r\n，與下方以 LF 計算的雜湊不符
                (payload_root / "scripts" / "manage_memory_mcp_proxy.py").write_bytes(mgr_script.encode("utf-8"))
                manifest["files"]["scripts/manage_memory_mcp_proxy.py"]["sha256"] = hashlib.sha256(
                    mgr_script.encode("utf-8")
                ).hexdigest()
                manifest["files"]["scripts/manage_memory_mcp_proxy.py"]["size"] = len(mgr_script.encode("utf-8"))
                (payload_root / "payload_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

                env = {
                    "os": "macOS",
                    "platform": "darwin",
                    "uv_ok": True,
                    "existing_state": {"has_agents_dir": True, "has_proxy": True, "installed_proxy_version": "1.2.0"},
                    "proxy_health": {"ok": True, "version": "1.2.0"},
                    "clients_status": {"detected": [], "details": {}},
                }
                plan = build_plan(
                    env, mode="update", payload_root=payload_root, manifest=manifest, agents_home=agents, home_dir=home
                )

                res = execute_apply(
                    plan,
                    home_dir=home,
                    agents_home=agents,
                    payload_root=payload_root,
                    apply=True,
                    port=port,
                    python_exe=Path(sys.executable),
                    service_runner=None,
                    health_checker=lambda p: {
                    "ok": True,
                    "version": "1.3.0",
                    "code_sha256": manifest["files"]["scripts/memory_mcp_proxy.py"]["sha256"],
                },
                )
                self.assertFalse(res["ok"])
                self.assertTrue(res["rolled_back"])
                self.assertIn("仍被舊行程占用", res["error"])
        finally:
            srv.close()

    def test_update_preserves_existing_service_definition_and_plan_shows_note(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            (agents / "scripts" / "memory_mcp_proxy.py").write_bytes(b"old\n")
            plist_dir = home / "Library" / "LaunchAgents"
            plist_dir.mkdir(parents=True)
            (plist_dir / "com.agents.memory-mcp-proxy.plist").write_text("<plist/>\n", encoding="utf-8")
            payload_root = Path(tmp) / "payload"
            manifest = _make_min_payload(payload_root)
            env = {
                "os": "macOS",
                "platform": "darwin",
                "uv_ok": True,
                "existing_state": {"has_agents_dir": True, "has_proxy": True, "installed_proxy_version": "1.2.0"},
                "proxy_health": {"ok": False},
                "clients_status": {"detected": [], "details": {}},
            }
            plan = build_plan(
                env, mode="update", payload_root=payload_root, manifest=manifest, agents_home=agents, home_dir=home
            )
            self.assertEqual(plan["service_definition_action"], "preserve")
            self.assertIn("將保留既有任務定義", plan["service_definition_note"])

            calls: list[tuple[str, dict]] = []

            def fake_runner(action: str, opts: dict) -> dict:
                calls.append((action, dict(opts)))
                if action == "status":
                    return {"ok": True, "installed": True}
                return {"ok": True}

            s_tmp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s_tmp.bind(("127.0.0.1", 0))
            free_port = s_tmp.getsockname()[1]
            s_tmp.close()

            res = execute_apply(
                plan,
                home_dir=home,
                agents_home=agents,
                payload_root=payload_root,
                apply=True,
                port=free_port,
                service_runner=fake_runner,
                health_checker=lambda p: {
                    "ok": True,
                    "version": "1.3.0",
                    "code_sha256": manifest["files"]["scripts/memory_mcp_proxy.py"]["sha256"],
                },
            )
            self.assertTrue(res["ok"], res)
            install_calls = [opts for act, opts in calls if act == "install"]
            self.assertEqual(len(install_calls), 1)
            self.assertTrue(install_calls[0].get("preserve_existing_definition"), "既有服務已存在時應傳遞 preserve_existing_definition=True")

    def test_env_var_alternative_python_accepted_and_reported(self) -> None:
        import contextlib
        import io

        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            buf = io.StringIO()
            with mock.patch.dict(
                os.environ,
                {"HOME": str(home), "USERPROFILE": str(home), "MEMORY_INSTALLER_PYTHON": sys.executable},
            ), contextlib.redirect_stdout(buf):
                rc = run_cli(["new"])
                self.assertEqual(rc, 0)
            out = json.loads(buf.getvalue())
            self.assertIn(sys.executable, out.get("service_runtime", ""))

            with mock.patch.dict(
                os.environ,
                {"HOME": str(home), "USERPROFILE": str(home), "MEMORY_INSTALLER_PYTHON": "/nonexistent/python3"},
            ):
                rc_bad = run_cli(["new", "--apply"])
                self.assertEqual(rc_bad, 2)

    def test_default_service_runner_passes_preserve_existing_flag(self) -> None:
        import shutil

        if os.name == "nt":
            # Windows 排程工作名稱為全機共用，無法以假 HOME 隔離：查到的是本機正式工作，
            # 未安裝的機器上執行「不存在時建立」還會真的註冊排程工作。preserve 的 Windows 分支另由替身測試涵蓋。
            self.skipTest("Windows 排程工作命名空間為全機共用，無法隔離測試")

        real_mgr = INSTALLER_ROOT.parent / "scripts" / "manage_memory_mcp_proxy.py"
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            shutil.copy2(real_mgr, agents / "scripts" / "manage_memory_mcp_proxy.py")

            # 既有服務定義依平台而定：Linux 為 systemd 使用者 unit（INST-06），其餘 POSIX 為 LaunchAgent plist
            if sys.platform.startswith("linux"):
                plist = home / ".config" / "systemd" / "user" / "com.agents.memory-mcp-proxy.service"
            else:
                plist = home / "Library" / "LaunchAgents" / "com.agents.memory-mcp-proxy.plist"
            plist.parent.mkdir(parents=True)
            plist.write_text("<plist>custom-keep</plist>\n", encoding="utf-8")

            with mock.patch.dict(os.environ, {"HOME": str(home), "USERPROFILE": str(home)}):
                res_keep = default_service_runner(
                    "install",
                    {
                        "agents_home": str(agents),
                        "home_dir": str(home),
                        "python_exe": sys.executable,
                        "preserve_existing_definition": True,
                    },
                )
            self.assertTrue(res_keep.get("ok"), res_keep)
            self.assertTrue(res_keep.get("preserved"), res_keep)
            self.assertEqual(plist.read_text(encoding="utf-8"), "<plist>custom-keep</plist>\n")

            # 不存在時應照常建立
            plist.unlink()
            with mock.patch.dict(os.environ, {"HOME": str(home), "USERPROFILE": str(home)}):
                res_new = default_service_runner(
                    "install",
                    {
                        "agents_home": str(agents),
                        "home_dir": str(home),
                        "python_exe": sys.executable,
                        "preserve_existing_definition": True,
                    },
                )
            self.assertTrue(res_new.get("ok"), res_new)
            self.assertFalse(res_new.get("preserved", False))
            self.assertTrue(plist.is_file())


if __name__ == "__main__":
    unittest.main()
