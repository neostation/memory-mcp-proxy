"""R3 Group B 服務狀態契約測試與 D18 還原順序／啟動方式測試。"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from typing import Any, Dict, List

INSTALLER_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = INSTALLER_DIR.parent
sys.path.insert(0, str(INSTALLER_DIR))

from memory_installer.apply import default_service_runner, execute_apply  # noqa: E402
from memory_installer.payload import load_and_verify_manifest  # noqa: E402
from memory_installer.plan import build_plan  # noqa: E402
from memory_installer.probe import probe_environment  # noqa: E402


class TestServiceContractAndRestoreOrder(unittest.TestCase):
    def test_d18_contract_manage_script_status_fields(self) -> None:
        mgr_src = (REPO_ROOT / "scripts" / "manage_memory_mcp_proxy.py").read_text(encoding="utf-8")
        self.assertIn('"installed":', mgr_src)
        self.assertIn('"plist_path":', mgr_src)
        apply_src = (INSTALLER_DIR / "memory_installer" / "apply.py").read_text(encoding="utf-8")
        self.assertIn('st.get("installed")', apply_src)
        self.assertIn('st.get("plist_path")', apply_src)

    def test_d18_custom_plist_preserved_verbatim_and_install_not_reinvoked_on_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            (home / "Library" / "LaunchAgents").mkdir(parents=True)
            plist = home / "Library" / "LaunchAgents" / "com.agents.memory-mcp-proxy.plist"
            custom_plist_bytes = b"<plist><dict><key>CustomEnv</key><string>keep-me</string></dict></plist>\n"
            plist.write_bytes(custom_plist_bytes)
            (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.2.0"\n', encoding="utf-8")
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("# old\n", encoding="utf-8")

            pdir = root / "payload"
            (pdir / "scripts").mkdir(parents=True)
            prx = b'PROXY_VERSION = "1.3.0"\n'
            mgr = b"# new\n"
            (pdir / "scripts" / "memory_mcp_proxy.py").write_bytes(prx)
            (pdir / "scripts" / "manage_memory_mcp_proxy.py").write_bytes(mgr)
            manifest = {
                "version": "1.3.0",
                "files": {
                    "scripts/memory_mcp_proxy.py": {"sha256": hashlib.sha256(prx).hexdigest(), "mode": "0755"},
                    "scripts/manage_memory_mcp_proxy.py": {"sha256": hashlib.sha256(mgr).hexdigest(), "mode": "0755"},
                },
            }
            (pdir / "payload_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

            calls: List[str] = []

            def _runner(action: str, opts: Dict[str, Any]) -> Dict[str, Any]:
                calls.append(action)
                if action == "status":
                    return {"ok": True, "installed": True, "plist_path": str(plist)}
                if action == "install":
                    plist.write_bytes(b"<plist><dict><key>Overwritten</key></dict></plist>\n")
                if action == "start" and calls.count("start") == 1:
                    return {"ok": False, "error": "new start failed"}
                return {"ok": True}

            env = probe_environment(home_dir=home, payload_version="1.3.0", manifest=manifest, health_checker=lambda _: {"ok": True}, uv_finder=lambda _: "/bin/uv")
            res = execute_apply(
                build_plan(env, mode="update", payload_root=pdir, manifest=manifest),
                home_dir=home,
                agents_home=agents,
                payload_root=pdir,
                apply=True,
                service_runner=_runner,
                health_checker=lambda _: {"ok": True},
            )
            self.assertFalse(res["ok"])
            self.assertTrue(res["rolled_back"])
            self.assertEqual(plist.read_bytes(), custom_plist_bytes)
            # install 只在安裝新服務時呼叫過一次，回滾不得再呼叫 install 覆蓋原始自訂 plist
            self.assertEqual(calls.count("install"), 1)

    def test_d18_default_service_runner_uses_uv_when_python_lacks_cryptography(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("# mgr\n", encoding="utf-8")

            seen_cmds: List[List[str]] = []

            class _FakeProc:
                returncode = 0
                stdout = '{"ok": true}'
                stderr = ""

            def _fake_run(cmd: List[str], **kwargs: Any) -> _FakeProc:
                seen_cmds.append(cmd)
                return _FakeProc()

            with (
                mock.patch("memory_installer.apply.find_uv_binary", return_value="/opt/bin/uv"),
                mock.patch("memory_installer.apply.subprocess.run", side_effect=_fake_run),
            ):
                res = default_service_runner("status", {"agents_home": agents, "home_dir": home, "port": 49210})
            self.assertTrue(res["ok"])
            self.assertEqual(seen_cmds[0][:3], ["/opt/bin/uv", "run", "--script"])

            # 缺 uv 且直譯器缺 cryptography -> 結束碼 2
            with (
                mock.patch("memory_installer.apply.find_uv_binary", return_value=None),
                mock.patch("importlib.util.find_spec", return_value=None),
            ):
                res2 = default_service_runner("status", {"agents_home": agents, "home_dir": home, "port": 49210})
            self.assertFalse(res2["ok"])
            self.assertEqual(res2["exit_code"], 2)


if __name__ == "__main__":
    unittest.main()
