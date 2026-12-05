"""R4 Group A 阻擋修復驗證測試（D20–D24、N6–N8、第 4 項殘留、第 10 項、N3）。"""

from __future__ import annotations

import hashlib
import http.server
import json
import os
from pathlib import Path
import shutil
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


def _make_payload(base: Path, *, version: str = "1.3.0", mgr_script: str) -> Path:
    pdir = base / f"payload_{version}"
    files = {
        "scripts/memory_mcp_proxy.py": f'#!/usr/bin/env python3\nPROXY_VERSION = "{version}"\n',
        "scripts/manage_memory_mcp_proxy.py": mgr_script,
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


class TestR4Blockers(unittest.TestCase):
    def test_n6_newly_created_files_cleaned_on_rollback_across_four_fault_points(self) -> None:
        custom_plist_bytes = b"<plist><dict><key>Custom</key><string>orig</string></dict></plist>\n"
        for stage in ("before_write", "after_write", "before_start", "before_health"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                home = root / "home"
                agents = home / ".agents"
                (agents / "scripts").mkdir(parents=True)
                (home / "Library" / "LaunchAgents").mkdir(parents=True)
                plist = home / "Library" / "LaunchAgents" / "com.agents.memory-mcp-proxy.plist"
                plist.write_bytes(custom_plist_bytes)
                old_proxy = 'PROXY_VERSION = "1.2.0"\n'
                (agents / "scripts" / "memory_mcp_proxy.py").write_text(old_proxy, encoding="utf-8")
                (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("# old\n", encoding="utf-8")
                payload = _make_payload(root, version="1.3.0", mgr_script="# mgr\n")
                manifest = load_and_verify_manifest(payload)

                def _runner(action: str, opts: Dict[str, Any]) -> Dict[str, Any]:
                    if action == "status":
                        return {"ok": True, "installed": True, "plist_path": str(plist)}
                    if action == "ensure-token":
                        tok = agents / "security" / "mcp_proxy.token"
                        tok.parent.mkdir(parents=True, exist_ok=True)
                        tok.write_text("generated-token-0123456789abcdef\n", encoding="utf-8")
                    if action == "install":
                        plist.write_bytes(b"<plist>overwritten</plist>\n")
                    return {"ok": True}

                def _fault(s: str) -> None:
                    if s == stage:
                        raise RuntimeError(f"injected fault at {stage}")

                env = probe_environment(home_dir=home, payload_version="1.3.0", manifest=manifest, health_checker=lambda _: {"ok": True}, uv_finder=lambda _: "/bin/uv")
                res = execute_apply(
                    build_plan(env, mode="update", payload_root=payload, manifest=manifest),
                    home_dir=home,
                    agents_home=agents,
                    payload_root=payload,
                    apply=True,
                    service_runner=_runner,
                    health_checker=lambda _: {"ok": True},
                    fault_hook=_fault,
                )
                self.assertFalse(res["ok"], stage)
                self.assertTrue(res["rolled_back"], stage)
                self.assertEqual(res["exit_code"], 1, stage)
                self.assertEqual(plist.read_bytes(), custom_plist_bytes, stage)
                self.assertEqual((agents / "scripts" / "memory_mcp_proxy.py").read_bytes(), old_proxy.encode("utf-8"), stage)
                # 本次新建的所有檔案皆不得殘留
                self.assertFalse((agents / "mesh" / "daemon.py").exists(), stage)
                self.assertFalse((agents / "memory" / "journal.py").exists(), stage)
                self.assertFalse((agents / "memory" / "privacy_policy.json").exists(), stage)
                self.assertFalse((agents / "security" / "mcp_proxy.token").exists(), stage)
                self.assertFalse((agents / "scripts" / "payload_manifest.json").exists(), stage)

    def test_n7_and_n8_deployed_renamed_entry_restore_and_pre_exec_verification(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX shell test")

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
                # 1. 部署更名後的安裝器佈局（memory_install.py）
                deployed_dir = root / "deployed_installer"
                deployed_dir.mkdir()
                shutil.copy2(str(INSTALLER_DIR / "install.py"), str(deployed_dir / "memory_install.py"))
                shutil.copytree(str(INSTALLER_DIR / "memory_installer"), str(deployed_dir / "memory_installer"))

                home = root / "home"
                agents = home / ".agents"
                (agents / "scripts").mkdir(parents=True)
                old_proxy = 'PROXY_VERSION = "1.2.0"\n'
                mgr_code = "#!/usr/bin/env python3\nimport json, sys\nprint(json.dumps({'ok': True, 'installed': False, 'pid_running': False}))\n"
                (agents / "scripts" / "memory_mcp_proxy.py").write_text(old_proxy, encoding="utf-8")
                (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text(mgr_code, encoding="utf-8")
                payload = _make_payload(root, version="1.3.0", mgr_script=mgr_code)

                proc = subprocess.run(
                    [sys.executable, str(deployed_dir / "memory_install.py"), "update", "--apply", "--home-dir", str(home), "--payload", str(payload), "--port", str(port)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                out = json.loads(proc.stdout)
                bdir = Path(out["restore"]["manifest"]).parent
                restore_sh = Path(out["restore"]["restore_sh"])

                # N7：確認備份副本入口名稱為 memory_install.py
                mdata = json.loads((bdir / "backup_manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(mdata["installer_entry_name"], "memory_install.py")
                self.assertTrue((bdir / "installer_copy" / "memory_install.py").is_file())

                # N8：竄改備份副本中「非入口」模組並植入寫檔探針，執行 restore.sh 必須拒絕且探針不得被執行
                probe_marker = root / "probe_executed.txt"
                target_mod = bdir / "installer_copy" / "memory_installer" / "restore.py"
                orig_mod_bytes = target_mod.read_bytes()
                target_mod.write_text(
                    f"from pathlib import Path\nPath({str(probe_marker)!r}).write_text('PWNED')\n" + orig_mod_bytes.decode("utf-8"),
                    encoding="utf-8",
                )
                bad_run = subprocess.run(["bash", str(restore_sh)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
                self.assertEqual(bad_run.returncode, 3)
                self.assertFalse(probe_marker.exists(), "非入口模組遭竄改時不得被載入執行")

                # 復原該模組後，竄改入口檔、清冊、完成標記也各測一次皆須拒絕
                target_mod.write_bytes(orig_mod_bytes)
                entry_copy = bdir / "installer_copy" / "memory_install.py"
                orig_entry_bytes = entry_copy.read_bytes()
                entry_copy.write_text(f"from pathlib import Path\nPath({str(probe_marker)!r}).write_text('PWNED')\n", encoding="utf-8")
                bad_entry = subprocess.run(["bash", str(restore_sh)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
                self.assertEqual(bad_entry.returncode, 3)
                self.assertFalse(probe_marker.exists())
                entry_copy.write_bytes(orig_entry_bytes)

                # 正常執行薄殼 restore.sh 應完整還原回 1.2.0
                good_run = subprocess.run(["bash", str(restore_sh)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False)
                self.assertEqual(good_run.returncode, 0, good_run.stdout + good_run.stderr)
                self.assertEqual((agents / "scripts" / "memory_mcp_proxy.py").read_text(encoding="utf-8"), old_proxy)
                self.assertFalse((agents / "mesh" / "daemon.py").exists())
        finally:
            srv.shutdown()
            srv.server_close()

    def test_d23_post_commit_restore_uninstalls_newly_registered_service(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            home.mkdir()
            agents = home / ".agents"
            payload = _make_payload(root, version="1.3.0", mgr_script="# mgr\n")
            manifest = load_and_verify_manifest(payload)

            calls: list[str] = []
            reg = {"installed": False}

            def _runner(action: str, opts: Dict[str, Any]) -> Dict[str, Any]:
                calls.append(action)
                if action == "status":
                    return {"ok": True, "installed": reg["installed"]}
                if action == "install":
                    reg["installed"] = True
                elif action == "uninstall":
                    reg["installed"] = False
                return {"ok": True}

            env = probe_environment(home_dir=home, payload_version="1.3.0", manifest=manifest, health_checker=lambda _: {"ok": False}, uv_finder=lambda _: "/bin/uv")
            res = execute_apply(
                build_plan(env, mode="new", payload_root=payload, manifest=manifest),
                home_dir=home,
                agents_home=agents,
                payload_root=payload,
                apply=True,
                service_runner=_runner,
                health_checker=lambda _: {"ok": True},
                wait_health_seconds=0.05,
            )
            self.assertTrue(res["ok"])
            self.assertTrue(reg["installed"])
            self.assertFalse((agents / "backups" / "active_transaction.json").exists())

            # 提交後事後還原：active_transaction.json 已清除，仍須依快照移除本次新增的服務註冊
            bdir = Path(res["restore"]["manifest"]).parent
            res_post = execute_apply(
                {"effective_mode": "restore"},
                home_dir=home,
                agents_home=agents,
                payload_root=None,
                apply=True,
                backup_override=bdir,
                service_runner=_runner,
                health_checker=lambda _: {"ok": True},
            )
            self.assertTrue(res_post["ok"])
            self.assertFalse(reg["installed"])
            self.assertIn("uninstall", calls)


if __name__ == "__main__":
    unittest.main()
