from __future__ import annotations

import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import manage_memory_mcp_proxy as mgr  # noqa: E402


class TestFixRevxProxy(unittest.TestCase):
    def test_schtasks_query_failure_distinguished_from_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            agents.mkdir(parents=True)

            with mock.patch(
                "manage_memory_mcp_proxy.subprocess.run",
                return_value=types.SimpleNamespace(returncode=1, stdout="", stderr="ERROR: Access is denied."),
            ):
                st_err = mgr.cmd_status(home_dir=home, agents_home=agents, port=mgr._default_port(), platform_override="win32")
                self.assertFalse(st_err["ok"])
                inst_err = mgr.cmd_install(
                    home_dir=home,
                    agents_home=agents,
                    port=mgr._default_port(),
                    python_exe=sys.executable,
                    dry_run=False,
                    platform_override="win32",
                    preserve_existing=True,
                )
                self.assertFalse(inst_err["ok"])

            with mock.patch(
                "manage_memory_mcp_proxy.subprocess.run",
                return_value=types.SimpleNamespace(
                    returncode=1, stdout="", stderr="ERROR: The system cannot find the file specified."
                ),
            ):
                st_missing = mgr.cmd_status(home_dir=home, agents_home=agents, port=mgr._default_port(), platform_override="win32")
                self.assertTrue(st_missing["ok"])
                self.assertFalse(st_missing["installed"])


class TestPassiveEntryHonoursTombstones(unittest.TestCase):
    """REV-X 第 1 項：proxy 自己的被動入口必須先重新載入刪除標記，已刪 skill 不得被對端寫回。"""

    def test_proxy_incoming_sync_does_not_resurrect_tombstoned_skill(self) -> None:
        import socket
        import threading

        repo_root = SCRIPTS_DIR.parent
        if str(repo_root) not in sys.path:
            sys.path.insert(0, str(repo_root))
        import memory_mcp_proxy as mmp
        from mesh.daemon import MeshDaemon
        from mesh.sync_exclude import SyncExcludeManager
        from security.pairing import DevicePairingManager

        token = b"test-token-0123456789abcdef01234"

        def init_home(root: Path) -> Path:
            for sub in ("memory", "security", "skills", "conf"):
                (root / sub).mkdir(parents=True, exist_ok=True)
            return root

        def make_daemon(home: Path, fp: str, peer_fp: str) -> MeshDaemon:
            pm = DevicePairingManager(home / "security", local_fingerprint=fp)
            pm.approve_device(peer_fp, "peer")
            return MeshDaemon(
                security_root=home / "security",
                memory_root=home / "memory",
                skills_root=home / "skills",
                agents_root=home,
                cluster_token=token,
                pairing_mgr=pm,
            )

        with tempfile.TemporaryDirectory() as tmp:
            a_home = init_home(Path(tmp) / "a")
            b_home = init_home(Path(tmp) / "b")
            # 主動端 A 仍有 skill「dead」；被動端 B 已對它下刪除標記且本機不存在
            (a_home / "skills" / "dead").mkdir()
            (a_home / "skills" / "dead" / "SKILL.md").write_text("# dead\n", encoding="utf-8")
            # 對照組：未標記的 skill 必須正常送達，證明同步確實完成而非中途中斷
            (a_home / "skills" / "alive").mkdir()
            (a_home / "skills" / "alive" / "SKILL.md").write_text("# alive\n", encoding="utf-8")
            res = SyncExcludeManager(b_home).add_manual_tombstone("dead", apply=True)
            self.assertTrue(res.get("ok", True), res)

            client = make_daemon(a_home, "AAAA0001", "BBBB0002")
            server = make_daemon(b_home, "BBBB0002", "AAAA0001")

            mgr = mmp.BackgroundP2PSyncManager(b_home, layer1_lock=threading.Lock())
            mgr._mesh = mmp._load_mesh_support(repo_root)
            self.assertIsNotNone(mgr._mesh)
            spec = {"name": "legacy_default", "cluster_token": token, "key_id": None, "hosts": (), "auto_approve_same_key": False}
            with mock.patch.object(mgr, "_load_group_specs", return_value=([spec], None)), \
                 mock.patch.object(mgr, "_make_daemon", return_value=server):
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
                    srv.bind(("127.0.0.1", 0))
                    srv.listen(2)
                    port = srv.getsockname()[1]

                    def serve() -> None:
                        conn, addr = srv.accept()
                        mgr._handle_incoming_sync(conn, addr)

                    t = threading.Thread(target=serve, daemon=True)
                    t.start()
                    client.sync_with_peer("127.0.0.1", port, "BBBB0002")
                    t.join(timeout=20)

            self.assertTrue((b_home / "skills" / "alive" / "SKILL.md").is_file(), "對照組未送達，同步未完成")
            self.assertFalse((b_home / "skills" / "dead").exists(), "被動端已刪除的 skill 被對端寫回")


if __name__ == "__main__":
    unittest.main()
