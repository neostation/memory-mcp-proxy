"""FEAT-05 補強 A 組：雙機真實迴路多輪同步驗收測試（含舊通道與可攜通道）。"""

from __future__ import annotations

from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mesh.daemon import MeshDaemon
from security.pairing import DevicePairingManager


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += seconds
        return self.now


def _init_agents_home(root: Path) -> Path:
    for sub in ("memory", "security", "skills", "conf"):
        (root / sub).mkdir(parents=True, exist_ok=True)
    return root


def _make_daemon(home: Path, fp: str, peer_fp: str, clock: FakeClock) -> MeshDaemon:
    mgr = DevicePairingManager(home / "security", local_fingerprint=fp)
    mgr.approve_device(peer_fp, "peer")
    return MeshDaemon(
        security_root=home / "security",
        memory_root=home / "memory",
        skills_root=home / "skills",
        agents_root=home,
        cluster_token=b"test-token-0123456789abcdef01234",
        pairing_mgr=mgr,
        exclude_clock=clock,
    )


def _run_sync_round(client: MeshDaemon, server: MeshDaemon, server_fp: str) -> bool:
    """在 127.0.0.1 執行一輪真實雙機同步（含舊通道與可攜通道）。"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        port = srv.getsockname()[1]

        def serve() -> None:
            conn, addr = srv.accept()
            with conn:
                server._handle_sync_client(conn, addr)

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        ok = client.sync_with_peer("127.0.0.1", port, server_fp)
        t.join(timeout=15)
        return ok


class TestFeat05RealSync(unittest.TestCase):
    def test_real_sync_delete_tombstone_prevents_pullback_across_multiple_rounds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a_home = _init_agents_home(root / "a")
            b_home = _init_agents_home(root / "b")
            clock_a = FakeClock()
            clock_b = FakeClock()
            daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222", clock_a)
            daemon_b = _make_daemon(b_home, "BBBB2222", "AAAA1111", clock_b)

            # 1. 雙方初始皆有 skill-x（另加 keep-skill 以免根目錄變空觸發 D77 掛載保護），先跑一輪真實同步達成一致
            (a_home / "skills" / "keep-skill").mkdir(parents=True, exist_ok=True)
            (a_home / "skills" / "keep-skill" / "SKILL.md").write_text("# Keep\n", encoding="utf-8")
            for d in (a_home, b_home):
                (d / "skills" / "skill-x").mkdir(parents=True, exist_ok=True)
                (d / "skills" / "skill-x" / "SKILL.md").write_text("# Skill X v1\n", encoding="utf-8")
            self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))

            # 2. A 刪除 skill-x；第 1 輪缺席尚未滿 120 秒，但我們先推進時鐘再連續跑 3 輪真實同步
            (a_home / "skills" / "skill-x" / "SKILL.md").unlink()
            (a_home / "skills" / "skill-x").rmdir()
            daemon_a._refresh_sync_exclude_and_tombstones()
            clock_a.advance(130.0)

            for _ in range(3):
                self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))
                self.assertFalse((a_home / "skills" / "skill-x").exists())
                self.assertTrue((b_home / "skills" / "skill-x" / "SKILL.md").is_file())

            self.assertTrue(daemon_a.sync_exclude.is_skill_excluded("skill-x"))

    def test_real_sync_reinstall_same_and_different_content_converges_without_conflict(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a_home = _init_agents_home(root / "a")
            b_home = _init_agents_home(root / "b")
            clock_a = FakeClock()
            clock_b = FakeClock()
            daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222", clock_a)
            daemon_b = _make_daemon(b_home, "BBBB2222", "AAAA1111", clock_b)

            (a_home / "skills" / "keep-skill").mkdir(parents=True, exist_ok=True)
            (a_home / "skills" / "keep-skill" / "SKILL.md").write_text("# Keep\n", encoding="utf-8")
            for d in (a_home, b_home):
                (d / "skills" / "skill-r").mkdir(parents=True, exist_ok=True)
                (d / "skills" / "skill-r" / "SKILL.md").write_text("# Skill R v1\n", encoding="utf-8")
            self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))

            # A 刪除並標記
            (a_home / "skills" / "skill-r" / "SKILL.md").unlink()
            (a_home / "skills" / "skill-r").rmdir()
            daemon_a._refresh_sync_exclude_and_tombstones()
            clock_a.advance(130.0)
            self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))
            self.assertTrue(daemon_a.sync_exclude.is_skill_excluded("skill-r"))

            # 情境 1：A 重新安裝相同內容 -> 連跑 2 輪真實同步解除標記且無衝突
            (a_home / "skills" / "skill-r").mkdir(parents=True, exist_ok=True)
            (a_home / "skills" / "skill-r" / "SKILL.md").write_text("# Skill R v1\n", encoding="utf-8")
            for _ in range(2):
                self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))
            self.assertFalse(daemon_a.sync_exclude.is_skill_excluded("skill-r"))
            self.assertEqual((b_home / "skills" / "skill-r" / "SKILL.md").read_text(encoding="utf-8"), "# Skill R v1\n")
            self.assertFalse(any(".sync-conflict-" in p.name for p in root.rglob("*")))

            # 情境 2：A 再次刪除標記後，以不同內容重新安裝 -> 連跑 3 輪真實同步收斂
            (a_home / "skills" / "skill-r" / "SKILL.md").unlink()
            (a_home / "skills" / "skill-r").rmdir()
            daemon_a._refresh_sync_exclude_and_tombstones()
            clock_a.advance(130.0)
            self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))
            self.assertTrue(daemon_a.sync_exclude.is_skill_excluded("skill-r"))

            (a_home / "skills" / "skill-r").mkdir(parents=True, exist_ok=True)
            (a_home / "skills" / "skill-r" / "SKILL.md").write_text("# Skill R v2\n", encoding="utf-8")
            for _ in range(3):
                self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))
            self.assertFalse(daemon_a.sync_exclude.is_skill_excluded("skill-r"))
            self.assertEqual((b_home / "skills" / "skill-r" / "SKILL.md").read_text(encoding="utf-8"), "# Skill R v1\n")
            self.assertIsNone(daemon_a.last_sync_error)

    def test_real_sync_manual_exclude_skill_and_path_bidirectional(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a_home = _init_agents_home(root / "a")
            b_home = _init_agents_home(root / "b")
            daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222", FakeClock())
            daemon_b = _make_daemon(b_home, "BBBB2222", "AAAA1111", FakeClock())

            daemon_a.sync_exclude.add_exclude("priv-skill", is_path=False, apply=True)
            daemon_a.sync_exclude.add_exclude("priv-a", is_path=False, apply=True)

            (a_home / "skills" / "priv-a").mkdir(parents=True)
            (a_home / "skills" / "priv-a" / "SKILL.md").write_text("# Priv A\n", encoding="utf-8")
            (b_home / "skills" / "priv-skill").mkdir(parents=True)
            (b_home / "skills" / "priv-skill" / "SKILL.md").write_text("# Priv B\n", encoding="utf-8")
            (b_home / "skills" / "shared-skill").mkdir(parents=True)
            (b_home / "skills" / "shared-skill" / "SKILL.md").write_text("# Shared\n", encoding="utf-8")

            for _ in range(2):
                self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))

            self.assertFalse((a_home / "skills" / "priv-skill").exists())
            self.assertFalse((b_home / "skills" / "priv-a").exists())
            self.assertTrue((a_home / "skills" / "shared-skill" / "SKILL.md").is_file())

    def test_real_sync_never_seen_skill_on_peer_still_synced_normally(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a_home = _init_agents_home(root / "a")
            b_home = _init_agents_home(root / "b")
            daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222", FakeClock())
            daemon_b = _make_daemon(b_home, "BBBB2222", "AAAA1111", FakeClock())

            daemon_a.sync_exclude.add_manual_tombstone("old-skill", apply=True)
            (b_home / "skills" / "brand-new").mkdir(parents=True)
            (b_home / "skills" / "brand-new" / "SKILL.md").write_text("# Brand New\n", encoding="utf-8")

            self.assertTrue(_run_sync_round(daemon_a, daemon_b, "BBBB2222"))
            self.assertTrue((a_home / "skills" / "brand-new" / "SKILL.md").is_file())


if __name__ == "__main__":
    unittest.main()
