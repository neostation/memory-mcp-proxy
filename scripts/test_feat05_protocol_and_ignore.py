"""FEAT-05 補強 C 組：協定鍵集合不變、agentignore 不受影響與設定檔不被同步驗證。"""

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

from mesh.daemon import MeshDaemon, _is_portable_rel_path
from security.pairing import DevicePairingManager

BASELINE_SYNC_REQUEST_KEYS = {
    "type",
    "proto",  # FIX-170A（TCP 同步版本檢查）
    "key_id",
    "checkpoints",
    "journal_event_ids",
    "compacted_event_hashes",  # FEAT-170（維護者已同意新增）
    "skills_manifest",
    "portable_manifest",
}
BASELINE_SYNC_RESPONSE_KEYS = {
    "type",
    "proto",  # FIX-170A（TCP 同步版本檢查）
    "key_id",
    "deltas",
    "my_checkpoints",
    "my_journal_event_ids",
    "compacted_event_hashes",  # FEAT-170
    "skills_packages",
    "skills_requested",
    "portable_manifest",
    "portable_packages",
}
BASELINE_DELTA_PUSH_KEYS = {
    "type",
    "deltas",
    "skills_packages",
    "portable_packages",
    "updated_vcs",
    "merged_auto",
    "conflicts",
}
BASELINE_SYNC_ACK_KEYS = {
    "type",
    "portable_result",
}


def _init_agents_home(root: Path) -> Path:
    for sub in ("memory", "security", "skills", "conf"):
        (root / sub).mkdir(parents=True, exist_ok=True)
    return root


def _make_daemon(home: Path, fp: str, peer_fp: str) -> MeshDaemon:
    mgr = DevicePairingManager(home / "security", local_fingerprint=fp)
    mgr.approve_device(peer_fp, "peer")
    return MeshDaemon(
        security_root=home / "security",
        memory_root=home / "memory",
        skills_root=home / "skills",
        agents_root=home,
        cluster_token=b"test-token-0123456789abcdef01234",
        pairing_mgr=mgr,
    )


class TestFeat05ProtocolAndIgnore(unittest.TestCase):
    def test_c01_protocol_request_and_response_key_sets_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a_home = _init_agents_home(root / "a")
            b_home = _init_agents_home(root / "b")
            daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222")
            daemon_b = _make_daemon(b_home, "BBBB2222", "AAAA1111")

            daemon_a.sync_exclude.add_exclude("excluded-skill", apply=True)
            (b_home / "skills" / "ok-skill").mkdir(parents=True)
            (b_home / "skills" / "ok-skill" / "SKILL.md").write_text("# OK\n", encoding="utf-8")

            observed_keys: dict[str, set[str]] = {}
            orig_a_enc = daemon_a.transport.encrypt_payload
            orig_b_enc = daemon_b.transport.encrypt_payload

            def spy_a(fp, payload):
                if isinstance(payload, dict) and "type" in payload:
                    observed_keys[payload["type"]] = set(payload.keys())
                return orig_a_enc(fp, payload)

            def spy_b(fp, payload):
                if isinstance(payload, dict) and "type" in payload:
                    observed_keys[payload["type"]] = set(payload.keys())
                return orig_b_enc(fp, payload)

            with patch.object(daemon_a.transport, "encrypt_payload", side_effect=spy_a), patch.object(
                daemon_b.transport, "encrypt_payload", side_effect=spy_b
            ):
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
                    srv.bind(("127.0.0.1", 0))
                    srv.listen(4)
                    port = srv.getsockname()[1]

                    def serve() -> None:
                        conn, addr = srv.accept()
                        with conn:
                            daemon_b._handle_sync_client(conn, addr)

                    t = threading.Thread(target=serve, daemon=True)
                    t.start()
                    self.assertTrue(daemon_a.sync_with_peer("127.0.0.1", port, "BBBB2222"))
                    t.join(timeout=15)

            self.assertEqual(observed_keys.get("watermark_query"), BASELINE_SYNC_REQUEST_KEYS)
            self.assertEqual(observed_keys.get("sync_response"), BASELINE_SYNC_RESPONSE_KEYS)
            self.assertEqual(observed_keys.get("delta_push"), BASELINE_DELTA_PUSH_KEYS)
            self.assertEqual(observed_keys.get("ack"), BASELINE_SYNC_ACK_KEYS)

    def test_c02_agentignore_behavior_completely_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            a_home = _init_agents_home(root / "a")
            b_home = _init_agents_home(root / "b")
            daemon_a = _make_daemon(a_home, "AAAA1111", "BBBB2222")
            daemon_b = _make_daemon(b_home, "BBBB2222", "AAAA1111")

            daemon_a.sync_exclude.add_exclude("excluded-skill", apply=True)
            (b_home / "agentignore").write_text("*.secret\n", encoding="utf-8")

            self.assertTrue(_is_portable_rel_path("agentignore", include_skills=True))
            self.assertFalse(daemon_a.sync_exclude.is_rel_excluded("agentignore"))

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
                srv.bind(("127.0.0.1", 0))
                srv.listen(4)
                port = srv.getsockname()[1]

                def serve() -> None:
                    conn, addr = srv.accept()
                    with conn:
                        daemon_b._handle_sync_client(conn, addr)

                t = threading.Thread(target=serve, daemon=True)
                t.start()
                self.assertTrue(daemon_a.sync_with_peer("127.0.0.1", port, "BBBB2222"))
                t.join(timeout=15)

            self.assertEqual((a_home / "agentignore").read_text(encoding="utf-8"), "*.secret\n")

    def test_c03_config_files_never_synced_via_portable_check(self) -> None:
        self.assertFalse(_is_portable_rel_path("conf/sync_exclude.json", include_skills=True))
        self.assertFalse(_is_portable_rel_path("conf/skill_tombstones.json", include_skills=True))
        self.assertFalse(_is_portable_rel_path("conf/sync_exclude.json", include_skills=False))
        self.assertFalse(_is_portable_rel_path("conf/skill_tombstones.json", include_skills=False))


if __name__ == "__main__":
    unittest.main()
