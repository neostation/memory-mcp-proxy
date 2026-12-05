"""Group A 安全邊界測試（D1 白名單／保護清單、D2 逐段符號連結檢查、發現 7 備份清冊驗證）。"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

INSTALLER_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INSTALLER_DIR))

from memory_installer.apply import execute_apply  # noqa: E402
from memory_installer.payload import PayloadVerificationError, load_and_verify_manifest  # noqa: E402
from memory_installer.plan import build_plan  # noqa: E402
from memory_installer.policy import (  # noqa: E402
    PolicyViolationError,
    assert_no_symlink_components,
    validate_managed_rel_path,
)
from memory_installer.probe import probe_environment  # noqa: E402
from memory_installer.restore import BackupManifestError, restore_from_backup, write_restore_artifacts  # noqa: E402


class TestSecurityBoundaries(unittest.TestCase):
    def test_protected_and_malformed_manifest_paths_rejected_before_any_write(self) -> None:
        bad_paths = [
            "agentignore",
            ".agentignore",
            "AgentIgnore",
            "conf/home.key",
            "CONF/extra.txt",
            "conf/local_paths.json",
            "memory/memory.db",
            "Memory/MEMORY.DB",
            "memory/memory.db-wal",
            "memory/memory.db-shm",
            "memory/journals/2026.jsonl",
            "memory/checkpoints.json",
            "security/mcp_proxy.token",
            "security/identity.pub",
            "security/trusted_devices.json",
            "AGENTS.md",
            "AGENTS_zh-TW.md",
            "memory/privacy_policy.json",
            "rules/host_permissions.json",
            "../outside.py",
            "scripts/../../outside.py",
            "/etc/passwd",
            "C:\\Windows\\system32\\cmd.exe",
            "scripts/CON.py",
            "scripts/NUL",
            "scripts/bad.",
            "scripts/bad ",
            "scripts/a:b.py",
            "memory/evil_extra.py",
        ]
        for p in bad_paths:
            with self.assertRaises(PolicyViolationError, msg=f"應拒絕路徑: {p}"):
                validate_managed_rel_path(p)

        # 構造含受保護路徑的 payload manifest，確認載入與套用都拒絕且事前無任何寫入
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            agents.mkdir(parents=True)
            pdir = root / "payload"
            (pdir / "scripts").mkdir(parents=True)
            (pdir / "conf").mkdir(parents=True)
            proxy_data = b'PROXY_VERSION = "1.3.0"\n'
            mgr_data = b"# mgr\n"
            evil_data = b"evil-key\n"
            (pdir / "scripts" / "memory_mcp_proxy.py").write_bytes(proxy_data)
            (pdir / "scripts" / "manage_memory_mcp_proxy.py").write_bytes(mgr_data)
            (pdir / "conf" / "evil.key").write_bytes(evil_data)
            manifest = {
                "version": "1.3.0",
                "files": {
                    "scripts/memory_mcp_proxy.py": {"sha256": hashlib.sha256(proxy_data).hexdigest(), "mode": "0755"},
                    "scripts/manage_memory_mcp_proxy.py": {"sha256": hashlib.sha256(mgr_data).hexdigest(), "mode": "0755"},
                    "conf/evil.key": {"sha256": hashlib.sha256(evil_data).hexdigest(), "mode": "0600"},
                },
            }
            (pdir / "payload_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            with self.assertRaises(PayloadVerificationError):
                load_and_verify_manifest(pdir)
            self.assertFalse((agents / "scripts").exists())
            self.assertFalse((agents / "conf").exists())

    def test_intermediate_symlink_rejected_in_target_payload_backup_and_restore(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX symlink test")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root / "outside"
            outside.mkdir()
            (outside / "secret.txt").write_text("keep", encoding="utf-8")

            home = root / "home"
            agents = home / ".agents"
            agents.mkdir(parents=True)
            # 中間目錄 .agents/scripts 是指向外部的符號連結
            (agents / "scripts").symlink_to(outside)

            with self.assertRaises(PolicyViolationError):
                assert_no_symlink_components(agents / "scripts" / "memory_mcp_proxy.py", anchor=home)

            # payload 來源含中間符號連結亦應拒絕
            pdir = root / "payload"
            pdir.mkdir()
            (pdir / "scripts").symlink_to(outside)
            (pdir / "payload_manifest.json").write_text(
                json.dumps({"version": "1.3.0", "files": {"scripts/memory_mcp_proxy.py": {"sha256": "0" * 64}}}),
                encoding="utf-8",
            )
            with self.assertRaises(PayloadVerificationError):
                load_and_verify_manifest(pdir)

            # 備份目錄是符號連結亦應拒絕
            bdir = agents / "backups"
            bdir.symlink_to(outside)
            with self.assertRaises(PolicyViolationError):
                write_restore_artifacts(
                    bdir / "installer-1.3.0-1",
                    backup_pairs=[],
                    agents_home=agents,
                    home_dir=home,
                )

    def test_tampered_backup_manifest_rejected_and_outside_files_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            (agents / "memory").mkdir(parents=True)
            outside = root / "outside.txt"
            outside.write_bytes(b"DO-NOT-TOUCH")

            target = agents / "scripts" / "memory_mcp_proxy.py"
            target.write_bytes(b"current")
            bdir = agents / "backups" / "installer-1.3.0-t1"
            (bdir / "scripts").mkdir(parents=True)
            bak = bdir / "scripts" / "memory_mcp_proxy.py"
            bak.write_bytes(b"previous")

            write_restore_artifacts(
                bdir,
                backup_pairs=[(bak, target)],
                agents_home=agents,
                home_dir=home,
            )

            # 竄改 backup_manifest.json 試圖寫入外部路徑
            tampered = {
                "version": 2,
                "restores": [{"backup": "scripts/memory_mcp_proxy.py", "scope": "home_dir", "target": "../outside.txt"}],
                "created_files": [],
                "created_dirs": [],
            }
            (bdir / "backup_manifest.json").write_text(json.dumps(tampered), encoding="utf-8")
            with self.assertRaises(BackupManifestError):
                restore_from_backup(bdir, agents_home=agents, home_dir=home, apply=True)
            self.assertEqual(outside.read_bytes(), b"DO-NOT-TOUCH")
            self.assertEqual(target.read_bytes(), b"current")


if __name__ == "__main__":
    unittest.main()
