"""Group A 安全邊界測試（D1 白名單／保護清單、D2 逐段符號連結檢查、發現 7 備份清冊驗證）。"""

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

INSTALLER_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INSTALLER_DIR))

from memory_installer import fs_ops  # noqa: E402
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

    def test_single_read_buffer_prevents_toctou_source_swap_and_syncs_backups(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.2.0"\n', encoding="utf-8")
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("# old\n", encoding="utf-8")

            pdir = root / "payload"
            (pdir / "scripts").mkdir(parents=True)
            proxy_bytes = b'#!/usr/bin/env python3\nPROXY_VERSION = "1.3.0"\n'
            mgr_bytes = b"#!/usr/bin/env python3\n# new mgr\n"
            (pdir / "scripts" / "memory_mcp_proxy.py").write_bytes(proxy_bytes)
            (pdir / "scripts" / "manage_memory_mcp_proxy.py").write_bytes(mgr_bytes)
            manifest = {
                "version": "1.3.0",
                "files": {
                    "scripts/memory_mcp_proxy.py": {"sha256": hashlib.sha256(proxy_bytes).hexdigest(), "mode": "0755"},
                    "scripts/manage_memory_mcp_proxy.py": {"sha256": hashlib.sha256(mgr_bytes).hexdigest(), "mode": "0755"},
                },
            }
            (pdir / "payload_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

            orig_read_once = fs_ops.read_file_once
            fsync_dirs: list[str] = []
            orig_fsync_dir = fs_ops.fsync_directory

            def _swap_after_read(path: Path, **kwargs):  # type: ignore[no-untyped-def]
                res = orig_read_once(path, **kwargs)
                if path == pdir / "scripts" / "memory_mcp_proxy.py":
                    path.write_bytes(b"EVIL-SWAPPED-AFTER-VERIFY")
                return res

            def _spy_fsync_dir(dpath: Path) -> None:
                fsync_dirs.append(str(dpath))
                return orig_fsync_dir(dpath)

            env = probe_environment(home_dir=home, payload_version="1.3.0", manifest=manifest, health_checker=lambda _: {"ok": True}, uv_finder=lambda _: "/bin/uv")
            with (
                mock.patch("memory_installer.payload.read_file_once", side_effect=_swap_after_read),
                mock.patch("memory_installer.fs_ops.fsync_directory", side_effect=_spy_fsync_dir),
            ):
                res = execute_apply(
                    build_plan(env, mode="update", payload_root=pdir, manifest=manifest),
                    home_dir=home,
                    agents_home=agents,
                    payload_root=pdir,
                    apply=True,
                    service_runner=lambda a, o: {"ok": True},
                    health_checker=lambda p: {"ok": True},
                    wait_health_seconds=0.1,
                )
            self.assertTrue(res["ok"])
            self.assertEqual((agents / "scripts" / "memory_mcp_proxy.py").read_bytes(), proxy_bytes)
            self.assertTrue(any("backups" in d for d in fsync_dirs))

    def test_raw_symlink_home_and_payload_parent_rejected_before_resolve(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX symlink test")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_dir = root / "real"
            real_dir.mkdir()
            sym_home = root / "sym_home"
            sym_home.symlink_to(real_dir)

            rc = subprocess.run(
                [sys.executable, str(INSTALLER_DIR / "install.py"), "status", "--home-dir", str(sym_home)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(rc.returncode, 2)

            sym_parent = root / "sym_parent"
            sym_parent.symlink_to(real_dir)
            (real_dir / "payload").mkdir()
            rc2 = subprocess.run(
                [
                    sys.executable,
                    str(INSTALLER_DIR / "install.py"),
                    "status",
                    "--home-dir",
                    str(real_dir),
                    "--payload",
                    str(sym_parent / "payload"),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(rc2.returncode, 1)

    def test_d11_restore_trust_model_rejects_home_scope_db_tampered_backup_and_preserves_modified_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "memory").mkdir(parents=True)
            (agents / "security").mkdir(parents=True)
            (agents / "scripts").mkdir(parents=True)
            db_file = agents / "memory" / "memory.db"
            db_file.write_bytes(b"KEEP-DB-INTACT")

            target = agents / "scripts" / "memory_mcp_proxy.py"
            target.write_bytes(b"current-proxy")
            bdir = agents / "backups" / "installer-1.3.0-d11"
            (bdir / "scripts").mkdir(parents=True)
            bak = bdir / "scripts" / "memory_mcp_proxy.py"
            bak.write_bytes(b"old-proxy")

            # 1. 夾具把 memory.db 放進 home_dir 範圍的 created_files 並重算清冊雜湊 -> 必須拒絕且位元組不變
            evil_manifest = {
                "version": 2,
                "service_was_installed": False,
                "service_was_running": False,
                "service_installed_by_tx": False,
                "restores": [],
                "created_files": [{"scope": "home_dir", "target": ".agents/memory/memory.db"}],
                "created_dirs": [],
                "dir_modes": [],
            }
            evil_bytes = (json.dumps(evil_manifest, indent=2) + "\n").encode("utf-8")
            (bdir / "backup_manifest.json").write_bytes(evil_bytes)
            (bdir / "backup_manifest.sha256").write_text(hashlib.sha256(evil_bytes).hexdigest() + "\n", encoding="utf-8")
            with self.assertRaises(BackupManifestError):
                restore_from_backup(bdir, agents_home=agents, home_dir=home, apply=True)
            self.assertEqual(db_file.read_bytes(), b"KEEP-DB-INTACT")

            # 2. 備份檔內容被竄改（即使清冊雜湊仍一致）-> 必須拒絕
            valid_artifacts = write_restore_artifacts(
                bdir,
                backup_pairs=[(bak, target)],
                agents_home=agents,
                home_dir=home,
            )
            bak.write_bytes(b"TAMPERED-BACKUP-CONTENT")
            with self.assertRaises(BackupManifestError):
                restore_from_backup(bdir, agents_home=agents, home_dir=home, apply=True)
            self.assertEqual(target.read_bytes(), b"current-proxy")

            # 3. 新建 token 在使用者修改後不被刪除
            bak.write_bytes(b"old-proxy")
            tok = agents / "security" / "mcp_proxy.token"
            tok.write_text("initial-generated-token\n", encoding="utf-8")
            write_restore_artifacts(
                bdir,
                backup_pairs=[(bak, target)],
                created_files=[tok],
                agents_home=agents,
                home_dir=home,
            )
            # 使用者事後修改了 token
            tok.write_text("user-rotated-token\n", encoding="utf-8")
            res = restore_from_backup(bdir, agents_home=agents, home_dir=home, apply=True)
            self.assertTrue(res["ok"])
            self.assertEqual(target.read_bytes(), b"old-proxy")
            self.assertTrue(tok.exists())
            self.assertEqual(tok.read_text(encoding="utf-8"), "user-rotated-token\n")


if __name__ == "__main__":
    unittest.main()
