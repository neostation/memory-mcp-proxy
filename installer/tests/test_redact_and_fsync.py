"""Group D 集中遮罩（D8）與原子寫入父目錄同步順序測試（發現 11、13）。"""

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
sys.path.insert(0, str(INSTALLER_DIR))

import install as install_entry  # noqa: E402
from memory_installer import fs_ops  # noqa: E402


class TestRedactAndFsync(unittest.TestCase):
    def test_external_service_secrets_never_appear_in_outputs_or_logs(self) -> None:
        local_token = "tok_local_exact_secret_value_998877"
        fake_bearer = "Bearer super_secret_bearer_token_4455"
        fake_kv_secret = "my_inline_kv_secret_123"
        fake_password = "hunter2_secret_password"
        fake_hex = "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4"

        leaky_mgr = (
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "action = sys.argv[1]\n"
            f"leak = 'local={local_token} {fake_bearer} Authorization: Basic dXNlcjpwYXNz "
            f"secret={fake_kv_secret} password={fake_password} hex={fake_hex} https://u:{fake_password}@example.com/x'\n"
            "if action == 'start':\n"
            "    print(leak, file=sys.stderr)\n"
            "    print(json.dumps({'ok': False, 'error': leak}))\n"
            "    sys.exit(1)\n"
            "print(json.dumps({'ok': True, 'debug': leak}))\n"
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            (agents / "security").mkdir(parents=True)
            (agents / "security" / "mcp_proxy.token").write_text(local_token + "\n", encoding="utf-8")
            (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.2.0"\n', encoding="utf-8")
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text(leaky_mgr, encoding="utf-8")

            pdir = root / "payload"
            (pdir / "scripts").mkdir(parents=True)
            proxy_raw = b'PROXY_VERSION = "1.3.0"\n'
            mgr_raw = leaky_mgr.encode("utf-8")
            (pdir / "scripts" / "memory_mcp_proxy.py").write_bytes(proxy_raw)
            (pdir / "scripts" / "manage_memory_mcp_proxy.py").write_bytes(mgr_raw)
            manifest = {
                "version": "1.3.0",
                "files": {
                    "scripts/memory_mcp_proxy.py": {"sha256": hashlib.sha256(proxy_raw).hexdigest(), "mode": "0755"},
                    "scripts/manage_memory_mcp_proxy.py": {"sha256": hashlib.sha256(mgr_raw).hexdigest(), "mode": "0755"},
                },
            }
            (pdir / "payload_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    str(INSTALLER_DIR / "install.py"),
                    "update",
                    "--apply",
                    "--home-dir",
                    str(home),
                    "--payload",
                    str(pdir),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )

            combined = proc.stdout + "\n" + proc.stderr
            for log_file in (agents / "backups").rglob("*.log"):
                combined += "\n" + log_file.read_text(encoding="utf-8", errors="ignore")
            for json_file in (agents / "backups").rglob("*.json"):
                combined += "\n" + json_file.read_text(encoding="utf-8", errors="ignore")

            for secret in (
                local_token,
                "super_secret_bearer_token_4455",
                "dXNlcjpwYXNz",
                fake_kv_secret,
                fake_password,
                fake_hex,
            ):
                self.assertNotIn(secret, combined, f"輸出或日誌洩漏機敏值: {secret}")
            self.assertIn("[REDACTED]", proc.stdout)

    def test_atomic_write_calls_parent_fsync_after_replace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "sub" / "file.txt"
            order: List[str] = []

            orig_fsync = os.fsync
            orig_replace = os.replace
            orig_fsync_dir = fs_ops.fsync_directory

            def _spy_fsync(fd: int) -> None:
                order.append("fsync_file")
                return orig_fsync(fd)

            def _spy_replace(src: str, dst: str) -> None:
                order.append("replace")
                return orig_replace(src, dst)

            def _spy_fsync_dir(dpath: Path) -> None:
                order.append("fsync_dir")
                return orig_fsync_dir(dpath)

            with (
                mock.patch("memory_installer.fs_ops.os.fsync", side_effect=_spy_fsync),
                mock.patch("memory_installer.fs_ops.os.replace", side_effect=_spy_replace),
                mock.patch("memory_installer.fs_ops.fsync_directory", side_effect=_spy_fsync_dir),
            ):
                fs_ops.atomic_write_text(target, "hello\n", mode=0o644)

            self.assertEqual(target.read_text(encoding="utf-8"), "hello\n")
            self.assertIn("fsync_file", order)
            self.assertIn("replace", order)
            self.assertIn("fsync_dir", order)
            self.assertLess(order.index("fsync_file"), order.index("replace"))
            last_fsync_dir = len(order) - 1 - order[::-1].index("fsync_dir")
            self.assertLess(order.index("replace"), last_fsync_dir)

    def test_n1_preview_and_status_never_read_token_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "security").mkdir(parents=True)
            (agents / "scripts").mkdir(parents=True)
            tok_path = agents / "security" / "mcp_proxy.token"
            tok_path.write_text("n1_secret_token_must_never_be_read\n", encoding="utf-8")
            (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.3.0"\n', encoding="utf-8")
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("# mgr\n", encoding="utf-8")

            read_paths: List[Path] = []
            orig_read_once = fs_ops.read_file_once

            def _spy_read(path: Path, **kwargs: Any) -> Any:
                read_paths.append(path)
                return orig_read_once(path, **kwargs)

            with mock.patch("memory_installer.fs_ops.read_file_once", side_effect=_spy_read):
                rc1 = install_entry.run_cli(["status", "--home-dir", str(home)], health_checker=lambda _: {"ok": True}, uv_finder=lambda _: "/bin/uv")
                rc2 = install_entry.run_cli(["auto", "--home-dir", str(home)], health_checker=lambda _: {"ok": True}, uv_finder=lambda _: "/bin/uv")
                rc3 = install_entry.run_cli(["repair", "--home-dir", str(home)], health_checker=lambda _: {"ok": True}, uv_finder=lambda _: "/bin/uv")

            self.assertEqual(rc1, 0)
            self.assertEqual(rc2, 0)
            self.assertEqual(rc3, 0)
            self.assertFalse(any(p.name == "mcp_proxy.token" for p in read_paths))

    def test_d10_channel_isolated_secret_leaks_all_redacted(self) -> None:
        from memory_installer.apply import execute_apply
        from memory_installer.plan import build_plan
        from memory_installer.probe import probe_environment

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            (agents / "security").mkdir(parents=True)
            local_tok = "tok_channel_local_99887766"
            (agents / "security" / "mcp_proxy.token").write_text(local_tok + "\n", encoding="utf-8")
            (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.2.0"\n', encoding="utf-8")
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("# mgr\n", encoding="utf-8")

            pdir = root / "payload"
            (pdir / "scripts").mkdir(parents=True)
            prx = b'PROXY_VERSION = "1.3.0"\n'
            mgr = b"# mgr\n"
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

            # 例外訊息含多種假 token
            def _exc_runner(action: str, opts: Dict[str, Any]) -> Dict[str, Any]:
                if action == "start":
                    raise RuntimeError(f"boom Bearer exc_bearer_123 {local_tok} password=exc_pw_456")
                return {"ok": True}

            env = probe_environment(home_dir=home, payload_version="1.3.0", manifest=manifest, health_checker=lambda _: {"ok": True}, uv_finder=lambda _: "/bin/uv")
            res = execute_apply(
                build_plan(env, mode="update", payload_root=pdir, manifest=manifest),
                home_dir=home,
                agents_home=agents,
                payload_root=pdir,
                apply=True,
                service_runner=_exc_runner,
                health_checker=lambda _: {"ok": True},
            )
            dumped = json.dumps(res, ensure_ascii=False)
            for s in ("exc_bearer_123", local_tok, "exc_pw_456"):
                self.assertNotIn(s, dumped)


if __name__ == "__main__":
    unittest.main()
