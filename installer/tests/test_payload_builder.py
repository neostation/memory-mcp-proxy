"""測試 installer/tools/build_payload.py 與 payload_manifest.json 驗證。"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

INSTALLER_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = INSTALLER_DIR.parent
sys.path.insert(0, str(INSTALLER_DIR))
sys.path.insert(0, str(INSTALLER_DIR / "tools"))

import build_payload  # noqa: E402
from memory_installer.payload import PayloadVerificationError, load_and_verify_manifest  # noqa: E402


class TestPayloadBuilder(unittest.TestCase):
    def test_whitelist_mapping_excludes_sensitive_and_tests(self) -> None:
        self.assertEqual(build_payload.map_whitelist_path("scripts/memory_mcp_proxy.py"), "scripts/memory_mcp_proxy.py")
        self.assertEqual(build_payload.map_whitelist_path("scripts/manage_memory_mcp_proxy.py"), "scripts/manage_memory_mcp_proxy.py")
        self.assertEqual(build_payload.map_whitelist_path("scripts/journal_compact.py"), "scripts/journal_compact.py")
        self.assertEqual(build_payload.map_whitelist_path("memory/compaction.py"), "memory/compaction.py")
        self.assertEqual(build_payload.map_whitelist_path("mesh/daemon.py"), "mesh/daemon.py")
        self.assertEqual(
            build_payload.map_whitelist_path("memory/hindsight_client/common.py"),
            "memory/hindsight_client/common.py",
        )
        self.assertEqual(build_payload.map_whitelist_path("security/pairing.py"), "security/pairing.py")
        self.assertEqual(build_payload.map_whitelist_path("installer/install.py"), "scripts/memory_install.py")
        self.assertEqual(build_payload.map_whitelist_path("installer/install.ps1"), "scripts/memory_install.ps1")

        for excluded in (
            "agentignore",
            ".agentignore",
            "conf/home.key",
            "security/mcp_proxy.token",
            "scripts/test_memory_mcp_proxy.py",
            "scripts/bench_memory.py",
            "mesh/__pycache__/daemon.cpython-311.pyc",
            "scripts/memory_gateway_hub.py",
            "scripts/perf_diag_report.py",
        ):
            self.assertIsNone(build_payload.map_whitelist_path(excluded), f"不應納入白名單: {excluded}")

    def test_manifest_verification_detects_tamper_and_missing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdir = Path(tmp) / "payload"
            (pdir / "scripts").mkdir(parents=True)
            proxy_file = pdir / "scripts" / "memory_mcp_proxy.py"
            proxy_file.write_text('PROXY_VERSION = "1.3.0"\n', encoding="utf-8")
            mgr_file = pdir / "scripts" / "manage_memory_mcp_proxy.py"
            mgr_file.write_text("# manager\n", encoding="utf-8")

            manifest = {
                "version": "1.3.0",
                "source_commit": "deadbeef",
                "files": {
                    "scripts/memory_mcp_proxy.py": {
                        "sha256": hashlib.sha256(proxy_file.read_bytes()).hexdigest(),
                        "size": proxy_file.stat().st_size,
                        "mode": "0755",
                    },
                    "scripts/manage_memory_mcp_proxy.py": {
                        "sha256": hashlib.sha256(mgr_file.read_bytes()).hexdigest(),
                        "size": mgr_file.stat().st_size,
                        "mode": "0755",
                    },
                },
            }
            (pdir / "payload_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            verified = load_and_verify_manifest(pdir)
            self.assertEqual(verified["version"], "1.3.0")

            # 竄改檔案應立即中止
            proxy_file.write_text("tampered\n", encoding="utf-8")
            with self.assertRaises(PayloadVerificationError):
                load_and_verify_manifest(pdir)

            # 缺檔應立即中止
            proxy_file.unlink()
            with self.assertRaises(PayloadVerificationError):
                load_and_verify_manifest(pdir)


if __name__ == "__main__":
    unittest.main()
