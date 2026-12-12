from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

INSTALLER_ROOT = Path(__file__).resolve().parents[1]
if str(INSTALLER_ROOT) not in sys.path:
    sys.path.insert(0, str(INSTALLER_ROOT))

from memory_installer.apply import execute_apply  # noqa: E402
from memory_installer.plan import build_plan  # noqa: E402


def _make_payload(payload_root: Path) -> tuple[dict, str]:
    (payload_root / "scripts").mkdir(parents=True, exist_ok=True)
    proxy_bytes = b"print('proxy v1.3.0')\n"
    mgr_bytes = b"print('mgr v1.3.0')\n"
    (payload_root / "scripts" / "memory_mcp_proxy.py").write_bytes(proxy_bytes)
    (payload_root / "scripts" / "manage_memory_mcp_proxy.py").write_bytes(mgr_bytes)
    proxy_sha = hashlib.sha256(proxy_bytes).hexdigest()
    manifest = {
        "version": "1.3.0",
        "source_commit": "0000000",
        "files": {
            "scripts/memory_mcp_proxy.py": {
                "sha256": proxy_sha,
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
    return manifest, proxy_sha


class TestInst07CodeFingerprint(unittest.TestCase):
    def _run_update(self, health_payload: dict) -> dict:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            (agents / "scripts" / "memory_mcp_proxy.py").write_bytes(b"old\n")
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_bytes(b"old\n")
            (agents / "security").mkdir(parents=True)
            (agents / "security" / "mcp_proxy.token").write_text(("0" * 64) + "\n", encoding="utf-8")
            payload_root = Path(tmp) / "payload"
            manifest, _ = _make_payload(payload_root)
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
            return execute_apply(
                plan,
                home_dir=home,
                agents_home=agents,
                payload_root=payload_root,
                apply=True,
                port=49210,
                selected_clients=[],
                service_runner=lambda a, o: {"ok": True},
                health_checker=lambda p: health_payload,
            )

    def test_fingerprint_match_succeeds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _, sha = _make_payload(Path(tmp) / "p")
        res = self._run_update({"ok": True, "version": "1.3.0", "code_sha256": sha})
        self.assertTrue(res["ok"], res)

    def test_same_version_different_fingerprint_fails_and_rolls_back(self) -> None:
        res = self._run_update({"ok": True, "version": "1.3.0", "code_sha256": "deadbeef" * 8})
        self.assertFalse(res["ok"])
        self.assertTrue(res["rolled_back"])
        self.assertIn("程式碼指紋", res["error"])

    def test_missing_fingerprint_in_health_fails_and_rolls_back(self) -> None:
        res = self._run_update({"ok": True, "version": "1.3.0"})
        self.assertFalse(res["ok"])
        self.assertTrue(res["rolled_back"])
        self.assertIn("code_sha256", res["error"])


if __name__ == "__main__":
    unittest.main()
