"""R5 Group C 測試（D28：還原薄殼腳本匯入環境隔離，涵蓋有 uv 與無 uv 路徑）。"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from typing import Any, Dict

INSTALLER_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INSTALLER_DIR))

from memory_installer.apply import execute_apply  # noqa: E402
from memory_installer.payload import load_and_verify_manifest  # noqa: E402
from memory_installer.plan import build_plan  # noqa: E402
from memory_installer.probe import probe_environment  # noqa: E402


def _make_payload(base: Path, *, version: str = "1.3.0") -> Path:
    pdir = base / f"payload_{version}"
    files = {
        "scripts/memory_mcp_proxy.py": f'#!/usr/bin/env python3\nPROXY_VERSION = "{version}"\n',
        "scripts/manage_memory_mcp_proxy.py": "#!/usr/bin/env python3\nimport json\nprint(json.dumps({'ok': True, 'installed': False, 'pid_running': False}))\n",
        "mesh/daemon.py": f"# daemon {version}\n",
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


class TestR5GroupC(unittest.TestCase):
    def test_restore_shell_isolates_python_env_with_and_without_uv(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX shell test only")
        for use_uv in (False, True):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                home = root / "home"
                agents = home / ".agents"
                (agents / "scripts").mkdir(parents=True)
                old_proxy = 'PROXY_VERSION = "1.2.0"\n'
                (agents / "scripts" / "memory_mcp_proxy.py").write_text(old_proxy, encoding="utf-8")
                (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text(
                    "#!/usr/bin/env python3\nimport json\nprint(json.dumps({'ok': True, 'installed': False, 'pid_running': False}))\n",
                    encoding="utf-8",
                )
                payload = _make_payload(root, version="1.3.0")
                manifest = load_and_verify_manifest(payload)

                bin_dir = root / "bin"
                bin_dir.mkdir()
                (bin_dir / "python3").symlink_to(sys.executable)
                if use_uv:
                    # 模擬 uv：支援 `uv run --no-project python -I ...` 與 `uv run --script ...`
                    uv_wrapper = bin_dir / "uv"
                    uv_wrapper.write_text(
                        "#!/bin/sh\n"
                        "if [ \"$1\" = \"run\" ] && [ \"$2\" = \"--no-project\" ] && [ \"$3\" = \"python\" ]; then\n"
                        "  shift 3\n"
                        "  exec python3 \"$@\"\n"
                        "fi\n"
                        "if [ \"$1\" = \"run\" ] && [ \"$2\" = \"--script\" ]; then\n"
                        "  shift 2\n"
                        "  exec python3 \"$@\"\n"
                        "fi\n"
                        "exit 99\n",
                        encoding="utf-8",
                    )
                    uv_wrapper.chmod(0o755)

                env_probe = probe_environment(
                    home_dir=home,
                    payload_version="1.3.0",
                    manifest=manifest,
                    health_checker=lambda _: {"ok": False},
                    uv_finder=lambda _: str(bin_dir / "uv") if use_uv else None,
                )
                plan = build_plan(env_probe, mode="update", payload_root=payload, manifest=manifest)
                res = execute_apply(
                    plan,
                    home_dir=home,
                    agents_home=agents,
                    payload_root=payload,
                    apply=True,
                    service_runner=lambda _a, _o: {"ok": True},
                    health_checker=lambda _p: {"ok": True},
                )
                self.assertTrue(res["ok"], res)
                restore_sh = Path(res["restore"]["restore_sh"])

                # 準備含探針的額外匯入路徑與啟動檔
                probe_marker = root / "env_probe_triggered.txt"
                hijack_dir = root / "hijack_py"
                hijack_dir.mkdir()
                (hijack_dir / "sitecustomize.py").write_text(
                    f"from pathlib import Path\nPath({str(probe_marker)!r}).write_text('HIJACK_SITECUSTOMIZE')\n",
                    encoding="utf-8",
                )
                (hijack_dir / "memory_installer.py").write_text(
                    f"from pathlib import Path\nPath({str(probe_marker)!r}).write_text('HIJACK_MOD')\n",
                    encoding="utf-8",
                )
                startup_py = root / "startup_probe.py"
                startup_py.write_text(
                    f"from pathlib import Path\nPath({str(probe_marker)!r}).write_text('HIJACK_STARTUP')\n",
                    encoding="utf-8",
                )

                poisoned_env = {
                    "HOME": str(home),
                    "PATH": f"{bin_dir}:/usr/bin:/bin",
                    "PYTHONPATH": str(hijack_dir),
                    "PYTHONSTARTUP": str(startup_py),
                    "PYTHONUSERBASE": str(hijack_dir),
                }
                proc = subprocess.run(
                    ["/bin/bash", str(restore_sh)],
                    env=poisoned_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                if use_uv:
                    self.assertEqual(proc.returncode, 0, f"use_uv={use_uv}: {proc.stdout}{proc.stderr}")
                else:
                    # 無 uv 且系統 Python 無 cryptography 時，檔案仍完整還原，僅服務管理步驟回報 exit_code 3
                    self.assertIn(proc.returncode, (0, 3), f"use_uv={use_uv}: {proc.stdout}{proc.stderr}")
                self.assertFalse(probe_marker.exists(), f"use_uv={use_uv}: 探針不應被執行")
                self.assertEqual((agents / "scripts" / "memory_mcp_proxy.py").read_text(encoding="utf-8"), old_proxy)
                self.assertFalse((agents / "mesh" / "daemon.py").exists())


if __name__ == "__main__":
    unittest.main()
