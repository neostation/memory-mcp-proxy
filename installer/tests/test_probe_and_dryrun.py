"""Group C 探測、ok 嚴格定義（D6）與真正入口程序預設唯讀測試（發現 8、9）。"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from typing import Any, Dict, Tuple

INSTALLER_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INSTALLER_DIR))

from memory_installer.apply import execute_apply  # noqa: E402
from memory_installer.payload import load_and_verify_manifest  # noqa: E402
from memory_installer.plan import build_plan  # noqa: E402
from memory_installer.probe import probe_environment  # noqa: E402


def _full_fs_snapshot(root: Path) -> Dict[str, Tuple[str, str, int]]:
    """完整記錄每個路徑的類型與內容雜湊、目錄、符號連結目標與權限。"""
    snap: Dict[str, Tuple[str, str, int]] = {}
    for p in sorted(root.rglob("*")):
        rel = p.relative_to(root).as_posix()
        st = p.lstat()
        perm = st.st_mode & 0o777
        if p.is_symlink():
            snap[rel] = ("symlink", os.readlink(p), perm)
        elif p.is_dir():
            snap[rel] = ("dir", "", perm)
        else:
            snap[rel] = ("file", hashlib.sha256(p.read_bytes()).hexdigest(), perm)
    return snap


def _make_payload(base: Path, *, version: str = "1.3.0") -> Path:
    pdir = base / "payload"
    files = {
        "scripts/memory_mcp_proxy.py": f'#!/usr/bin/env python3\nPROXY_VERSION = "{version}"\n',
        "scripts/manage_memory_mcp_proxy.py": "#!/usr/bin/env python3\n# mgr\n",
        "mesh/daemon.py": "# daemon\n",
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


class TestProbeAndDryRun(unittest.TestCase):
    def test_real_entry_subprocess_all_modes_dry_run_preserve_exact_fs_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "memory").mkdir(parents=True)
            (agents / "conf").mkdir(parents=True)
            (agents / "scripts").mkdir(parents=True)
            (agents / "memory" / "memory.db").write_bytes(b"db-bytes")
            (agents / "conf" / "home.key").write_bytes(b"key-bytes")
            if os.name != "nt":
                os.chmod(agents / "conf", 0o700)
                os.chmod(agents / "conf" / "home.key", 0o600)
                (agents / "link_marker").symlink_to("memory/memory.db")

            payload = _make_payload(root, version="1.3.0")
            before = _full_fs_snapshot(home)

            for mode in ("auto", "new", "upgrade", "update", "repair", "ok", "restore", "status"):
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(INSTALLER_DIR / "install.py"),
                        mode,
                        "--home-dir",
                        str(home),
                        "--payload",
                        str(payload),
                    ],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, f"mode={mode} stderr={proc.stderr} stdout={proc.stdout}")

            after = _full_fs_snapshot(home)
            self.assertEqual(before, after)

    def test_indeterminate_when_version_unparseable_health_fails_or_hash_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            payload = _make_payload(root, version="1.3.0")
            manifest = load_and_verify_manifest(payload)
            shutil.copytree(payload, agents)
            (agents / "payload_manifest.json").unlink()

            # 1. 健康檢查失敗 -> indeterminate（不可為 ok）
            env_bad_health = probe_environment(
                home_dir=home,
                payload_version="1.3.0",
                manifest=manifest,
                health_checker=lambda _: {"ok": False, "error": "down"},
                uv_finder=lambda _: "/bin/uv",
            )
            self.assertEqual(env_bad_health["recommended_mode"], "indeterminate")

            # auto --apply 遇 indeterminate 不得套用（exit_code 2）
            res = execute_apply(
                build_plan(env_bad_health, mode="auto", payload_root=payload, manifest=manifest),
                home_dir=home,
                agents_home=agents,
                payload_root=payload,
                apply=True,
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["exit_code"], 2)

            # 2. 版本無法解析 -> indeterminate
            (agents / "scripts" / "memory_mcp_proxy.py").write_text("# no version string\n", encoding="utf-8")
            env_no_ver = probe_environment(
                home_dir=home,
                payload_version="1.3.0",
                manifest=manifest,
                health_checker=lambda _: {"ok": True},
                uv_finder=lambda _: "/bin/uv",
            )
            self.assertEqual(env_no_ver["recommended_mode"], "indeterminate")

            # 3. 檔案雜湊與清冊不符 -> indeterminate
            (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.3.0"\n', encoding="utf-8")
            (agents / "mesh" / "daemon.py").write_text("# tampered\n", encoding="utf-8")
            env_mismatch = probe_environment(
                home_dir=home,
                payload_version="1.3.0",
                manifest=manifest,
                health_checker=lambda _: {"ok": True},
                uv_finder=lambda _: "/bin/uv",
            )
            self.assertEqual(env_mismatch["recommended_mode"], "indeterminate")

            # 4. 已安裝版本高於清冊版本（疑似降版）-> indeterminate，auto --apply 不得套用
            (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.4.0"\n', encoding="utf-8")
            env_newer = probe_environment(
                home_dir=home,
                payload_version="1.3.0",
                manifest=manifest,
                health_checker=lambda _: {"ok": True},
                uv_finder=lambda _: "/bin/uv",
            )
            self.assertEqual(env_newer["recommended_mode"], "indeterminate")

            # 5. 全部符合才為 ok，且附帶客戶端尚未檢查說明
            (agents / "scripts" / "memory_mcp_proxy.py").write_bytes((payload / "scripts" / "memory_mcp_proxy.py").read_bytes())
            (agents / "mesh" / "daemon.py").write_bytes((payload / "mesh" / "daemon.py").read_bytes())
            env_ok = probe_environment(
                home_dir=home,
                payload_version="1.3.0",
                manifest=manifest,
                health_checker=lambda _: {"ok": True, "version": "1.3.0"},
                uv_finder=lambda _: "/bin/uv",
            )
            self.assertEqual(env_ok["recommended_mode"], "ok")
            self.assertIn("客戶端接線尚未檢查", env_ok["clients_note"])


if __name__ == "__main__":
    unittest.main()
