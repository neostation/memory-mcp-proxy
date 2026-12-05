"""階段 2 乙：指令捷徑（D30）與入口同步部署（I11）測試。"""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from typing import Any, Dict

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALLER_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INSTALLER_DIR))
sys.path.insert(0, str(INSTALLER_DIR / "tools"))

import build_payload  # noqa: E402


def _load_daemon_portable_checker():
    """唯讀解析 mesh/daemon.py 的 _is_portable_rel_path（不修改該檔、不觸發 cryptography 匯入）。"""
    src = (REPO_ROOT / "mesh" / "daemon.py").read_text(encoding="utf-8")
    tree = ast.parse(src)
    wanted_assigns = {
        "_PORTABLE_TOP_FILES",
        "_PORTABLE_PREFIX_DIRS",
        "_PORTABLE_MEMORY_FILES",
        "_PORTABLE_ALLOWED_SUFFIXES",
        "_EXCLUDED_FILENAMES",
        "_EXCLUDED_REL_PATHS",
    }
    wanted_funcs = {"_is_excluded_part", "_is_portable_rel_path"}
    selected = []
    for node in tree.body:
        if isinstance(node, ast.Assign):
            targets = {t.id for t in node.targets if isinstance(t, ast.Name)}
            if targets & wanted_assigns:
                selected.append(node)
        elif isinstance(node, ast.FunctionDef) and node.name in wanted_funcs:
            selected.append(node)
    mod = ast.Module(body=selected, type_ignores=[])
    ns: Dict[str, Any] = {"Path": Path}
    exec(compile(mod, str(REPO_ROOT / "mesh" / "daemon.py"), "exec"), ns)
    return ns["_is_portable_rel_path"]


class TestStage2Shim(unittest.TestCase):
    def test_shim_create_idempotent_modify_refuse_and_remove_via_cli(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            home.mkdir()
            agents = home / ".agents"

            # 1) 預設乾跑不建立檔案
            dry = subprocess.run(
                [sys.executable, str(INSTALLER_DIR / "install.py"), "shim", "--home-dir", str(home), "--platform", "posix"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(dry.returncode, 0, dry.stderr)
            self.assertFalse((home / ".local" / "bin" / "memory-installer").exists())

            # 2) 目錄不存在時套用建立，並回傳 PATH 建議
            create = subprocess.run(
                [sys.executable, str(INSTALLER_DIR / "install.py"), "shim", "--apply", "--home-dir", str(home), "--platform", "posix"],
                env={"HOME": str(home), "PATH": "/usr/bin:/bin"},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(create.returncode, 0, create.stderr)
            c_json = json.loads(create.stdout)
            self.assertEqual(c_json["status"], "created")
            self.assertIn("PATH", c_json["path_advice"] or "")
            shim_file = home / ".local" / "bin" / "memory-installer"
            self.assertTrue(shim_file.is_file())
            content = shim_file.read_text(encoding="utf-8")
            self.assertIn("memory_install.py", content)
            self.assertIn("uv run --script", content)
            self.assertNotIn("mcp_proxy.token", content)
            if os.name != "nt":
                self.assertEqual(shim_file.stat().st_mode & 0o777, 0o755)

            # 3) 重複建立相同內容為 unchanged
            again = subprocess.run(
                [sys.executable, str(INSTALLER_DIR / "install.py"), "shim", "--apply", "--home-dir", str(home), "--platform", "posix"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(again.returncode, 0, again.stderr)
            self.assertEqual(json.loads(again.stdout)["status"], "unchanged")

            # 4) 使用者改過內容後移除被拒
            shim_file.write_text("#!/bin/sh\necho user modified\n", encoding="utf-8")
            refuse_rm = subprocess.run(
                [sys.executable, str(INSTALLER_DIR / "install.py"), "shim", "--remove", "--apply", "--home-dir", str(home), "--platform", "posix"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(refuse_rm.returncode, 2)
            self.assertTrue(shim_file.is_file())

            # 5) 恢復原始內容（再次套用）後可正常移除，且狀態檔位於 backups 下
            fix = subprocess.run(
                [sys.executable, str(INSTALLER_DIR / "install.py"), "shim", "--apply", "--home-dir", str(home), "--platform", "posix"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(fix.returncode, 0, fix.stderr)
            self.assertTrue((agents / "backups" / "installer_shim_state.json").is_file())
            self.assertFalse((agents / "conf").exists())

            rm_ok = subprocess.run(
                [sys.executable, str(INSTALLER_DIR / "install.py"), "shim", "--remove", "--apply", "--home-dir", str(home), "--platform", "posix"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(rm_ok.returncode, 0, rm_ok.stderr)
            self.assertEqual(json.loads(rm_ok.stdout)["status"], "removed")
            self.assertFalse(shim_file.exists())

    def test_windows_shim_static_content(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            home.mkdir()
            win_create = subprocess.run(
                [sys.executable, str(INSTALLER_DIR / "install.py"), "shim", "--apply", "--home-dir", str(home), "--platform", "win32"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(win_create.returncode, 0, win_create.stderr)
            cmd_file = home / ".local" / "bin" / "memory-installer.cmd"
            self.assertTrue(cmd_file.is_file())
            text = cmd_file.read_text(encoding="utf-8")
            self.assertIn("memory_install.py", text)
            self.assertIn("uv run --script", text)
            self.assertIn("%USERPROFILE%", text)

    def test_i11_deployed_installer_files_are_portable_for_mesh_sync(self) -> None:
        """I11：以 mesh/daemon.py 的 _is_portable_rel_path 斷言所有部署到 scripts/ 的安裝器檔案皆可被同步。"""
        is_portable = _load_daemon_portable_checker()
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "payload"
            build_payload.build_payload(
                repo_root=REPO_ROOT,
                commit_ref="HEAD",
                output_dir=out_dir,
                include_installer=True,
            )
            manifest = json.loads((out_dir / "payload_manifest.json").read_text(encoding="utf-8"))
            installer_rels = [
                rel for rel in manifest["files"].keys()
                if rel in ("scripts/memory_install.py", "scripts/memory_install.ps1") or rel.startswith("scripts/memory_installer/")
            ]
            self.assertIn("scripts/memory_install.py", installer_rels)
            self.assertIn("scripts/memory_install.ps1", installer_rels)
            self.assertTrue(any(r.startswith("scripts/memory_installer/") for r in installer_rels))
            for rel in installer_rels:
                self.assertTrue(is_portable(rel), f"部署檔案 {rel} 未通過 _is_portable_rel_path 檢查")
                self.assertNotIn("__pycache__", rel)
                self.assertFalse(rel.endswith((".pyc", ".bak", ".log")))


if __name__ == "__main__":
    unittest.main()
