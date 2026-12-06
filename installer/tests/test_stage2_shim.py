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
            sub_env = {
                k: v for k, v in os.environ.items()
                if k.upper() in ("SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP")
            }
            sub_env.update({
                "HOME": str(home),
                "USERPROFILE": str(home),
                "PATH": "" if os.name == "nt" else "/usr/bin:/bin",
                "PYTHONUTF8": "1",
                "INST01_DISABLE_CLAUDE_CLI": "1",
            })
            create = subprocess.run(
                [sys.executable, str(INSTALLER_DIR / "install.py"), "shim", "--apply", "--home-dir", str(home), "--platform", "posix"],
                env=sub_env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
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

            # 4) 使用者改過內容後移除被拒，再以 --replace-shim 備份並覆蓋測試 D33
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

            # 5) 以 --replace-shim 套用覆蓋，再移除會還原回使用者改過的那份內容
            fix = subprocess.run(
                [sys.executable, str(INSTALLER_DIR / "install.py"), "shim", "--apply", "--replace-shim", "--home-dir", str(home), "--platform", "posix"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(fix.returncode, 0, fix.stderr)
            self.assertTrue((agents / "backups" / "installer_shim_state.json").is_file())
            self.assertFalse((agents / "conf").exists())

            rm_restore = subprocess.run(
                [sys.executable, str(INSTALLER_DIR / "install.py"), "shim", "--remove", "--apply", "--home-dir", str(home), "--platform", "posix"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(rm_restore.returncode, 0, rm_restore.stderr)
            self.assertEqual(json.loads(rm_restore.stdout)["status"], "restored_backup")
            self.assertEqual(shim_file.read_text(encoding="utf-8"), "#!/bin/sh\necho user modified\n")

    def test_d33_no_overwrite_user_file_replace_backup_and_restore_on_remove(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            bin_dir = home / ".local" / "bin"
            bin_dir.mkdir(parents=True)
            shim_file = bin_dir / "memory-installer"
            orig_bytes = b"#!/bin/sh\necho custom-user-tool\n"
            shim_file.write_bytes(orig_bytes)
            if os.name != "nt":
                shim_file.chmod(0o700)

            # 1) 無狀態記錄且內容不同：預覽與套用皆預設拒絕（exit_code=2），原檔位元組不變
            for extra in ([], ["--apply"]):
                p = subprocess.run(
                    [sys.executable, str(INSTALLER_DIR / "install.py"), "shim", *extra, "--home-dir", str(home), "--platform", "posix"],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
                )
                self.assertEqual(p.returncode, 2, extra)
                self.assertEqual(shim_file.read_bytes(), orig_bytes)

            # 2) 明確 --replace-shim：先備份原檔再寫入
            rep = subprocess.run(
                [sys.executable, str(INSTALLER_DIR / "install.py"), "shim", "--apply", "--replace-shim", "--home-dir", str(home), "--platform", "posix"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
            )
            self.assertEqual(rep.returncode, 0, rep.stderr)
            rep_json = json.loads(rep.stdout)
            self.assertEqual(rep_json["status"], "replaced")
            bak_path = Path(rep_json["backup_path"])
            self.assertTrue(bak_path.is_file())
            self.assertEqual(bak_path.read_bytes(), orig_bytes)

            # 3) 移除捷徑時還原備份原檔（含位元組與權限）
            rm = subprocess.run(
                [sys.executable, str(INSTALLER_DIR / "install.py"), "shim", "--remove", "--apply", "--home-dir", str(home), "--platform", "posix"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
            )
            self.assertEqual(rm.returncode, 0, rm.stderr)
            self.assertEqual(json.loads(rm.stdout)["status"], "restored_backup")
            self.assertEqual(shim_file.read_bytes(), orig_bytes)
            if os.name != "nt":
                self.assertEqual(shim_file.stat().st_mode & 0o777, 0o700)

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
            self.assertIn("找不到 uv", text)
            self.assertIn("exit /b 2", text)
            self.assertNotIn("py -3", text)

    def test_d61_posix_shim_missing_uv_prints_hint_and_exits_2(self) -> None:
        """D61：POSIX 墊片在未偵測到 uv 時於 stderr 輸出安裝 uv 提示並以結束碼 2 退出。"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            (home / ".agents" / "scripts").mkdir(parents=True)
            (home / ".agents" / "scripts" / "memory_install.py").write_text("print('ok')\n", encoding="utf-8")
            create = subprocess.run(
                [sys.executable, str(INSTALLER_DIR / "install.py"), "shim", "--apply", "--home-dir", str(home), "--platform", "posix"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
            )
            self.assertEqual(create.returncode, 0, create.stderr)
            shim_file = home / ".local" / "bin" / "memory-installer"
            text = shim_file.read_text(encoding="utf-8")
            self.assertIn("找不到 uv", text)
            self.assertIn("exit 2", text)
            if os.name != "nt":
                empty_bin = root / "empty_bin"
                empty_bin.mkdir()
                proc = subprocess.run(
                    ["/bin/sh", str(shim_file)],
                    env={"HOME": str(home), "PATH": str(empty_bin)},
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=False,
                )
                self.assertEqual(proc.returncode, 2)
                self.assertIn("uv", proc.stderr)
                self.assertIn("找不到 uv", proc.stderr)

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
