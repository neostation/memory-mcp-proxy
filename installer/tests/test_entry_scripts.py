"""測試入口腳本 install.py / install.sh / install.ps1（涵蓋 D7、I6、I8 與部署更名佈局）。"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

INSTALLER_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = INSTALLER_DIR.parent
sys.path.insert(0, str(INSTALLER_DIR))
sys.path.insert(0, str(INSTALLER_DIR / "tools"))

import build_payload  # noqa: E402
import install as install_entry  # noqa: E402


class TestEntryScripts(unittest.TestCase):
    def test_i6_cli_rejects_secret_flags(self) -> None:
        for flag in ("--secret", "--key-secret", "--token", "--raw-key"):
            rc = install_entry.run_cli([flag, "dummy-secret-value"])
            self.assertEqual(rc, 2)

    def test_d7_service_apply_without_uv_exits_2_and_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            rc = install_entry.run_cli(
                ["new", "--apply", "--home-dir", str(home)],
                uv_finder=lambda _: None,
            )
            self.assertEqual(rc, 2)
            self.assertFalse((home / ".agents").exists())

    def test_d7_status_and_dry_run_without_uv_succeed_with_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            rc_status = install_entry.run_cli(
                ["status", "--home-dir", str(home)],
                uv_finder=lambda _: None,
            )
            self.assertEqual(rc_status, 0)
            rc_dry = install_entry.run_cli(
                ["new", "--home-dir", str(home)],
                uv_finder=lambda _: None,
            )
            self.assertEqual(rc_dry, 0)

    def test_i8_install_sh_missing_uv_and_python_exits_2_non_interactive(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX shell test only")
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            empty_bin = Path(tmp) / "empty_bin"
            empty_bin.mkdir()
            env = {
                "HOME": str(home),
                "PATH": str(empty_bin),
            }
            proc = subprocess.run(
                ["/bin/bash", str(INSTALLER_DIR / "install.sh"), "status"],
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("uv", proc.stderr)

    def test_d7_install_sh_falls_back_to_python_when_uv_missing(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX shell test only")
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            py_dir = Path(tmp) / "py_only_bin"
            py_dir.mkdir()
            (py_dir / "python3").symlink_to(sys.executable)
            env = {
                "HOME": str(home),
                "PATH": f"{py_dir}:/usr/bin:/bin",
            }
            proc = subprocess.run(
                ["/bin/bash", str(INSTALLER_DIR / "install.sh"), "status", "--home-dir", str(home)],
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            parsed = json.loads(proc.stdout)
            self.assertEqual(parsed["mode"], "status")

    def test_deployed_renamed_layout_with_built_payload(self) -> None:
        if os.name == "nt":
            self.skipTest("POSIX shell test only")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            home.mkdir()
            out_payload = root / "payload"
            build_payload.build_payload(
                repo_root=REPO_ROOT,
                commit_ref="HEAD",
                output_dir=out_payload,
                include_installer=True,
            )
            deployed_scripts = out_payload / "scripts"
            shutil.copy2(str(INSTALLER_DIR / "install.sh"), str(deployed_scripts / "install.sh"))

            py_dir = root / "py_only_bin"
            py_dir.mkdir()
            (py_dir / "python3").symlink_to(sys.executable)
            env = {
                "HOME": str(home),
                "PATH": f"{py_dir}:/usr/bin:/bin",
            }
            proc = subprocess.run(
                ["/bin/bash", str(deployed_scripts / "install.sh"), "status", "--home-dir", str(home)],
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            parsed = json.loads(proc.stdout)
            self.assertTrue(parsed["ok"])

    def test_install_ps1_static_contract(self) -> None:
        ps1_text = (INSTALLER_DIR / "install.ps1").read_text(encoding="utf-8")
        self.assertIn("install.py", ps1_text)
        self.assertIn("memory_install.py", ps1_text)
        self.assertIn("Find-Python311", ps1_text)
        self.assertIn("exit 2", ps1_text)
        self.assertIn("InstallUv", ps1_text)


if __name__ == "__main__":
    unittest.main()
