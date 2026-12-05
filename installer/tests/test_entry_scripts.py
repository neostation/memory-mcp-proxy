"""測試入口腳本 install.py / install.sh（涵蓋 I6 命令列拒絕密鑰、I8 缺 uv 不下載且結束碼 2）。"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

INSTALLER_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INSTALLER_DIR))

import install as install_entry  # noqa: E402


class TestEntryScripts(unittest.TestCase):
    def test_i6_cli_rejects_secret_flags(self) -> None:
        for flag in ("--secret", "--key-secret", "--token", "--raw-key"):
            rc = install_entry.run_cli([flag, "dummy-secret-value"])
            self.assertEqual(rc, 2)

    def test_i8_require_uv_exits_2_without_downloading(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            home.mkdir()
            rc = install_entry.run_cli(
                ["status", "--home-dir", str(home), "--require-uv"],
                uv_finder=lambda _: None,
            )
            self.assertEqual(rc, 2)

    def test_i8_install_sh_missing_uv_exits_2_non_interactive(self) -> None:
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


if __name__ == "__main__":
    unittest.main()
