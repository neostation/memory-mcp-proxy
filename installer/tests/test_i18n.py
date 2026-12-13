"""安裝器顯示語言：判斷順序、--lang 覆寫、英文輸出不含中文提示。"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

INSTALLER_DIR = Path(__file__).resolve().parents[1]
if str(INSTALLER_DIR) not in sys.path:
    sys.path.insert(0, str(INSTALLER_DIR))

from memory_installer import i18n  # noqa: E402


class TestDetect(unittest.TestCase):
    def tearDown(self) -> None:
        i18n.reset_cache()

    def _detect(self, env, platform="linux"):
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(i18n.sys, "platform", platform):
            return i18n.detect_language()

    def test_env_override_wins(self) -> None:
        self.assertEqual(self._detect({"MEMORY_INSTALLER_LANG": "zh-TW", "LANG": "en_US.UTF-8"}), "zh")
        self.assertEqual(self._detect({"MEMORY_INSTALLER_LANG": "en", "LANG": "zh_TW.UTF-8"}), "en")

    def test_linux_uses_locale_and_defaults_to_english(self) -> None:
        self.assertEqual(self._detect({"LANG": "zh_TW.UTF-8"}), "zh")
        self.assertEqual(self._detect({"LC_ALL": "zh_CN.UTF-8", "LANG": "en_US.UTF-8"}), "zh")
        self.assertEqual(self._detect({"LANG": "C"}), "en")
        self.assertEqual(self._detect({}), "en")

    def test_macos_prefers_system_language_over_lc_all(self) -> None:
        with mock.patch.object(i18n, "_macos_first_language", return_value="zh"):
            self.assertEqual(self._detect({"LC_ALL": "en_US.UTF-8"}, platform="darwin"), "zh")
        with mock.patch.object(i18n, "_macos_first_language", return_value=None):
            self.assertEqual(self._detect({"LANG": "zh_TW.UTF-8"}, platform="darwin"), "zh")

    def test_tr_and_set_language(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            i18n.set_language("en")
            self.assertEqual(i18n.tr("中", "en"), "en")
            i18n.set_language("zh-TW")
            self.assertEqual(i18n.tr("中", "en"), "中")


class TestCliLanguage(unittest.TestCase):
    def _run(self, *args: str) -> subprocess.CompletedProcess:
        env = {k: v for k, v in os.environ.items() if k != "MEMORY_INSTALLER_LANG"}
        env["MEMORY_INSTALLER_LANG"] = ""
        return subprocess.run([sys.executable, str(INSTALLER_DIR / "install.py"), *args],
                              stdin=subprocess.DEVNULL, capture_output=True, text=True, env=env, check=False)

    def test_lang_flag_switches_help_and_messages(self) -> None:
        en = self._run("--help", "--lang", "en")
        self.assertIn("Actually write and apply changes", en.stdout)
        self.assertNotIn("實際寫入", en.stdout)
        zh = self._run("--help", "--lang=zh-TW")
        self.assertIn("實際寫入", zh.stdout)
        with tempfile.TemporaryDirectory() as tmp:
            r = self._run("hindsight", "--hindsight-action", "setup", "--home-dir", tmp, "--apply", "--lang", "en")
            self.assertEqual(r.returncode, 2)
            self.assertIn("interactive terminal", r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
