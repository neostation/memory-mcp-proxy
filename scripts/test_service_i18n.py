"""服務端訊息雙語：語言判斷、同步進度文字在中英文下都正確，語言模組缺席時維持中文。"""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent


def _load_i18n():
    spec = importlib.util.spec_from_file_location("svc_i18n_under_test", ROOT / "memory" / "i18n.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


class TestServiceLanguage(unittest.TestCase):
    def test_detection_order(self) -> None:
        i18n = _load_i18n()
        with mock.patch.dict(os.environ, {"MEMORY_MCP_LANG": "en", "MEMORY_INSTALLER_LANG": "zh-TW"}, clear=True):
            self.assertEqual(i18n.detect_language(), "en")
        with mock.patch.dict(os.environ, {"MEMORY_INSTALLER_LANG": "zh-TW"}, clear=True):
            self.assertEqual(i18n.detect_language(), "zh")
        with mock.patch.dict(os.environ, {"LANG": "zh_TW.UTF-8"}, clear=True), mock.patch.object(i18n.sys, "platform", "linux"):
            self.assertEqual(i18n.detect_language(), "zh")
        with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(i18n.sys, "platform", "linux"):
            self.assertEqual(i18n.detect_language(), "en")

    def _render(self, lang: str) -> str:
        code = (
            "import sys; sys.path.insert(0, sys.argv[1]);"
            "from scripts import memory_mcp_proxy as p;"
            "r={'group':'home','synced_peers':[{'fingerprint':'ABCD1234','ip':'10.0.0.9','stats':{}}],'failed_peers':[]};"
            "print(p.render_sync_progress(r)); print(p.render_sync_progress(None))"
        )
        env = {**os.environ, "MEMORY_MCP_LANG": lang, "MEMORY_INSTALLER_LANG": lang}
        return subprocess.run([sys.executable, "-c", code, str(ROOT)], capture_output=True, text=True,
                              env=env, check=True).stdout

    def test_progress_text_in_both_languages(self) -> None:
        zh = self._render("zh-TW")
        self.assertIn("記憶同步進度（群組 home）", zh)
        self.assertIn("對端 ABCD1234", zh)
        self.assertIn("記憶同步進度：無資料", zh)
        en = self._render("en")
        self.assertIn("Memory sync progress (group home)", en)
        self.assertIn("Peer ABCD1234", en)
        self.assertIn("Memory sync progress: no data", en)
        self.assertNotIn("記憶同步進度", en)

    def test_missing_i18n_module_falls_back_to_chinese(self) -> None:
        sys.path.insert(0, str(ROOT))
        try:
            from scripts import memory_mcp_proxy as proxy
            with mock.patch("importlib.util.spec_from_file_location", return_value=None):
                fallback = proxy._load_i18n_tr()
            self.assertEqual(fallback("中", "en"), "中")
        finally:
            sys.path.remove(str(ROOT))


if __name__ == "__main__":
    unittest.main()
