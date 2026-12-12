"""測試連接埠隔離：本模組檔名排序最前，unittest discover 會最先匯入。

未設定 MEMORY_MCP_PROXY_PORT 時，指定一個當下空閒的本機連接埠作為假的預設連接埠，
讓所有未明確指定連接埠的測試（含其子行程，環境變數會繼承）不再觸及本機正式服務的 49210。
單獨執行某個測試檔時不會經過本模組；需要時請自行設定該環境變數。
"""
from __future__ import annotations

import os
import socket
import unittest


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


if not os.environ.get("MEMORY_MCP_PROXY_PORT", "").strip():
    os.environ["MEMORY_MCP_PROXY_PORT"] = str(_pick_free_port())


class TestPortIsolation(unittest.TestCase):
    def test_default_port_is_not_production(self) -> None:
        self.assertNotEqual(os.environ.get("MEMORY_MCP_PROXY_PORT"), "49210")

    def test_resolver_falls_back_to_49210_for_missing_or_invalid_env(self) -> None:
        import sys
        from pathlib import Path
        from unittest import mock
        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        from memory_installer import _resolve_default_port
        for val in (None, "", "abc", "0", "70000"):
            env = {k: v for k, v in os.environ.items() if k != "MEMORY_MCP_PROXY_PORT"}
            if val is not None:
                env["MEMORY_MCP_PROXY_PORT"] = val
            with mock.patch.dict(os.environ, env, clear=True):
                self.assertEqual(_resolve_default_port(), 49210, repr(val))
        with mock.patch.dict(os.environ, {"MEMORY_MCP_PROXY_PORT": "51234"}):
            self.assertEqual(_resolve_default_port(), 51234)
