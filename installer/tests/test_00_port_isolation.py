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

# 安裝器訊息語言固定為正體中文：測試比對中文訊息，不受執行環境 LANG 影響
os.environ.setdefault("MEMORY_INSTALLER_LANG", "zh-TW")

# LINUX-01：部分測試為子行程自行組出全新環境變數（不繼承 os.environ），上面的設定帶不進去，
# 子行程會回到預設 49210 而觸及本機正式服務。凡明確傳入 env 卻缺少該變數者，於此統一補上。
import subprocess as _subprocess

_orig_popen_init = _subprocess.Popen.__init__


def _popen_init_with_port(self, *args, **kwargs):
    env = kwargs.get("env")
    if env is not None and "MEMORY_MCP_PROXY_PORT" not in env:
        env = dict(env)
        env["MEMORY_MCP_PROXY_PORT"] = os.environ["MEMORY_MCP_PROXY_PORT"]
        kwargs["env"] = env
    if env is not None and "MEMORY_INSTALLER_LANG" not in env:
        env = dict(env)
        env["MEMORY_INSTALLER_LANG"] = os.environ["MEMORY_INSTALLER_LANG"]
        kwargs["env"] = env
    _orig_popen_init(self, *args, **kwargs)


if not getattr(_subprocess.Popen.__init__, "_port_isolation", False):
    _popen_init_with_port._port_isolation = True  # type: ignore[attr-defined]
    _subprocess.Popen.__init__ = _popen_init_with_port  # type: ignore[method-assign]


class TestPortIsolation(unittest.TestCase):
    def test_default_port_is_not_production(self) -> None:
        self.assertNotEqual(os.environ.get("MEMORY_MCP_PROXY_PORT"), "49210")

    def test_explicit_env_subprocess_inherits_fake_port(self) -> None:
        import sys
        out = _subprocess.run([sys.executable, "-c", "import os;print(os.environ.get('MEMORY_MCP_PROXY_PORT',''))"],
                              env={"PATH": os.environ.get("PATH", "")}, capture_output=True, text=True, check=True).stdout.strip()
        self.assertEqual(out, os.environ["MEMORY_MCP_PROXY_PORT"])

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
