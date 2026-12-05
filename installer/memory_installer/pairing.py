"""配對引導介面（第 2 輪實作；第 1 輪負責拒絕命令列明文密鑰參數）。"""

from __future__ import annotations

from typing import Sequence

FORBIDDEN_SECRET_FLAGS = (
    "--secret",
    "--key-secret",
    "--token",
    "--raw-key",
)


def assert_no_cli_secret_flags(argv: Sequence[str]) -> None:
    """命令列禁止直接傳入密鑰或 token 值，只允許 --key-file <路徑>。"""
    for arg in argv:
        flag = arg.split("=", 1)[0]
        if flag in FORBIDDEN_SECRET_FLAGS:
            raise ValueError(f"安全限制：禁止於命令列傳入 {flag} 明文密鑰，請改用 --key-file <路徑>")
