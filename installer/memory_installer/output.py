"""D10 單一對外輸出出口（所有 CLI 標準輸出與標準錯誤一律經遮罩後輸出）。"""

from __future__ import annotations

import json
from pathlib import Path
import sys
from typing import Any, Dict, Optional, TextIO

from .redact import redact_mapping


def emit_json(
    payload: Dict[str, Any],
    *,
    stream: Optional[TextIO] = None,
    agents_home: Optional[Path] = None,
    load_local_token: bool = False,
) -> str:
    """遮罩後輸出 JSON 至指定串流（預覽與狀態預設不讀取本機 token 檔）。"""
    target_stream = stream or sys.stdout
    secret_home = agents_home if load_local_token else None
    cleaned = redact_mapping(payload, agents_home=secret_home)
    rendered = json.dumps(cleaned, ensure_ascii=False, indent=2)
    target_stream.write(rendered + "\n")
    target_stream.flush()
    return rendered
