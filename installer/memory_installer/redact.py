"""集中式機敏資訊遮罩模組（確保輸出與日誌絕不出現 token 或金鑰）。"""

from __future__ import annotations

import re
from typing import Any, Iterable, Sequence

REDACTED = "[REDACTED]"

_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{6,}")
_URL_CRED_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@]+@)([^\s]+)")
_PREFIX_SECRET_RE = re.compile(
    r"\b(?:AIza[0-9A-Za-z_-]{16,}|sk-[0-9A-Za-z_-]{16,}|ghp_[0-9A-Za-z]{16,}|xox[baprs]-[0-9A-Za-z-]{10,}|AKIA[0-9A-Z]{12,})\b"
)
_HEX_TOKEN_RE = re.compile(r"\b[0-9a-fA-F]{48,}\b")

SENSITIVE_KEY_NAMES = frozenset({
    "token",
    "secret",
    "secret_key",
    "key_secret",
    "password",
    "passwd",
    "authorization",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "private_key",
    "raw_key",
})


def redact_text(text: str, *, known_secrets: Iterable[str] = ()) -> str:
    """遮罩字串中的 Bearer token、URL 憑證、常見 API 金鑰與已知密鑰值。"""
    if not text:
        return text
    out = text
    for secret in known_secrets:
        if secret and len(secret) >= 4 and secret in out:
            out = out.replace(secret, REDACTED)
    out = _BEARER_RE.sub(f"Bearer {REDACTED}", out)
    out = _URL_CRED_RE.sub(r"\1[REDACTED]@\3", out)
    out = _PREFIX_SECRET_RE.sub(REDACTED, out)
    out = _HEX_TOKEN_RE.sub(REDACTED, out)
    return out


def redact_mapping(value: Any, *, known_secrets: Sequence[str] = ()) -> Any:
    """遞迴遮罩 dict / list / str 中的機敏資訊。"""
    if isinstance(value, str):
        return redact_text(value, known_secrets=known_secrets)
    if isinstance(value, dict):
        cleaned = {}
        for k, v in value.items():
            key_str = str(k)
            if key_str.lower() in SENSITIVE_KEY_NAMES and v not in (None, "", False):
                cleaned[k] = REDACTED
            else:
                cleaned[k] = redact_mapping(v, known_secrets=known_secrets)
        return cleaned
    if isinstance(value, list):
        return [redact_mapping(item, known_secrets=known_secrets) for item in value]
    if isinstance(value, tuple):
        return [redact_mapping(item, known_secrets=known_secrets) for item in value]
    return value
