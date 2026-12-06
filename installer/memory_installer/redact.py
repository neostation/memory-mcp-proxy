"""集中式機敏資訊遮罩模組（D8：本機 token 集合＋通用樣式＋外部輸出截斷）。"""

from __future__ import annotations
from .policy import is_link_or_reparse

from pathlib import Path
import re
from typing import Any, Iterable, List, Optional, Sequence, Tuple

from .fs_ops import read_file_once

REDACTED = "[REDACTED]"
DEFAULT_EXTERNAL_OUTPUT_LIMIT = 1024

_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{4,}")
_AUTH_HEADER_RE = re.compile(r"(?im)^(\s*Authorization\s*:\s*)(.+)$")
_AUTH_INLINE_RE = re.compile(
    r"(?i)(authorization\s*[:=]\s*)(?:(?:Bearer|Basic|Token)\s+)?(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
_KV_SECRET_RE = re.compile(
    r"(?i)\b(token|secret|secret_key|key_secret|password|passwd|api_key|apikey|access_token|refresh_token|private_key)\b(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)
_URL_CRED_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s@]+@)([^\s]+)")
_PREFIX_SECRET_RE = re.compile(
    r"\b(?:AIza[0-9A-Za-z_-]{16,}|sk-[0-9A-Za-z_-]{16,}|ghp_[0-9A-Za-z]{16,}|xox[baprs]-[0-9A-Za-z-]{10,}|AKIA[0-9A-Z]{12,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,})\b"
)
_HEX_TOKEN_RE = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_BASE64_LONG_RE = re.compile(
    r"(?<![A-Za-z0-9+/=._-])(?=[A-Za-z0-9+/]*[A-Z])(?=[A-Za-z0-9+/]*[0-9])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=._-])"
)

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


def collect_local_secrets(agents_home: Optional[Path]) -> Tuple[str, ...]:
    """僅在需要呼叫外部程式或套用時才延遲讀取本機 token 檔至記憶體，絕不輸出。"""
    if agents_home is None:
        return ()
    secrets_found: List[str] = []
    tok_path = agents_home / "security" / "mcp_proxy.token"
    if tok_path.is_file() and not is_link_or_reparse(tok_path):
        try:
            raw_bytes, _ = read_file_once(tok_path, anchor=agents_home)
            raw = raw_bytes.decode("utf-8", errors="ignore").strip()
            if len(raw) >= 4:
                secrets_found.append(raw)
        except Exception:
            pass
    return tuple(secrets_found)


def redact_text(
    text: str,
    *,
    known_secrets: Iterable[str] = (),
    agents_home: Optional[Path] = None,
) -> str:
    """遮罩字串中的本機 token、Bearer、授權標頭、賦值密鑰、URL 憑證與長十六進位/Base64 片段。"""
    if not text:
        return text
    out = text
    all_secrets = list(known_secrets) + list(collect_local_secrets(agents_home))
    for secret in all_secrets:
        if secret and len(secret) >= 4 and secret in out:
            out = out.replace(secret, REDACTED)
    out = _BEARER_RE.sub(f"Bearer {REDACTED}", out)
    out = _AUTH_HEADER_RE.sub(rf"\1{REDACTED}", out)
    out = _AUTH_INLINE_RE.sub(rf"\1{REDACTED}", out)
    out = _KV_SECRET_RE.sub(rf"\1\2{REDACTED}", out)
    out = _URL_CRED_RE.sub(r"\1[REDACTED]@\3", out)
    out = _PREFIX_SECRET_RE.sub(REDACTED, out)
    out = _HEX_TOKEN_RE.sub(REDACTED, out)
    out = _BASE64_LONG_RE.sub(REDACTED, out)
    return out


def redact_external_output(
    text: str,
    *,
    known_secrets: Iterable[str] = (),
    agents_home: Optional[Path] = None,
    max_len: int = DEFAULT_EXTERNAL_OUTPUT_LIMIT,
) -> str:
    """遮罩外部程式輸出並截斷至合理長度。"""
    cleaned = redact_text(text, known_secrets=known_secrets, agents_home=agents_home)
    if max_len > 0 and len(cleaned) > max_len:
        return cleaned[:max_len] + "...[truncated]"
    return cleaned


def redact_mapping(
    value: Any,
    *,
    known_secrets: Sequence[str] = (),
    agents_home: Optional[Path] = None,
) -> Any:
    """遞迴遮罩 dict / list / str 中的機敏資訊。"""
    combined_secrets = tuple(known_secrets) + collect_local_secrets(agents_home)
    if isinstance(value, str):
        return redact_text(value, known_secrets=combined_secrets)
    if isinstance(value, dict):
        cleaned = {}
        for k, v in value.items():
            key_str = str(k)
            if key_str.lower() in SENSITIVE_KEY_NAMES and v not in (None, "", False):
                cleaned[k] = REDACTED
            else:
                cleaned[k] = redact_mapping(v, known_secrets=combined_secrets)
        return cleaned
    if isinstance(value, list):
        return [redact_mapping(item, known_secrets=combined_secrets) for item in value]
    if isinstance(value, tuple):
        return [redact_mapping(item, known_secrets=combined_secrets) for item in value]
    return value
