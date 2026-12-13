"""記憶雙層隱私與憑證隔離守衛（第 1 層秘密阻斷/遮罩 + 第 2 層 Local-Only 隔離）。

English: two-layer privacy guard (secret blocking/masking and local-only isolation).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Optional, Tuple


_SENSITIVE_NORMALIZED = (
    "password", "passwd", "token", "secret", "apikey", "authorization", "cookie",
    "bearer", "privatekey", "rawinput", "rawoutput", "pem",
)

# 偵測實際憑證/金鑰格式（不依賴鍵名也能攔截）。
_SECRET_VALUE_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"AIza[0-9A-Za-z_-]{30,}"),
    re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}"),
    re.compile(r"\bgsk_[A-Za-z0-9_-]{16,}"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}"),
    re.compile(r"-----BEGIN\s+(?:[A-Z0-9 ]+\s+)?PRIVATE KEY-----"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{12,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
    re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|https?|ftp)://[^:\s/@]+:[^@\s]+@[^\s]+"),
)

_ENV_ASSIGNMENT_PATTERN = re.compile(
    r"(?i:\b([A-Z0-9_]*(?:API_KEY|AUTH_TOKEN|ACCESS_TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE_KEY)))=([^\s\"'<>()\[\]]{6,})"
    r"|"
    r"\b([A-Z0-9_]*(?:API_KEY|AUTH_TOKEN|ACCESS_TOKEN|SECRET|PASSWORD|PASSWD|PRIVATE_KEY))\s+=\s+([^\s\"'<>()\[\]]{6,})"
)

LOCAL_ONLY_TAGS = frozenset({
    "local_only", "local-only", "privacy:local", "sensitive:local",
    "no_hindsight", "no-hindsight", "private",
})

LOCAL_ONLY_MARKERS = (
    "[local_only]", "[local-only]", "#local-only", "#local_only",
    "#no-hindsight", "#no_hindsight",
)

DEFAULT_LOCAL_ONLY_PROJECTS = frozenset({
    "ssh_key", "agents_db", ".ssh", ".gnupg",
})

DEFAULT_POLICY_PATH = Path.home() / ".agents" / "memory" / "privacy_policy.json"


@dataclass(frozen=True)
class PrivacyPolicy:
    """從設定檔載入的 Local-Only 隔離政策。"""

    local_only_projects: Tuple[str, ...] = tuple(sorted(DEFAULT_LOCAL_ONLY_PROJECTS))
    local_only_path_substrings: Tuple[str, ...] = ("/ssh_key/", "/.ssh/", "/.gnupg/", "/agents_db/")
    local_only_keywords: Tuple[str, ...] = ()


@dataclass(frozen=True)
class PrivacyDecision:
    """決定記憶內容是否可送往遠端 Hindsight 的結果。"""

    allow_remote: bool
    layer: str
    reason: str
    sanitized_text: str


def _is_placeholder(value: str) -> bool:
    """排除 ${VAR} 或 [REDACTED...] 等非真實機密占位符。"""
    stripped = value.strip()
    return (
        stripped.startswith("${")
        or stripped.startswith("<")
        or stripped.startswith("[REDACTED")
        or stripped == "***"
    )


def contains_secret_pattern(text: str) -> bool:
    """僅以憑證/金鑰樣式檢查字串是否疑似包含機密（不含一般名詞折疊）。"""
    if not isinstance(text, str) or not text:
        return False
    for pattern in _SECRET_VALUE_PATTERNS:
        if pattern.search(text):
            return True
    for match in _ENV_ASSIGNMENT_PATTERN.finditer(text):
        val = match.group(2) if match.group(2) is not None else match.group(4)
        if val and not _is_placeholder(val):
            return True
    return False


def contains_sensitive_material(text: str) -> bool:
    """結合既有字詞折疊規則與憑證格式檢查，供 outbox Fail-Closed 使用。"""
    if not isinstance(text, str) or not text:
        return False
    normalized = re.sub(r"[\s_-]+", "", text.casefold())
    if any(marker in normalized for marker in _SENSITIVE_NORMALIZED):
        return True
    return contains_secret_pattern(text)


def redact_sensitive_text(text: str) -> Tuple[str, bool]:
    """將真實金鑰與憑證遮罩為 [REDACTED:SECRET]，回傳 (處理後文字, 是否有遮罩)。"""
    if not isinstance(text, str) or not text:
        return "", False
    updated = text
    redacted = False
    for pattern in _SECRET_VALUE_PATTERNS:
        replaced, count = pattern.subn("[REDACTED:SECRET]", updated)
        if count > 0:
            updated = replaced
            redacted = True

    def _replace_env(match: re.Match[str]) -> str:
        nonlocal redacted
        key = match.group(1) if match.group(1) is not None else match.group(3)
        val = match.group(2) if match.group(2) is not None else match.group(4)
        if not val or _is_placeholder(val):
            return match.group(0)
        redacted = True
        return f"{key}=[REDACTED:SECRET]"

    updated = _ENV_ASSIGNMENT_PATTERN.sub(_replace_env, updated)
    return updated, redacted


def load_privacy_policy(policy_path: Optional[Path] = None) -> PrivacyPolicy:
    """安全載入 Local-Only 隔離政策；檔案不存在或無效時回傳安全預設值。"""
    target = policy_path if policy_path is not None else DEFAULT_POLICY_PATH
    try:
        if not target.exists() or target.is_symlink() or not target.is_file():
            return PrivacyPolicy()
        if target.stat().st_size > 64 * 1024:
            return PrivacyPolicy()
        raw = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return PrivacyPolicy()

        def _clean_tuple(key: str, fallback: Tuple[str, ...]) -> Tuple[str, ...]:
            items = raw.get(key)
            if not isinstance(items, list):
                return fallback
            cleaned = [str(item).strip().casefold() for item in items if isinstance(item, str) and item.strip()]
            merged = list(fallback)
            for item in cleaned:
                if item not in merged:
                    merged.append(item)
            return tuple(merged)

        return PrivacyPolicy(
            local_only_projects=_clean_tuple("local_only_projects", PrivacyPolicy().local_only_projects),
            local_only_path_substrings=_clean_tuple("local_only_path_substrings", PrivacyPolicy().local_only_path_substrings),
            local_only_keywords=_clean_tuple("local_only_keywords", ()),
        )
    except (OSError, ValueError, TypeError):
        return PrivacyPolicy()


def is_local_only(
    *,
    tags: Iterable[str] = (),
    project_id: Optional[str] = None,
    cwd: Optional[str] = None,
    text: Optional[str] = None,
    policy: Optional[PrivacyPolicy] = None,
) -> Tuple[bool, str]:
    """判斷記憶是否屬於第 2 層 Local-Only（只寫本機 SQLite，不上傳 Hindsight）。"""
    active = policy if policy is not None else load_privacy_policy()

    for tag in tags:
        if isinstance(tag, str) and tag.strip().casefold() in LOCAL_ONLY_TAGS:
            return True, f"tag:{tag.strip()}"

    if isinstance(project_id, str) and project_id.strip().casefold() in active.local_only_projects:
        return True, f"project:{project_id.strip()}"

    if isinstance(cwd, str) and cwd.strip():
        cwd_norm = cwd.replace("\\", "/").casefold()
        for sub in active.local_only_path_substrings:
            if sub and sub in cwd_norm:
                return True, "path_policy"

    if isinstance(text, str) and text.strip():
        lowered = text.casefold()
        for marker in LOCAL_ONLY_MARKERS:
            if marker in lowered:
                return True, f"marker:{marker}"
        for keyword in active.local_only_keywords:
            if keyword and keyword in lowered:
                return True, "keyword_policy"

    return False, "ok"


def evaluate_privacy_policy(
    text: str,
    *,
    tags: Iterable[str] = (),
    project_id: Optional[str] = None,
    cwd: Optional[str] = None,
    policy: Optional[PrivacyPolicy] = None,
) -> PrivacyDecision:
    """同時執行第 1 層憑證遮罩/阻斷與第 2 層 Local-Only 路由判定。"""
    sanitized, had_secret = redact_sensitive_text(text)
    if had_secret:
        return PrivacyDecision(
            allow_remote=False,
            layer="layer1_secret_blocked",
            reason="detected_credential_or_secret",
            sanitized_text=sanitized,
        )

    local_only, reason = is_local_only(
        tags=tags, project_id=project_id, cwd=cwd, text=sanitized, policy=policy,
    )
    if local_only:
        return PrivacyDecision(
            allow_remote=False,
            layer="layer2_local_only",
            reason=reason,
            sanitized_text=sanitized,
        )

    return PrivacyDecision(
        allow_remote=True,
        layer="allow",
        reason="ok",
        sanitized_text=sanitized,
    )
