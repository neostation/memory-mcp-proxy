"""INST-03：建置期與打包期洩漏掃描器（只用標準函式庫）。"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Optional

DANGEROUS_FILENAMES = frozenset({"local_paths.json", "hindsight.json"})
DANGEROUS_EXTENSIONS = (".key", ".pem", ".token", ".db", ".log")
DANGEROUS_DIRS = frozenset({"backups", "security"})

SECRET_PATTERNS = (
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("bearer_token", re.compile(r"Bearer\s+[A-Za-z0-9\-_\.]{24,}")),
    ("openai_or_gh_token", re.compile(r"\b(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{20,})\b")),
)

HOME_PATH_RE = re.compile(r"(?:/Users/|/home/|C:\\Users\\)([A-Za-z0-9._-]+)")
SAFE_PLACEHOLDER_USERS = frozenset({"dummy", "fake", "example", "user", "alice", "bob", "test", "your_user", "<user>"})


def is_dangerous_path(rel_posix: str) -> Optional[str]:
    parts = [p for p in rel_posix.replace("\\", "/").split("/") if p]
    if not parts:
        return None
    name = parts[-1]
    if name in DANGEROUS_FILENAMES or name.startswith(".env"):
        return f"dangerous_filename:{name}"
    if any(name.endswith(ext) for ext in DANGEROUS_EXTENSIONS):
        return f"dangerous_extension:{name}"
    if any(d in DANGEROUS_DIRS for d in parts[:-1]):
        if parts[0] == "security" and name.endswith(".py"):
            return None
        return f"dangerous_dir:{rel_posix}"
    return None


def scan_text_content(
    rel_posix: str,
    text: str,
    *,
    extra_pii: Optional[list[str]] = None,
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    pii_list = list(extra_pii or [])
    env_pii = os.environ.get("MEMORY_INSTALLER_PII_STRINGS", "")
    if env_pii.strip():
        pii_list.extend([s.strip() for s in env_pii.split(",") if s.strip()])

    for lineno, line in enumerate(text.splitlines(), start=1):
        if "leak-scan: allow" in line:
            continue
        for rule_name, pat in SECRET_PATTERNS:
            if pat.search(line):
                findings.append({"path": rel_posix, "line": str(lineno), "rule": rule_name})
        for m in HOME_PATH_RE.finditer(line):
            user = m.group(1).lower()
            if not any(user.startswith(p) for p in SAFE_PLACEHOLDER_USERS):
                findings.append({"path": rel_posix, "line": str(lineno), "rule": f"home_path:{m.group(1)}"})
        for pii in pii_list:
            if pii and pii in line:
                findings.append({"path": rel_posix, "line": str(lineno), "rule": "env_pii_match"})
    return findings


def scan_tree(root: Path, *, extra_pii: Optional[list[str]] = None) -> list[dict[str, str]]:
    """掃描指定目錄樹，回傳所有命中的洩漏風險項目。"""
    findings: list[dict[str, str]] = []
    if not root.exists():
        return findings
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(root).as_posix()
        danger = is_dangerous_path(rel)
        if danger:
            findings.append({"path": rel, "line": "0", "rule": danger})
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        findings.extend(scan_text_content(rel, text, extra_pii=extra_pii))
    return findings
