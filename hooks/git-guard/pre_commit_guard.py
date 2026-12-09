#!/usr/bin/env python3
"""提交前敏感資訊守門（pre-commit）。

用途：阻擋金鑰、憑證、.env、日誌、快取、資料庫等不該進版控的內容。
輸入：git 暫存區（只看「即將提交」的內容）；選用 ~/.agents/security/*.token 的真值比對。
輸出：命中時列出「檔案與規則」（絕不印出命中的密鑰內容），結束碼 1 拒絕提交；否則 0。
失敗處理：守門程式自己出錯時 fail-closed（拒絕提交並說明），避免靜默放行。
驗證：scripts/test_git_guard.py。
還原／停用：git commit --no-verify（單次）；或移除 core.hooksPath 設定（見 scripts/install_git_guard.py）。
單行放行：該行加上註記 guard:allow（僅限確認為假值的測試資料）。
"""
from __future__ import annotations

import fnmatch
import os
import re
import subprocess
import sys
from pathlib import Path

# 與全域 agentignore 對齊的危險檔名（以檔名或路徑片段比對）；.env.example 例外
NAME_RULES = [
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "*id_rsa*", "*id_ed25519*",
    "*.token", "*.db", "*.db-*", "*.sqlite", "*.sqlite3", "*.sql.gz", "*.dump",
    "*backup*.sql", "*dump*.sql", "*.bak", "*.old", "*.orig", "*.tmp", "*~", "*.log",
]
NAME_ALLOW = [".env.example"]
DIR_RULES = ["secrets", "credentials", ".aws", ".ssh", "logs", "log", ".cache",
             "node_modules", "__pycache__", ".venv", "venv", ".pytest_cache"]
# 名稱含 token/secret 的非原始碼檔案
SOFT_NAME = re.compile(r"token|secret", re.I)
SOFT_ALLOW_EXT = (".py", ".md", ".sh", ".ps1", ".json", ".txt", ".toml")

CONTENT_RULES = [
    ("私鑰區塊", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----\s*\S{40,}")),
    ("AWS 存取金鑰", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub 權杖", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("API 金鑰(sk-)", re.compile(r"\bsk-[A-Za-z0-9_-]{24,}\b")),
    ("Slack 權杖", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API 金鑰", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Bearer 權杖", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{32,}={0,2}")),
]
FAKE_HINT = re.compile(r"dummy|fake|example|placeholder|xxxx|0000|test|verysecret|abcdefghij|1234567890", re.I)
ALLOW_MARK = "guard:allow"
MAX_BYTES = 2_000_000


def git(*args: str) -> bytes:
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def staged_files() -> list[str]:
    out = git("diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z")
    return [p for p in out.decode("utf-8", "surrogateescape").split("\0") if p]


def name_violation(path: str) -> str | None:
    p = Path(path)
    if p.name in NAME_ALLOW:
        return None
    for pat in NAME_RULES:
        if fnmatch.fnmatch(p.name, pat):
            return f"危險檔名（{pat}）"
    for part in p.parts[:-1]:
        if part in DIR_RULES:
            return f"危險目錄（{part}/）"
    if SOFT_NAME.search(p.name) and not p.name.lower().endswith(SOFT_ALLOW_EXT):
        return "檔名含 token/secret"
    return None


def local_secret_values() -> list[str]:
    """讀本機 token 真值，僅用於比對；絕不輸出。"""
    vals: list[str] = []
    d = Path(os.environ.get("HOME", "~")).expanduser() / ".agents" / "security"
    if d.is_dir():
        for f in d.glob("*.token"):
            try:
                v = f.read_text(encoding="utf-8").strip()
            except (OSError, UnicodeDecodeError):  # 非 UTF-8 的 token 檔不得讓守門崩潰
                continue
            if len(v) >= 16:
                vals.append(v)
    return vals


def content_violations(path: str, secrets: list[str]) -> list[str]:
    try:
        blob = git("show", f":{path}")
    except subprocess.CalledProcessError:
        return []
    if len(blob) > MAX_BYTES or b"\0" in blob[:4096]:
        return []
    text = blob.decode("utf-8", "replace")
    hits: list[str] = []
    for no, line in enumerate(text.splitlines(), 1):
        if ALLOW_MARK in line:
            continue
        for label, rx in CONTENT_RULES:
            m = rx.search(line)
            if m and not FAKE_HINT.search(m.group(0)):
                hits.append(f"第 {no} 行：{label}")
        for v in secrets:
            if v in line:
                hits.append(f"第 {no} 行：命中本機 token 真值")
    # 私鑰區塊可能跨行
    if re.search(r"-----BEGIN [A-Z ]*PRIVATE KEY-----\s*\n[A-Za-z0-9+/=\s]{60,}", text) \
            and not any("私鑰" in h for h in hits) and ALLOW_MARK not in text:
        hits.append("私鑰區塊（跨行）")
    return hits


def run() -> int:
    problems: list[str] = []
    secrets = local_secret_values()
    for path in staged_files():
        why = name_violation(path)
        if why:
            problems.append(f"{path}：{why}")
        for h in content_violations(path, secrets):
            problems.append(f"{path}：{h}")
    if problems:
        print("提交被擋下：偵測到疑似敏感資訊或不該版控的檔案（內容已隱藏）", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        print("處置：移出暫存區（git restore --staged <檔>）並加入 .gitignore；"
              "確認為假值的測試資料可在該行加註記 guard:allow。", file=sys.stderr)
        return 1
    return 0


def main() -> int:
    try:
        return run()
    except Exception as exc:  # fail-closed
        print(f"守門程式自身錯誤，為安全起見拒絕提交：{type(exc).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
