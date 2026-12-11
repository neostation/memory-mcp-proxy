#!/usr/bin/env python3
"""安裝／移除 git 提交守門（全域 core.hooksPath）。

用途：把 hooks/git-guard/ 部署到 ~/.agents/hooks/git-guard/（該目錄屬 mesh 可攜同步範圍，
      其他設備會自動收到檔案），並在「本機」啟用 core.hooksPath。啟用是各設備本機的 git 設定，
      不會被同步，所以每台設備要各執行一次（或由安裝器引導）。
預設乾跑，只列出將做的事；加 --apply 才寫入。--remove 還原啟用前的設定。
前置：git、Python 3.11+。輸入：--home（測試用，預設家目錄）。輸出：JSON 摘要。
失敗處理：寫入前備份原 core.hooksPath 到 hooks/git-guard/.prev_hookspath；任何步驟失敗不留半套。
驗證：scripts/test_install_git_guard.py。
還原：本腳本 --remove --apply；或手動 git config --global --unset core.hooksPath。
注意：若原本已有其他全域 hooksPath，會拒絕覆蓋並要求人工處理。
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parent.parent / "hooks" / "git-guard"
# 同步只放行有副檔名的檔案，所以來源殼層叫 pre_commit.sh；git 要求的 pre-commit 由本腳本在各設備本機產生
FILES = ["pre_commit.sh", "pre_commit_guard.py"]
HOOK_NAME = "pre-commit"


def gitcfg(env: dict, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "config", "--global", *args], env=env, capture_output=True, text=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--remove", action="store_true")
    ap.add_argument("--home", default=str(Path.home()))
    a = ap.parse_args(argv)
    home = Path(a.home)
    dest = home / ".agents" / "hooks" / "git-guard"
    env = {**os.environ, "HOME": str(home)}
    cur = gitcfg(env, "--get", "core.hooksPath").stdout.strip()
    plan = {"mode": "remove" if a.remove else "install", "dest": str(dest),
            "current_hooksPath": cur or None, "apply": a.apply}
    prev = dest / ".prev_hookspath"
    if a.remove:
        plan["action"] = "還原啟用前的 core.hooksPath（若為本工具設定）"
        if a.apply and cur == str(dest):
            old = prev.read_text(encoding="utf-8").strip() if prev.exists() else ""
            if old:
                gitcfg(env, "core.hooksPath", old)
            else:
                gitcfg(env, "--unset", "core.hooksPath")
        print(json.dumps(plan, ensure_ascii=False))
        return 0
    if cur and cur != str(dest):
        plan["error"] = "已存在其他全域 core.hooksPath，拒絕覆蓋，請人工處理"
        print(json.dumps(plan, ensure_ascii=False))
        return 2
    plan["action"] = "複製守門檔案並啟用 core.hooksPath"
    if a.apply:
        dest.mkdir(parents=True, exist_ok=True)
        for f in FILES:
            if (SRC / f).resolve() != (dest / f).resolve():  # 在已同步的 ~/.agents 內執行時來源即目的地
                shutil.copy2(SRC / f, dest / f)
            (dest / f).chmod(0o755)
        shutil.copy2(dest / "pre_commit.sh", dest / HOOK_NAME)  # git 要求的入口名稱（無副檔名，不會被同步）
        (dest / HOOK_NAME).chmod(0o755)
        if not prev.exists():
            prev.write_text(cur + "\n", encoding="utf-8")
        r = gitcfg(env, "core.hooksPath", str(dest))
        if r.returncode != 0:
            print(json.dumps({**plan, "error": "設定 core.hooksPath 失敗"}, ensure_ascii=False))
            return 1
    print(json.dumps(plan, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
