#!/bin/sh
# 全域 pre-commit 入口：先跑敏感資訊守門，再串接該 repo 自己的 .git/hooks/pre-commit（若有）。
here=$(cd "$(dirname "$0")" && pwd)
# 先實際探測 uv 能否執行直譯器（uv 管理的 Python 損壞時 uv 本身會失敗），失敗就退回直譯器探測
if command -v uv >/dev/null 2>&1 && uv run --no-project --offline python -c "import sys" >/dev/null 2>&1; then
  uv run --no-project --offline python "$here/pre_commit_guard.py"
  rc=$?
  if [ "$rc" -ne 0 ]; then
    exit "$rc"
  fi
else
  PY=""
  # 候選：PATH 上的 python3／python／py，以及 uv 自行安裝的直譯器（uv 自身掃描失敗時 Windows 常見）
  for cand in "$(command -v python3 2>/dev/null)" "$(command -v python 2>/dev/null)" "$(command -v py 2>/dev/null)" \
      "${LOCALAPPDATA:-/nonexistent}"/uv/python/*/python.exe "${APPDATA:-/nonexistent}"/uv/python/*/python.exe; do
    if [ -n "$cand" ] && [ -f "$cand" ] && "$cand" -c "import sys" >/dev/null 2>&1; then
      PY="$cand"
      break
    fi
  done
  if [ -z "$PY" ]; then
    echo "找不到可用的 uv 或 python 直譯器，為安全起見拒絕提交" >&2
    exit 1
  fi
  "$PY" "$here/pre_commit_guard.py" || exit 1
fi
repo_hook="$(git rev-parse --git-path hooks/pre-commit 2>/dev/null)"
if [ -x "$repo_hook" ] && [ "$(cd "$(dirname "$repo_hook")" && pwd)/$(basename "$repo_hook")" != "$here/pre-commit" ]; then
  exec "$repo_hook" "$@"
fi
exit 0
