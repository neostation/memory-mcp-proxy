#!/usr/bin/env bash
set -euo pipefail

# 顯示語言：--lang 參數 > MEMORY_INSTALLER_LANG > macOS 偏好語言 > LC_ALL／LC_MESSAGES／LANG；zh 開頭為中文，其餘英文
UI_LANG="${MEMORY_INSTALLER_LANG:-}"
if [ -z "$UI_LANG" ] && [ "$(uname -s 2>/dev/null)" = "Darwin" ]; then
  UI_LANG="$(defaults read -g AppleLanguages 2>/dev/null | tr -d ' ",()' | sed -n '2p' || true)"
fi
[ -n "$UI_LANG" ] || UI_LANG="${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}"
_prev=""
for _a in "$@"; do
  case "$_a" in --lang=*) UI_LANG="${_a#--lang=}" ;; esac
  [ "$_prev" = "--lang" ] && UI_LANG="$_a"
  _prev="$_a"
done
case "$UI_LANG" in zh*|ZH*) UI_ZH=1 ;; *) UI_ZH=0 ;; esac
msg() { if [ "$UI_ZH" -eq 1 ]; then printf '%s\n' "$1"; else printf '%s\n' "$2"; fi; }

case "$0" in
  */*) SCRIPT_DIR="$(cd "${0%/*}" && pwd)" ;;
  *) SCRIPT_DIR="$(pwd)" ;;
esac
if [ -f "$SCRIPT_DIR/install.py" ]; then
  ENTRY_PY="$SCRIPT_DIR/install.py"
elif [ -f "$SCRIPT_DIR/memory_install.py" ]; then
  ENTRY_PY="$SCRIPT_DIR/memory_install.py"
else
  msg "[錯誤] 找不到同目錄下的 install.py 或 memory_install.py" "[error] install.py or memory_install.py not found in this directory" >&2
  exit 2
fi

find_uv() {
  if command -v uv >/dev/null 2>&1; then
    command -v uv
    return 0
  fi
  for cand in "$HOME/.local/bin/uv" "$HOME/.cargo/bin/uv" "/opt/homebrew/bin/uv" "/usr/local/bin/uv"; do
    if [ -x "$cand" ]; then
      echo "$cand"
      return 0
    fi
  done
  return 1
}

find_python311() {
  for cand in python3 python; do
    if command -v "$cand" >/dev/null 2>&1; then
      if "$cand" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
        command -v "$cand"
        return 0
      fi
    fi
  done
  return 1
}

INSTALL_UV_CONSENT=0
FORWARD_ARGS=()
for arg in "$@"; do
  if [ "$arg" = "--install-uv" ]; then
    INSTALL_UV_CONSENT=1
  else
    FORWARD_ARGS+=("$arg")
  fi
done

UV_BIN="$(find_uv || true)"
if [ -n "$UV_BIN" ]; then
  if [ "${#FORWARD_ARGS[@]}" -eq 0 ]; then
    exec "$UV_BIN" run --no-project "$ENTRY_PY"
  else
    exec "$UV_BIN" run --no-project "$ENTRY_PY" "${FORWARD_ARGS[@]}"
  fi
fi

# D7：找不到 uv 時，若有合格的 Python 3.11+ 就直接用 Python 執行
PY_BIN="$(find_python311 || true)"
if [ -n "$PY_BIN" ]; then
  if [ "${#FORWARD_ARGS[@]}" -eq 0 ]; then
    exec "$PY_BIN" "$ENTRY_PY"
  else
    exec "$PY_BIN" "$ENTRY_PY" "${FORWARD_ARGS[@]}"
  fi
fi

msg "[提示] 系統缺少 uv 與 Python 3.11+（預設不自動下載）。" "[notice] Neither uv nor Python 3.11+ was found (nothing is downloaded by default)." >&2
msg "官方安裝指令：curl -LsSf https://astral.sh/uv/install.sh | sh" "Official install command: curl -LsSf https://astral.sh/uv/install.sh | sh" >&2
if [ "$INSTALL_UV_CONSENT" -eq 1 ]; then
  curl -LsSf https://astral.sh/uv/install.sh | sh
  UV_BIN="$(find_uv || true)"
elif [ -t 0 ]; then
  if [ "$UI_ZH" -eq 1 ]; then printf "是否同意立即執行官方安裝程式安裝 uv？[y/N]: " >&2; else printf "Run the official installer to install uv now? [y/N]: " >&2; fi
  read -r ANS || ANS="n"
  case "${ANS:-n}" in
    [Yy]*)
      curl -LsSf https://astral.sh/uv/install.sh | sh
      UV_BIN="$(find_uv || true)"
      ;;
    *)
      msg "[中止] 使用者未同意安裝 uv，不進行任何下載。" "[aborted] uv installation declined; nothing was downloaded." >&2
      exit 2
      ;;
  esac
else
  msg "[中止] 未偵測到 uv 或 Python 3.11+，預設不自動下載。" "[aborted] uv or Python 3.11+ not found; nothing is downloaded by default." >&2
  exit 2
fi

if [ -z "$UV_BIN" ]; then
  msg "[錯誤] 仍無法找到 uv 執行檔。" "[error] uv executable still not found." >&2
  exit 2
fi

if [ "${#FORWARD_ARGS[@]}" -eq 0 ]; then
  exec "$UV_BIN" run --no-project "$ENTRY_PY"
else
  exec "$UV_BIN" run --no-project "$ENTRY_PY" "${FORWARD_ARGS[@]}"
fi
