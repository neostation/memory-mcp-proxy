#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
INSTALL_PY="$SCRIPT_DIR/install.py"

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
if [ -z "$UV_BIN" ]; then
  echo "[提示] 系統缺少 uv（memory_mcp_proxy 與安裝引導需要 uv 或 Python 3.11+）。" >&2
  echo "官方安裝指令：curl -LsSf https://astral.sh/uv/install.sh | sh" >&2
  if [ "$INSTALL_UV_CONSENT" -eq 1 ]; then
    curl -LsSf https://astral.sh/uv/install.sh | sh
    UV_BIN="$(find_uv || true)"
  elif [ -t 0 ]; then
    printf "是否同意立即執行官方安裝程式安裝 uv？[y/N]: " >&2
    read -r ANS || ANS="n"
    case "${ANS:-n}" in
      [Yy]*)
        curl -LsSf https://astral.sh/uv/install.sh | sh
        UV_BIN="$(find_uv || true)"
        ;;
      *)
        echo "[中止] 使用者未同意安裝 uv，不進行任何下載。" >&2
        exit 2
        ;;
    esac
  else
    echo "[中止] 未偵測到 uv，預設不自動下載（請先安裝 uv 或在互動終端機同意安裝）。" >&2
    exit 2
  fi
fi

if [ -z "$UV_BIN" ]; then
  echo "[錯誤] 仍無法找到 uv 執行檔。" >&2
  exit 2
fi

if [ "${#FORWARD_ARGS[@]}" -eq 0 ]; then
  exec "$UV_BIN" run --no-project "$INSTALL_PY"
else
  exec "$UV_BIN" run --no-project "$INSTALL_PY" "${FORWARD_ARGS[@]}"
fi
