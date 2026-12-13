#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""memory_mcp_proxy 跨平台安裝／升級／修復引導入口（預設僅預覽，--apply 才寫入）。"""

import json
import sys

# D7：Python 版本檢查必須是入口檔最前面的動作，早於任何套件匯入
if sys.version_info < (3, 11):
    sys.stderr.write(
        json.dumps(
            {
                "ok": False,
                "exit_code": 2,
                "error": "需要 Python 3.11 以上版本，目前為 %s" % sys.version.split()[0],
                "hint": "請安裝 uv（https://astral.sh/uv）或升級 Python 3.11+。",
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n"
    )
    raise SystemExit(2)

import argparse
from pathlib import Path
import subprocess
from typing import Any, Callable, Dict, List, Optional, Sequence

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import memory_installer  # noqa: E402
memory_installer.ENTRY_SCRIPT_NAME = Path(__file__).name

from memory_installer import DEFAULT_PROXY_PORT, read_installer_version  # noqa: E402
from memory_installer.apply import execute_apply  # noqa: E402
from memory_installer.default_agents import build_default_agents_md, prompt_routes, resolve_routes  # noqa: E402
from memory_installer.fs_ops import resolve_checked_path, stdin_is_interactive  # noqa: E402
from memory_installer.output import emit_json  # noqa: E402
from memory_installer.pairing import assert_no_cli_secret_flags, execute_pair  # noqa: E402
from memory_installer.payload import PayloadVerificationError, load_and_verify_manifest, resolve_payload_root  # noqa: E402
from memory_installer.plan import VALID_MODES, build_plan  # noqa: E402
from memory_installer.policy import PolicyViolationError  # noqa: E402
from memory_installer.probe import probe_environment  # noqa: E402
from memory_installer.redact import redact_mapping, redact_text  # noqa: E402
from memory_installer.hindsight import (  # noqa: E402
    disable_hindsight,
    enable_hindsight,
    init_hindsight_config,
    inspect_hindsight_status,
    prompt_hindsight_config,
    setup_hindsight,
)
from memory_installer.shim import execute_shim  # noqa: E402
from memory_installer.trigger import execute_trigger  # noqa: E402

MODES_WITH_STATUS = VALID_MODES + ("status", "pair", "shim", "trigger", "hindsight")
SERVICE_MODES = frozenset({"new", "upgrade", "update"})


def _python_has_cryptography(python_exe: Path) -> bool:
    if not python_exe.is_file():
        return False
    try:
        proc = subprocess.run(
            [str(python_exe), "-c", "import sys, cryptography; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5.0,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _run_hindsight_setup(args: argparse.Namespace, agents_home: Path) -> Dict[str, Any]:
    """引導式設定 Hindsight 連線：需互動終端機與 --apply；問答輸出到 stderr，金鑰以不回顯方式輸入。"""
    if not args.apply:
        return {
            "ok": True, "mode": "hindsight", "action": "setup", "dry_run": True, "applied": False,
            "note": "加上 --apply 後會依序詢問：連線方式（mcp／rest）、端點網址、共用 bank、驗證方式與金鑰（不回顯），預覽確認後才寫入 conf/hindsight.json",
        }
    if args.json or not stdin_is_interactive():
        return {
            "ok": False, "mode": "hindsight", "action": "setup", "applied": False,
            "error": "引導式設定需要互動終端機；非互動環境請改用 --hindsight-action enable --config-file <設定檔>",
        }
    import getpass
    import time
    cfg_path = agents_home / "conf" / "hindsight.json"
    existing: Optional[Dict[str, Any]] = None
    if cfg_path.is_file():
        try:
            loaded = json.loads(cfg_path.read_text(encoding="utf-8"))
            existing = loaded if isinstance(loaded, dict) else None
        except (OSError, ValueError):
            existing = None
    try:
        cfg = prompt_hindsight_config(input, getpass.getpass, lambda msg: print(msg, file=sys.stderr), existing)
    except (EOFError, KeyboardInterrupt):
        return {"ok": False, "mode": "hindsight", "action": "setup", "applied": False, "cancelled": True,
                "error": "輸入中斷，已取消，未寫入任何檔案"}
    if cfg is None:
        return {"ok": True, "mode": "hindsight", "action": "setup", "applied": False, "cancelled": True}
    backup_dir = agents_home / "backups" / f"hindsight-setup-{time.strftime('%Y%m%dT%H%M%S', time.gmtime())}Z"
    return {"mode": "hindsight", **setup_hindsight(agents_home, cfg, apply=True, backup_dir=backup_dir if cfg_path.exists() else None)}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="memory_mcp_proxy 安裝／升級／修復引導（預設 dry-run 預覽，--apply 才寫入）"
    )
    parser.add_argument(
        "command",
        nargs="?",
        default="auto",
        choices=MODES_WITH_STATUS,
        help="執行模式（預設 auto）",
    )
    parser.add_argument("--mode", dest="mode_flag", choices=MODES_WITH_STATUS, default=None, help="以旗標指定模式")
    parser.add_argument("--apply", action="store_true", help="實際寫入磁碟並套用變更（預設僅預覽）")
    parser.add_argument("--home-dir", type=Path, default=None, help="覆寫使用者家目錄（測試隔離用）")
    parser.add_argument("--agents-home", type=Path, default=None, help="覆寫 .agents 目錄（預設 <home>/.agents）")
    parser.add_argument("--payload", type=Path, default=None, help="指定 payload 目錄路徑")
    parser.add_argument("--backup-dir", type=Path, default=None, help="restore 模式指定備份目錄")
    parser.add_argument("--port", type=int, default=DEFAULT_PROXY_PORT, help=f"Proxy 監聽埠（預設 {DEFAULT_PROXY_PORT}）")
    parser.add_argument("--clients", type=str, default="", help="逗號分隔目標客戶端（claude,codex,gemini,antigravity）")
    parser.add_argument("--wait-health", type=float, default=10.0, help="啟動後等待 /health 秒數（預設 10）")
    parser.add_argument("--python", dest="python_exe", type=Path, default=None, help="指定具備 Python 3.11+ 與 cryptography 的直譯器路徑")
    parser.add_argument("--key-file", type=Path, default=None, help="群組金鑰檔路徑（配對使用）")
    parser.add_argument("--generate-key", action="store_true", help="首台設備產生隨機群組金鑰")
    parser.add_argument("--group", type=str, default=None, help="覆寫群組名稱（預設取金鑰檔名主體）")
    parser.add_argument("--replace-key", action="store_true", help="若群組金鑰已存在且內容不同，先備份再取代")
    parser.add_argument("--peer", type=str, default=None, help="對端設備指紋（8 位十六進位）")
    parser.add_argument("--sas", type=str, default=None, help="人工核對後之 6 位數 SAS 驗證碼")
    parser.add_argument("--name", dest="peer_name", type=str, default="peer-device", help="對端設備顯示名稱")
    parser.add_argument("--interactive", action="store_true", help="互動式輸入對端指紋與 SAS")
    parser.add_argument("--remove", action="store_true", help="移除捷徑或觸發區塊")
    parser.add_argument("--replace-shim", action="store_true", help="若捷徑目標已有其他檔案，先備份原檔再取代")
    parser.add_argument("--platform", dest="platform_override", choices=("auto", "posix", "win32"), default="auto", help="指定目標平台（shim 測試用）")
    parser.add_argument("--hindsight-action", choices=("status", "init", "setup", "enable", "disable", "check"), default="status", help="hindsight 模式子動作（setup：引導式設定連線）")
    parser.add_argument("--config-file", type=Path, default=None, help="hindsight enable 匯入之設定檔路徑")
    parser.add_argument("--hindsight", dest="hindsight_policy", choices=("keep", "enable", "disable"), default="keep", help="安裝/升級時 Hindsight 模式政策（預設 keep）")
    parser.add_argument("--strict-permissions", action="store_true", default=False, help="嚴格權限模式：僅在明確指定時收緊含 token 之設定檔權限（預設只警告）")
    parser.add_argument("--agents-routes", type=str, default=None, help="新安裝預設 AGENTS.md：要保留的預設子代理路由（逗號分隔；預設全部保留；給空字串則不保留）")
    parser.add_argument("--agents-add-route", action="append", default=[], help="新安裝預設 AGENTS.md：新增自訂路由「名稱: 說明」（可重複）")
    parser.add_argument("--no-default-agents-md", action="store_true", help="新安裝時不建立預設 AGENTS.md")
    parser.add_argument("--json", action="store_true", help="以 JSON 格式輸出結果")
    return parser


def run_cli(
    argv: Optional[Sequence[str]] = None,
    *,
    service_runner: Optional[Callable[[str, Dict[str, Any]], Dict[str, Any]]] = None,
    health_checker: Optional[Callable[[int], Dict[str, Any]]] = None,
    uv_finder: Optional[Callable[[Path], Optional[str]]] = None,
) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    for _stream in (sys.stdout, sys.stderr):
        if hasattr(_stream, "reconfigure"):
            try:
                _stream.reconfigure(encoding="utf-8", errors="replace")
            except OSError:
                pass
    try:
        assert_no_cli_secret_flags(raw_argv)
    except ValueError as exc:
        emit_json({"ok": False, "exit_code": 2, "error": str(exc)}, stream=sys.stderr)
        return 2

    parser = _build_parser()
    args = parser.parse_args(raw_argv)
    import os as _os
    if args.python_exe is None and _os.environ.get("MEMORY_INSTALLER_PYTHON"):
        args.python_exe = Path(_os.environ["MEMORY_INSTALLER_PYTHON"])

    mode = args.mode_flag or args.command
    try:
        home_dir = resolve_checked_path(args.home_dir or Path.home())
        agents_home = resolve_checked_path(args.agents_home or (home_dir / ".agents"))
    except PolicyViolationError as exc:
        emit_json({"ok": False, "exit_code": 2, "error": str(exc)}, stream=sys.stderr)
        return 2
    if mode == "hindsight":
        act = args.hindsight_action
        if act == "status":
            hs_res = {"ok": True, "mode": "hindsight", "action": "status", **inspect_hindsight_status(agents_home)}
        elif act == "init":
            hs_res = {"mode": "hindsight", **init_hindsight_config(agents_home, apply=bool(args.apply))}
        elif act == "setup":
            hs_res = _run_hindsight_setup(args, agents_home)
        elif act == "enable":
            hs_res = {"mode": "hindsight", **enable_hindsight(agents_home, config_file=args.config_file, apply=bool(args.apply))}
        elif act == "disable":
            hs_res = {"mode": "hindsight", **disable_hindsight(agents_home, apply=bool(args.apply))}
        else:
            st = inspect_hindsight_status(agents_home)
            hs_res = {"ok": bool(st["valid_config"]), "mode": "hindsight", "action": "check", **st}
        emit_json(hs_res, stream=sys.stdout if hs_res.get("ok") else sys.stderr)
        return 0 if hs_res.get("ok") else 2
    if mode == "pair":
        try:
            pair_res = execute_pair(
                home_dir=home_dir,
                agents_home=agents_home,
                key_file=args.key_file,
                generate_key=bool(args.generate_key),
                group=args.group,
                replace_key=bool(args.replace_key),
                peer=args.peer,
                sas=args.sas,
                peer_name=args.peer_name,
                interactive=bool(args.interactive),
                apply=bool(args.apply),
                python_exe=args.python_exe,
                service_runner=service_runner,
            )
        except (OSError, PolicyViolationError) as exc:
            pair_res = {"ok": False, "mode": "pair", "applied": False, "rolled_back": False, "exit_code": 1, "error": str(exc)}
        emit_json(
            pair_res,
            agents_home=agents_home if args.apply else None,
            load_local_token=bool(args.apply),
            stream=sys.stdout if pair_res.get("ok") else sys.stderr,
        )
        return int(pair_res.get("exit_code", 0 if pair_res.get("ok") else 1))

    if mode == "shim":
        try:
            shim_res = execute_shim(
                home_dir=home_dir,
                agents_home=agents_home,
                remove=bool(args.remove),
                replace=bool(args.replace_shim),
                apply=bool(args.apply),
                platform_override=None if args.platform_override == "auto" else args.platform_override,
            )
        except (OSError, PolicyViolationError) as exc:
            shim_res = {"ok": False, "mode": "shim", "applied": False, "rolled_back": False, "exit_code": 1, "error": str(exc)}
        emit_json(
            shim_res,
            agents_home=agents_home if args.apply else None,
            stream=sys.stdout if shim_res.get("ok") else sys.stderr,
        )
        return int(shim_res.get("exit_code", 0 if shim_res.get("ok") else 1))

    if mode == "trigger":
        try:
            trig_res = execute_trigger(
                home_dir=home_dir,
                agents_home=agents_home,
                remove=bool(args.remove),
                apply=bool(args.apply),
            )
        except (OSError, PolicyViolationError) as exc:
            trig_res = {"ok": False, "mode": "trigger", "applied": False, "rolled_back": False, "exit_code": 1, "error": str(exc)}
        emit_json(
            trig_res,
            agents_home=agents_home if args.apply else None,
            stream=sys.stdout if trig_res.get("ok") else sys.stderr,
        )
        return int(trig_res.get("exit_code", 0 if trig_res.get("ok") else 1))

    selected_clients: Optional[List[str]] = (
        [c.strip() for c in args.clients.split(",") if c.strip()] if args.clients else None
    )

    payload_root: Optional[Path] = None
    manifest: Optional[Dict[str, Any]] = None
    if mode != "restore":
        try:
            payload_root = resolve_payload_root(
                payload_override=args.payload,
                installer_root=SCRIPT_DIR,
                agents_home=agents_home,
            )
        except PayloadVerificationError as exc:
            emit_json({"ok": False, "exit_code": 1, "error": str(exc)}, stream=sys.stderr)
            return 1

        if payload_root is not None:
            try:
                manifest = load_and_verify_manifest(payload_root)
            except PayloadVerificationError as exc:
                emit_json({"ok": False, "exit_code": 1, "error": str(exc)}, stream=sys.stderr)
                return 1

    payload_version = str(manifest["version"]) if manifest else read_installer_version()
    try:
        env = probe_environment(
            home_dir=home_dir,
            agents_home=agents_home,
            payload_version=payload_version,
            manifest=manifest,
            port=args.port,
            health_checker=health_checker,
            uv_finder=uv_finder,
            selected_clients=selected_clients,
        )
    except (OSError, PolicyViolationError) as exc:
        emit_json({"ok": False, "mode": mode, "applied": False, "exit_code": 1, "error": str(exc)}, stream=sys.stderr)
        return 1

    warnings: List[str] = []
    if not env.get("uv_ok"):
        warnings.append("未偵測到 uv；預覽與狀態模式仍可執行，但安裝／升級／更新服務需具備 uv 或以 --python 指定含 cryptography 的 Python。")

    if mode == "status":
        emit_json({"ok": True, "mode": "status", "warnings": warnings, "environment": env})
        return 0

    plan = build_plan(
        env,
        mode=mode,
        payload_root=payload_root,
        manifest=manifest,
        agents_home=agents_home,
        home_dir=home_dir,
        selected_clients=selected_clients,
        port=args.port,
        strict_permissions=bool(args.strict_permissions),
    )

    # D7：會安裝、啟動或更新服務的模式在 --apply 前強制檢查 uv 或 --python（含 cryptography）
    service_runtime = "服務環境由 uv 負責管理（PEP 723 依賴自動解析）"
    if args.python_exe is not None:
        service_runtime = f"使用指定 Python 直譯器執行服務: {args.python_exe}"

    if args.apply and plan["effective_mode"] in SERVICE_MODES:
        has_valid_python = args.python_exe is not None and _python_has_cryptography(args.python_exe.expanduser())
        if args.python_exe is not None and not has_valid_python:
            emit_json(
                {
                    "ok": False,
                    "exit_code": 2,
                    "error": f"指定的 Python 直譯器（{args.python_exe}）不符要求（需 Python 3.11+ 且具備 cryptography>=42），未做任何變更。",
                },
                stream=sys.stderr,
            )
            return 2
        if not env.get("uv_ok") and not has_valid_python:
            emit_json(
                {
                    "ok": False,
                    "exit_code": 2,
                    "error": "未偵測到 uv，且未以 --python 指定具備 cryptography>=42 的 Python 3.11+（未做任何變更，不自動下載）。",
                    "hint": "請先安裝 uv：curl -LsSf https://astral.sh/uv/install.sh | sh（macOS/Linux）或 irm https://astral.sh/uv/install.ps1 | iex（Windows）",
                },
                stream=sys.stderr,
            )
            return 2

    # 新安裝預設 AGENTS.md：僅 new 模式且檔案不存在時準備；升級、更新、修復不使用
    default_agents_md: Optional[str] = None
    agents_md_info: Optional[Dict[str, Any]] = None
    if plan.get("effective_mode") == "new" and not args.no_default_agents_md and not (agents_home / "AGENTS.md").exists():
        try:
            interactive = (bool(args.apply) and not args.json and args.agents_routes is None
                           and not args.agents_add_route and stdin_is_interactive())
            if interactive:
                routes = prompt_routes(input, lambda msg: print(msg, file=sys.stderr))
            else:
                keep = None if args.agents_routes is None else args.agents_routes.split(",")
                routes = resolve_routes(keep=keep, extra=args.agents_add_route)
            default_agents_md = build_default_agents_md(routes)
        except (ValueError, EOFError) as exc:
            emit_json({"ok": False, "exit_code": 2, "error": f"預設 AGENTS.md 設定無效：{exc}（未做任何變更）"}, stream=sys.stderr)
            return 2
        agents_md_info = {"will_create": True, "path": str(agents_home / "AGENTS.md"), "routes": [n for n, _ in routes]}

    try:
        result = execute_apply(
            plan,
            home_dir=home_dir,
            agents_home=agents_home,
            payload_root=payload_root,
            apply=bool(args.apply),
            backup_override=args.backup_dir,
            port=args.port,
            wait_health_seconds=args.wait_health,
            python_exe=args.python_exe,
            selected_clients=selected_clients,
            service_runner=service_runner,
            health_checker=health_checker,
            strict_permissions=bool(args.strict_permissions),
            default_agents_md=default_agents_md,
        )
    except (OSError, PolicyViolationError) as exc:
        emit_json(
            {
                "ok": False,
                "mode": plan.get("effective_mode", mode),
                "applied": False,
                "rolled_back": False,
                "exit_code": 1,
                "error": str(exc),
            },
            agents_home=agents_home,
            load_local_token=False,
            stream=sys.stderr,
        )
        return 1
    if agents_md_info is not None:
        result["default_agents_md"] = agents_md_info
    if result.get("ok") and args.hindsight_policy != "keep":
        if args.hindsight_policy == "enable":
            hs_res = enable_hindsight(agents_home, config_file=args.config_file, apply=bool(args.apply))
        else:
            hs_res = disable_hindsight(agents_home, apply=bool(args.apply))
        result["hindsight"] = hs_res
        if not hs_res.get("ok"):
            result["ok"] = False
            result["exit_code"] = 2
            result["error"] = hs_res.get("error", "hindsight 設定失敗")

    emit_json(
        {"warnings": warnings, "service_runtime": service_runtime, "environment": env, **result},
        agents_home=agents_home,
        load_local_token=bool(args.apply),
    )
    return int(result.get("exit_code", 0 if result.get("ok") else 1))


def main() -> int:
    return run_cli()


if __name__ == "__main__":
    raise SystemExit(main())
