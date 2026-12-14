#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""memory_mcp_proxy 跨平台安裝／升級／修復引導入口（預設僅預覽，--apply 才寫入）。

English: cross-platform install / upgrade / repair entry point (preview by default; --apply writes).
"""

import json
import sys

# D7：Python 版本檢查必須是入口檔最前面的動作，早於任何套件匯入
if sys.version_info < (3, 11):
    sys.stderr.write(
        json.dumps(
            {
                "ok": False,
                "exit_code": 2,
                "error": "Python 3.11+ is required; found %s / 需要 Python 3.11 以上版本，目前為 %s" % (sys.version.split()[0], sys.version.split()[0]),
                "hint": "Install uv (https://astral.sh/uv) or upgrade to Python 3.11+ / 請安裝 uv 或升級 Python 3.11+。",
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n"
    )
    raise SystemExit(2)

import os

# --lang 須早於任何安裝器模組匯入（部分說明文字於匯入時決定語言）
for _i, _a in enumerate(sys.argv[1:], start=1):
    if _a.startswith("--lang="):
        os.environ["MEMORY_INSTALLER_LANG"] = _a.split("=", 1)[1]
    elif _a == "--lang" and _i + 1 < len(sys.argv):
        os.environ["MEMORY_INSTALLER_LANG"] = sys.argv[_i + 1]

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
from memory_installer.i18n import set_language, tr  # noqa: E402
from memory_installer.hindsight import (  # noqa: E402
    disable_hindsight,
    enable_hindsight,
    init_hindsight_config,
    inspect_hindsight_status,
    prompt_hindsight_config,
    setup_hindsight,
)
from memory_installer.shim import execute_shim  # noqa: E402
from memory_installer.nmem import execute_uninstall, plan_uninstall, run_menu  # noqa: E402
from memory_installer.trigger import execute_trigger  # noqa: E402

MODES_WITH_STATUS = VALID_MODES + ("status", "pair", "shim", "trigger", "hindsight", "menu", "uninstall")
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
            "note": tr("加上 --apply 後會依序詢問：連線方式（mcp／rest）、端點網址、共用 bank、驗證方式與金鑰（不回顯），預覽確認後才寫入 conf/hindsight.json",
                       "With --apply you will be asked, in order: connection type (mcp/rest), endpoint URL, shared bank, authentication and secret (not echoed); conf/hindsight.json is written only after you confirm the preview"),
        }
    if args.json or not stdin_is_interactive():
        return {
            "ok": False, "mode": "hindsight", "action": "setup", "applied": False,
            "error": tr("引導式設定需要互動終端機；非互動環境請改用 --hindsight-action enable --config-file <設定檔>",
                        "Guided setup needs an interactive terminal; in non-interactive environments use --hindsight-action enable --config-file <file>"),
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
                "error": tr("輸入中斷，已取消，未寫入任何檔案", "Input interrupted; cancelled, nothing was written")}
    if cfg is None:
        return {"ok": True, "mode": "hindsight", "action": "setup", "applied": False, "cancelled": True}
    backup_dir = agents_home / "backups" / f"hindsight-setup-{time.strftime('%Y%m%dT%H%M%S', time.gmtime())}Z"
    return {"mode": "hindsight", **setup_hindsight(agents_home, cfg, apply=True, backup_dir=backup_dir if cfg_path.exists() else None)}


def _claude_runner_for(home_dir: Path):
    """有 claude 命令列時，解除安裝改用 `claude mcp remove` 移除連線。"""
    import shutil as _sh
    exe = _sh.which("claude")
    if not exe:
        return None
    from memory_installer.clients import _default_claude_runner
    return lambda cmd: _default_claude_runner([exe, *cmd[1:]], home_dir=home_dir)


def _interactive_update(home_dir: Path, agents_home: Path) -> int:
    """nmem 選單：先預覽 auto，詢問後才套用。"""
    base = ["auto", "--home-dir", str(home_dir), "--agents-home", str(agents_home)]
    run_cli(base)
    try:
        ans = input(tr("  套用以上變更？[y/N]：", "  Apply these changes? [y/N]: ")).strip().lower()
    except (EOFError, KeyboardInterrupt):
        ans = ""
    return run_cli(base + ["--apply"]) if ans in ("y", "yes") else 0


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=tr("memory_mcp_proxy 安裝／升級／修復引導（預設 dry-run 預覽，--apply 才寫入）",
                       "memory_mcp_proxy install / upgrade / repair guide (dry-run preview by default; --apply writes changes)")
    )
    parser.add_argument(
        "command",
        nargs="?",
        default="auto",
        choices=MODES_WITH_STATUS,
        metavar="{auto,new,upgrade,update,repair,status,restore,hindsight,shim,trigger,menu,uninstall}",
        help=tr("執行模式（預設 auto）；多台設備同步請改用 nmem", "Mode to run (default: auto); use nmem for multi-device sync"),
    )
    parser.add_argument("--mode", dest="mode_flag", choices=MODES_WITH_STATUS, metavar="MODE", default=None, help=tr("以旗標指定模式", "Specify the mode as a flag"))
    parser.add_argument("--apply", action="store_true", help=tr("實際寫入磁碟並套用變更（預設僅預覽）", "Actually write and apply changes (default: preview only)"))
    parser.add_argument("--home-dir", type=Path, default=None, help=tr("覆寫使用者家目錄（測試隔離用）", "Override the home directory (for isolated testing)"))
    parser.add_argument("--agents-home", type=Path, default=None, help=tr("覆寫 .agents 目錄（預設 <home>/.agents）", "Override the .agents directory (default: <home>/.agents)"))
    parser.add_argument("--payload", type=Path, default=None, help=tr("指定 payload 目錄路徑", "Path to the payload directory"))
    parser.add_argument("--backup-dir", type=Path, default=None, help=tr("restore 模式指定備份目錄", "Backup directory for restore mode"))
    parser.add_argument("--port", type=int, default=DEFAULT_PROXY_PORT, help=tr(f"Proxy 監聽埠（預設 {DEFAULT_PROXY_PORT}）", f"Proxy listen port (default: {DEFAULT_PROXY_PORT})"))
    parser.add_argument("--clients", type=str, default="", help=tr("逗號分隔目標客戶端（claude,codex,gemini,antigravity）", "Comma-separated target clients (claude,codex,gemini,antigravity)"))
    parser.add_argument("--wait-health", type=float, default=10.0, help=tr("啟動後等待 /health 秒數（預設 10）", "Seconds to wait for /health after start (default: 10)"))
    parser.add_argument("--python", dest="python_exe", type=Path, default=None, help=tr("指定具備 Python 3.11+ 與 cryptography 的直譯器路徑", "Path to a Python 3.11+ interpreter with cryptography installed"))
    parser.add_argument("--key-file", type=Path, default=None, help=argparse.SUPPRESS)  # 舊版配對（已由 nmem 取代，保留相容）
    parser.add_argument("--generate-key", action="store_true", help=argparse.SUPPRESS)  # 舊版配對（已由 nmem 取代，保留相容）
    parser.add_argument("--group", type=str, default=None, help=argparse.SUPPRESS)  # 舊版配對（已由 nmem 取代，保留相容）
    parser.add_argument("--replace-key", action="store_true", help=argparse.SUPPRESS)  # 舊版配對（已由 nmem 取代，保留相容）
    parser.add_argument("--peer", type=str, default=None, help=argparse.SUPPRESS)  # 舊版配對（已由 nmem 取代，保留相容）
    parser.add_argument("--sas", type=str, default=None, help=argparse.SUPPRESS)  # 舊版配對（已由 nmem 取代，保留相容）
    parser.add_argument("--name", dest="peer_name", type=str, default="peer-device", help=argparse.SUPPRESS)  # 舊版配對（已由 nmem 取代，保留相容）
    parser.add_argument("--interactive", action="store_true", help=argparse.SUPPRESS)  # 舊版配對（已由 nmem 取代，保留相容）
    parser.add_argument("--remove", action="store_true", help=tr("移除捷徑或觸發區塊", "Remove the shortcut or trigger block"))
    parser.add_argument("--replace-shim", action="store_true", help=tr("若捷徑目標已有其他檔案，先備份原檔再取代", "If another file exists at the shortcut path, back it up and replace it"))
    parser.add_argument("--platform", dest="platform_override", choices=("auto", "posix", "win32"), default="auto", help=tr("指定目標平台（shim 測試用）", "Target platform (for shim testing)"))
    parser.add_argument("--hindsight-action", choices=("status", "init", "setup", "enable", "disable", "check"), default="status", help=tr("hindsight 模式子動作（setup：引導式設定連線）", "Hindsight sub-action (setup: guided connection setup)"))
    parser.add_argument("--config-file", type=Path, default=None, help=tr("hindsight enable 匯入之設定檔路徑", "Config file to import for hindsight enable"))
    parser.add_argument("--hindsight", dest="hindsight_policy", choices=("keep", "enable", "disable"), default="keep", help=tr("安裝/升級時 Hindsight 模式政策（預設 keep）", "Hindsight policy during install/upgrade (default: keep)"))
    parser.add_argument("--strict-permissions", action="store_true", default=False, help=tr("嚴格權限模式：僅在明確指定時收緊含 token 之設定檔權限（預設只警告）", "Strict permissions: tighten permissions of config files holding tokens (default: warn only)"))
    parser.add_argument("--agents-routes", type=str, default=None, help=tr("新安裝預設 AGENTS.md：要保留的預設子代理路由（逗號分隔；預設全部保留；給空字串則不保留）", "Default AGENTS.md for new installs: subagent routes to keep (comma-separated; default all; empty string keeps none)"))
    parser.add_argument("--agents-add-route", action="append", default=[], help=tr("新安裝預設 AGENTS.md：新增自訂路由「名稱: 說明」（可重複）", "Default AGENTS.md for new installs: add a custom route \"name: description\" (repeatable)"))
    parser.add_argument("--no-default-agents-md", action="store_true", help=tr("新安裝時不建立預設 AGENTS.md", "Do not create a default AGENTS.md on new installs"))
    parser.add_argument("--purge", action="store_true", help=tr("uninstall：連同 ~/.agents 全部刪除（先整包備份）", "uninstall: also delete all of ~/.agents (full backup first)"))
    parser.add_argument("--json", action="store_true", help=tr("以 JSON 格式輸出結果", "Output results as JSON"))
    parser.add_argument("--lang", choices=("zh-TW", "en"), default=None, help=tr("顯示語言（預設依系統語言自動判斷）", "Display language (default: detected from the system)"))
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

    # --lang 須在建立參數說明前生效
    for i, a in enumerate(raw_argv):
        if a.startswith("--lang="):
            set_language(a.split("=", 1)[1])
        elif a == "--lang" and i + 1 < len(raw_argv):
            set_language(raw_argv[i + 1])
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

    if mode == "menu":
        from memory_installer.apply import default_service_runner
        from memory_installer.probe import default_health_checker

        def _update() -> int:
            return run_cli(["auto", "--home-dir", str(home_dir), "--agents-home", str(agents_home)]) if not stdin_is_interactive() else _interactive_update(home_dir, agents_home)

        if not stdin_is_interactive():
            emit_json({"ok": False, "mode": "menu", "exit_code": 2,
                       "error": tr("nmem 選單需要互動終端機", "The nmem menu needs an interactive terminal")}, stream=sys.stderr)
            return 2
        return run_menu(home_dir, agents_home, health=lambda port: default_health_checker(port),
                        service_runner=service_runner or default_service_runner,
                        claude_runner=_claude_runner_for(home_dir),
                        update_fn=_update, version=read_installer_version())

    if mode == "uninstall":
        from memory_installer.apply import default_service_runner
        if not args.apply:
            emit_json({"ok": True, "mode": "uninstall", "dry_run": True, **plan_uninstall(home_dir, agents_home), "purge": bool(args.purge)})
            return 0
        res = execute_uninstall(home_dir, agents_home, purge=bool(args.purge), service_runner=service_runner or default_service_runner,
                                claude_runner=_claude_runner_for(home_dir))
        emit_json({"mode": "uninstall", **res}, stream=sys.stdout if res.get("ok") else sys.stderr)
        return 0 if res.get("ok") else 1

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
        warnings.append(tr("未偵測到 uv；預覽與狀態模式仍可執行，但安裝／升級／更新服務需具備 uv 或以 --python 指定含 cryptography 的 Python。",
                           "uv not found; preview and status still work, but install/upgrade/update needs uv or --python pointing to a Python with cryptography."))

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
    service_runtime = tr("服務環境由 uv 負責管理（PEP 723 依賴自動解析）", "Service runtime managed by uv (PEP 723 dependencies resolved automatically)")
    if args.python_exe is not None:
        service_runtime = tr(f"使用指定 Python 直譯器執行服務: {args.python_exe}", f"Service runs with the specified Python interpreter: {args.python_exe}")

    if args.apply and plan["effective_mode"] in SERVICE_MODES:
        has_valid_python = args.python_exe is not None and _python_has_cryptography(args.python_exe.expanduser())
        if args.python_exe is not None and not has_valid_python:
            emit_json(
                {
                    "ok": False,
                    "exit_code": 2,
                    "error": tr(f"指定的 Python 直譯器（{args.python_exe}）不符要求（需 Python 3.11+ 且具備 cryptography>=42），未做任何變更。",
                                f"The specified Python interpreter ({args.python_exe}) does not qualify (needs Python 3.11+ with cryptography>=42); nothing was changed."),
                },
                stream=sys.stderr,
            )
            return 2
        if not env.get("uv_ok") and not has_valid_python:
            emit_json(
                {
                    "ok": False,
                    "exit_code": 2,
                    "error": tr("未偵測到 uv，且未以 --python 指定具備 cryptography>=42 的 Python 3.11+（未做任何變更，不自動下載）。",
                                "uv not found and no --python with cryptography>=42 given (nothing changed, nothing downloaded)."),
                    "hint": tr("請先安裝 uv：curl -LsSf https://astral.sh/uv/install.sh | sh（macOS/Linux）或 irm https://astral.sh/uv/install.ps1 | iex（Windows）",
                               "Install uv first: curl -LsSf https://astral.sh/uv/install.sh | sh (macOS/Linux) or irm https://astral.sh/uv/install.ps1 | iex (Windows)"),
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
            emit_json({"ok": False, "exit_code": 2, "error": tr(f"預設 AGENTS.md 設定無效：{exc}（未做任何變更）", f"Invalid default AGENTS.md settings: {exc} (nothing changed)")}, stream=sys.stderr)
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
            result["error"] = hs_res.get("error", tr("hindsight 設定失敗", "Hindsight configuration failed"))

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
