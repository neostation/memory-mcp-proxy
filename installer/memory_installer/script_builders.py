"""外部直譯器腳本集中產生器與已知型別清單（D70）。

所有送給 PowerShell、POSIX shell 與 Windows 批次直譯器的腳本文字皆由此模組
以具名純函式集中產生，避免散落字串拼接造成型別筆誤或跳脫疏漏。
"""

from __future__ import annotations

import base64
import re
import shutil
from typing import Dict, Tuple

from .i18n import tr

# 已知正確的 .NET 完全限定型別名單（附官方型別命名空間說明）
# 新增 PowerShell 腳本型別引用時，必須同步更新此名單並於實機驗證。
KNOWN_DOTNET_TYPES: Dict[str, Tuple[str, ...]] = {
    # System.Security.Principal（.NET 安全識別碼與 NT 帳號）
    "System.Security.Principal.SecurityIdentifier": ("Value", "Translate"),
    "System.Security.Principal.NTAccount": (),
    # System.Security.AccessControl（.NET 存取控制清單規則列舉）
    "System.Security.AccessControl.AccessControlType": ("Allow", "Deny"),
    # System（.NET 基礎執行環境與主控台）
    "Environment": ("UserInteractive",),
    "Console": ("IsInputRedirected",),
    # PowerShell 內建型別與屬性加速器
    "PSCustomObject": (),
    "void": (),
    "switch": (),
    "string[]": (),
}

# 所有傳給外部直譯器之腳本清冊（D70 B 組：共 8 項）
EXTERNAL_SCRIPT_INVENTORY: Tuple[Dict[str, str], ...] = (
    {
        "name": "build_acl_sid_query_script",
        "interpreter": "powershell",
        "source": "memory_installer/script_builders.py",
        "verification": tr("靜態 .NET 型別白名單與括號／引號平衡；有 PowerShell 時執行 Parser::ParseInput 與型別解析", "Static .NET type allowlist and bracket/quote balance; Parser::ParseInput and type resolution when PowerShell is available"),
    },
    {
        "name": "build_acl_remove_sid_script",
        "interpreter": "powershell",
        "source": "memory_installer/script_builders.py",
        "verification": tr("靜態 .NET 型別白名單與括號／引號平衡、SID 嚴格驗證；有 PowerShell 時執行語法與型別解析", "Static .NET type allowlist, bracket/quote balance and strict SID validation; syntax and type parsing when PowerShell is available"),
    },
    {
        "name": "build_acl_save_sddl_script",
        "interpreter": "powershell",
        "source": "memory_installer/script_builders.py",
        "verification": tr("靜態括號／引號平衡與單引號跳脫；有 PowerShell 時執行語法解析", "Static bracket/quote balance and single-quote escaping; syntax parsing when PowerShell is available"),
    },
    {
        "name": "build_acl_restore_sddl_script",
        "interpreter": "powershell",
        "source": "memory_installer/script_builders.py",
        "verification": tr("靜態括號／引號平衡與單引號／控制字元驗證；有 PowerShell 時執行語法解析", "Static bracket/quote balance and single-quote/control-character validation; syntax parsing when PowerShell is available"),
    },
    {
        "name": "install.ps1",
        "interpreter": "powershell",
        "source": "installer/install.ps1",
        "verification": tr("靜態 .NET 型別白名單與括號／引號平衡；有 PowerShell 時執行 Parser::ParseInput 與型別解析", "Static .NET type allowlist and bracket/quote balance; Parser::ParseInput and type resolution when PowerShell is available"),
    },
    {
        "name": "posix_shim",
        "interpreter": "sh",
        "source": "memory_installer/script_builders.py (POSIX_SHIM_CONTENT)",
        "verification": tr("靜態 shebang 與 set -eu 檢查；有 sh 時執行 sh -n 語法檢查", "Static shebang and set -eu check; sh -n syntax check when sh is available"),
    },
    {
        "name": "install.sh",
        "interpreter": "bash",
        "source": "installer/install.sh",
        "verification": tr("靜態 shebang 與 set -euo pipefail 檢查；有 bash 時執行 bash -n 語法檢查", "Static shebang and set -euo pipefail check; bash -n syntax check when bash is available"),
    },
    {
        "name": "windows_shim",
        "interpreter": "cmd",
        "source": "memory_installer/script_builders.py (WINDOWS_SHIM_CONTENT)",
        "verification": tr("靜態 @echo off、CRLF 換行、括號／引號平衡與 exit /b 檢查；Windows 環境檢查可執行環境", "Static @echo off, CRLF, bracket/quote balance and exit /b checks; runtime check on Windows"),
    },
)

_SID_PATTERN = re.compile(r"^S-1-[0-9]+(?:-[0-9]+)*$")

POSIX_SHIM_CONTENT = (
    "#!/usr/bin/env sh\n"
    "set -eu\n"
    "ENTRY=\"$HOME/.agents/scripts/memory_install.py\"\n"
    "if [ ! -f \"$ENTRY\" ]; then\n"
    "  echo \"找不到已部署的安裝器入口: $ENTRY\" >&2\n"
    "  exit 1\n"
    "fi\n"
    "if command -v uv >/dev/null 2>&1; then\n"
    "  exec uv run --script \"$ENTRY\" \"$@\"\n"
    "fi\n"
    "echo \"找不到 uv，請先安裝 uv（例如：curl -LsSf https://astral.sh/uv/install.sh | sh 或參閱 https://docs.astral.sh/uv/getting-started/installation/）後再執行。\" >&2\n"
    "exit 2\n"
)

WINDOWS_SHIM_CONTENT = (
    "@echo off\r\n"
    "setlocal\r\n"
    "set \"ENTRY=%USERPROFILE%\\.agents\\scripts\\memory_install.py\"\r\n"
    "if not exist \"%ENTRY%\" (\r\n"
    "  echo 找不到已部署的安裝器入口: %ENTRY% 1>&2\r\n"
    "  exit /b 1\r\n"
    ")\r\n"
    "where uv >nul 2>&1\r\n"
    "if %errorlevel%==0 (\r\n"
    "  uv run --script \"%ENTRY%\" %*\r\n"
    "  exit /b %errorlevel%\r\n"
    ")\r\n"
    "echo 找不到 uv，請先安裝 uv（例如執行 winget install astral-sh.uv 或參閱 https://docs.astral.sh/uv/getting-started/installation/）後再執行。 1>&2\r\n"
    "exit /b 2\r\n"
)


def _validate_literal_no_ctrl(value: str, *, field: str) -> str:
    """拒絕包含 NUL 或換行控制字元的字串，避免破壞單行腳本結構。"""
    if any(ch in value for ch in ("\x00", "\r", "\n")):
        raise ValueError(tr(f"{field} 不可包含控制字元或換行", f"{field} cannot contain control characters or line breaks"))
    return value


def _escape_ps_single_quoted(value: str, *, field: str = "literal") -> str:
    """將字面值安全跳脫為 PowerShell 單引號內容（單引號內不展開 $ 變數）。"""
    _validate_literal_no_ctrl(value, field=field)
    return value.replace("'", "''")


def validate_windows_sid(sid_str: str) -> str:
    """嚴格驗證 Windows SID 格式並回傳標準大寫字串。"""
    sid_clean = sid_str.strip().upper()
    if not _SID_PATTERN.match(sid_clean):
        raise ValueError(tr(f"無效的 SID: {sid_str}", f"Invalid SID: {sid_str}"))
    return sid_clean


def get_powershell_executable() -> str:
    """回傳目前環境優先使用的 PowerShell 執行檔名稱（pwsh 或 powershell）。"""
    return "pwsh" if shutil.which("pwsh") else "powershell"


def encode_powershell_script(script: str) -> str:
    """將 PowerShell 腳本編碼為 -EncodedCommand 使用之 UTF-16LE Base64 字串。"""
    return base64.b64encode(script.encode("utf-16le")).decode("ascii")


def build_acl_sid_query_script(target_path: str) -> str:
    """產生查詢檔案擁有者 SID 與各存取規則（含 Mapped 旗標）之 PowerShell 腳本。"""
    escaped = _escape_ps_single_quoted(target_path, field="target_path")
    return (
        f"$a = Get-Acl -LiteralPath '{escaped}'; "
        "try { $ownerSid = $a.GetOwner([System.Security.Principal.SecurityIdentifier]).Value } "
        "catch { try { $ownerSid = ([System.Security.Principal.NTAccount]$a.Owner).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $ownerSid = $null } }; "
        "$entries = @($a.Access | ForEach-Object { "
        "try { $sid = $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $sid = $null }; "
        "$mapped = $true; "
        "if ($sid) { try { $null = ([System.Security.Principal.SecurityIdentifier]$sid).Translate([System.Security.Principal.NTAccount]) } catch { $mapped = $false } }; "
        "[PSCustomObject]@{ Sid = $sid; Mapped = $mapped; Type = $_.AccessControlType.ToString(); Rights = $_.FileSystemRights.ToString() } "
        "}); "
        "[PSCustomObject]@{ OwnerSid = $ownerSid; Entries = $entries } | ConvertTo-Json -Depth 4 -Compress"
    )


def build_acl_remove_sid_script(target_path: str, sid_str: str) -> str:
    """產生依 SecurityIdentifier 移除指定主體明確 Allow 規則之 PowerShell 腳本（D68/D70）。"""
    escaped = _escape_ps_single_quoted(target_path, field="target_path")
    sid_clean = validate_windows_sid(sid_str)
    return (
        f"$p = '{escaped}'; "
        f"$sid = New-Object System.Security.Principal.SecurityIdentifier('{sid_clean}'); "
        "$acl = Get-Acl -LiteralPath $p; "
        "$rules = @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]) "
        "| Where-Object { $_.IdentityReference -eq $sid -and $_.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow }); "
        "if ($rules.Count -eq 0) { exit 4 }; "
        "foreach ($r in $rules) { [void]$acl.RemoveAccessRuleSpecific($r) }; "
        "Set-Acl -LiteralPath $p -AclObject $acl"
    )


def build_acl_save_sddl_script(target_path: str) -> str:
    """產生讀取目標檔案原始 SDDL 字串之 PowerShell 腳本（D56）。"""
    escaped = _escape_ps_single_quoted(target_path, field="target_path")
    return f"(Get-Acl -LiteralPath '{escaped}').Sddl"


def build_acl_restore_sddl_script(target_path: str, sddl: str) -> str:
    """產生依 SDDL 字串還原目標檔案 Windows ACL 之 PowerShell 腳本（D56）。"""
    escaped = _escape_ps_single_quoted(target_path, field="target_path")
    escaped_sddl = _escape_ps_single_quoted(sddl, field="sddl")
    return (
        f"$acl = Get-Acl -LiteralPath '{escaped}'; "
        f"$acl.SetSecurityDescriptorSddlForm('{escaped_sddl}'); "
        f"Set-Acl -LiteralPath '{escaped}' -AclObject $acl"
    )
