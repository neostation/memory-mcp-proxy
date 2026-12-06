"""D70：外部直譯器腳本集中產生與多層驗證測試（靜態型別／語法檢查、實機解析檢查與鑑別力證明）。"""

from __future__ import annotations

from pathlib import Path
import re
import shutil
import subprocess
import sys
import unittest

INSTALLER_ROOT = Path(__file__).resolve().parents[1]
if str(INSTALLER_ROOT) not in sys.path:
    sys.path.insert(0, str(INSTALLER_ROOT))

from memory_installer.clients import _build_acl_remove_sid_cmd, _build_acl_sid_query_cmd
from memory_installer.script_builders import (
    KNOWN_DOTNET_TYPES,
    build_acl_remove_sid_script,
    build_acl_restore_sddl_script,
    build_acl_save_sddl_script,
    build_acl_sid_query_script,
)

# 擷取 PowerShell 腳本內之方括號型別參考（例如 [System.Security.AccessControl.AccessControlType]）
_PS_TYPE_TOKEN_RE = re.compile(r"\[([A-Za-z_][A-Za-z0-9_.]*(?:\[\])?)\]")
# 擷取型別後接 :: 靜態／列舉成員存取（例如 [System.Security.AccessControl.AccessControlType]::Allow）
_PS_STATIC_MEMBER_RE = re.compile(r"\[([A-Za-z_][A-Za-z0-9_.]*)\]::([A-Za-z_][A-Za-z0-9_]*)")


def _check_balanced_ps_delimiters(script: str) -> list[str]:
    """檢查 PowerShell 腳本之括號與單／雙引號是否平衡（忽略單引號跳脫 ''）。"""
    errors: list[str] = []
    stack: list[str] = []
    pairs = {"(": ")", "{": "}", "[": "]"}
    closing = {v: k for k, v in pairs.items()}
    in_single = False
    in_double = False
    i = 0
    n = len(script)
    while i < n:
        ch = script[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and script[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "`" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch in pairs:
                stack.append(ch)
            elif ch in closing:
                if not stack or stack[-1] != closing[ch]:
                    errors.append(f"括號不平衡（位置 {i} 出現多餘 '{ch}'）")
                else:
                    stack.pop()
        i += 1
    if in_single:
        errors.append("單引號未閉合")
    if in_double:
        errors.append("雙引號未閉合")
    if stack:
        errors.append(f"未閉合括號: {''.join(stack)}")
    return errors


def validate_powershell_script_static(name: str, script: str) -> list[str]:
    """D70 靜態檢查：驗證所有 .NET 型別與靜態成員皆在 KNOWN_DOTNET_TYPES 白名單內，且括號／引號平衡。"""
    errors: list[str] = []
    for err in _check_balanced_ps_delimiters(script):
        errors.append(f"{name}: {err}")

    for type_name in _PS_TYPE_TOKEN_RE.findall(script):
        if type_name not in KNOWN_DOTNET_TYPES:
            errors.append(f"{name}: 未知或未登記的 .NET 型別 [{type_name}]")

    for type_name, member in _PS_STATIC_MEMBER_RE.findall(script):
        allowed_members = KNOWN_DOTNET_TYPES.get(type_name)
        if allowed_members is None:
            errors.append(f"{name}: 靜態成員存取使用未登記型別 [{type_name}]::{member}")
        elif allowed_members and member not in allowed_members:
            errors.append(f"{name}: 型別 [{type_name}] 使用未登記成員 ::{member}")

    return errors


def validate_powershell_script_live(ps_bin: str, name: str, script: str) -> list[str]:
    """D70 直譯器實跑檢查（僅語法解析與型別解析，不執行任何變更）。"""
    types_to_check = sorted(
        {
            t
            for t in _PS_TYPE_TOKEN_RE.findall(script)
            if t not in ("void", "switch", "string[]", "PSCustomObject")
        }
    )
    import base64 as _b64

    b64_script = _b64.b64encode(script.encode("utf-8")).decode("ascii")
    type_lines = "; ".join(
        f"$t = '{t}' -as [type]; if ($null -eq $t) {{ Write-Output ('TYPE_FAIL:{name}:' + '{t}'); exit 11 }}"
        for t in types_to_check
    )
    probe = (
        "$errs = $null; $toks = $null; "
        f"$raw = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{b64_script}')); "
        "$null = [System.Management.Automation.Language.Parser]::ParseInput($raw, [ref]$toks, [ref]$errs); "
        f"if ($errs -and $errs.Count -gt 0) {{ Write-Output ('PARSE_FAIL:{name}:' + ($errs | ForEach-Object {{ $_.Message }} | Out-String)); exit 10 }}; "
        f"{type_lines}"
    )
    proc = subprocess.run([ps_bin, "-NoProfile", "-Command", probe], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        detail = (proc.stdout or proc.stderr or f"rc={proc.returncode}").strip()
        return [f"{name}: {detail}"]
    return []


class TestD70ExternalScripts(unittest.TestCase):
    def _sample_ps_scripts(self) -> dict[str, str]:
        sample_path = r"C:\Users\test_user\.gemini\settings's.json"
        sample_sid = "S-1-5-21-111111111-222222222-333333333-1001"
        sample_sddl = "O:BAG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)"
        return {
            "build_acl_sid_query_script": build_acl_sid_query_script(sample_path),
            "build_acl_remove_sid_script": build_acl_remove_sid_script(sample_path, sample_sid),
            "build_acl_save_sddl_script": build_acl_save_sddl_script(sample_path),
            "build_acl_restore_sddl_script": build_acl_restore_sddl_script(sample_path, sample_sddl),
        }

    def test_d70_acl_remove_sid_uses_exact_access_control_type_and_builders_are_centralized(self) -> None:
        target = Path("/tmp/demo/settings.json")
        sid = "S-1-5-21-123-456-789-1001"
        script = build_acl_remove_sid_script(str(target), sid)
        self.assertIn("[System.Security.AccessControl.AccessControlType]::Allow", script)
        self.assertNotIn("[System.Security.AccessControlType]", script)

        cmd_rm = _build_acl_remove_sid_cmd(target, sid)
        self.assertIn("-EncodedCommand", cmd_rm)
        cmd_q = _build_acl_sid_query_cmd(target)
        self.assertIn("-Command", cmd_q)

        # 動態值跳脫與注入防護
        evil = "C:\\temp\\a'; Remove-Item C:\\x #"
        q_script = build_acl_sid_query_script(evil)
        self.assertIn("C:\\temp\\a''; Remove-Item C:\\x #", q_script)
        with self.assertRaises(ValueError):
            build_acl_sid_query_script("C:\\temp\\bad\nRemove-Item")
        with self.assertRaises(ValueError):
            build_acl_remove_sid_script("C:\\temp\\ok.json", "NOT_A_SID")

    def test_d70_powershell_static_dotnet_types_and_quoting_balance(self) -> None:
        scripts = self._sample_ps_scripts()
        all_errors: list[str] = []
        for name, script in scripts.items():
            all_errors.extend(validate_powershell_script_static(name, script))
        self.assertEqual(all_errors, [])

    def test_d70_discriminative_power_catches_missing_namespace_typo(self) -> None:
        # 以假腳本重現第 8 輪筆誤（少寫 .AccessControl），不得修改正式程式碼
        fake_typo_script = (
            "$acl = Get-Acl -LiteralPath 'C:\\temp\\a.json'; "
            "$rules = @($acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]) "
            "| Where-Object { $_.AccessControlType -eq [System.Security.AccessControlType]::Allow });"
        )
        static_errs = validate_powershell_script_static("fake_typo_script", fake_typo_script)
        self.assertTrue(any("System.Security.AccessControlType" in e for e in static_errs), static_errs)

        ps_bin = shutil.which("pwsh") or shutil.which("powershell")
        if ps_bin:
            live_errs = validate_powershell_script_live(ps_bin, "fake_typo_script", fake_typo_script)
            self.assertTrue(any("fake_typo_script" in e and "System.Security.AccessControlType" in e for e in live_errs), live_errs)

    def test_d70_live_powershell_syntax_and_type_resolution_without_mutation(self) -> None:
        ps_bin = shutil.which("pwsh") or shutil.which("powershell")
        if not ps_bin:
            self.skipTest("此平台未安裝 pwsh 或 powershell，略過直譯器實跑檢查（靜態白名單檢查已於所有平台執行）")
        all_errors: list[str] = []
        for name, script in self._sample_ps_scripts().items():
            all_errors.extend(validate_powershell_script_live(ps_bin, name, script))
        self.assertEqual(all_errors, [])


if __name__ == "__main__":
    unittest.main()
