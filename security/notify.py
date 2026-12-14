#!/usr/bin/env -S uv run
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""
security/notify.py - 桌面版原生系統通知與審核彈窗
English: native desktop notifications and approval prompts.
支援：
1. macOS 原生 osascript 系統彈窗對話框
2. Windows Toast / PowerShell 彈窗
3. 終端機 TUI 降級提示
支援 PEP 723 規格與 uv run 極速跨平台執行。
"""

from __future__ import annotations

try:
    from memory.i18n import tr
except Exception:  # noqa: BLE001  語言模組缺席時維持中文
    def tr(zh: str, en: str) -> str:  # type: ignore[misc]
        return zh

import os
import sys
import subprocess
import platform

def prompt_desktop_approval(device_name: str, fingerprint: str, sas_code: str, timeout_sec: int = 30) -> bool:
    """跳出原生桌面彈窗請求使用者審核新設備加入，返回 True (核准) 或 False (拒絕)"""
    sys_name = platform.system()
    
    # 1. macOS 原生彈窗 (osascript)
    title = tr("🛡️ AgentMesh 設備配對審核", "🛡️ AgentMesh device pairing review")
    deny, approve = tr("拒絕", "Deny"), tr("核准", "Approve")
    if sys_name == "Darwin":
        body = tr(f"偵測到新設備請求加入叢集網格：\n├─ 設備名稱: {device_name}\n├─ 設備指紋: {fingerprint}\n└─ 安全比對碼: [ {sas_code} ]\n\n是否核准此設備並同步 Agent 數據？",
                  f"A new device wants to join the mesh:\n├─ Device name: {device_name}\n├─ Fingerprint: {fingerprint}\n└─ Security code: [ {sas_code} ]\n\nApprove this device and sync agent data?")
        applescript = f'''
        set dialogResult to display alert "{title}" message "{body}" as informational buttons {{"{deny}", "{approve}"}} default button "{approve}" giving up after {timeout_sec}
        if button returned of dialogResult is "{approve}" then
            return "true"
        else
            return "false"
        end if
        '''
        try:
            res = subprocess.run(["osascript", "-e", applescript], capture_output=True, text=True, timeout=timeout_sec + 2)
            if "true" in res.stdout.strip().lower():
                return True
            return False
        except Exception:
            pass # 降級到終端機提示

    # 2. Windows 彈窗 (PowerShell)
    elif sys_name == "Windows":
        ps_cmd = f'''
        Add-Type -AssemblyName PresentationFramework
        $result = [System.Windows.MessageBox]::Show("{tr(f"偵測到新設備請求加入網格：`n設備: {device_name}`n指紋: {fingerprint}`n比對碼: {sas_code}`n`n是否核准？", f"A new device wants to join the mesh:`nDevice: {device_name}`nFingerprint: {fingerprint}`nSecurity code: {sas_code}`n`nApprove?")}", "{title}", [System.Windows.MessageBoxButton]::YesNo, [System.Windows.MessageBoxImage]::Question)
        if ($result -eq [System.Windows.MessageBoxResult]::Yes) {{ Write-Output "true" }} else {{ Write-Output "false" }}
        '''
        try:
            res = subprocess.run(["powershell", "-NoProfile", "-Command", ps_cmd], capture_output=True, text=True, timeout=timeout_sec + 2)
            if "true" in res.stdout.strip().lower():
                return True
            return False
        except Exception:
            pass

    # 3. 降級：終端機文字提示
    print("\n" + "="*50)
    print(tr("🛡️ [AgentMesh 安全審核通知]", "🛡️ [AgentMesh security review]"))
    print(tr("偵測到新設備請求加入網格：", "A new device wants to join the mesh:"))
    print(tr(f"├─ 設備名稱: {device_name}", f"├─ Device name: {device_name}"))
    print(tr(f"├─ 設備指紋: {fingerprint}", f"├─ Fingerprint: {fingerprint}"))
    print(tr(f"└─ 6 位數安全比對碼: [ {sas_code} ]", f"└─ 6-digit security code: [ {sas_code} ]"))
    print("="*50)
    
    # 若在非互動式環境，預設拒絕以保安全
    if not sys.stdin.isatty():
        return False
        
    try:
        choice = input(tr("👉 請確認兩端螢幕比對碼是否一致。輸入 [y] 核准 | [n] 拒絕 : ", "👉 Check that both screens show the same code. Enter [y] approve | [n] deny: ")).strip().lower()
        return choice == "y"
    except Exception:
        return False
