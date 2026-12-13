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

import os
import sys
import subprocess
import platform

def prompt_desktop_approval(device_name: str, fingerprint: str, sas_code: str, timeout_sec: int = 30) -> bool:
    """跳出原生桌面彈窗請求使用者審核新設備加入，返回 True (核准) 或 False (拒絕)"""
    sys_name = platform.system()
    
    # 1. macOS 原生彈窗 (osascript)
    if sys_name == "Darwin":
        applescript = f'''
        set dialogResult to display alert "🛡️ AgentMesh 設備配對審核" message "偵測到新設備請求加入叢集網格：\n├─ 設備名稱: {device_name}\n├─ 設備指紋: {fingerprint}\n└─ 安全比對碼: [ {sas_code} ]\n\n是否核准此設備並同步 Agent 數據？" as informational buttons {{"拒絕", "核准"}} default button "核准" giving up after {timeout_sec}
        if button returned of dialogResult is "核准" then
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
        $result = [System.Windows.MessageBox]::Show("偵測到新設備請求加入網格：`n設備: {device_name}`n指紋: {fingerprint}`n比對碼: {sas_code}`n`n是否核准？", "🛡️ AgentMesh 設備配對審核", [System.Windows.MessageBoxButton]::YesNo, [System.Windows.MessageBoxImage]::Question)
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
    print("🛡️ [AgentMesh 安全審核通知]")
    print(f"偵測到新設備請求加入網格：")
    print(f"├─ 設備名稱: {device_name}")
    print(f"├─ 設備指紋: {fingerprint}")
    print(f"└─ 6 位數安全比對碼: [ {sas_code} ]")
    print("="*50)
    
    # 若在非互動式環境，預設拒絕以保安全
    if not sys.stdin.isatty():
        return False
        
    try:
        choice = input("👉 請確認兩端螢幕比對碼是否一致。輸入 [y] 核准 | [n] 拒絕 : ").strip().lower()
        return choice == "y"
    except Exception:
        return False
