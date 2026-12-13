#!/usr/bin/env python3
"""
mesh/autostart.py - na2a 原生 P2P 增量同步守護行程跨平台開機自啟動管理員
English: cross-platform autostart manager for the P2P sync daemon.

支援跨平台作業系統使用者層級自啟動（零 Root / 零系統管理員權限需求）：
1. macOS: ~/Library/LaunchAgents/com.na2a.mesh.plist (由 launchd 守護，支援重啟自啟與異常重啟)
2. Windows: %APPDATA%/Microsoft/Windows/Start Menu/Programs/Startup/na2a_mesh_autostart.vbs (VBScript 靜默無彈窗啟動)
3. Linux: ~/.config/systemd/user/na2a-mesh.service 或 ~/.config/autostart/na2a-mesh.desktop
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict, Any, Optional

LAUNCHD_PLIST_TEMPLATE = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.na2a.mesh</string>
    <key>ProgramArguments</key>
    <array>
        <string>{na2a_bin}</string>
        <string>mesh</string>
        <string>daemon</string>
        <string>--foreground</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{log_out}</string>
    <key>StandardErrorPath</key>
    <string>{log_err}</string>
</dict>
</plist>
"""

WINDOWS_VBS_TEMPLATE = """Set WshShell = CreateObject("WScript.Shell")
WshShell.Run "cmd /c na2a mesh daemon --start", 0, False
Set WshShell = Nothing
"""

SYSTEMD_SERVICE_TEMPLATE = """[Unit]
Description=na2a P2P Mesh Sync Daemon
After=network.target

[Service]
Type=simple
ExecStart={na2a_bin} mesh daemon --foreground
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
"""


class AutostartManager:
    """跨平台開機自啟動管理員"""

    def __init__(
        self,
        agents_home: Optional[Path] = None,
        custom_target_dir: Optional[Path] = None,
        platform: Optional[str] = None
    ):
        self.agents_home = agents_home or (Path.home() / ".agents")
        self.platform = platform or sys.platform
        self.custom_target_dir = custom_target_dir
        self.na2a_bin = self._resolve_na2a_bin()

    def _resolve_na2a_bin(self) -> str:
        """尋找系統中最合適的 na2a 執行檔路徑"""
        which_bin = shutil.which("na2a")
        if which_bin:
            return which_bin
        candidates = [
            Path.home() / ".local" / "bin" / ("na2a.cmd" if self.platform == "win32" else "na2a"),
            Path.home() / ".local" / "bin" / "na2a",
            self.agents_home / "bin" / ("na2a.cmd" if self.platform == "win32" else "na2a"),
            self.agents_home / "bin" / "na2a"
        ]
        for c in candidates:
            if c.exists():
                return str(c)
        return "na2a"

    def get_target_file(self) -> Path:
        """取得目前平台開機自啟動設定檔路徑"""
        if self.custom_target_dir:
            if self.platform == "darwin":
                return self.custom_target_dir / "com.na2a.mesh.plist"
            elif self.platform == "win32":
                return self.custom_target_dir / "na2a_mesh_autostart.vbs"
            else:
                return self.custom_target_dir / "na2a-mesh.service"

        if self.platform == "darwin":
            return Path.home() / "Library" / "LaunchAgents" / "com.na2a.mesh.plist"
        elif self.platform == "win32":
            appdata = os.environ.get("APPDATA")
            if appdata:
                startup_dir = Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
            else:
                startup_dir = Path.home() / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
            return startup_dir / "na2a_mesh_autostart.vbs"
        else:
            return Path.home() / ".config" / "systemd" / "user" / "na2a-mesh.service"

    def is_enabled(self) -> bool:
        """檢查開機自啟動是否已啟用"""
        target = self.get_target_file()
        return target.exists()

    def enable(self) -> bool:
        """啟用開機自啟動"""
        target = self.get_target_file()
        target.parent.mkdir(parents=True, exist_ok=True)

        if self.platform == "darwin":
            log_out = self.agents_home / "mesh_daemon.log"
            log_err = self.agents_home / "mesh_daemon.err"
            plist_content = LAUNCHD_PLIST_TEMPLATE.format(
                na2a_bin=self.na2a_bin,
                log_out=str(log_out),
                log_err=str(log_err)
            )
            target.write_text(plist_content, encoding="utf-8")
            if not self.custom_target_dir:
                try:
                    subprocess.run(["launchctl", "unload", str(target)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    subprocess.run(["launchctl", "load", "-w", str(target)], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                except Exception:
                    pass
            return True

        elif self.platform == "win32":
            target.write_text(WINDOWS_VBS_TEMPLATE, encoding="ascii")
            return True

        else:
            # Linux systemd user service
            service_content = SYSTEMD_SERVICE_TEMPLATE.format(na2a_bin=self.na2a_bin)
            target.write_text(service_content, encoding="utf-8")
            if not self.custom_target_dir:
                try:
                    subprocess.run(["systemctl", "--user", "daemon-reload"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    subprocess.run(["systemctl", "--user", "enable", "--now", "na2a-mesh.service"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                except Exception:
                    pass
            return True

    def disable(self) -> bool:
        """停用開機自啟動"""
        target = self.get_target_file()

        if self.platform == "darwin":
            if not self.custom_target_dir and target.exists():
                try:
                    subprocess.run(["launchctl", "unload", "-w", str(target)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                except Exception:
                    pass
            if target.exists():
                target.unlink()
            return True

        elif self.platform == "win32":
            if target.exists():
                target.unlink()
            return True

        else:
            if not self.custom_target_dir and target.exists():
                try:
                    subprocess.run(["systemctl", "--user", "disable", "--now", "na2a-mesh.service"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                except Exception:
                    pass
            if target.exists():
                target.unlink()
            return True

    def get_status(self) -> Dict[str, Any]:
        """查詢開機自啟動狀態"""
        target = self.get_target_file()
        enabled = target.exists()
        return {
            "platform": self.platform,
            "enabled": enabled,
            "target_file": str(target),
            "na2a_bin": self.na2a_bin
        }
