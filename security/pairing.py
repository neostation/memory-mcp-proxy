#!/usr/bin/env -S uv run
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""
security/pairing.py - 零信任設備身分、6 位數 SAS 審核與白名單管理
English: zero-trust device identity, 6-digit SAS verification and allowlist.
提供：
1. 設備公私鑰指紋提取
2. 對稱式 6 位數安全比對碼 (Short Authentication String, SAS) 生成
3. 人工審核白名單 (trusted_devices.json) 管理 (查詢、核准、撤銷)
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
import json
import time
import hmac
import hashlib
from pathlib import Path
from typing import Any, Mapping, Optional

class DevicePairingManager:
    def __init__(self, security_root: Optional[Path] = None, local_fingerprint: Optional[str] = None):
        if security_root is None:
            self.security_root = Path.home() / ".agents" / "security"
        else:
            self.security_root = Path(security_root).resolve()

        self.security_root.mkdir(parents=True, exist_ok=True)
        self.whitelist_file = self.security_root / "trusted_devices.json"

        if local_fingerprint is None:
            self.local_fingerprint = self._get_or_create_local_fingerprint()
        else:
            self.local_fingerprint = local_fingerprint

    def _get_or_create_local_fingerprint(self) -> str:
        """獲取或生成本地設備長效指紋"""
        pub_key = self.security_root / "identity.pub"
        if pub_key.exists():
            try:
                content = pub_key.read_text(encoding="utf-8").strip()
                return hashlib.sha256(content.encode()).hexdigest()[:8].upper()
            except Exception:
                pass

        # 隨機產生 8 碼指紋並保存虛擬公鑰
        fp = hashlib.sha256(f"dev_{time.time()}_{os.getpid()}".encode()).hexdigest()[:8].upper()
        pub_key.write_text(f"ED25519_PUB_{fp}\n", encoding="utf-8")
        return fp

    @staticmethod
    def calculate_sas(fingerprint_a: str, fingerprint_b: str, salt: str = "agent_mesh_sas_v1") -> str:
        """對稱式 6 位數安全比對碼 (SAS) 計算
        無論是 A 對 B 還是 B 對 A，雙方輸出的 6 位數 100% 相同，杜絕中間人攻擊。
        """
        # 字典序排序，確保對稱性
        sorted_fps = sorted([fingerprint_a.upper(), fingerprint_b.upper()])
        combined = f"{sorted_fps[0]}:{sorted_fps[1]}:{salt}".encode("utf-8")
        raw_hash = hashlib.sha256(combined).digest()
        
        # 轉換為 6 位數字
        num = int.from_bytes(raw_hash[:4], byteorder="big") % 1000000
        code_str = f"{num:06d}"
        return f"{code_str[:3]} {code_str[3:]}"

    def load_trusted_devices(self) -> dict[str, dict[str, Any]]:
        """載入白名單字典 {fingerprint: device_info}"""
        if not self.whitelist_file.exists():
            return {}
        try:
            return json.loads(self.whitelist_file.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def save_trusted_devices(self, data: Mapping[str, Any]):
        """安全寫入白名單檔案 (chmod 600)"""
        tmp = self.whitelist_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        try:
            tmp.chmod(0o600)
        except OSError:
            pass
        tmp.replace(self.whitelist_file)

    def is_trusted(self, fingerprint: str) -> bool:
        """核對指定設備是否已在信任白名單中"""
        fp = fingerprint.upper()
        if fp == self.local_fingerprint:
            return True
        trusted = self.load_trusted_devices()
        return fp in trusted and trusted[fp].get("status") == "approved"

    def approve_device(self, fingerprint: str, device_name: str, ip: str = "", scopes: Optional[list[str]] = None) -> dict[str, Any]:
        """核准並記錄新設備至白名單"""
        fp = fingerprint.upper()
        devices = self.load_trusted_devices()
        
        effective_ip = ip
        if not effective_ip and fp in devices:
            effective_ip = devices[fp].get("ip", "")

        record = {
            "fingerprint": fp,
            "device_name": device_name,
            "ip": effective_ip,
            "status": "approved",
            "approved_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "scopes": scopes or ["memory", "skills", "sessions"]
        }
        devices[fp] = record
        self.save_trusted_devices(devices)
        print(tr(f"🛡️ [Security] 設備 [{device_name}] ({fp}) 已成功核准並列入受信白名單！", f"🛡️ [Security] Device [{device_name}] ({fp}) approved and added to the trusted list"))
        return record

    def update_device_ip(self, fingerprint: str, ip: str) -> bool:
        """更新受信設備的最新 LAN IP 位址"""
        if not ip:
            return False
        fp = fingerprint.upper()
        devices = self.load_trusted_devices()
        if fp in devices and devices[fp].get("status") == "approved":
            if devices[fp].get("ip") != ip:
                devices[fp]["ip"] = ip
                devices[fp]["last_seen"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                self.save_trusted_devices(devices)
                return True
        return False

    def revoke_device(self, fingerprint: str) -> bool:
        """撤銷設備存取權限"""
        fp = fingerprint.upper()
        devices = self.load_trusted_devices()
        if fp in devices:
            devices[fp]["status"] = "revoked"
            devices[fp]["revoked_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            self.save_trusted_devices(devices)
            print(tr(f"🚫 [Security] 設備指紋 [{fp}] 權限已被撤銷！", f"🚫 [Security] Device [{fp}] has been revoked"))
            return True
        return False

    def remove_device(self, fingerprint: str) -> bool:
        """徹底自白名單中刪除設備紀錄"""
        fp = fingerprint.upper()
        devices = self.load_trusted_devices()
        if fp in devices:
            del devices[fp]
            self.save_trusted_devices(devices)
            print(tr(f"🗑️ [Security] 設備指紋 [{fp}] 已自白名單中徹底刪除！", f"🗑️ [Security] Device [{fp}] has been removed from the trusted list"))
            return True
        return False

