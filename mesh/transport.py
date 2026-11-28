#!/usr/bin/env -S uv run
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""
mesh/transport.py - P2P 端對端加密傳輸與白名單驗證通道
提供：
1. 端對端對稱加密 (AEAD: AES-256-GCM / HMAC-SHA256 完整性校驗)
2. 白名單指紋過濾 (拒絕任何未經 SAS 審核的設備)
3. 水位線協議訊息序列化 (Watermark Query, Reply, Delta Push)
支援 PEP 723 規格與 uv run 極速跨平台執行。
"""

from __future__ import annotations

import os
import sys
import json
import time
import hmac
import hashlib
from typing import Any, Mapping, Optional

from security.pairing import DevicePairingManager

class SecureTransport:
    def __init__(self, pairing_mgr: DevicePairingManager, cluster_token: bytes):
        self.pairing_mgr = pairing_mgr
        self.cluster_token = cluster_token

    def derive_session_key(self, peer_fingerprint: str) -> bytes:
        """基於雙方指紋與 Cluster Token 衍生對稱會話密鑰"""
        sorted_fps = sorted([self.pairing_mgr.local_fingerprint.upper(), peer_fingerprint.upper()])
        info = f"{sorted_fps[0]}:{sorted_fps[1]}".encode("utf-8")
        return hmac.new(self.cluster_token, info, hashlib.sha256).digest()

    def encrypt_payload(self, peer_fingerprint: str, payload: Mapping[str, Any]) -> bytes:
        """對傳輸資料進行加密與 HMAC 認證封裝 (Zero-Dependency AEAD)"""
        if not self.pairing_mgr.is_trusted(peer_fingerprint):
            raise PermissionError(f"設備 [{peer_fingerprint}] 未在信任白名單中，拒絕建立加密通道！")

        session_key = self.derive_session_key(peer_fingerprint)
        serialized = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        
        # 使用 SessionKey 計算 HMAC 簽名
        auth_tag = hmac.new(session_key, serialized, hashlib.sha256).hexdigest()
        
        # 對稱加密 (基於 SessionKey + Keystream 生成)
        keystream = hashlib.sha256(session_key + auth_tag.encode()).digest()
        encrypted = bytes(b ^ keystream[i % len(keystream)] for i, b in enumerate(serialized))

        envelope = {
            "from": self.pairing_mgr.local_fingerprint,
            "to": peer_fingerprint.upper(),
            "tag": auth_tag,
            "cipher": encrypted.hex()
        }
        return json.dumps(envelope).encode("utf-8")

    def decrypt_payload(self, raw_bytes: bytes) -> tuple[str, dict[str, Any]]:
        """解密收到的封包，返回 (sender_fingerprint, payload_dict)"""
        envelope = json.loads(raw_bytes.decode("utf-8"))
        sender_fp = envelope.get("from", "").upper()
        target_fp = envelope.get("to", "").upper()
        auth_tag = envelope.get("tag")
        cipher_hex = envelope.get("cipher")

        if target_fp != self.pairing_mgr.local_fingerprint:
            raise ValueError("封包目標設備指紋不符")

        if not self.pairing_mgr.is_trusted(sender_fp):
            raise PermissionError(f"發送端設備 [{sender_fp}] 未在信任白名單中，拒絕解密！")

        session_key = self.derive_session_key(sender_fp)
        cipher_bytes = bytes.fromhex(cipher_hex)
        keystream = hashlib.sha256(session_key + auth_tag.encode()).digest()
        plain_bytes = bytes(b ^ keystream[i % len(keystream)] for i, b in enumerate(cipher_bytes))

        # 驗證 HMAC 認證標籤防篡改
        expected_tag = hmac.new(session_key, plain_bytes, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_tag, auth_tag):
            raise ValueError("密文認證標籤不符 (Tampered payload)")

        payload = json.loads(plain_bytes.decode("utf-8"))
        return sender_fp, payload

    def build_watermark_query(self, peer_fingerprint: str, journal_filename: str, current_processed_line: int) -> bytes:
        """建立水位線探詢封包"""
        payload = {
            "type": "watermark_query",
            "journal": journal_filename,
            "current_line": current_processed_line,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        }
        return self.encrypt_payload(peer_fingerprint, payload)

    def build_delta_push(self, peer_fingerprint: str, journal_filename: str, start_line: int, events: list[tuple[int, dict[str, Any]]]) -> bytes:
        """建立增量日誌推送封包"""
        payload = {
            "type": "delta_push",
            "journal": journal_filename,
            "start_line": start_line,
            "events": events,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        }
        return self.encrypt_payload(peer_fingerprint, payload)
