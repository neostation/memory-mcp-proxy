#!/usr/bin/env -S uv run
# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography>=42"]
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
import sqlite3
from contextlib import closing
from typing import Any, Mapping, Optional

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError as exc:
    print("錯誤：P2P 無法啟動；缺少 cryptography，請在執行環境安裝 cryptography>=42。", file=sys.stderr)
    raise ImportError("P2P 無法啟動：缺少 cryptography>=42") from exc
from security.pairing import DevicePairingManager

class SecureTransport:
    def __init__(self, pairing_mgr: DevicePairingManager, cluster_token: bytes):
        self.pairing_mgr = pairing_mgr
        self.cluster_token = cluster_token
        self.allow_legacy_receive = os.environ.get("MEMORY_MCP_ALLOW_LEGACY", "1").strip().lower() not in ("0", "false", "no", "off")

    def derive_session_key(self, peer_fingerprint: str) -> bytes:
        """基於雙方指紋與 Cluster Token 衍生對稱會話密鑰"""
        sorted_fps = sorted([self.pairing_mgr.local_fingerprint.upper(), peer_fingerprint.upper()])
        info = f"{sorted_fps[0]}:{sorted_fps[1]}".encode("utf-8")
        return hmac.new(self.cluster_token, info, hashlib.sha256).digest()

    def encrypt_payload(self, peer_fingerprint: str, payload: Mapping[str, Any]) -> bytes:
        """以隨機 nonce 與 AES-GCM 傳送第 2 版封包。"""
        if not self.pairing_mgr.is_trusted(peer_fingerprint):
            raise PermissionError(f"設備 [{peer_fingerprint}] 未在信任白名單中，拒絕建立加密通道！")

        serialized = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        sender = self.pairing_mgr.local_fingerprint.upper()
        target = peer_fingerprint.upper()
        nonce = os.urandom(12)
        key = self._aead_key(target)
        aad = self._aad(sender, target)
        encrypted = AESGCM(key).encrypt(nonce, serialized, aad)
        envelope = {"version": 2, "from": sender, "to": target,
                    "nonce": nonce.hex(), "cipher": encrypted.hex()}
        return json.dumps(envelope).encode("utf-8")

    def _aead_key(self, peer_fingerprint: str) -> bytes:
        peers = sorted([self.pairing_mgr.local_fingerprint.upper(), peer_fingerprint.upper()])
        info = ("memory-mcp-mesh-v2:" + ":".join(peers)).encode("utf-8")
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(self.cluster_token)

    @staticmethod
    def _aad(sender: str, target: str) -> bytes:
        return json.dumps({"version": 2, "from": sender, "to": target}, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def _record_nonce(self, key: bytes, sender: str, target: str, nonce: bytes) -> None:
        """以 SQLite 唯一鍵跨行程及重啟拒絕重放；安全目錄不屬 mesh 同步範圍。"""
        root = self.pairing_mgr.security_root
        root.mkdir(parents=True, exist_ok=True)
        path = root / "mesh_replay_guard.db"
        digest = hashlib.sha256(key + b"\0" + sender.encode() + b"\0" + target.encode() + b"\0" + nonce).digest()
        with closing(sqlite3.connect(path, timeout=5.0)) as conn, conn:
            conn.execute("CREATE TABLE IF NOT EXISTS received_nonces (digest BLOB PRIMARY KEY)")
            try:
                conn.execute("INSERT INTO received_nonces(digest) VALUES (?)", (digest,))
            except sqlite3.IntegrityError as exc:
                raise ValueError("拒絕重放封包") from exc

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

        version = envelope.get("version")
        if version == 2 and type(version) is int:
            try:
                nonce = bytes.fromhex(envelope["nonce"])
                cipher = bytes.fromhex(cipher_hex)
                if len(nonce) != 12:
                    raise ValueError("nonce 長度錯誤")
                key = self._aead_key(sender_fp)
                plain = AESGCM(key).decrypt(nonce, cipher, self._aad(sender_fp, target_fp))
            except (KeyError, TypeError, ValueError, InvalidTag) as exc:
                raise ValueError("封包認證失敗") from exc
            payload = json.loads(plain.decode("utf-8"))
            self._record_nonce(key, sender_fp, target_fp, nonce)
            return sender_fp, payload
        if version is not None:
            raise ValueError("不支援的封包版本")
        if not self.allow_legacy_receive:
            raise ValueError("舊版封包接收已停用")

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
