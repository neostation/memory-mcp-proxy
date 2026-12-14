#!/usr/bin/env -S uv run
# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography>=42"]
# ///
"""
mesh/transport.py - P2P 端對端加密傳輸與白名單驗證通道
English: end-to-end encrypted P2P transport with allowlist verification.
提供：
1. 端對端對稱加密 (AEAD: AES-256-GCM / HMAC-SHA256 完整性校驗)
2. 白名單指紋過濾 (拒絕任何未經 SAS 審核的設備)
3. 水位線協議訊息序列化 (Watermark Query, Reply, Delta Push)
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
import sqlite3
from contextlib import closing
from typing import Any, Mapping, Optional

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
except ImportError as exc:
    print(tr("錯誤：P2P 無法啟動；缺少 cryptography，請在執行環境安裝 cryptography>=42。", "Error: P2P cannot start; cryptography is missing. Install cryptography>=42 in the runtime environment."), file=sys.stderr)
    raise ImportError(tr("P2P 無法啟動：缺少 cryptography>=42", "P2P cannot start: cryptography>=42 is missing")) from exc
from security.pairing import DevicePairingManager

def _env_setting(name: str, default: str) -> str:
    """讀取環境變數；未設定或只有空白時採用預設值。

    Windows 以 [Environment]::SetEnvironmentVariable(name, $null, "User") 移除變數時，
    可能在登錄檔留下空字串；若不視為未設定，空字串會讓協定設定解析失敗或意外開關功能。
    """
    value = os.environ.get(name)
    if value is None or not value.strip():
        return default
    return value.strip()


class SecureTransport:
    def __init__(self, pairing_mgr: DevicePairingManager, cluster_token: bytes):
        self.pairing_mgr = pairing_mgr
        self.cluster_token = cluster_token
        self.allow_legacy_receive = _env_setting("MEMORY_MCP_ALLOW_LEGACY", "1").lower() not in ("0", "false", "no", "off")
        self.allow_untimed = _env_setting("MEMORY_MCP_ALLOW_UNTIMED_V2", "0").lower() in ("1", "true", "yes", "on")
        self.send_version = _env_setting("MEMORY_MCP_MESH_SEND_VERSION", "3")
        if self.send_version not in ("2", "3"):
            raise ValueError(tr("不支援的發送協定版本", "Unsupported send protocol version"))
        try:
            self.replay_window_s = max(1, min(86400, int(_env_setting("MEMORY_MCP_REPLAY_WINDOW_S", "300"))))
        except ValueError as exc:
            raise ValueError(tr("MEMORY_MCP_REPLAY_WINDOW_S 必須為整數", "MEMORY_MCP_REPLAY_WINDOW_S must be an integer")) from exc

    def derive_session_key(self, peer_fingerprint: str) -> bytes:
        """基於雙方指紋與 Cluster Token 衍生對稱會話密鑰"""
        sorted_fps = sorted([self.pairing_mgr.local_fingerprint.upper(), peer_fingerprint.upper()])
        info = f"{sorted_fps[0]}:{sorted_fps[1]}".encode("utf-8")
        return hmac.new(self.cluster_token, info, hashlib.sha256).digest()

    def encrypt_payload(self, peer_fingerprint: str, payload: Mapping[str, Any]) -> bytes:
        """以隨機 nonce 與 AES-GCM 傳送第 2 版封包。"""
        if not self.pairing_mgr.is_trusted(peer_fingerprint):
            raise PermissionError(tr(f"設備 [{peer_fingerprint}] 未在信任白名單中，拒絕建立加密通道！", f"Device [{peer_fingerprint}] is not trusted; refusing to open an encrypted channel"))

        serialized = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        sender = self.pairing_mgr.local_fingerprint.upper()
        target = peer_fingerprint.upper()
        nonce = os.urandom(12)
        key = self._aead_key(target)
        version = int(self.send_version)
        timestamp = int(time.time()) if version == 3 else None
        aad = self._aad(sender, target, version, timestamp)
        encrypted = AESGCM(key).encrypt(nonce, serialized, aad)
        envelope = {"version": version, "from": sender, "to": target,
                    "nonce": nonce.hex(), "cipher": encrypted.hex()}
        if timestamp is not None:
            envelope["timestamp"] = timestamp
        return json.dumps(envelope).encode("utf-8")

    def _aead_key(self, peer_fingerprint: str) -> bytes:
        peers = sorted([self.pairing_mgr.local_fingerprint.upper(), peer_fingerprint.upper()])
        info = ("memory-mcp-mesh-v2:" + ":".join(peers)).encode("utf-8")
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(self.cluster_token)

    @staticmethod
    def _aad(sender: str, target: str, version: int = 2, timestamp: Optional[int] = None) -> bytes:
        header = {"version": version, "from": sender, "to": target}
        if version == 3:
            header["timestamp"] = timestamp
        return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def _record_nonce(self, key: bytes, sender: str, target: str, nonce: bytes) -> None:
        """以 SQLite 唯一鍵跨行程及重啟拒絕重放；安全目錄不屬 mesh 同步範圍。"""
        root = self.pairing_mgr.security_root
        root.mkdir(parents=True, exist_ok=True)
        path = root / "mesh_replay_guard.db"
        digest = hashlib.sha256(key + b"\0" + sender.encode() + b"\0" + target.encode() + b"\0" + nonce).digest()
        with closing(sqlite3.connect(path, timeout=5.0)) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("CREATE TABLE IF NOT EXISTS replay_policy (name TEXT PRIMARY KEY, value INTEGER NOT NULL)")
            if conn.execute("SELECT value FROM replay_policy WHERE name='untimed_retired'").fetchone():
                raise ValueError(tr("無時間戳協定已永久停用；不得重新啟用", "The untimestamped protocol is permanently disabled and cannot be re-enabled"))
            conn.execute("CREATE TABLE IF NOT EXISTS received_nonces (digest BLOB PRIMARY KEY)")
            try:
                conn.execute("INSERT INTO received_nonces(digest) VALUES (?)", (digest,))
            except sqlite3.IntegrityError as exc:
                raise ValueError(tr("拒絕重放封包", "Replayed packet rejected")) from exc

    def _record_timed_nonce(self, key: bytes, sender: str, target: str, nonce: bytes, timestamp: int) -> None:
        """在同一交易內以單調水位檢查有效期限、清理過期項目並防重放。"""
        root = self.pairing_mgr.security_root
        root.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256(key + b"\0" + sender.encode() + b"\0" + target.encode() + b"\0" + nonce).digest()
        with closing(sqlite3.connect(root / "mesh_replay_guard.db", timeout=5.0)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("CREATE TABLE IF NOT EXISTS timed_nonces (digest BLOB PRIMARY KEY, expires_at INTEGER NOT NULL)")
            conn.execute("CREATE TABLE IF NOT EXISTS replay_clock (id INTEGER PRIMARY KEY CHECK(id = 1), highwater INTEGER NOT NULL)")
            conn.execute("CREATE TABLE IF NOT EXISTS replay_policy (name TEXT PRIMARY KEY, value INTEGER NOT NULL)")
            row = conn.execute("SELECT highwater FROM replay_clock WHERE id = 1").fetchone()
            now = max(int(time.time()), row[0] if row else 0)
            if abs(timestamp - now) > self.replay_window_s:
                raise ValueError(tr("封包時間超出允許範圍", "Packet timestamp outside the allowed window"))
            if not self.allow_untimed:
                # 嚴格模式首次成功處理 v3 時原子退役無時間戳協定，避免清除舊紀錄後再開啟造成重放。
                conn.execute("INSERT OR IGNORE INTO replay_policy(name, value) VALUES ('untimed_retired', 1)")
                conn.execute("CREATE TABLE IF NOT EXISTS received_nonces (digest BLOB PRIMARY KEY)")
                conn.execute("DELETE FROM received_nonces")
            conn.execute("INSERT OR REPLACE INTO replay_clock(id, highwater) VALUES (1, ?)", (now,))
            conn.execute("DELETE FROM timed_nonces WHERE expires_at < ?", (now,))
            try:
                conn.execute("INSERT INTO timed_nonces(digest, expires_at) VALUES (?, ?)",
                             # 保留至可設定的最大窗口，避免日後放寬設定後重新接受已清除的封包。
                             (digest, timestamp + 86400))
            except sqlite3.IntegrityError as exc:
                raise ValueError(tr("拒絕重放封包", "Replayed packet rejected")) from exc
            conn.commit()

    def decrypt_payload(self, raw_bytes: bytes) -> tuple[str, dict[str, Any]]:
        """解密收到的封包，返回 (sender_fingerprint, payload_dict)"""
        envelope = json.loads(raw_bytes.decode("utf-8"))
        sender_fp = envelope.get("from", "").upper()
        target_fp = envelope.get("to", "").upper()
        auth_tag = envelope.get("tag")
        cipher_hex = envelope.get("cipher")

        if target_fp != self.pairing_mgr.local_fingerprint:
            raise ValueError(tr("封包目標設備指紋不符", "Packet target fingerprint mismatch"))

        if not self.pairing_mgr.is_trusted(sender_fp):
            raise PermissionError(tr(f"發送端設備 [{sender_fp}] 未在信任白名單中，拒絕解密！", f"Sender device [{sender_fp}] is not trusted; refusing to decrypt"))

        version = envelope.get("version")
        if type(version) is int and version in (2, 3):
            if version == 2 and not self.allow_untimed:
                raise ValueError(tr("未含時間戳的 v2 封包已停用", "Untimestamped v2 packets are disabled"))
            try:
                nonce = bytes.fromhex(envelope["nonce"])
                cipher = bytes.fromhex(cipher_hex)
                if len(nonce) != 12:
                    raise ValueError(tr("nonce 長度錯誤", "Invalid nonce length"))
                timestamp = envelope.get("timestamp") if version == 3 else None
                if version == 3 and (type(timestamp) is not int or timestamp < 0):
                    raise ValueError(tr("封包時間錯誤", "Invalid packet timestamp"))
                key = self._aead_key(sender_fp)
                plain = AESGCM(key).decrypt(nonce, cipher, self._aad(sender_fp, target_fp, version, timestamp))
            except (KeyError, TypeError, ValueError, InvalidTag) as exc:
                raise ValueError(tr("封包認證失敗", "Packet authentication failed")) from exc
            payload = json.loads(plain.decode("utf-8"))
            if version == 3:
                self._record_timed_nonce(key, sender_fp, target_fp, nonce, timestamp)
            else:
                self._record_nonce(key, sender_fp, target_fp, nonce)
            return sender_fp, payload
        if version is not None:
            raise ValueError(tr("不支援的封包版本", "Unsupported packet version"))
        if not self.allow_legacy_receive or not self.allow_untimed:
            raise ValueError(tr("舊版封包接收已停用", "Receiving legacy packets is disabled"))

        session_key = self.derive_session_key(sender_fp)
        cipher_bytes = bytes.fromhex(cipher_hex)
        keystream = hashlib.sha256(session_key + auth_tag.encode()).digest()
        plain_bytes = bytes(b ^ keystream[i % len(keystream)] for i, b in enumerate(cipher_bytes))

        # 驗證 HMAC 認證標籤防篡改
        expected_tag = hmac.new(session_key, plain_bytes, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_tag, auth_tag):
            raise ValueError(tr("密文認證標籤不符 (Tampered payload)", "Ciphertext authentication tag mismatch (tampered payload)"))

        payload = json.loads(plain_bytes.decode("utf-8"))
        # 舊格式無 nonce；以認證標籤去重，可能拒絕相同明文的合法重傳。
        self._record_nonce(session_key, sender_fp, target_fp, bytes.fromhex(auth_tag))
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
