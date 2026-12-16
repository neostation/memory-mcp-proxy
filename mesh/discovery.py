#!/usr/bin/env -S uv run
# /// script
# requires-python = ">=3.11"
# dependencies = []
# ///
"""
mesh/discovery.py - 純局域網 UDP 廣播探針與 Multi-Key HMAC 握手驗證
English: LAN UDP broadcast discovery with multi-key HMAC handshake.
實現零配置同 Key 自動發現與群組隔離：
1. 時間戳記防重放 (Timestamp Window ±30s)
2. Nonce 雜湊防重複攻擊
3. HMAC-SHA256 金鑰持有資格校驗（支援單一 token 與多群組 key_id 隔離）
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from typing import Any, Mapping, Optional

MAGIC_HEADER = "AGENT_MESH_HELLO_V1"
DEFAULT_DISCOVERY_PORT = 49200
DEFAULT_SYNC_PORT = 49201
# 探索協定版本：v4 起封包必帶簽章涵蓋的協定版本與狀態摘要（心跳同步）；低於此版本的設備一律不同步，需更新
PROTO_VERSION = 5
MIN_PROTO_VERSION = 5  # FEAT-170：同步交換新增 compacted_event_hashes，舊版會回填已壓縮事件
_STATE_RE_CHARS = set("0123456789abcdef")


def _build_sign_target(
    *,
    device_id: str,
    sync_port: int,
    pkt_time: int,
    nonce: str,
    pkt_type: str,
    key_id: Optional[str],
    proto: int = PROTO_VERSION,
    state: str = "",
) -> bytes:
    key_suffix = f":{key_id}" if key_id else ""
    key_suffix += f":p{int(proto)}:s{state}"
    if pkt_type == "hello":
        raw = f"{MAGIC_HEADER}:{device_id}:{sync_port}:{pkt_time}:{nonce}{key_suffix}"
    else:
        raw = f"{MAGIC_HEADER}:{pkt_type}:{device_id}:{sync_port}:{pkt_time}:{nonce}{key_suffix}"
    return raw.encode("utf-8")


def create_discovery_packet(
    device_id: str,
    token: bytes,
    sync_port: int = DEFAULT_SYNC_PORT,
    pkt_type: str = "hello",
    key_id: Optional[str] = None,
    state: str = "",
) -> bytes:
    """生成帶有 HMAC 簽名與 Nonce 的廣播探針封包 (支援 hello, probe, probe_reply)。

    state 為本機資料狀態摘要（16 位十六進位），對端據此判斷是否需要同步（心跳同步）。
    """
    state = state if (len(state) <= 32 and set(state) <= _STATE_RE_CHARS) else ""
    now = int(time.time())
    nonce = uuid.uuid4().hex[:12]
    sign_target = _build_sign_target(
        device_id=device_id,
        sync_port=sync_port,
        pkt_time=now,
        nonce=nonce,
        pkt_type=pkt_type,
        key_id=key_id,
        proto=PROTO_VERSION,
        state=state,
    )
    signature = hmac.new(token, sign_target, hashlib.sha256).hexdigest()

    packet: dict[str, Any] = {
        "magic": MAGIC_HEADER,
        "type": pkt_type,
        "device_id": device_id,
        "sync_port": sync_port,
        "timestamp": now,
        "nonce": nonce,
        "sig": signature,
        "proto": PROTO_VERSION,
        "state": state,
    }
    if key_id:
        packet["key_id"] = key_id
    return json.dumps(packet, ensure_ascii=False).encode("utf-8")


def verify_discovery_packet(
    data: bytes,
    token: bytes,
    seen_nonces: Optional[set[str]] = None,
    max_drift_sec: int = 30,
    expected_key_id: Optional[str] = None,
) -> tuple[bool, Optional[dict[str, Any]], Optional[str]]:
    """驗證廣播封包，返回 (is_valid, packet_dict, error_msg)"""
    try:
        packet = json.loads(data.decode("utf-8"))
    except Exception:
        return False, None, "Invalid JSON encoding"

    if packet.get("magic") != MAGIC_HEADER:
        return False, None, "Unknown magic header"

    device_id = packet.get("device_id")
    sync_port = packet.get("sync_port")
    pkt_time = packet.get("timestamp")
    nonce = packet.get("nonce")
    sig = packet.get("sig")
    pkt_type = packet.get("type", "hello")
    pkt_key_id = packet.get("key_id")

    if not all([device_id, sync_port, pkt_time, nonce, sig]):
        return False, None, "Missing packet fields"

    proto = packet.get("proto")
    if not isinstance(proto, int) or proto < MIN_PROTO_VERSION:
        # 舊版設備：不同步，回報需更新（封包未驗證，只供狀態提示）
        return False, packet, "outdated_protocol"
    state = packet.get("state", "")
    if not isinstance(state, str) or len(state) > 32 or not set(state) <= _STATE_RE_CHARS:
        return False, None, "Invalid state field"

    if expected_key_id is not None and pkt_key_id != expected_key_id:
        return False, None, "Key ID mismatch"

    now = int(time.time())
    if abs(now - pkt_time) > max_drift_sec:
        return False, None, f"Packet expired (drift: {abs(now - pkt_time)}s)"

    if seen_nonces is not None:
        if nonce in seen_nonces:
            return False, None, "Duplicate nonce (replay attack detected)"
        seen_nonces.add(nonce)

    sign_target = _build_sign_target(
        device_id=str(device_id),
        sync_port=int(sync_port),
        pkt_time=int(pkt_time),
        nonce=str(nonce),
        pkt_type=str(pkt_type),
        key_id=str(pkt_key_id) if pkt_key_id else None,
        proto=int(proto),
        state=state,
    )
    expected_sig = hmac.new(token, sign_target, hashlib.sha256).hexdigest()

    if not hmac.compare_digest(expected_sig, str(sig)):
        return False, None, "Signature mismatch"

    return True, packet, None


def verify_packet_for_tokens(
    data: bytes,
    tokens_by_key_id: Mapping[str, bytes],
    seen_nonces: Optional[set[str]] = None,
    max_drift_sec: int = 30,
) -> tuple[bool, Optional[str], Optional[dict[str, Any]], Optional[str]]:
    """依封包內的 key_id 匹配對應群組 token 並驗證 HMAC。"""
    try:
        packet = json.loads(data.decode("utf-8"))
    except Exception:
        return False, None, None, "Invalid JSON encoding"
    key_id = packet.get("key_id")
    if not isinstance(key_id, str) or key_id not in tokens_by_key_id:
        return False, None, None, "Unknown key_id"
    ok, verified_pkt, err = verify_discovery_packet(
        data,
        tokens_by_key_id[key_id],
        seen_nonces=seen_nonces,
        max_drift_sec=max_drift_sec,
        expected_key_id=key_id,
    )
    return ok, (key_id if ok else None), verified_pkt, err
