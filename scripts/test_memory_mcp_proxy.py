#!/usr/bin/env python3
"""Unit and isolated HTTP E2E tests for memory_mcp_proxy.py."""

from __future__ import annotations

from contextlib import closing, contextmanager
import gc
import http.client
import io
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import memory_mcp_proxy as proxy


@contextmanager
def _managed_tempdir():
    td = tempfile.TemporaryDirectory()
    try:
        yield td.name
    finally:
        gc.collect()
        gc.collect()
        td.cleanup()


def _raw_http_request(
    port: int,
    method: str,
    path: str,
    *,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    host: str = "127.0.0.1",
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=5)
    try:
        req_headers = dict(headers or {})
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        resp_body = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, resp_body
    finally:
        conn.close()


class TestSecurityAndBinding(unittest.TestCase):
    def test_validate_loopback_host_accepts_loopback_only(self) -> None:
        self.assertEqual(proxy.validate_loopback_host("127.0.0.1"), "127.0.0.1")
        self.assertEqual(proxy.validate_loopback_host("::1"), "::1")
        for bad in ("0.0.0.0", "::", "localhost", "192.168.1.1", "example.com", ""):
            with self.assertRaises(ValueError):
                proxy.validate_loopback_host(bad)

    def test_cli_refuses_non_loopback_host(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_DIR / "memory_mcp_proxy.py"),
                    "--host",
                    "0.0.0.0",
                    "--agents-home",
                    td,
                ],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("non-loopback", proc.stderr.lower())

    def test_resolve_port_precedence(self) -> None:
        with mock.patch.dict(os.environ, {"MEMORY_MCP_PROXY_PORT": "49999"}, clear=False):
            self.assertEqual(proxy.resolve_port(None), 49999)
            self.assertEqual(proxy.resolve_port(50123), 50123)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("MEMORY_MCP_PROXY_PORT", None)
            self.assertEqual(proxy.resolve_port(None), 49210)
        with self.assertRaises(ValueError):
            proxy.resolve_port(70000)

    def test_ensure_bearer_token_creates_0600_and_rejects_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            tok1 = proxy.ensure_bearer_token(home)
            tok2 = proxy.ensure_bearer_token(home)
            self.assertEqual(tok1, tok2)
            self.assertGreaterEqual(len(tok1), 64)
            token_path = home / "security" / "mcp_proxy.token"
            self.assertTrue(token_path.is_file())
            if os.name != "nt":
                self.assertEqual(token_path.stat().st_mode & 0o777, 0o600)

            # Symlink target must be rejected
            sym_home = Path(td) / "sym_home"
            (sym_home / "security").mkdir(parents=True)
            real_target = Path(td) / "real.txt"
            real_target.write_text("dummy\n", encoding="utf-8")
            try:
                (sym_home / "security" / "mcp_proxy.token").symlink_to(real_target)
            except OSError:
                self.skipTest("Symlinks not permitted in this environment")
            with self.assertRaises(RuntimeError):
                proxy.ensure_bearer_token(sym_home)


class TestIsolatedHTTPE2E(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.agents_home = Path(self._tmpdir.name)
        self.server = proxy.create_http_server(
            host="127.0.0.1",
            port=0,
            agents_home=self.agents_home,
            start_worker=True,
        )
        self.port = self.server.server_address[1]
        self.token = (self.agents_home / "security" / "mcp_proxy.token").read_text(
            encoding="utf-8"
        ).strip()
        self._thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self._thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.server.service.close()
        self._thread.join(timeout=2)
        self.server = None  # type: ignore[assignment]
        gc.collect()
        gc.collect()
        self._tmpdir.cleanup()

    def _post_mcp(
        self,
        payload: dict[str, object] | bytes,
        *,
        token: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if extra_headers:
            headers.update(extra_headers)
        body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        return _raw_http_request(self.port, "POST", "/mcp", headers=headers, body=body)

    def test_health_no_auth_and_non_sensitive(self) -> None:
        status, _, raw = _raw_http_request(self.port, "GET", "/health")
        self.assertEqual(status, 200)
        data = json.loads(raw.decode("utf-8"))
        self.assertEqual(
            set(data.keys()),
            {
                "status",
                "version",
                "code_sha256",
                "db_ready",
                "outbox_pending",
                "bind",
                "p2p_listening",
                "p2p_sync_port",
                "p2p_groups_count",
                "last_sync_at",
            },
        )
        self.assertEqual(data["status"], "ok")
        self.assertTrue(data["db_ready"])
        self.assertEqual(data["outbox_pending"], 0)
        self.assertNotIn(self.token, raw.decode("utf-8"))

    def test_auth_401_missing_and_bad_token(self) -> None:
        req = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        status_missing, _, _ = self._post_mcp(req, token=None)
        self.assertEqual(status_missing, 401)
        status_bad, _, _ = self._post_mcp(req, token="wrong-token")
        self.assertEqual(status_bad, 401)

        # GET /mcp and DELETE /mcp also require auth
        s_get, _, _ = _raw_http_request(self.port, "GET", "/mcp")
        self.assertEqual(s_get, 401)
        s_del, _, _ = _raw_http_request(self.port, "DELETE", "/mcp")
        self.assertEqual(s_del, 401)

    def test_origin_and_host_rejected_with_403(self) -> None:
        req = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
        status_origin, _, _ = self._post_mcp(
            req,
            token=self.token,
            extra_headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(status_origin, 403)

        status_health_origin, _, _ = _raw_http_request(
            self.port, "GET", "/health", headers={"Origin": "http://localhost:3000"}
        )
        self.assertEqual(status_health_origin, 403)

        # Invalid Host headers must be rejected with 403
        for bad_host in ("evil.com:49210", "127.0.0.1:9999", "localhost.evil.com"):
            status_host, _, _ = self._post_mcp(
                req,
                token=self.token,
                extra_headers={"Host": bad_host},
            )
            self.assertEqual(status_host, 403, msg=f"Host {bad_host} was not rejected")

        # Valid Host variants must pass
        for good_host in (
            f"127.0.0.1:{self.port}",
            f"localhost:{self.port}",
            "127.0.0.1",
            "localhost",
        ):
            status_ok, _, _ = self._post_mcp(
                req,
                token=self.token,
                extra_headers={"Host": good_host},
            )
            self.assertEqual(status_ok, 200, msg=f"Host {good_host} failed")

    def test_body_limit_1mib_rejected_413(self) -> None:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.putrequest("POST", "/mcp")
            conn.putheader("Authorization", f"Bearer {self.token}")
            conn.putheader("Content-Type", "application/json")
            conn.putheader("Content-Length", str(1024 * 1024 + 1))
            conn.endheaders()
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 413)
        finally:
            conn.close()

    def test_streamable_http_lifecycle_and_tools_list(self) -> None:
        # initialize 2025-03-26
        s1, _, b1 = self._post_mcp(
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
            token=self.token,
        )
        self.assertEqual(s1, 200)
        res1 = json.loads(b1)["result"]
        self.assertEqual(res1["protocolVersion"], "2025-03-26")
        self.assertIn("memory_retain", res1.get("instructions", ""))
        self.assertIn("memory_sync", res1.get("instructions", ""))

        # initialize 2024-11-05
        (self.agents_home / "conf").mkdir(parents=True, exist_ok=True)
        (self.agents_home / "conf" / "hindsight.json").write_text(
            json.dumps({"enabled": True, "transport": {"api_mode": "rest", "api_base_url": "http://127.0.0.1:19999/v1"}, "banks": {"default": "shared"}}),
            encoding="utf-8",
        )
        s2, _, b2 = self._post_mcp(
            {"jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}},
            token=self.token,
        )
        self.assertEqual(s2, 200)
        self.assertEqual(json.loads(b2)["result"]["protocolVersion"], "2024-11-05")

        # notifications/initialized -> 202 empty body
        s_notif, _, b_notif = self._post_mcp(
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            token=self.token,
        )
        self.assertEqual(s_notif, 202)
        self.assertEqual(b_notif, b"")

        # GET /mcp -> 405 with Allow: POST, DELETE
        s_get, h_get, _ = _raw_http_request(
            self.port,
            "GET",
            "/mcp",
            headers={"Authorization": f"Bearer {self.token}"},
        )
        self.assertEqual(s_get, 405)
        self.assertEqual(h_get.get("allow"), "POST, DELETE")

        # DELETE /mcp -> 204 empty body
        s_del, _, b_del = _raw_http_request(
            self.port,
            "DELETE",
            "/mcp",
            headers={"Authorization": f"Bearer {self.token}"},
        )
        self.assertEqual(s_del, 204)
        self.assertEqual(b_del, b"")

        # tools/list exposes ONLY the 8 controlled tools
        s_list, _, b_list = self._post_mcp(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
            token=self.token,
        )
        self.assertEqual(s_list, 200)
        tools = json.loads(b_list)["result"]["tools"]
        self.assertEqual(
            {t["name"] for t in tools},
            {
                "memory_retain",
                "memory_forget",
                "memory_recall",
                "memory_reflect",
                "memory_status",
                "memory_sync",
                "memory_sync_status",
                "project_scaffold",
                "project_health",
                "agentignore_check",
                "memory_verify",
                "memory_consolidate",
            },
        )

    def test_autonomous_local_veto_rejects_forbidden_and_unknown_tools(self) -> None:
        for tool in (
            "retain",
            "sync_retain",
            "delete_memory",
            "clear_memories",
            "delete_bank",
            "nonexistent_tool",
        ):
            status, _, raw = self._post_mcp(
                {
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {"name": tool, "arguments": {}},
                },
                token=self.token,
            )
            self.assertEqual(status, 200)
            resp = json.loads(raw.decode("utf-8"))
            self.assertIn("error", resp, msg=f"Tool {tool} was not rejected")
            self.assertEqual(resp["error"]["code"], -32601)

    def test_memory_retain_secret_redaction_and_recall_readback(self) -> None:
        secret = "sk-proj-VerySecretToken1234567890abcd"
        marker = "unique_alpha_marker_991"
        t0 = time.monotonic()
        status, _, raw = self._post_mcp(
            {
                "jsonrpc": "2.0",
                "id": 20,
                "method": "tools/call",
                "params": {
                    "name": "memory_retain",
                    "arguments": {
                        "content": f"Project {marker} credential {secret} stored safely",
                        "project_id": "proj_secret",
                    },
                },
            },
            token=self.token,
        )
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 1.0)
        self.assertEqual(status, 200)
        res = json.loads(raw.decode("utf-8"))["result"]
        self.assertFalse(res["isError"])
        receipt = res["content"][0]["text"]
        self.assertIn("Memory Gateway Receipt", receipt)
        self.assertIn("已套用第 1 層機密遮罩", receipt)

        # Outbox must have zero rows when secret detected
        self.assertEqual(self.server.service.outbox.counts()["pending"], 0)

        # Recall must find redacted content and never expose raw secret
        s_rec, _, b_rec = self._post_mcp(
            {
                "jsonrpc": "2.0",
                "id": 21,
                "method": "tools/call",
                "params": {
                    "name": "memory_recall",
                    "arguments": {"query": marker, "project_id": "proj_secret"},
                },
            },
            token=self.token,
        )
        self.assertEqual(s_rec, 200)
        rec_payload = json.loads(json.loads(b_rec)["result"]["content"][0]["text"])
        self.assertEqual(rec_payload["total_local"], 1)
        stored_content = rec_payload["local_results"][0]["content"]
        self.assertIn("[REDACTED:SECRET]", stored_content)
        self.assertNotIn(secret, stored_content)

    def test_local_only_skips_outbox_while_normal_queues_when_hindsight_offline(self) -> None:
        # 1. local_only=True -> Layer 1 written, outbox skipped
        s1, _, b1 = self._post_mcp(
            {
                "jsonrpc": "2.0",
                "id": 30,
                "method": "tools/call",
                "params": {
                    "name": "memory_retain",
                    "arguments": {
                        "content": "Local only architectural decision beta_77",
                        "project_id": "proj_local",
                        "local_only": True,
                    },
                },
            },
            token=self.token,
        )
        self.assertEqual(s1, 200)
        self.assertFalse(json.loads(b1)["result"]["isError"])
        self.assertEqual(self.server.service.outbox.counts()["pending"], 0)

        # 2. Normal retain with missing/offline Hindsight -> queued in outbox, fast return
        t0 = time.monotonic()
        (self.agents_home / "conf").mkdir(parents=True, exist_ok=True)
        (self.agents_home / "conf" / "hindsight.json").write_text(
            json.dumps({"enabled": True, "transport": {"api_mode": "rest", "api_base_url": "http://127.0.0.1:19999/v1"}, "banks": {"default": "shared"}}),
            encoding="utf-8",
        )
        s2, _, b2 = self._post_mcp(
            {
                "jsonrpc": "2.0",
                "id": 31,
                "method": "tools/call",
                "params": {
                    "name": "memory_retain",
                    "arguments": {
                        "content": "Remote queueable decision gamma_88",
                        "project_id": "proj_remote",
                    },
                },
            },
            token=self.token,
        )
        # 「快速返回」指不被遠端長逾時卡住：最多等 retain 等待上限（預設 2.5 秒）就改排入佇列。
        # Windows 連到未監聽的本機埠時 TCP 會重試約 2 秒才拒絕，故門檻對齊等待上限而非固定 2 秒。
        self.assertLess(time.monotonic() - t0, 3.0)
        self.assertEqual(s2, 200)
        res2 = json.loads(b2)["result"]
        self.assertFalse(res2["isError"])
        self.assertIn("遠端暫時離線，已排入背景重試佇列", res2["content"][0]["text"])
        self.assertEqual(self.server.service.outbox.counts()["pending"], 1)

        # /health reflects pending outbox item
        s_h, _, b_h = _raw_http_request(self.port, "GET", "/health")
        self.assertEqual(s_h, 200)
        self.assertEqual(json.loads(b_h)["outbox_pending"], 1)

        # memory_status reports accurate counts without leaking token
        s_st, _, b_st = self._post_mcp(
            {"jsonrpc": "2.0", "id": 32, "method": "tools/call", "params": {"name": "memory_status"}},
            token=self.token,
        )
        self.assertEqual(s_st, 200)
        st_payload = json.loads(json.loads(b_st)["result"]["content"][0]["text"])
        self.assertEqual(st_payload["local_events_count"], 2)
        self.assertEqual(st_payload["outbox_pending"], 1)
        self.assertTrue(st_payload["hindsight_configured"])
        self.assertNotIn(self.token, b_st.decode("utf-8"))

        # Project-filtered recall separates proj_local and proj_remote
        _, _, b_rec = self._post_mcp(
            {
                "jsonrpc": "2.0",
                "id": 33,
                "method": "tools/call",
                "params": {
                    "name": "memory_recall",
                    "arguments": {"query": "decision", "project_id": "proj_local"},
                },
            },
            token=self.token,
        )
        rec_local = json.loads(json.loads(b_rec)["result"]["content"][0]["text"])
        self.assertEqual(rec_local["total_local"], 1)
        self.assertIn("beta_77", rec_local["local_results"][0]["content"])

    def test_concurrent_retain_under_lock(self) -> None:
        errors: list[Exception] = []

        def _worker(idx: int) -> None:
            try:
                status, _, raw = self._post_mcp(
                    {
                        "jsonrpc": "2.0",
                        "id": 100 + idx,
                        "method": "tools/call",
                        "params": {
                            "name": "memory_retain",
                            "arguments": {
                                "content": f"Concurrent memory item {idx}",
                                "project_id": "proj_conc",
                                "local_only": True,
                            },
                        },
                    },
                    token=self.token,
                )
                if status != 200 or json.loads(raw)["result"]["isError"]:
                    errors.append(RuntimeError(f"Worker {idx} failed: {raw!r}"))
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertEqual(errors, [])


class TestServiceEdgeCasesAndStdio(unittest.TestCase):
    def test_layer1_failure_returns_is_error_true_never_fakes_success(self) -> None:
        with _managed_tempdir() as td:
            home = Path(td)
            (home / "conf").mkdir(parents=True, exist_ok=True)
            (home / "conf" / "hindsight.json").write_text(
                json.dumps({"enabled": True, "transport": {"api_mode": "rest", "api_base_url": "http://127.0.0.1:19999/v1"}, "banks": {"default": "shared"}}),
                encoding="utf-8",
            )
            svc = proxy.MemoryProxyService(home, start_worker=False)
            try:
                with mock.patch.object(
                    svc, "_replay_cls", side_effect=sqlite3.OperationalError("disk I/O error")
                ):
                    resp = svc.handle_jsonrpc_message(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {
                                "name": "memory_retain",
                                "arguments": {"content": "Must fail closed if Layer 1 fails"},
                            },
                        }
                    )
                assert resp is not None
                result = resp["result"]
                self.assertTrue(result["isError"])
                self.assertIn("寫入失敗", result["content"][0]["text"])
                self.assertEqual(svc.outbox.counts()["pending"], 0)
            finally:
                svc.close()
                del svc

    def test_offline_hindsight_outbox_worker_retry_and_recovery(self) -> None:
        with _managed_tempdir() as td:
            home = Path(td)
            (home / "conf").mkdir(parents=True, exist_ok=True)
            (home / "conf" / "hindsight.json").write_text(
                json.dumps({"enabled": True, "transport": {"api_mode": "rest", "api_base_url": "http://127.0.0.1:19999/v1"}, "banks": {"default": "shared"}}),
                encoding="utf-8",
            )
            svc = proxy.MemoryProxyService(home, start_worker=False)
            try:
                resp = svc.handle_jsonrpc_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "memory_retain",
                            "arguments": {"content": "Queued item for offline retry test", "project_id": "p1"},
                        },
                    }
                )
                assert resp is not None
                self.assertFalse(resp["result"]["isError"])
                self.assertEqual(svc.outbox.counts()["pending"], 1)

                # Simulate configured Hindsight that is offline
                fake_cfg = {
                    "transport": {"api_mode": "rest", "api_base_url": "https://hindsight.local/v1"},
                    "banks": {"controller": "ctrl_bank"},
                }
                offline_client = mock.MagicMock()
                offline_client.call_tool_result.side_effect = RuntimeError("API request failed: connection refused")

                with mock.patch.object(svc, "_get_hindsight_client", return_value=(fake_cfg, offline_client, "ok")):
                    synced = svc.process_outbox_once()
                    self.assertEqual(synced, 0)
                    self.assertEqual(svc.outbox.counts()["pending"], 1)

                # Force due timestamp back to now and simulate Hindsight coming back online
                with closing(svc.outbox._connect()) as conn:
                    conn.execute("UPDATE outbox SET next_retry_at = 0;")
                    conn.commit()

                online_client = mock.MagicMock()
                online_client.call_tool_result.return_value = {
                    "result": {"content": [{"type": "text", "text": json.dumps({"success": True, "operation_id": "op_1234"})}]}
                }
                with mock.patch.object(svc, "_get_hindsight_client", return_value=(fake_cfg, online_client, "ok")), \
                     mock.patch.object(svc, "get_hindsight_mode", return_value=("remote", "ok", fake_cfg, online_client)):
                    synced = svc.process_outbox_once()
                    self.assertEqual(synced, 1)
                    self.assertEqual(svc.outbox.counts()["pending"], 0)
                    self.assertEqual(svc.outbox.counts()["synced"], 1)
                    online_client.call_tool_result.assert_called_once()
                    args = online_client.call_tool_result.call_args[0]
                    self.assertEqual(args[0], "ctrl_bank")
                    self.assertEqual(args[1], "sync_retain")
            finally:
                svc.close()
                del svc

    def test_remote_recall_and_reflect_graceful_degradation(self) -> None:
        with _managed_tempdir() as td:
            home = Path(td)
            (home / "conf").mkdir(parents=True, exist_ok=True)
            (home / "conf" / "hindsight.json").write_text(
                json.dumps({"enabled": True, "transport": {"api_mode": "rest", "api_base_url": "http://127.0.0.1:19999/v1"}, "banks": {"default": "shared"}}),
                encoding="utf-8",
            )
            svc = proxy.MemoryProxyService(home, start_worker=False)
            try:
                svc.handle_jsonrpc_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "memory_retain",
                            "arguments": {"content": "Local context fallback omega_42", "local_only": True},
                        },
                    }
                )
                fake_cfg = {
                    "transport": {"api_mode": "rest", "api_base_url": "https://hindsight.local/v1"},
                    "banks": {"controller": "ctrl_bank"},
                }
                offline_client = mock.MagicMock()
                offline_client.call_tool.side_effect = TimeoutError("timed out")
                with mock.patch.object(svc, "_get_hindsight_client", return_value=(fake_cfg, offline_client, "ok")):
                    rec = svc.handle_jsonrpc_message(
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {
                                "name": "memory_recall",
                                "arguments": {"query": "omega_42", "include_remote": True},
                            },
                        }
                    )
                    assert rec is not None
                    rec_data = json.loads(rec["result"]["content"][0]["text"])
                    self.assertEqual(rec_data["total_local"], 1)
                    self.assertTrue(rec_data["remote_status"].startswith("degraded:"))

                    ref = svc.handle_jsonrpc_message(
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {
                                "name": "memory_reflect",
                                "arguments": {"query": "omega_42"},
                            },
                        }
                    )
                    assert ref is not None
                    ref_data = json.loads(ref["result"]["content"][0]["text"])
                    self.assertEqual(ref_data["status"], "fallback_local")
                    self.assertEqual(len(ref_data["local_context"]), 1)
            finally:
                svc.close()
                del svc

    def test_observations_fts_search(self) -> None:
        with _managed_tempdir() as td:
            home = Path(td)
            (home / "conf").mkdir(parents=True, exist_ok=True)
            (home / "conf" / "hindsight.json").write_text(
                json.dumps({"enabled": True, "transport": {"api_mode": "rest", "api_base_url": "http://127.0.0.1:19999/v1"}, "banks": {"default": "shared"}}),
                encoding="utf-8",
            )
            svc = proxy.MemoryProxyService(home, start_worker=False)
            try:
                with closing(sqlite3.connect(str(home / "memory" / "memory.db"))) as conn:
                    conn.execute(
                        """
                        INSERT INTO observations (
                            observation_id, project_id, session_id, created_at, kind,
                            title, summary, decision, importance, tags_json,
                            evidence_json, supersedes_json, fingerprint, hindsight_status, last_error
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
                        """,
                        (
                            "obs_1",
                            "proj_fts",
                            "sess_1",
                            "2026-11-27T00:00:00Z",
                            "decision",
                            "FTS Title",
                            "Unique quartz_nebula summary",
                            "Use stdlib",
                            5,
                            '["arch"]',
                            "[]",
                            "[]",
                            "fp_1",
                            "synced",
                            None,
                        ),
                    )
                    conn.execute(
                        """
                        INSERT INTO observations_fts(observation_id, project_id, title, summary, decision, tags)
                        VALUES (?, ?, ?, ?, ?, ?);
                        """,
                        ("obs_1", "proj_fts", "FTS Title", "Unique quartz_nebula summary", "Use stdlib", '["arch"]'),
                    )
                    conn.commit()
                rec = svc.handle_jsonrpc_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "memory_recall",
                            "arguments": {"query": "quartz_nebula", "project_id": "proj_fts"},
                        },
                    }
                )
                assert rec is not None
                rec_data = json.loads(rec["result"]["content"][0]["text"])
                self.assertEqual(rec_data["total_local"], 1)
                self.assertEqual(rec_data["local_results"][0]["source"], "observations_fts")
            finally:
                svc.close()
                del svc

    def _recall_local(self, svc: "proxy.MemoryProxyService", query: str, project_id: str | None) -> dict:
        args: dict[str, object] = {"query": query}
        if project_id:
            args["project_id"] = project_id
        rec = svc.handle_jsonrpc_message(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "memory_recall", "arguments": args},
            }
        )
        assert rec is not None
        return json.loads(rec["result"]["content"][0]["text"])

    def test_recall_finds_retained_event_older_than_500_recent_events(self) -> None:
        """回歸測試：retain 事件須進入全文索引，不可因只掃最近 500 筆而遺失。"""
        with _managed_tempdir() as td:
            home = Path(td)
            (home / "conf").mkdir(parents=True, exist_ok=True)
            (home / "conf" / "hindsight.json").write_text(
                json.dumps({"enabled": True, "transport": {"api_mode": "rest", "api_base_url": "http://127.0.0.1:19999/v1"}, "banks": {"default": "shared"}}),
                encoding="utf-8",
            )
            svc = proxy.MemoryProxyService(home, start_worker=False)
            try:
                svc._tool_memory_retain(
                    {"content": "舊的決策 zephyr_lattice_42 記憶索引修正", "project_id": "proj_old", "local_only": True}
                )
                jm = svc._journal_cls(memory_root=svc.memory_root)
                for i in range(600):
                    jm.append_event(
                        project_namespace="proj_old",
                        action="memory_retain",
                        payload={"content": f"filler event {i}", "tags": []},
                    )
                svc._replay_cls(memory_root=svc.memory_root).replay_all_journals()

                data = self._recall_local(svc, "zephyr_lattice_42", "proj_old")
                self.assertEqual(data["total_local"], 1)
                self.assertIn("zephyr_lattice_42", data["local_results"][0]["content"])

                # 兩個字的中文詞（trigram 無法直接 MATCH）也必須找得到
                data_cjk = self._recall_local(svc, "索引", "proj_old")
                self.assertGreaterEqual(data_cjk["total_local"], 1)
                self.assertIn("索引", data_cjk["local_results"][0]["content"])

                # 專案範疇過濾仍須生效
                data_other = self._recall_local(svc, "zephyr_lattice_42", "proj_other")
                self.assertEqual(data_other["total_local"], 0)
            finally:
                svc.close()
                del svc

    def test_existing_memory_events_are_backfilled_into_fts(self) -> None:
        """既有 memory.db（升級前沒有 memory_events_fts）啟動時須自動補建索引。"""
        with _managed_tempdir() as td:
            home = Path(td)
            db_path = home / "memory" / "memory.db"
            db_path.parent.mkdir(parents=True)
            with closing(sqlite3.connect(str(db_path))) as conn:
                conn.execute(
                    "CREATE TABLE memory_events (event_id TEXT PRIMARY KEY, origin_device TEXT NOT NULL, "
                    "project_namespace TEXT NOT NULL, action TEXT NOT NULL, timestamp TEXT NOT NULL, "
                    "payload_json TEXT NOT NULL, signature TEXT NOT NULL, replayed_at TEXT NOT NULL);"
                )
                rows = [
                    ("evt_old", "dev", "proj_bf", "memory_retain", "2020-01-01T00:00:00Z",
                     json.dumps({"content": "legacy quokka_prism_77 note", "tags": []}), "sig", "x")
                ]
                rows += [
                    (f"evt_{i}", "dev", "proj_bf", "memory_retain", f"2026-01-01T00:{i // 60:02d}:{i % 60:02d}Z",
                     json.dumps({"content": f"newer filler {i}"}), "sig", "x")
                    for i in range(600)
                ]
                conn.executemany("INSERT INTO memory_events VALUES (?, ?, ?, ?, ?, ?, ?, ?);", rows)
                conn.commit()

            svc = proxy.MemoryProxyService(home, start_worker=False)
            try:
                data = self._recall_local(svc, "quokka_prism_77", "proj_bf")
                self.assertEqual(data["total_local"], 1)
                self.assertEqual(data["local_results"][0]["id"], "evt_old")
                with closing(sqlite3.connect(str(db_path))) as conn:
                    cnt = conn.execute("SELECT COUNT(*) FROM memory_events_fts;").fetchone()[0]
                self.assertEqual(cnt, 601)
            finally:
                svc.close()
                del svc

    def test_stdio_transport(self) -> None:
        with _managed_tempdir() as td:
            home = Path(td)
            svc = proxy.MemoryProxyService(home, bind_label="stdio", start_worker=False)
            try:
                stdin_data = (
                    json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})
                    + "\n"
                    + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
                    + "\n"
                    + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"})
                    + "\n"
                    + json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "sync_retain", "arguments": {}}})
                    + "\n"
                )
                fake_in = io.StringIO(stdin_data)
                fake_out = io.StringIO()
                with mock.patch.object(sys, "stdin", fake_in), mock.patch.object(sys, "stdout", fake_out):
                    rc = proxy.run_stdio_loop(svc)
                self.assertEqual(rc, 0)
                lines = [json.loads(line) for line in fake_out.getvalue().strip().splitlines()]
                self.assertEqual(len(lines), 3)
                self.assertEqual(lines[0]["result"]["protocolVersion"], "2025-03-26")
                self.assertEqual(lines[1]["result"], {})
                self.assertIn("error", lines[2])
            finally:
                svc.close()
                del svc


def _free_port(sock_type: int) -> int:
    import socket as _sock
    with _sock.socket(_sock.AF_INET, sock_type) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class TestDualNodeSingleSidedP2PSync(unittest.TestCase):
    def test_single_sided_memory_sync_against_passive_peer(self) -> None:
        import socket as _sock

        with _managed_tempdir() as td_a, _managed_tempdir() as td_b:
            home_a = Path(td_a)
            home_b = Path(td_b)
            for home, fp in ((home_a, "AAAA1111"), (home_b, "BBBB2222")):
                (home / "conf").mkdir(parents=True, exist_ok=True)
                (home / "conf" / "home.key").write_text(
                    "shared_test_key_option_b_v1\n127.0.0.1\n",
                    encoding="utf-8",
                )
                (home / "security").mkdir(parents=True, exist_ok=True)
                (home / "security" / "identity.pub").write_text(f"ED25519_PUB_{fp}\n", encoding="utf-8")

            # 同金鑰不再自動信任；同步前由測試明確建立雙向配對。
            from security.pairing import DevicePairingManager
            pair_a = DevicePairingManager(security_root=home_a / "security")
            pair_b = DevicePairingManager(security_root=home_b / "security")
            pair_a.approve_device(pair_b.local_fingerprint, "test-b", ip="127.0.0.1")
            pair_b.approve_device(pair_a.local_fingerprint, "test-a", ip="127.0.0.1")

            disc_port_b = _free_port(_sock.SOCK_DGRAM)
            sync_port_b = _free_port(_sock.SOCK_STREAM)

            srv_b = proxy.create_http_server(
                host="127.0.0.1",
                port=0,
                agents_home=home_b,
                start_worker=False,
                start_p2p=True,
                p2p_discovery_port=disc_port_b,
                p2p_sync_port=sync_port_b,
                p2p_auto_interval=0,
            )
            srv_a = proxy.create_http_server(
                host="127.0.0.1",
                port=0,
                agents_home=home_a,
                start_worker=False,
                start_p2p=False,
                p2p_discovery_port=disc_port_b,
                p2p_sync_port=sync_port_b,
                p2p_auto_interval=0,
            )
            port_a = srv_a.server_address[1]
            port_b = srv_b.server_address[1]
            tok_a = (home_a / "security" / "mcp_proxy.token").read_text(encoding="utf-8").strip()
            tok_b = (home_b / "security" / "mcp_proxy.token").read_text(encoding="utf-8").strip()
            self.assertNotEqual(tok_a, tok_b)

            t_a = threading.Thread(target=srv_a.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t_b = threading.Thread(target=srv_b.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            t_a.start()
            t_b.start()
            try:
                # Verify Node B reports passive P2P listening
                st_hb, _, raw_hb = _raw_http_request(port_b, "GET", "/health")
                self.assertEqual(st_hb, 200)
                self.assertTrue(json.loads(raw_hb.decode("utf-8"))["p2p_listening"])

                # Retain distinct memories on Node A and Node B + skill on Node A
                _raw_http_request(
                    port_a,
                    "POST",
                    "/mcp",
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok_a}"},
                    body=json.dumps({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "memory_retain",
                            "arguments": {"content": "Alpha unique signal_north_91", "local_only": True},
                        },
                    }).encode("utf-8"),
                )
                (home_a / "skills" / "demo-skill").mkdir(parents=True, exist_ok=True)
                (home_a / "skills" / "demo-skill" / "SKILL.md").write_text("# Demo Skill\n", encoding="utf-8")

                _raw_http_request(
                    port_b,
                    "POST",
                    "/mcp",
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok_b}"},
                    body=json.dumps({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {
                            "name": "memory_retain",
                            "arguments": {"content": "Beta unique signal_south_82", "local_only": True},
                        },
                    }).encode("utf-8"),
                )

                # Trigger memory_sync ONLY on Node A (Node B stays passive!)
                s_sync, _, raw_sync = _raw_http_request(
                    port_a,
                    "POST",
                    "/mcp",
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok_a}"},
                    body=json.dumps({
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {
                            "name": "memory_sync",
                            "arguments": {"key_group": "home", "timeout": 1.5},
                        },
                    }).encode("utf-8"),
                )
                self.assertEqual(s_sync, 200)
                sync_report = json.loads(json.loads(raw_sync.decode("utf-8"))["result"]["content"][0]["text"])
                self.assertTrue(sync_report["ok"], sync_report)
                self.assertEqual(sync_report["via"], "memory_mcp_proxy")
                self.assertGreaterEqual(len(sync_report["synced_peers"]), 1)

                # Verify Node A received Beta and Node B received Alpha + skill
                _, _, rec_a = _raw_http_request(
                    port_a,
                    "POST",
                    "/mcp",
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok_a}"},
                    body=json.dumps({
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": "memory_recall", "arguments": {"query": "signal_south_82"}},
                    }).encode("utf-8"),
                )
                self.assertEqual(json.loads(json.loads(rec_a.decode("utf-8"))["result"]["content"][0]["text"])["total_local"], 1)

                _, _, rec_b = _raw_http_request(
                    port_b,
                    "POST",
                    "/mcp",
                    headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok_b}"},
                    body=json.dumps({
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {"name": "memory_recall", "arguments": {"query": "signal_north_91"}},
                    }).encode("utf-8"),
                )
                self.assertEqual(json.loads(json.loads(rec_b.decode("utf-8"))["result"]["content"][0]["text"])["total_local"], 1)
                self.assertTrue((home_b / "skills" / "demo-skill" / "SKILL.md").is_file())

                # Verify tokens remain strictly independent
                self.assertEqual((home_a / "security" / "mcp_proxy.token").read_text(encoding="utf-8").strip(), tok_a)
                self.assertEqual((home_b / "security" / "mcp_proxy.token").read_text(encoding="utf-8").strip(), tok_b)
            finally:
                srv_a.shutdown()
                srv_b.shutdown()
                srv_a.server_close()
                srv_b.server_close()
                srv_a.service.close()
                srv_b.service.close()
                t_a.join(timeout=2)
                t_b.join(timeout=2)
                srv_a = None  # type: ignore[assignment]
                srv_b = None  # type: ignore[assignment]

    def test_project_scaffold_health_and_agentignore_check(self) -> None:
        with _managed_tempdir() as td:
            root = Path(td)
            agents_home = root / ".agents"
            (agents_home).mkdir(parents=True, exist_ok=True)
            (agents_home / "agentignore").write_text(
                "**/.env\n**/.env.*\n!.env.example\n**/*.key\n",
                encoding="utf-8",
            )
            proj = root / "sample_proj"
            proj.mkdir(parents=True, exist_ok=True)
            (proj / ".agentignore").write_text("secrets/\n", encoding="utf-8")
            (proj / "progress.md").write_text("# Custom Progress\nkeep me\n", encoding="utf-8")

            srv = proxy.create_http_server(
                host="127.0.0.1",
                port=0,
                agents_home=agents_home,
                start_worker=False,
                start_p2p=False,
            )
            tok = (agents_home / "security" / "mcp_proxy.token").read_text(encoding="utf-8").strip()
            port = srv.server_address[1]
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            try:
                def call_tool(req_id: int, name: str, arguments: dict) -> dict:
                    _, _, body = _raw_http_request(
                        port,
                        "POST",
                        "/mcp",
                        headers={"Content-Type": "application/json", "Authorization": f"Bearer {tok}"},
                        body=json.dumps({
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "method": "tools/call",
                            "params": {"name": name, "arguments": arguments},
                        }).encode("utf-8"),
                    )
                    return json.loads(body.decode("utf-8"))

                # 1. project_health before scaffold
                h1 = call_tool(1, "project_health", {"project_root": str(proj)})
                p1 = json.loads(h1["result"]["content"][0]["text"])
                self.assertTrue(p1["ok"])
                self.assertEqual(p1["present"], ["progress.md"])
                self.assertEqual(sorted(p1["missing"]), ["docs/handoff.md", "feature_list.json", "init.py", "init.sh"])
                self.assertTrue(p1["has_project_agentignore"])

                # 2. project_scaffold creates ONLY missing files and preserves existing progress.md
                sc = call_tool(2, "project_scaffold", {"project_root": str(proj)})
                p_sc = json.loads(sc["result"]["content"][0]["text"])
                self.assertTrue(p_sc["ok"])
                self.assertEqual(sorted(p_sc["created"]), ["docs/handoff.md", "feature_list.json", "init.py", "init.sh"])
                self.assertTrue(p_sc["gitignore_updated"])
                self.assertFalse((proj / ".herdr").exists())
                self.assertEqual(p_sc["existing"], ["progress.md"])
                self.assertEqual((proj / "progress.md").read_text(encoding="utf-8"), "# Custom Progress\nkeep me\n")
                self.assertTrue((proj / "init.sh").is_file())
                self.assertTrue((proj / "init.py").is_file())
                self.assertTrue((proj / "feature_list.json").is_file())

                # 3. agentignore_check respects global + project rules + '!' whitelist
                ig = call_tool(
                    3,
                    "agentignore_check",
                    {
                        "paths": [".env", ".env.example", "secrets/api.txt", "src/app.py"],
                        "project_root": str(proj),
                    },
                )
                p_ig = json.loads(ig["result"]["content"][0]["text"])
                by_path = {row["path"]: row for row in p_ig["results"]}
                self.assertTrue(by_path[".env"]["ignored"])
                self.assertFalse(by_path[".env.example"]["ignored"])
                self.assertTrue(by_path["secrets/api.txt"]["ignored"])
                self.assertFalse(by_path["src/app.py"]["ignored"])

                # 4. memory_retain fail-closed when source_path is ignored
                blk = call_tool(
                    4,
                    "memory_retain",
                    {"content": "secret note", "source_path": ".env", "project_root": str(proj)},
                )
                self.assertTrue(blk["result"]["isError"])
                p_blk = json.loads(blk["result"]["content"][0]["text"])
                self.assertEqual(p_blk["blocked_by"], "agentignore")
            finally:
                srv.shutdown()
                srv.server_close()
                srv.service.close()
                t.join(timeout=2)
                srv = None  # type: ignore[assignment]


if __name__ == "__main__":
    unittest.main()
