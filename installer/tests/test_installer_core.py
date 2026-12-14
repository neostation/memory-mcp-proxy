"""INST-01 核心安裝／升級／更新／修復／還原／回滾／遮罩單元測試（涵蓋 I1–I6）。"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from typing import Any, Dict, Iterator, List, Tuple

INSTALLER_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(INSTALLER_DIR))

from memory_installer.apply import execute_apply  # noqa: E402
from memory_installer.payload import PayloadVerificationError, load_and_verify_manifest  # noqa: E402
from memory_installer.plan import build_plan  # noqa: E402
from memory_installer.probe import probe_environment  # noqa: E402
from memory_installer.redact import redact_mapping, redact_text  # noqa: E402


@contextlib.contextmanager
def _temporary_dir_retry_on_busy() -> Iterator[str]:
    """建立暫存目錄並於清理時針對目錄非空或暫時占用做有限重試（因應 Windows 真實 CLI 背景日誌釋放延遲）。"""
    tmp_dir = tempfile.mkdtemp()
    try:
        yield tmp_dir
    finally:
        # 真實 claude 命令列在 Windows 結束後其背景日誌（mcp-logs-*）子目錄釋放偶有延遲，
        # 可能觸發 WinError 145（ENOTEMPTY）或暫時占用；僅針對該類錯誤做有限重試與容錯。
        transient_errnos = {errno.ENOTEMPTY, errno.EBUSY, errno.EACCES, errno.EPERM}
        transient_winerrors = {5, 32, 145}
        for attempt in range(5):
            try:
                shutil.rmtree(tmp_dir)
                break
            except OSError as exc:
                is_transient = exc.errno in transient_errnos or getattr(exc, "winerror", None) in transient_winerrors
                if not is_transient:
                    raise
                if attempt < 4:
                    time.sleep(0.15)
                else:
                    shutil.rmtree(tmp_dir, ignore_errors=True)


def _snapshot_tree(root: Path) -> Dict[str, str]:
    """計算目錄樹所有檔案的 SHA256 快照（供 I1 / I3 / I5 驗證位元組不變）。"""
    snap: Dict[str, str] = {}
    if not root.exists():
        return snap
    for p in sorted(root.rglob("*")):
        if p.is_symlink():
            snap[p.relative_to(root).as_posix()] = f"symlink:{os.readlink(p)}"
        elif p.is_file():
            snap[p.relative_to(root).as_posix()] = hashlib.sha256(p.read_bytes()).hexdigest()
    return snap


def _build_fake_payload(base: Path, *, version: str = "1.3.0") -> Path:
    pdir = base / "payload"
    files_content = {
        "scripts/memory_mcp_proxy.py": f'#!/usr/bin/env python3\nPROXY_VERSION = "{version}"\n',
        "scripts/manage_memory_mcp_proxy.py": "#!/usr/bin/env python3\n# manager\n",
        "mesh/daemon.py": "# mesh daemon\n",
        "memory/privacy_guard.py": "# privacy guard\n",
        "security/pairing.py": "# pairing\n",
    }
    manifest_files: Dict[str, Any] = {}
    for rel, content in files_content.items():
        dst = pdir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        raw = content.encode("utf-8")
        dst.write_bytes(raw)
        manifest_files[rel] = {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "size": len(raw),
            "mode": "0755" if rel.startswith("scripts/") else "0644",
        }
    manifest = {
        "version": version,
        "source_commit": "0123456789abcdef",
        "generated_at": "2026-12-06T00:00:00Z",
        "files": manifest_files,
    }
    (pdir / "payload_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return pdir


class _FakeClaudeCli:
    """模擬 claude 命令列的 mcp get／add／remove（以字典保存狀態），讓測試不依賴本機是否安裝 Claude Code。"""

    def __init__(self) -> None:
        self.servers: Dict[str, str] = {}

    def run(self, args, home_dir=None):  # noqa: ANN001
        args = list(args)
        sub = args[2] if len(args) > 2 else ""
        if sub == "get":
            url = self.servers.get(args[-1])
            if url is None:
                return subprocess.CompletedProcess(args, 1, "", "not found")
            return subprocess.CompletedProcess(args, 0, f"  Type: http\n  URL: {url}\n", "")
        if sub == "add":
            rest = [a for a in args[3:] if not a.startswith("--")]
            # 去掉選項值（user、http 與 header 內容）後，最後兩個為 名稱、網址
            clean = [a for a in rest if a not in ("user", "http") and not a.startswith("Authorization:")]
            if len(clean) >= 2:
                self.servers[clean[-2]] = clean[-1]
            return subprocess.CompletedProcess(args, 0, "", "")
        if sub == "remove":
            self.servers.pop(args[-1], None)
            return subprocess.CompletedProcess(args, 0, "", "")
        return subprocess.CompletedProcess(args, 0, "", "")


_FAKE_CLAUDE_PATCHES: List[Any] = []


def setUpModule() -> None:  # noqa: N802
    from unittest import mock
    import memory_installer.clients as clients_mod

    fake = _FakeClaudeCli()
    real_which = clients_mod.shutil.which
    _FAKE_CLAUDE_PATCHES.extend([
        mock.patch.object(clients_mod.shutil, "which", lambda name, *a, **k: "/fake/bin/claude" if name == "claude" else real_which(name, *a, **k)),
        mock.patch.object(clients_mod, "_default_claude_runner", fake.run),
    ])
    for p in _FAKE_CLAUDE_PATCHES:
        p.start()


def tearDownModule() -> None:  # noqa: N802
    for p in _FAKE_CLAUDE_PATCHES:
        p.stop()
    _FAKE_CLAUDE_PATCHES.clear()


class _FakeServiceController:
    """外部服務管理與 /health 替身。"""

    def __init__(self, *, fail_action: str = "", fail_once: bool = False, healthy: bool = True, healthy_after_stop_count: int = 0) -> None:
        self.calls: List[Tuple[str, Dict[str, Any]]] = []
        self.fail_action = fail_action
        self.fail_once = fail_once
        self.healthy = healthy
        self.healthy_after_stop_count = healthy_after_stop_count
        self.stop_count = 0
        self.running = False

    def runner(self, action: str, opts: Dict[str, Any]) -> Dict[str, Any]:
        self.calls.append((action, dict(opts)))
        if opts.get("agents_home"):
            self.agents_home = Path(opts["agents_home"])
        if action == self.fail_action:
            if self.fail_once:
                self.fail_action = ""
            return {"ok": False, "error": f"injected failure on {action}"}
        if action == "ensure-token":
            sec = Path(opts["agents_home"]) / "security"
            sec.mkdir(parents=True, exist_ok=True)
            tok = sec / "mcp_proxy.token"
            if not tok.exists():
                tok.write_text("dummy-fake-token-0123456789abcdef0123456789abcdef\n", encoding="utf-8")
                if os.name != "nt":
                    os.chmod(tok, 0o600)
        elif action == "start":
            self.running = True
        elif action == "stop":
            self.running = False
            self.stop_count += 1
            if self.healthy_after_stop_count and self.stop_count >= self.healthy_after_stop_count:
                self.healthy = True
        elif action == "status":
            return {"ok": True, "installed": True, "pid_running": self.running}
        return {"ok": True, "action": action}

    def health(self, port: int) -> Dict[str, Any]:
        if self.healthy and self.running:
            res: Dict[str, Any] = {"ok": True, "port": port, "version": "1.3.0"}
            # 如真實 Proxy：回報執行中（已安裝）腳本自身內容的 SHA-256
            proxy = getattr(self, "agents_home", None)
            if proxy is not None and (proxy / "scripts" / "memory_mcp_proxy.py").is_file():
                res["code_sha256"] = hashlib.sha256((proxy / "scripts" / "memory_mcp_proxy.py").read_bytes()).hexdigest()
            return res
        return {"ok": False, "error": "unhealthy"}


class TestInstallerCore(unittest.TestCase):
    def test_i1_all_modes_default_dry_run_no_writes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            home.mkdir()
            agents = home / ".agents"
            agents.mkdir()
            (agents / "memory").mkdir()
            (agents / "memory" / "memory.db").write_bytes(b"sqlite-dummy")
            payload = _build_fake_payload(root)
            manifest = load_and_verify_manifest(payload)
            svc = _FakeServiceController()

            before = _snapshot_tree(home)
            for mode in ("auto", "new", "upgrade", "update", "repair", "ok", "restore"):
                env = probe_environment(
                    home_dir=home,
                    agents_home=agents,
                    payload_version="1.3.0",
                    health_checker=svc.health,
                    uv_finder=lambda _: "/usr/local/bin/uv",
                )
                plan = build_plan(env, mode=mode, payload_root=payload, manifest=manifest)
                res = execute_apply(
                    plan,
                    home_dir=home,
                    agents_home=agents,
                    payload_root=payload,
                    apply=False,
                    service_runner=svc.runner,
                    health_checker=svc.health,
                )
                self.assertTrue(res["ok"])
                self.assertTrue(res["dry_run"])
                self.assertFalse(res["applied"])
            after = _snapshot_tree(home)
            self.assertEqual(before, after)
            self.assertEqual(svc.calls, [])

    def test_i2_four_starting_states_and_idempotency(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload = _build_fake_payload(root, version="1.3.0")
            manifest = load_and_verify_manifest(payload)

            # 1. 空目錄 -> new -> 第二次 ok
            h_new = root / "h_new"
            h_new.mkdir()
            svc = _FakeServiceController()
            env1 = probe_environment(home_dir=h_new, payload_version="1.3.0", health_checker=svc.health, uv_finder=lambda _: "/bin/uv")
            self.assertEqual(env1["recommended_mode"], "new")
            plan1 = build_plan(env1, mode="auto", payload_root=payload, manifest=manifest)
            res1 = execute_apply(plan1, home_dir=h_new, agents_home=h_new / ".agents", payload_root=payload, apply=True, service_runner=svc.runner, health_checker=svc.health, wait_health_seconds=0.5)
            self.assertTrue(res1["ok"])
            self.assertEqual(res1["mode"], "new")

            env2 = probe_environment(home_dir=h_new, payload_version="1.3.0", manifest=manifest, health_checker=svc.health, uv_finder=lambda _: "/bin/uv")
            self.assertEqual(env2["recommended_mode"], "ok")
            plan2 = build_plan(env2, mode="auto", payload_root=payload, manifest=manifest)
            res2 = execute_apply(plan2, home_dir=h_new, agents_home=h_new / ".agents", payload_root=payload, apply=True, service_runner=svc.runner, health_checker=svc.health)
            self.assertEqual(res2["status"], "unchanged")

            # 2. 舊架構夾具 -> upgrade -> 第二次 ok
            h_upg = root / "h_upg"
            a_upg = h_upg / ".agents"
            (a_upg / "mesh").mkdir(parents=True)
            (a_upg / "mesh" / "daemon.py").write_text("# old mesh\n", encoding="utf-8")
            (a_upg / "scripts").mkdir(parents=True)
            (a_upg / "scripts" / "memory_gateway_hub.py").write_text("# old hub\n", encoding="utf-8")
            svc_u = _FakeServiceController()
            env_u = probe_environment(home_dir=h_upg, payload_version="1.3.0", health_checker=svc_u.health, uv_finder=lambda _: "/bin/uv")
            self.assertEqual(env_u["recommended_mode"], "upgrade")
            res_u = execute_apply(build_plan(env_u, payload_root=payload, manifest=manifest), home_dir=h_upg, agents_home=a_upg, payload_root=payload, apply=True, service_runner=svc_u.runner, health_checker=svc_u.health, wait_health_seconds=0.5)
            self.assertTrue(res_u["ok"])
            self.assertEqual(res_u["mode"], "upgrade")
            self.assertEqual(probe_environment(home_dir=h_upg, payload_version="1.3.0", manifest=manifest, health_checker=svc_u.health, uv_finder=lambda _: "/bin/uv")["recommended_mode"], "ok")

            # 3. 舊版 proxy 夾具 -> update -> 第二次 ok
            h_upd = root / "h_upd"
            a_upd = h_upd / ".agents"
            (a_upd / "scripts").mkdir(parents=True)
            (a_upd / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.2.0"\n', encoding="utf-8")
            (a_upd / "scripts" / "manage_memory_mcp_proxy.py").write_text("# old mgr\n", encoding="utf-8")
            svc_p = _FakeServiceController()
            env_p = probe_environment(home_dir=h_upd, payload_version="1.3.0", health_checker=svc_p.health, uv_finder=lambda _: "/bin/uv")
            self.assertEqual(env_p["recommended_mode"], "update")
            res_p = execute_apply(build_plan(env_p, payload_root=payload, manifest=manifest), home_dir=h_upd, agents_home=a_upd, payload_root=payload, apply=True, service_runner=svc_p.runner, health_checker=svc_p.health, wait_health_seconds=0.5)
            self.assertTrue(res_p["ok"])
            self.assertEqual(res_p["mode"], "update")
            self.assertEqual(probe_environment(home_dir=h_upd, payload_version="1.3.0", manifest=manifest, health_checker=svc_p.health, uv_finder=lambda _: "/bin/uv")["recommended_mode"], "ok")

            # 4. 新架構缺客戶端夾具 -> repair -> 第二次 ok
            h_rep = root / "h_rep"
            a_rep = h_rep / ".agents"
            import shutil as _shutil
            _shutil.copytree(payload, a_rep)
            (a_rep / "payload_manifest.json").unlink()
            (a_rep / "security").mkdir(parents=True, exist_ok=True)
            (a_rep / "security" / "mcp_proxy.token").write_text(("a0" * 32) + "\n", encoding="utf-8")
            (h_rep / ".codex").mkdir(parents=True)
            (h_rep / ".codex" / "AGENTS.md").write_text("# My Codex\n", encoding="utf-8")
            svc_r = _FakeServiceController()
            svc_r.running = True
            env_r = probe_environment(home_dir=h_rep, payload_version="1.3.0", manifest=manifest, health_checker=svc_r.health, uv_finder=lambda _: "/bin/uv")
            self.assertEqual(env_r["recommended_mode"], "repair", env_r.get("indeterminate_reasons"))
            res_r = execute_apply(build_plan(env_r, payload_root=payload, manifest=manifest), home_dir=h_rep, agents_home=a_rep, payload_root=payload, apply=True, service_runner=svc_r.runner, health_checker=svc_r.health)
            self.assertTrue(res_r["ok"], res_r)
            self.assertEqual(res_r["mode"], "repair")
            self.assertEqual(probe_environment(home_dir=h_rep, payload_version="1.3.0", manifest=manifest, health_checker=svc_r.health, uv_finder=lambda _: "/bin/uv")["recommended_mode"], "ok")

    def test_i3_and_i5_repair_and_upgrade_preserve_protected_bytes(self) -> None:
        with _temporary_dir_retry_on_busy() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "memory").mkdir(parents=True)
            (agents / "conf").mkdir(parents=True)
            (agents / "security").mkdir(parents=True)
            (agents / "scripts").mkdir(parents=True)
            (home / ".claude").mkdir(parents=True)

            db_bytes = b"SQLITE-DB-BYTES-123"
            key_bytes = b"dummy-group-key-content\n"
            tok_bytes = (("f0" * 32) + "\n").encode("utf-8")
            agents_md_bytes = b"# Custom Global Instructions\nKeep this untouched.\n"
            agentignore_bytes = b"secret_dir/\n*.pem\n"
            policy_bytes = b'{"local_only_projects": ["custom_proj"]}\n'

            (agents / "memory" / "memory.db").write_bytes(db_bytes)
            (agents / "conf" / "home.key").write_bytes(key_bytes)
            (agents / "security" / "mcp_proxy.token").write_bytes(tok_bytes)
            (agents / "AGENTS.md").write_bytes(agents_md_bytes)
            (agents / "agentignore").write_bytes(agentignore_bytes)
            (agents / "memory" / "privacy_policy.json").write_bytes(policy_bytes)
            (agents / "scripts" / "memory_mcp_proxy.py").write_text('PROXY_VERSION = "1.2.0"\n', encoding="utf-8")
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_text("# old mgr\n", encoding="utf-8")
            (home / ".claude" / "CLAUDE.md").write_text("# Claude\n", encoding="utf-8")

            payload = _build_fake_payload(root, version="1.3.0")
            manifest = load_and_verify_manifest(payload)
            svc = _FakeServiceController()

            # update 保留受保護檔案位元組（I5）
            env = probe_environment(home_dir=home, payload_version="1.3.0", health_checker=svc.health, uv_finder=lambda _: "/bin/uv")
            res = execute_apply(build_plan(env, payload_root=payload, manifest=manifest), home_dir=home, agents_home=agents, payload_root=payload, apply=True, service_runner=svc.runner, health_checker=svc.health, wait_health_seconds=0.5)
            self.assertTrue(res["ok"])
            self.assertEqual((agents / "memory" / "memory.db").read_bytes(), db_bytes)
            self.assertEqual((agents / "conf" / "home.key").read_bytes(), key_bytes)
            self.assertEqual((agents / "security" / "mcp_proxy.token").read_bytes(), tok_bytes)
            self.assertEqual((agents / "AGENTS.md").read_bytes(), agents_md_bytes)
            self.assertEqual((agents / "agentignore").read_bytes(), agentignore_bytes)
            self.assertEqual((agents / "memory" / "privacy_policy.json").read_bytes(), policy_bytes)

            # repair 只改客戶端檔案，proxy/服務/資料完全不變（I3）
            (home / ".claude" / "CLAUDE.md").write_text("# Reset Claude\n", encoding="utf-8")
            proxy_before = (agents / "scripts" / "memory_mcp_proxy.py").read_bytes()
            env_r = probe_environment(home_dir=home, payload_version="1.3.0", manifest=manifest, health_checker=svc.health, uv_finder=lambda _: "/bin/uv")
            self.assertEqual(env_r["recommended_mode"], "repair", env_r.get("indeterminate_reasons"))
            svc.calls.clear()
            res_r = execute_apply(build_plan(env_r, payload_root=payload, manifest=manifest), home_dir=home, agents_home=agents, payload_root=payload, apply=True, service_runner=svc.runner, health_checker=svc.health)
            self.assertTrue(res_r["ok"])
            self.assertEqual(svc.calls, [])
            self.assertEqual((agents / "scripts" / "memory_mcp_proxy.py").read_bytes(), proxy_before)
            self.assertEqual((agents / "memory" / "memory.db").read_bytes(), db_bytes)
            self.assertEqual((agents / "conf" / "home.key").read_bytes(), key_bytes)
            self.assertEqual((agents / "security" / "mcp_proxy.token").read_bytes(), tok_bytes)

    def test_i4_fault_injection_triggers_rollback_and_standalone_restore_script(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            agents = home / ".agents"
            (agents / "scripts").mkdir(parents=True)
            old_proxy = b'PROXY_VERSION = "1.2.0"\n'
            old_mgr = b"# old manager\n"
            (agents / "scripts" / "memory_mcp_proxy.py").write_bytes(old_proxy)
            (agents / "scripts" / "manage_memory_mcp_proxy.py").write_bytes(old_mgr)

            payload = _build_fake_payload(root, version="1.3.0")
            manifest = load_and_verify_manifest(payload)

            # 1. 服務啟動失敗 -> 自動回滾並重啟舊版
            svc_fail_start = _FakeServiceController(fail_action="start", fail_once=True)
            env = probe_environment(home_dir=home, payload_version="1.3.0", health_checker=svc_fail_start.health, uv_finder=lambda _: "/bin/uv")
            res1 = execute_apply(build_plan(env, payload_root=payload, manifest=manifest), home_dir=home, agents_home=agents, payload_root=payload, apply=True, service_runner=svc_fail_start.runner, health_checker=svc_fail_start.health, wait_health_seconds=0.2)
            self.assertFalse(res1["ok"])
            self.assertTrue(res1["rolled_back"])
            self.assertEqual((agents / "scripts" / "memory_mcp_proxy.py").read_bytes(), old_proxy)
            self.assertEqual((agents / "scripts" / "manage_memory_mcp_proxy.py").read_bytes(), old_mgr)

            # 2. health 逾時 -> 自動回滾並確認舊版健康
            svc_unhealthy = _FakeServiceController(healthy=False, healthy_after_stop_count=2)
            res2 = execute_apply(build_plan(env, payload_root=payload, manifest=manifest), home_dir=home, agents_home=agents, payload_root=payload, apply=True, service_runner=svc_unhealthy.runner, health_checker=svc_unhealthy.health, wait_health_seconds=0.1)
            self.assertFalse(res2["ok"])
            self.assertTrue(res2["rolled_back"])
            self.assertEqual((agents / "scripts" / "memory_mcp_proxy.py").read_bytes(), old_proxy)

            # 3. 寫入後中途故障 -> 自動回滾
            def _abort_midway(stage: str) -> None:
                if stage == "after_write":
                    raise RuntimeError("simulated mid-install crash")

            svc_ok = _FakeServiceController()
            res3 = execute_apply(build_plan(env, payload_root=payload, manifest=manifest), home_dir=home, agents_home=agents, payload_root=payload, apply=True, service_runner=svc_ok.runner, health_checker=svc_ok.health, fault_hook=_abort_midway)
            self.assertFalse(res3["ok"])
            self.assertTrue(res3["rolled_back"])
            self.assertEqual((agents / "scripts" / "memory_mcp_proxy.py").read_bytes(), old_proxy)

            # 4. 驗證薄殼 restore.sh 可獨立執行還原（先建立獨立的無服務運行備份夾具以測薄殼腳本）
            if os.name != "nt":
                restore_sh = Path(res3["restore"]["restore_sh"])
                self.assertTrue(restore_sh.is_file())
                sh_text = restore_sh.read_text(encoding="utf-8")
                self.assertNotIn("cp -p", sh_text)
                self.assertNotIn("rm -f", sh_text)
                self.assertIn("installer_copy/install.py", sh_text)
                # 測薄殼實際執行：在無運行服務情境下還原被竄改的檔案
                (agents / "scripts" / "memory_mcp_proxy.py").write_bytes(b"corrupted")
                # 模擬原本服務未在執行，讓獨立腳本不依賴真實背景程序
                bdir = restore_sh.parent
                mdata = json.loads((bdir / "backup_manifest.json").read_text(encoding="utf-8"))
                mdata["service_was_running"] = False
                from memory_installer.restore import _canonical_manifest_bytes, _sha256_bytes, SNAPSHOT_COMPLETE_MARKER
                mdata["self_sha256"] = _sha256_bytes(_canonical_manifest_bytes(mdata))
                (bdir / "backup_manifest.json").write_text(json.dumps(mdata, indent=2) + "\n", encoding="utf-8")
                (bdir / SNAPSHOT_COMPLETE_MARKER).write_text(mdata["self_sha256"] + "\n", encoding="utf-8")
                proc = subprocess.run(["bash", str(restore_sh)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
                self.assertEqual(proc.returncode, 0, proc.stdout.decode() + proc.stderr.decode())
                self.assertEqual((agents / "scripts" / "memory_mcp_proxy.py").read_bytes(), old_proxy)

    def test_i6_redaction_removes_secrets_and_tokens(self) -> None:
        fake_bearer = "Bearer super_secret_dummy_token_123456"
        fake_api_key = "AIzaSyDummyKeyValue0123456789abcdef"
        fake_url = "https://user:pass123@example.com/bank"
        sample = {
            "token": "0123456789abcdef" * 3,
            "nested": {
                "msg": f"auth={fake_bearer} key={fake_api_key} url={fake_url}",
            },
        }
        redacted = redact_mapping(sample, known_secrets=["custom_secret_val"])
        serialized = json.dumps(redacted)
        self.assertNotIn("super_secret_dummy_token_123456", serialized)
        self.assertNotIn(fake_api_key, serialized)
        self.assertNotIn("pass123", serialized)
        self.assertNotIn("0123456789abcdef" * 3, serialized)
        self.assertIn("[REDACTED]", serialized)
        self.assertEqual(redact_text("use custom_secret_val here", known_secrets=["custom_secret_val"]), "use [REDACTED] here")


if __name__ == "__main__":
    unittest.main()
