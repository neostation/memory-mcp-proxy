"""新安裝預設 AGENTS.md：範本內容、路由引導編輯、僅 new 模式建立且可回滾。"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

INSTALLER_DIR = Path(__file__).resolve().parents[1]
TESTS_DIR = Path(__file__).resolve().parent
for p in (INSTALLER_DIR, TESTS_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from memory_installer.apply import execute_apply  # noqa: E402
from memory_installer.default_agents import (  # noqa: E402
    DEFAULT_ROUTES,
    build_default_agents_md,
    prompt_routes,
    resolve_routes,
)
from memory_installer.payload import load_and_verify_manifest  # noqa: E402
from memory_installer.plan import build_plan  # noqa: E402
from memory_installer.probe import probe_environment  # noqa: E402
from test_installer_core import _FakeServiceController, _build_fake_payload  # noqa: E402


class TestDefaultAgentsTemplate(unittest.TestCase):
    def test_template_excludes_removed_policies_and_device_specifics(self) -> None:
        text = build_default_agents_md()
        for banned in ("[3C]", "[SSH_SCRIPTS]", "home_automation_expert", "Herdr", "herdr", "## 8.",
                       "HC_TERMINAL_ID", "handoff.md", "login_", "ssh_key", "/Users/", "C:\\Users", "Local Device Paths",
                       "query_agent", "local_paths", "memory_gateway_hub", "sync_agents.py", "--allow-write"):
            self.assertNotIn(banned, text, banned)
        for section in range(1, 8):
            self.assertIn(f"## {section}.", text)
        for name, _ in DEFAULT_ROUTES:
            self.assertIn(f"`{name}`", text)
        self.assertTrue(text.endswith("\n"))

    def test_secret_masking_rule_present_in_core_policy(self) -> None:
        """預設 AGENTS.md 第 1 節須含 [SECRET_MASKING]：輸出前先遮蔽機密，涵蓋程序命令列與 --flag 值。"""
        text = build_default_agents_md()
        marker = "- [SECRET_MASKING]"
        self.assertIn(marker, text)
        start = text.index(marker)
        self.assertLess(start, text.index("## 2."), "[SECRET_MASKING] 應位於第 1 節")
        end = text.find("\n- [", start + len(marker))
        block = text[start:] if end == -1 else text[start:end]
        for kw in ("mask", "command lines", "--flag value", "Bearer", "600"):
            self.assertIn(kw, block, f"[SECRET_MASKING] 應涵蓋 {kw!r}：{block!r}")

    def test_receipt_format_requires_verbatim_tool_receipt(self) -> None:
        """FIX-RCPT：預設 AGENTS.md 的 [RECEIPT_FORMAT] 必須要求原樣貼出工具回應的 receipt，不得改寫或省略。"""
        text = build_default_agents_md()
        marker = "- [RECEIPT_FORMAT]"
        self.assertIn(marker, text)
        start = text.index(marker)
        end = text.find("\n- [", start + len(marker))
        block = text[start:] if end == -1 else text[start:end]

        self.assertIn("receipt", block, f"[RECEIPT_FORMAT] 應明指工具回應的 receipt 欄位：{block!r}")
        self.assertTrue(
            any(kw in block.lower() for kw in ("verbatim", "as-is", "as is", "unmodified", "原樣")),
            f"[RECEIPT_FORMAT] 應要求原樣貼出收執聯：{block!r}",
        )
        self.assertTrue(
            any(kw in block.lower() for kw in ("omit", "rewrite", "modify", "alter", "paraphrase", "改寫", "省略")),
            f"[RECEIPT_FORMAT] 應禁止自行改寫或省略收執聯：{block!r}",
        )

    def test_rules_follow_selected_routes(self) -> None:
        text = build_default_agents_md(resolve_routes(keep=["debug", "ai_expert"]))
        self.assertIn("`debug`", text)
        self.assertNotIn("`workflow_expert`", text)
        self.assertNotIn("data_structure_analyst", text)
        self.assertNotIn("stable_first", text)
        self.assertIn("[MEMORY_SCOPE]", text)

    def test_resolve_routes_extra_and_errors(self) -> None:
        routes = resolve_routes(keep=None, extra=["my_agent: 我的專用子代理"])
        self.assertEqual(routes[-1], ("my_agent", "我的專用子代理"))
        self.assertEqual(len(routes), len(DEFAULT_ROUTES) + 1)
        with self.assertRaises(ValueError):
            resolve_routes(keep=["no_such_route"])
        with self.assertRaises(ValueError):
            resolve_routes(extra=["Bad-Name: x"])
        with self.assertRaises(ValueError):
            resolve_routes(extra=["debug: 重複"])
        self.assertEqual(resolve_routes(keep=[""]), [])

    def test_guided_prompt_remove_and_add(self) -> None:
        answers = iter(["abc", "99", "3,11", "Bad Name: x", "my_agent: 專用", "my_agent: 再一次", ""])
        out: list = []
        routes = prompt_routes(lambda _p: next(answers), out.append)
        names = [n for n, _ in routes]
        self.assertNotIn(DEFAULT_ROUTES[2][0], names)
        self.assertNotIn(DEFAULT_ROUTES[10][0], names)
        self.assertEqual(names[-1], "my_agent")
        self.assertEqual(names.count("my_agent"), 1)
        self.assertTrue(any("已存在" in line for line in out))

    def test_guided_prompt_enter_keeps_all(self) -> None:
        answers = iter(["", ""])
        routes = prompt_routes(lambda _p: next(answers), lambda _m: None)
        self.assertEqual(routes, list(DEFAULT_ROUTES))


class TestDefaultAgentsApply(unittest.TestCase):
    def _run(self, home: Path, mode: str, payload: Path, manifest, text: str):
        svc = _FakeServiceController()
        env = probe_environment(home_dir=home, agents_home=home / ".agents", payload_version="1.3.0",
                                health_checker=svc.health, uv_finder=lambda _: "/bin/uv")
        plan = build_plan(env, mode=mode, payload_root=payload, manifest=manifest)
        return execute_apply(plan, home_dir=home, agents_home=home / ".agents", payload_root=payload, apply=True,
                             service_runner=svc.runner, health_checker=svc.health, wait_health_seconds=0.5,
                             default_agents_md=text)

    def test_new_creates_only_when_absent_and_upgrade_never_touches(self) -> None:
        text = build_default_agents_md()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload = _build_fake_payload(root)
            manifest = load_and_verify_manifest(payload)

            h1 = root / "h1"; h1.mkdir()
            res = self._run(h1, "new", payload, manifest, text)
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["agents_md_created"])
            self.assertEqual((h1 / ".agents" / "AGENTS.md").read_text(encoding="utf-8"), text)

            h2 = root / "h2"; (h2 / ".agents").mkdir(parents=True)
            (h2 / ".agents" / "AGENTS.md").write_text("# mine\n", encoding="utf-8")
            res = self._run(h2, "new", payload, manifest, text)
            self.assertTrue(res["ok"], res)
            self.assertFalse(res["agents_md_created"])
            self.assertEqual((h2 / ".agents" / "AGENTS.md").read_text(encoding="utf-8"), "# mine\n")

            h3 = root / "h3"; h3.mkdir()
            self.assertTrue(self._run(h3, "new", payload, manifest, None)["ok"])
            (h3 / ".agents" / "AGENTS.md").unlink(missing_ok=True)
            for mode in ("upgrade", "update", "repair"):
                res = self._run(h3, mode, payload, manifest, text)
                self.assertFalse((h3 / ".agents" / "AGENTS.md").exists(), mode)

    def test_failed_new_install_rolls_back_created_agents_md(self) -> None:
        text = build_default_agents_md()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload = _build_fake_payload(root)
            manifest = load_and_verify_manifest(payload)
            home = root / "h"; home.mkdir()
            svc = _FakeServiceController(fail_action="start")
            env = probe_environment(home_dir=home, agents_home=home / ".agents", payload_version="1.3.0",
                                    health_checker=svc.health, uv_finder=lambda _: "/bin/uv")
            plan = build_plan(env, mode="new", payload_root=payload, manifest=manifest)
            res = execute_apply(plan, home_dir=home, agents_home=home / ".agents", payload_root=payload, apply=True,
                                service_runner=svc.runner, health_checker=svc.health, wait_health_seconds=0.2,
                                default_agents_md=text)
            self.assertFalse(res["ok"])
            self.assertTrue(res.get("rolled_back"), res)
            self.assertFalse((home / ".agents" / "AGENTS.md").exists(), "回滾必須移除新建的預設 AGENTS.md")


if __name__ == "__main__":
    unittest.main()
