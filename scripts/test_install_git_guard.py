"""install_git_guard 測試：全程暫存 HOME，不碰真實設定。"""
import json, os, subprocess, sys, tempfile, unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "install_git_guard.py"


def run(home, *a):
    env = {**os.environ, "HOME": home, "GIT_CONFIG_GLOBAL": str(Path(home) / ".gitconfig")}
    return subprocess.run([sys.executable, str(SCRIPT), "--home", home, *a], env=env, capture_output=True, text=True), env


class T(unittest.TestCase):
    def test_dry_run_apply_idempotent_remove_and_refuse_foreign(self):
        with tempfile.TemporaryDirectory() as h:
            r, env = run(h)
            self.assertEqual(r.returncode, 0)
            self.assertFalse((Path(h) / ".agents").exists())
            run(h, "--apply"); run(h, "--apply")
            dest = Path(h) / ".agents" / "hooks" / "git-guard"
            self.assertTrue((dest / "pre-commit").exists())
            get = lambda: subprocess.run(["git", "config", "--global", "--get", "core.hooksPath"], env=env, capture_output=True, text=True).stdout.strip()
            self.assertEqual(get(), str(dest))
            run(h, "--remove", "--apply")
            self.assertEqual(get(), "")
        with tempfile.TemporaryDirectory() as h:
            env = {**os.environ, "HOME": h, "GIT_CONFIG_GLOBAL": str(Path(h) / ".gitconfig")}
            subprocess.run(["git", "config", "--global", "core.hooksPath", "/other"], env=env)
            r, _ = run(h, "--apply")
            self.assertEqual(r.returncode, 2)
            self.assertFalse((Path(h) / ".agents").exists())


if __name__ == "__main__":
    unittest.main()
