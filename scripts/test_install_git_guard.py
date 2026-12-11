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


    def test_synced_layout_regenerates_hook_entry_without_repo_checkout(self):
        """其他設備只收到同步來的 .py/.sh（無副檔名的 pre-commit 不會同步）：在 ~/.agents 內執行安裝腳本必須能產生可執行的 pre-commit。"""
        import shutil
        with tempfile.TemporaryDirectory() as h:
            ag = Path(h) / ".agents"
            (ag / "scripts").mkdir(parents=True)
            (ag / "hooks" / "git-guard").mkdir(parents=True)
            shutil.copy2(SCRIPT, ag / "scripts" / "install_git_guard.py")
            src = SCRIPT.parent.parent / "hooks" / "git-guard"
            for f in ("pre_commit.sh", "pre_commit_guard.py"):
                shutil.copy2(src / f, ag / "hooks" / "git-guard" / f)
            self.assertFalse((ag / "hooks" / "git-guard" / "pre-commit").exists())
            env = {**os.environ, "HOME": h, "GIT_CONFIG_GLOBAL": str(Path(h) / ".gitconfig")}
            r = subprocess.run([sys.executable, str(ag / "scripts" / "install_git_guard.py"), "--home", h, "--apply"], env=env, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            hook = ag / "hooks" / "git-guard" / "pre-commit"
            self.assertTrue(hook.exists())
            self.assertTrue(os.access(hook, os.X_OK))
            self.assertEqual(hook.read_bytes(), (src / "pre_commit.sh").read_bytes())

if __name__ == "__main__":
    unittest.main()
