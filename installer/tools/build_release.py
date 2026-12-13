#!/usr/bin/env python3
"""由指定 git commit 產生公開發佈物：純淨原始碼樹（不含測試與開發檔）與使用者下載用的安裝引導包 zip。

前置：git、Python 3.11+（僅標準函式庫）。
輸入：來源 commit（預設 HEAD）、--out 輸出目錄（預設 <repo>/installer/release）。
輸出：
  <out>/source/                        公開倉庫內容（白名單匯出 + LICENSE + 公開版 .gitignore）
  <out>/memory-installer-<版本>.zip     安裝引導包（install.* + memory_installer + payload，不含 tests／tools／__pycache__）
  <out>/SHA256SUMS                     zip 的雜湊
失敗處理：任一步驟或外洩掃描失敗即停止並以非零結束，不留下半成品（先寫暫存目錄再改名）。
驗證：解壓 zip 後執行 ./install.sh status；比對 SHA256SUMS。
還原：刪除 <out> 目錄即可，本腳本不修改倉庫內容。
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from typing import Dict, List, Optional

INSTALLER_DIR = Path(__file__).resolve().parents[1]
if str(INSTALLER_DIR) not in sys.path:
    sys.path.insert(0, str(INSTALLER_DIR))
TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from build_payload import _read_version, _resolve_commit, build_payload  # noqa: E402
from memory_installer.leak_scanner import scan_tree  # noqa: E402

# 公開原始碼白名單（前綴比對）；其餘一律不公開
PUBLIC_PREFIXES = (
    "README.md",
    "LICENSE",
    "scripts/memory_mcp_proxy.py",
    "scripts/manage_memory_mcp_proxy.py",
    "mesh/",
    "memory/",
    "security/",
    "installer/install.sh",
    "installer/install.ps1",
    "installer/install.py",
    "installer/VERSION",
    "installer/CHANGELOG.md",
    "installer/docs/leak-protection.md",
    "installer/docs/strict-permissions.md",
    "installer/memory_installer/",
    "installer/tools/build_payload.py",
    "installer/tools/build_release.py",
)

# 安裝引導包內容：installer/ 下的白名單（相對 installer/）
BUNDLE_PREFIXES = (
    "install.sh",
    "install.ps1",
    "install.py",
    "VERSION",
    "CHANGELOG.md",
    "docs/leak-protection.md",
    "docs/strict-permissions.md",
    "memory_installer/",
)

PUBLIC_GITIGNORE = """__pycache__/
*.py[cod]
.DS_Store
.env*
*.db
*.db-*
*.key
*.token
installer/payload/
installer/release/
"""


def _is_test_path(rel: str) -> bool:
    p = PurePosixPath(rel)
    return any(part in ("tests", "__pycache__") for part in p.parts) or p.name.startswith("test_")


def _match(rel: str, prefixes) -> bool:
    if _is_test_path(rel):
        return False
    return any(rel == pre or (pre.endswith("/") and rel.startswith(pre)) for pre in prefixes)


def _archive_files(repo: Path, commit: str) -> Dict[str, tuple]:
    res = subprocess.run(["git", "-C", str(repo), "archive", "--format=tar", commit],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"git archive 失敗: {res.stderr.decode('utf-8', errors='replace').strip()}")
    out: Dict[str, tuple] = {}
    with tarfile.open(fileobj=io.BytesIO(res.stdout), mode="r:") as tf:
        for m in tf.getmembers():
            if m.isfile():
                f = tf.extractfile(m)
                if f is not None:
                    out[m.name] = (f.read(), bool(m.mode & 0o111))
    return out


def _write(dst: Path, data: bytes, executable: bool) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(data)
    if os.name != "nt":
        os.chmod(dst, 0o755 if executable else 0o644)


def _scan_or_fail(root: Path, label: str) -> None:
    findings = scan_tree(root)
    if findings:
        first = findings[0]
        raise RuntimeError(f"{label} 外洩掃描失敗，共 {len(findings)} 項（首項：{first.get('rule')} @ {first.get('path')}）")


def _zip_dir(src: Path, zip_path: Path, arc_root: str) -> None:
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(src.rglob("*")):
            rel = p.relative_to(src).as_posix()
            if p.is_dir() or _is_test_path(rel):
                continue
            info = zipfile.ZipInfo(f"{arc_root}/{rel}", date_time=(2020, 1, 1, 0, 0, 0))
            info.external_attr = ((0o755 if os.access(p, os.X_OK) else 0o644) | 0o100000) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(info, p.read_bytes())


def build_release(*, repo_root: Path, commit_ref: str, out_dir: Path) -> Dict[str, object]:
    repo = repo_root.resolve()
    commit = _resolve_commit(repo, commit_ref)
    version = _read_version(repo / "installer" / "VERSION", None)
    files = _archive_files(repo, commit)
    if "LICENSE" not in files:
        raise RuntimeError("來源 commit 缺少 LICENSE")

    out_dir.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".release-", dir=out_dir.parent))
    try:
        # 1) 公開原始碼樹
        src = stage / "source"
        public = sorted(r for r in files if _match(r, PUBLIC_PREFIXES))
        for rel in public:
            data, exe = files[rel]
            _write(src / rel, data, exe)
        (src / ".gitignore").write_text(PUBLIC_GITIGNORE, encoding="utf-8")
        _scan_or_fail(src, "公開原始碼")

        # 2) 安裝引導包
        name = f"memory-installer-{version}"
        bundle = stage / "bundle" / name
        for rel, (data, exe) in files.items():
            if rel.startswith("installer/"):
                sub = rel[len("installer/"):]
                if _match(sub, BUNDLE_PREFIXES):
                    _write(bundle / sub, data, exe)
        (bundle / "LICENSE").write_bytes(files["LICENSE"][0])
        _scan_or_fail(bundle, "安裝引導包")  # payload 由 build_payload 以自身根目錄另行掃描
        build_payload(repo_root=repo, commit_ref=commit, output_dir=bundle / "payload", version=version)
        sums = []
        for p in sorted(bundle.rglob("*")):
            if p.is_file():
                sums.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  ./{p.relative_to(bundle).as_posix()}")
        (bundle / "SHA256SUMS.inner").write_text("\n".join(sums) + "\n", encoding="utf-8")
        zip_path = stage / f"{name}.zip"
        _zip_dir(bundle, zip_path, name)
        digest = hashlib.sha256(zip_path.read_bytes()).hexdigest()
        (stage / "SHA256SUMS").write_text(f"{digest}  {zip_path.name}\n", encoding="utf-8")
        shutil.rmtree(stage / "bundle")

        if out_dir.exists():
            shutil.rmtree(out_dir)
        stage.rename(out_dir)
    finally:
        if stage.exists():
            shutil.rmtree(stage, ignore_errors=True)

    return {"ok": True, "version": version, "source_commit": commit, "out_dir": str(out_dir),
            "zip": f"{name}.zip", "zip_sha256": digest, "public_file_count": len(public) + 1}


def main(argv: Optional[List[str]] = None) -> int:
    default_repo = Path(__file__).resolve().parents[2]
    parser = argparse.ArgumentParser(description="產生公開原始碼樹與安裝引導包 zip")
    parser.add_argument("commit", nargs="?", default="HEAD", help="來源 git commit（預設 HEAD）")
    parser.add_argument("--repo", type=Path, default=default_repo, help="git 儲存庫根目錄")
    parser.add_argument("--out", type=Path, default=None, help="輸出目錄（預設 <repo>/installer/release）")
    args = parser.parse_args(argv)
    out = (args.out or (args.repo.resolve() / "installer" / "release")).resolve()
    try:
        result = build_release(repo_root=args.repo, commit_ref=args.commit, out_dir=out)
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2), file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
