"""JS Titan setup / dependency check. Safe to run any time; installs only what is missing.

  python setup.py           check and install
  python setup.py --check   report only

Required: python 3.10+.   Strongly recommended: interceptor (browser bridge), jsluice, waymore.
Optional: node + webcrack (deobfuscation), jsbeautifier, retire (vulnerable libraries).
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

NODE_DIR = Path(__file__).parent.parent / "node"


def sh(cmd: list[str], cwd=None) -> bool:
    try:
        return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=900,
                              shell=(sys.platform == "win32")).returncode == 0
    except Exception:  # noqa: BLE001
        return False


def main():
    check_only = "--check" in sys.argv
    rows = []

    def have(name):
        return bool(shutil.which(name))

    rows.append(("interceptor", have("interceptor"), "browser bridge - install from github.com/Hacker-Valley-Media/Interceptor (cannot auto-install)"))
    if not have("jsluice") and not check_only and have("go"):
        sh(["go", "install", "github.com/BishopFox/jsluice/cmd/jsluice@latest"])
    rows.append(("jsluice", have("jsluice"), "go install github.com/BishopFox/jsluice/cmd/jsluice@latest (needs Go + a C compiler)"))
    if not have("waymore") and not check_only:
        sh([sys.executable, "-m", "pip", "install", "waymore"])
    rows.append(("waymore", have("waymore"), "pip install waymore"))
    try:
        import jsbeautifier  # noqa: F401
        jb = True
    except ImportError:
        jb = False
        if not check_only:
            jb = sh([sys.executable, "-m", "pip", "install", "jsbeautifier"])
    rows.append(("jsbeautifier", jb, "pip install jsbeautifier"))
    wc = (NODE_DIR / "node_modules" / "webcrack").exists()
    if not wc and not check_only and have("npm"):
        NODE_DIR.mkdir(exist_ok=True)
        if not (NODE_DIR / "package.json").exists():
            (NODE_DIR / "package.json").write_text('{"name":"js-titan-node","private":true}\n')
        # --ignore-scripts: skips the optional native sandbox build webcrack does not need here
        sh(["npm", "install", "webcrack", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=str(NODE_DIR))
        wc = (NODE_DIR / "node_modules" / "webcrack").exists()
    rows.append(("webcrack", wc, f"cd {NODE_DIR} && npm install webcrack --ignore-scripts"))
    if not have("retire") and not check_only and have("npm"):
        sh(["npm", "install", "-g", "retire"])
    rows.append(("retire", have("retire"), "npm install -g retire"))
    for name, ok, how in rows:
        print(f"{'OK     ' if ok else 'MISSING'} {name:13s}{'' if ok else '  -> ' + how}")


if __name__ == "__main__":
    main()
