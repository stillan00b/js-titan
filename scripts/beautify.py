"""JS Titan beautify: make minified / obfuscated JavaScript readable.

Originals stay untouched in js/. Readable copies go to beautified/ with the same
sub-folder and file name, and the manifest entry gets a "pretty" path. The
analyzer then reads the pretty copy, so every finding carries a real line number.

Everything runs locally - target code is never uploaded to a third-party site:
  webcrack     (node)   deobfuscates obfuscator.io-style code, unminifies syntax
                        (!0 -> true, void 0 -> undefined, comma chains -> statements)
  jsluice format (go)   fast re-indent
  jsbeautifier (python) re-indent fallback

Usage: beautify.py --ws <workspace> [--deep] [--force]
  --deep   run webcrack on every minified first-party file, not only obfuscated ones (slower)
"""
from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
from tlib import Workspace, read_text  # noqa: E402

NODE_DIR = HERE.parent / "node"
OBF_RE = re.compile(r"_0x[0-9a-f]{3,}")
VENDOR_RE = re.compile(r"(?:^|[/_.-])(?:react|angular|jquery|vue|lodash|polyfills?|vendors?|framework|bootstrap|core-js)", re.I)


def is_minified(text: str) -> bool:
    if len(text) < 2000:
        return max((len(x) for x in text.splitlines()), default=0) > 400
    lines = text.count("\n") + 1
    return len(text) / lines > 220 or max(len(x) for x in text.splitlines()[:400]) > 2500


def is_obfuscated(text: str) -> bool:
    sample = text[:400000]
    return len(OBF_RE.findall(sample)) > max(25, len(sample) // 4000)


def run_webcrack(src: Path, dst: Path, timeout: int) -> bool:
    if not (NODE_DIR / "node_modules" / "webcrack").exists() or not shutil.which("node"):
        return False
    try:
        r = subprocess.run(["node", str(HERE / "webcrack_run.mjs"), str(src), str(dst)], capture_output=True,
                           text=True, timeout=timeout, cwd=str(NODE_DIR), encoding="utf-8", errors="replace")
        return r.returncode == 0 and dst.exists() and dst.stat().st_size > 0
    except Exception:  # noqa: BLE001
        return False


def run_jsluice(src: Path, dst: Path, timeout: int) -> bool:
    if not shutil.which("jsluice"):
        return False
    try:
        r = subprocess.run(["jsluice", "format", str(src)], capture_output=True, timeout=timeout)
        if r.returncode == 0 and len(r.stdout) > src.stat().st_size * 0.6:
            dst.write_bytes(r.stdout)
            return True
    except Exception:  # noqa: BLE001
        pass
    return False


def run_jsbeautifier(src: Path, dst: Path) -> bool:
    try:
        import jsbeautifier
    except ImportError:
        return False
    try:
        opts = jsbeautifier.default_options()
        opts.indent_size = 2
        opts.unescape_strings = True
        dst.write_text(jsbeautifier.beautify(read_text(src), opts), encoding="utf-8")
        return True
    except Exception:  # noqa: BLE001
        return False


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ws", required=True)
    ap.add_argument("--deep", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--workers", type=int, default=4)
    a = ap.parse_args()
    ws = Workspace(a.ws)
    todo = [m for m in ws.manifest if m["kind"] in ("live", "lazy", "historical", "inline")
            and (a.force or "pretty" not in m) and not m["path"].endswith(".json")]
    stats = {"webcrack": 0, "jsluice": 0, "jsbeautifier": 0, "already readable": 0, "failed": 0}
    have_wc = (NODE_DIR / "node_modules" / "webcrack").exists()
    if not have_wc:
        print("note: webcrack not installed (run scripts/setup.py) - obfuscated files will only be re-indented")

    def one(m):
        src = ws.root / m["path"]
        text = read_text(src)
        if not is_minified(text):
            return m, None, "already readable", False
        dst = ws.root / "beautified" / Path(m["path"]).relative_to("js") if m["path"].startswith("js/") \
            else ws.root / "beautified" / m["path"]
        dst.parent.mkdir(parents=True, exist_ok=True)
        obf = is_obfuscated(text)
        size = len(text)
        first_party = not VENDOR_RE.search(Path(m["path"]).name)
        if have_wc and size < 6_000_000 and (obf or (a.deep and first_party)):
            if run_webcrack(src, dst, 420):
                return m, dst, "webcrack", obf
        if size < 1_500_000 and run_jsbeautifier(src, dst):
            return m, dst, "jsbeautifier", obf
        if run_jsluice(src, dst, 300):
            return m, dst, "jsluice", obf
        if run_jsbeautifier(src, dst):
            return m, dst, "jsbeautifier", obf
        return m, None, "failed", obf

    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        for m, dst, how, obf in ex.map(one, todo):
            stats[how] += 1
            m["pretty"] = str(dst.relative_to(ws.root)).replace("\\", "/") if dst else None
            m["beautifier"] = how
            m["obfuscated"] = bool(obf)
    ws.save()
    print("beautify:", ", ".join(f"{k}={v}" for k, v in stats.items() if v), f"({len(todo)} files considered)")


if __name__ == "__main__":
    main()
