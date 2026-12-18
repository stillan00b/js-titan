"""Shared helpers for JS Titan: workspace layout, manifest, polite HTTP fetching."""
from __future__ import annotations

import gzip
import hashlib
import json
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from pathlib import Path

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
MAX_BYTES = 40 * 1024 * 1024
JS_EXT_RE = re.compile(r"\.(?:m?js|jsx|cjs)(?:$|[?#])", re.I)
_lock = threading.Lock()


# ----------------------------------------------------------------- workspace
class Workspace:
    """One folder per target host. Everything the skill produces lives here."""

    SUBDIRS = ["captures", "js/live", "js/lazy", "js/historical", "js/inline", "html",
               "sources", "beautified", "data", "report"]

    def __init__(self, root: str | Path):
        self.root = Path(root)
        for s in self.SUBDIRS:
            (self.root / s).mkdir(parents=True, exist_ok=True)
        self.manifest_path = self.root / "data" / "manifest.json"
        self.meta_path = self.root / "data" / "meta.json"
        self.manifest = self._load(self.manifest_path, [])
        self.meta = self._load(self.meta_path, {})
        self._by_sha = {m["sha256"]: m for m in self.manifest}
        self._urls = {m["url"] for m in self.manifest if m.get("url")}
        self.stored_new = 0   # genuinely new files written this run (not dedups)

    @staticmethod
    def _load(p: Path, default):
        if p.exists():
            return json.loads(p.read_text(encoding="utf-8"))
        return default

    def save(self):
        with _lock:
            self.manifest_path.write_text(json.dumps(self.manifest, indent=1), encoding="utf-8")
            self.meta_path.write_text(json.dumps(self.meta, indent=1), encoding="utf-8")

    def data(self, name: str) -> Path:
        return self.root / "data" / name

    def read_json(self, name: str, default=None):
        return self._load(self.data(name), default)

    def write_json(self, name: str, obj):
        self.data(name).write_text(json.dumps(obj, indent=1), encoding="utf-8")

    def have_url(self, url: str) -> bool:
        return url in self._urls

    def add_file(self, content: bytes, url: str, kind: str, **extra) -> dict | None:
        """Store one JS body. kind: live | lazy | historical | inline | source.
        De-duplicates by content hash; a second URL for the same bytes is
        recorded as an alias so provenance is never lost."""
        if not content or not content.strip():
            return None
        sha = hashlib.sha256(content).hexdigest()
        with _lock:
            if sha in self._by_sha:
                ent = self._by_sha[sha]
                if url and url != ent.get("url") and url not in ent.setdefault("aliases", []):
                    ent["aliases"].append(url)
                    ent["dedup"] = True
                self._urls.add(url)
                ent = dict(ent); ent["_was_dedup"] = True
                return ent
            sub = {"live": "js/live", "lazy": "js/lazy", "historical": "js/historical",
                   "inline": "js/inline", "source": "sources", "html": "html"}[kind]
            name = safe_name(url, sha, default_ext=".html" if kind == "html" else ".js")
            rel = f"{sub}/{name}"
            (self.root / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.root / rel).write_bytes(content)
            ent = {"id": sha[:12], "sha256": sha, "path": rel, "url": url, "kind": kind,
                   "size": len(content), "added": time.strftime("%Y-%m-%dT%H:%M:%S")}
            ent.update({k: v for k, v in extra.items() if v is not None})
            self.manifest.append(ent)
            self._by_sha[sha] = ent
            self._urls.add(url)
            self.stored_new += 1
            return ent


def safe_name(url: str, sha: str, default_ext: str = ".js") -> str:
    p = urllib.parse.urlsplit(url or "")
    base = (p.path.rsplit("/", 1)[-1] or "index")[:80]
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base)
    if "." not in base:
        base += default_ext
    stem, _, ext = base.rpartition(".")
    return f"{stem}.{sha[:10]}.{ext}"


# ------------------------------------------------------------------- browser
import collections  # noqa: E402
import os  # noqa: E402
import subprocess  # noqa: E402
import tempfile  # noqa: E402

BROWSER = None
STATS = collections.Counter()
SLICE = 150000


def set_browser(b):
    global BROWSER
    BROWSER = b


class Browser:
    """Thin wrapper over the Interceptor CLI: one background tab group in the
    user's real, signed-in browser. All calls are serialized (one tab)."""

    def __init__(self, group: str):
        self.group = group
        self.env = dict(os.environ, INTERCEPTOR_GROUP=group)
        self.origin = None
        self.lock = threading.RLock()
        self.save_ok = None     # does `interceptor save` work on this machine?
        self.tmp = Path(tempfile.mkdtemp(prefix="jstitan-"))
        self.cors_dead: set[str] = set()

    # -- low level
    def run(self, *args, timeout=90) -> tuple[int, str]:
        try:
            r = subprocess.run(["interceptor", *args], capture_output=True, text=True, timeout=timeout,
                               env=self.env, encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL)
            return r.returncode, (r.stdout or "") + (r.stderr or "")
        except FileNotFoundError:
            return 127, "interceptor CLI not found"
        except subprocess.TimeoutExpired:
            return 124, "timeout"

    def available(self) -> tuple[bool, str]:
        rc, out = self.run("status", timeout=20)
        if rc != 0 or "running" not in out:
            return False, "Interceptor daemon not running: " + out.strip()[:160]
        rc, out = self.run("contexts", timeout=20)
        if rc != 0 or not out.strip():
            return False, "Interceptor is up but no browser is connected (is the extension enabled?)"
        return True, "ok"

    def eval(self, code: str, timeout=90):
        rc, out = self.run("eval", code, "--main", "--no-reload", "--json", timeout=timeout)
        try:
            j = json.loads(out[out.index("{"):])
        except Exception:  # noqa: BLE001
            return None, out.strip()[:300]
        if j.get("success"):
            return j.get("data"), None
        return None, str(j.get("error"))[:300]

    def open(self, url: str, timeout_ms=8000) -> bool:
        with self.lock:
            rc, out = self.run("open", url, "--text-only", "--timeout", str(timeout_ms))
            if rc == 0:
                p = urllib.parse.urlsplit(url)
                self.origin = f"{p.scheme}://{p.netloc}"
            return rc == 0

    def pull(self, expr: str, length: int | None = None) -> bytes | None:
        """Bring a page-side string to disk. Tries `interceptor save` (one call,
        exact bytes); if that is unusable here, reads the string in slices."""
        with self.lock:
            if self.save_ok is not False:
                dest = self.tmp / f"pull-{time.time_ns()}.bin"
                arg = str(dest)
                if os.name == "nt":        # the daemon wants a drive-less absolute path on Windows
                    arg = "/" + str(dest).replace("\\", "/").split(":", 1)[-1].lstrip("/")
                rc, out = self.run("save", "--json", "--out", arg, f"new Blob([{expr}])", timeout=180)
                if rc == 0 and dest.exists():
                    self.save_ok = True
                    data = dest.read_bytes()
                    dest.unlink(missing_ok=True)
                    return data
                if self.save_ok is None:
                    self.save_ok = False
            if length is None:
                length, err = self.eval(f"({expr}).length")
                if not isinstance(length, int):
                    return None
            parts = []
            for i in range(0, length, SLICE):
                data, err = self.eval(f"({expr}).slice({i},{i + SLICE})")
                if data is None:
                    return None
                parts.append(data)
            return "".join(parts).encode("utf-8", "replace")

    # -- fetching
    def get(self, url: str) -> tuple[int, dict, bytes]:
        p = urllib.parse.urlsplit(url)
        origin = f"{p.scheme}://{p.netloc}"
        with self.lock:
            if self.origin is None:
                return 0, {"error": "no page open"}, b""
            if origin != self.origin and origin in self.cors_dead:
                return 0, {"error": "cross-origin fetch refused earlier"}, b""
            code = (f"fetch({json.dumps(url)},{{credentials:{json.dumps('include' if origin == self.origin else 'omit')}}})"
                    ".then(r=>r.text().then(t=>{window.__titanf=t;return {s:r.status,n:t.length,"
                    "ct:r.headers.get('content-type')||'',sm:r.headers.get('sourcemap')||r.headers.get('x-sourcemap')||''}}))"
                    ".catch(e=>({s:0,n:0,err:String(e)}))")
            info, err = self.eval(code, timeout=120)
            if not isinstance(info, dict):
                return 0, {"error": err or "eval failed"}, b""
            if info.get("s") == 0:
                if origin != self.origin:
                    self.cors_dead.add(origin)
                return 0, {"error": info.get("err", "")}, b""
            hd = {"content-type": info.get("ct", ""), "via": "browser"}
            if info.get("sm"):
                hd["sourcemap"] = info["sm"]
            if info["s"] != 200 or not info.get("n"):
                return info["s"], hd, b""
            body = self.pull("window.__titanf", info["n"])
            if body is None:
                return 0, {"error": "could not read body back from the page"}, b""
            return 200, hd, body

    def probe_many(self, alt_lists: list[list[str]]) -> list[tuple[str, bytes] | None]:
        """For each list of alternative URLs, return the first that serves
        JavaScript (url, body) - all inside the page, a few at a time."""
        out: list = [None] * len(alt_lists)
        for b in range(0, len(alt_lists), 8):
            batch = alt_lists[b:b + 8]
            code = ("(async()=>{const A=" + json.dumps(batch) + ";window.__titanb={};const R=[];"
                    "for(const alts of A){let hit=null;for(const u of alts){try{"
                    "const r=await fetch(u,{credentials:'include'});if(r.ok){const t=await r.text();"
                    "if(t.length>20&&!/^\\s*</.test(t.slice(0,300))){window.__titanb[u]=t;hit=[u,t.length];break}}"
                    "}catch(e){}}R.push(hit)}return R})()")
            with self.lock:
                res, err = self.eval(code, timeout=240)
                if not isinstance(res, list):
                    continue
                for i, hit in enumerate(res):
                    if hit:
                        body = self.pull(f"window.__titanb[{json.dumps(hit[0])}]", hit[1])
                        if body:
                            out[b + i] = (hit[0], body)
                self.eval("(window.__titanb={},1)")
        return out

    def close(self):
        self.run("group", "close")


# ---------------------------------------------------------------------- http
_ctx = ssl.create_default_context()
_host_last: dict[str, float] = {}


def fetch(url: str, timeout: int = 25, headers: dict | None = None, delay: float = 0.0,
          retries: int = 1) -> tuple[int, dict, bytes]:
    """GET a URL, browser first. When a Browser is attached (see set_browser) the
    request is made inside the user's real browser tab - same session, same
    fingerprint, so anti-bot controls that stop scripted clients do not apply.
    Plain HTTP is only the fallback. Archive hosts always use plain HTTP."""
    host = urllib.parse.urlsplit(url).netloc.lower()
    if BROWSER is not None and not host.endswith(("archive.org", "commoncrawl.org")):
        st, hd, body = BROWSER.get(url)
        STATS["browser" if st == 200 else "browser_miss"] += 1
        if st == 200 or st in (404, 410):
            return st, hd, body
        st2, hd2, body2 = http_fetch(url, timeout, headers, delay, retries)
        if st2 == 200:
            STATS["http_fallback"] += 1
            hd2["via"] = "http-fallback"
            return st2, hd2, body2
        return (st, hd, body) if st else (st2, hd2, body2)
    STATS["http"] += 1
    return http_fetch(url, timeout, headers, delay, retries)


def http_fetch(url: str, timeout: int = 25, headers: dict | None = None, delay: float = 0.0,
               retries: int = 1) -> tuple[int, dict, bytes]:
    """Plain HTTP GET. Returns (status, headers, body). Status 0 = network error.
    `delay` enforces a minimum gap between requests to the same host."""
    host = urllib.parse.urlsplit(url).netloc
    if delay:
        with _lock:
            wait = _host_last.get(host, 0) + delay - time.time()
            _host_last[host] = max(time.time(), _host_last.get(host, 0) + delay)
        if wait > 0:
            time.sleep(wait)
    h = {"User-Agent": UA, "Accept": "*/*", "Accept-Encoding": "gzip, deflate",
         "Accept-Language": "en-US,en;q=0.9"}
    h.update(headers or {})
    last = (0, {}, b"")
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=h)
            with urllib.request.urlopen(req, timeout=timeout, context=_ctx) as r:
                body = r.read(MAX_BYTES)
                enc = (r.headers.get("Content-Encoding") or "").lower()
                if enc == "gzip":
                    body = gzip.decompress(body)
                elif enc == "deflate":
                    try:
                        body = zlib.decompress(body)
                    except zlib.error:
                        body = zlib.decompress(body, -15)
                return r.status, {k.lower(): v for k, v in r.headers.items()}, body
        except urllib.error.HTTPError as e:
            last = (e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, b"")
            if e.code not in (429, 500, 502, 503, 504):
                return last
        except Exception as e:  # noqa: BLE001 - network errors are data here
            last = (0, {"error": str(e)[:200]}, b"")
        time.sleep(1.5 * (attempt + 1))
    return last


def looks_like_js(body: bytes, headers: dict | None = None) -> bool:
    """Reject HTML error pages and SPA fallbacks served with a 200."""
    head = body[:600].lstrip().lower()
    if not head:
        return False
    if head.startswith((b"<!doctype", b"<html", b"<head", b"<?xml", b"<body")):
        return False
    ct = (headers or {}).get("content-type", "").lower()
    if "text/html" in ct and b"<" == head[:1]:
        return False
    return True


def norm_url(url: str, base: str | None = None) -> str | None:
    """Absolute, fragment-free URL or None."""
    if not url:
        return None
    url = url.strip()
    if url.startswith(("data:", "blob:", "javascript:", "about:", "chrome-extension:", "mailto:", "tel:")):
        return None
    if base:
        url = urllib.parse.urljoin(base, url)
    p = urllib.parse.urlsplit(url)
    if p.scheme not in ("http", "https") or not p.netloc:
        return None
    return urllib.parse.urlunsplit((p.scheme, p.netloc.lower(), p.path or "/", p.query, ""))


def registrable(host: str) -> str:
    """Cheap eTLD+1 guess, good enough for same-site grouping."""
    host = host.split(":")[0].lower()
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    two = {"co", "com", "org", "net", "gov", "ac", "edu"}
    if parts[-2] in two and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def same_site(url: str, target_host: str) -> bool:
    return registrable(urllib.parse.urlsplit(url).netloc) == registrable(target_host)


def read_text(path: Path) -> str:
    return path.read_bytes().decode("utf-8", errors="replace")
