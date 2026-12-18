"""JS Titan history: find JavaScript (and URLs) the site USED to serve.

Old bundles keep references to API versions and routes that are no longer
linked but often still answer. Two sources are combined:

  1. waymore (xnl-h4ck3r) in URL mode - Wayback, Common Crawl, OTX, URLScan,
     VirusTotal... gives every URL ever seen for the host.
  2. The Wayback CDX index, asked directly for every distinct archived VERSION
     (by content digest) of each .js URL, which are then downloaded raw
     (the `id_` form returns the original bytes with no archive toolbar).

Usage: history.py --ws <workspace> [--subs] [--max-files 400] [--versions 3]
                  [--skip-waymore] [--waymore-timeout 900] [--from 2019]
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import urllib.parse
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from tlib import JS_EXT_RE, Workspace, fetch, looks_like_js, norm_url  # noqa: E402

LIB_RE = re.compile(r"(?:jquery|bootstrap|modernizr|polyfill|gtm|analytics|recaptcha|fontawesome|"
                    r"moment|lodash|d3|swiper|slick|popper|wp-includes|wp-content/plugins|"
                    r"cdn-cgi|hotjar|optimizely|onetrust|cookie)", re.I)


def run_waymore(ws: Workspace, host: str, a) -> list[str]:
    out = ws.data("waymore-urls.txt")
    exe = shutil.which("waymore")
    if a.skip_waymore:
        print("waymore: skipped by flag")
    elif not exe:
        print("waymore: NOT INSTALLED (pip install waymore) - falling back to Wayback CDX only")
    else:
        cmd = [exe, "-i", host, "-mode", "U", "-oU", str(out).replace("\\", "/"), "-ow",
               "-lcc", str(a.lcc), "-p", "4"]
        if not a.subs:
            cmd.append("-n")
        if a.from_date:
            cmd += ["-from", a.from_date]
        if a.no_commoncrawl:
            cmd.append("-xcc")
        print("waymore:", " ".join(cmd[1:]))
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=a.waymore_timeout,
                               stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace")
            tail = (r.stderr or r.stdout or "").strip().splitlines()[-3:]
            print("waymore exit", r.returncode, "|", " / ".join(t.strip()[:120] for t in tail))
        except subprocess.TimeoutExpired:
            print(f"waymore: timed out after {a.waymore_timeout}s - using whatever it wrote so far")
        except Exception as e:  # noqa: BLE001
            print("waymore: failed to run:", e)
    urls = []
    if out.exists():
        urls = [u.strip() for u in out.read_text(encoding="utf-8", errors="replace").splitlines() if u.strip()]
    print(f"waymore: {len(urls)} historical URLs")
    return urls


def cdx_js(host: str, subs: bool, from_date: str | None) -> list[dict]:
    """Every distinct archived version of every .js URL, in one index query."""
    q = {"url": host, "matchType": "domain" if subs else "host", "output": "json",
         "fl": "original,timestamp,digest,length,mimetype",
         "filter": ["statuscode:200", r"original:.*\.m?js(\?.*)?$"],
         "collapse": "digest", "limit": "60000"}
    if from_date:
        q["from"] = from_date
    url = "https://web.archive.org/cdx/search/cdx?" + urllib.parse.urlencode(q, doseq=True)
    st, _, body = fetch(url, timeout=120, retries=3)
    if st != 200:
        print(f"wayback cdx (js): HTTP {st} - archive.org may be rate limiting; rerun later")
        return []
    try:
        rows = json.loads(body or b"[]")
    except Exception:  # noqa: BLE001
        return []
    return [dict(zip(rows[0], r)) for r in rows[1:]] if rows else []


def cdx_urls(host: str, subs: bool) -> list[str]:
    """Fallback URL list when waymore is unavailable."""
    q = {"url": host, "matchType": "domain" if subs else "host", "output": "json",
         "fl": "original", "collapse": "urlkey", "limit": "50000",
         "filter": ["statuscode:200", "!mimetype:image.*", "!mimetype:text/css", "!mimetype:font.*"]}
    st, _, body = fetch("https://web.archive.org/cdx/search/cdx?" + urllib.parse.urlencode(q, doseq=True),
                        timeout=120, retries=3)
    if st != 200:
        return []
    try:
        return [r[0] for r in json.loads(body or b"[]")[1:]]
    except Exception:  # noqa: BLE001
        return []


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ws", required=True)
    ap.add_argument("--subs", action="store_true", help="include subdomains of the target host")
    ap.add_argument("--max-files", type=int, default=400, help="cap on archived JS downloads")
    ap.add_argument("--versions", type=int, default=3, help="max archived versions kept per JS URL")
    ap.add_argument("--skip-waymore", action="store_true")
    ap.add_argument("--no-commoncrawl", action="store_true", help="pass -xcc to waymore (faster)")
    ap.add_argument("--lcc", type=int, default=1, help="Common Crawl collections waymore searches")
    ap.add_argument("--waymore-timeout", type=int, default=900)
    ap.add_argument("--from", dest="from_date", default=None, help="only captures from this date, e.g. 2019")
    ap.add_argument("--no-live-check", action="store_true", help="do not test whether old JS URLs still answer")
    a = ap.parse_args()
    ws = Workspace(a.ws)
    host = ws.meta.get("host")
    if not host:
        sys.exit("workspace has no target yet - run collect.py crawl or ingest first")
    host = host.split(":")[0]
    query_host = host[4:] if host.startswith("www.") else host

    urls = run_waymore(ws, query_host, a)
    if not urls:
        urls = cdx_urls(query_host, a.subs)
        print(f"wayback cdx fallback: {len(urls)} URLs")
    urls = list(dict.fromkeys(u for u in (norm_url(x) for x in urls) if u))

    js_urls = [u for u in urls if JS_EXT_RE.search(u)]
    other = [u for u in urls if not JS_EXT_RE.search(u)]
    ws.write_json("historical-urls.json", other)

    versions = cdx_js(query_host, a.subs, a.from_date)
    by_url: dict[str, list[dict]] = defaultdict(list)
    for v in versions:
        u = norm_url(v["original"])
        if u:
            by_url[u.replace(":80/", "/").replace("http://", "https://")].append(v)
    for u in js_urls:
        by_url.setdefault(u.replace("http://", "https://"), [])
    print(f"historical JS: {len(by_url)} distinct .js URLs, {len(versions)} archived versions in Wayback")

    live_urls = {m["url"] for m in ws.manifest if m["kind"] in ("live", "lazy")}
    live_urls |= {x for m in ws.manifest for x in m.get("aliases", [])}
    # Unlinked URLs first, first-party before well-known libraries.
    order = sorted(by_url, key=lambda u: (u in live_urls, bool(LIB_RE.search(u)), u))

    jobs = []   # (kind, url, fetch_url, timestamp)
    for u in order:
        vs = sorted(by_url[u], key=lambda v: v["timestamp"])
        picks = []
        if vs:
            picks = [vs[-1]] + ([vs[0]] if len(vs) > 1 else [])
            step = max(1, len(vs) // max(1, a.versions))
            picks += vs[step:-1:step]
            picks = list({p["digest"]: p for p in picks}.values())[: a.versions]
        for p in picks:
            jobs.append(("wayback", u, f"https://web.archive.org/web/{p['timestamp']}id_/{p['original']}", p["timestamp"]))
        if u not in live_urls and not a.no_live_check:
            jobs.append(("livecheck", u, u, None))
    wb = [j for j in jobs if j[0] == "wayback"][: a.max_files]
    lc = [j for j in jobs if j[0] == "livecheck"][: a.max_files]
    print(f"plan: {len(wb)} archived downloads, {len(lc)} live checks of unlinked JS URLs")

    status = ws.read_json("historical-js.json", {})

    def do(job):
        kind, u, fu, ts = job
        st, hd, body = fetch(fu, delay=1.0 if kind == "wayback" else 0.2, retries=2, timeout=40)
        return job, st, hd, body

    got = alive = same = 0
    with ThreadPoolExecutor(max_workers=3) as ex:
        for (kind, u, fu, ts), st, hd, body in ex.map(do, wb + lc):
            rec = status.setdefault(u, {"versions": [], "still_live": None,
                                        "linked_now": u in live_urls})
            if kind == "livecheck":
                ok = st == 200 and looks_like_js(body, hd)
                rec["still_live"] = ok
                rec["live_status"] = st
                if ok:
                    alive += 1
                    ws.add_file(body, u, "historical", still_live=True, found_on="archive URL list",
                                note="no longer linked from the crawled pages but still served")
            elif st == 200 and looks_like_js(body, hd):
                ent = ws.add_file(body, u + f"#wayback-{ts}", "historical", wayback_ts=ts,
                                  original_url=u, archive_url=fu, found_on="wayback")
                if ent:
                    if ent.get("_was_dedup"):
                        same += 1
                    else:
                        got += 1
                    if ts not in rec["versions"]:
                        rec["versions"].append(ts)
    for u in live_urls:
        if u in status:
            status[u]["still_live"] = True
    ws.write_json("historical-js.json", status)
    ws.meta["history"] = {"waymore_urls": len(urls), "js_urls": len(by_url), "archived_versions": len(versions),
                          "downloaded": got, "unlinked_but_live": alive}
    ws.save()
    print(f"history done: {got} NEW historical JS files stored (content not seen live), "
          f"{same} archived copies identical to live files (recorded as archive confirmation), "
          f"{alive} unlinked JS URLs still live, {len(other)} non-JS historical URLs kept")


if __name__ == "__main__":
    main()
