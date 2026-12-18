"""JS Titan collection: get every JavaScript body a site serves onto disk.

Subcommands (all take --ws <workspace dir>):
  crawl   <url>          plain-HTTP spider: pages -> script tags, inline scripts, forms
  ingest  <capture.json> take what a real browser saw (scripts, inline, links, requests)
  net     <netlog.json>  record requests the browser observed (interceptor net log / HAR)
  lazy                   discover lazy-loaded chunks (webpack / Next.js / Vite / ESM) to a fixed point
  maps                   find sourcemaps and unpack original sources
  blocked                list script URLs that plain HTTP could not download
"""
from __future__ import annotations

import argparse
import base64
import html
import json
import re
import sys
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import tlib  # noqa: E402
from tlib import (JS_EXT_RE, Browser, Workspace, fetch, looks_like_js, norm_url, read_text,  # noqa: E402
                  same_site, set_browser)

SCRIPT_TAG_RE = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.I | re.S)
ATTR_RE = re.compile(r"""([\w:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
LINK_TAG_RE = re.compile(r"<link\b([^>]*)>", re.I)
A_TAG_RE = re.compile(r"<a\b([^>]*)>", re.I)
FORM_RE = re.compile(r"<form\b([^>]*)>(.*?)</form\s*>", re.I | re.S)
INPUT_RE = re.compile(r"<(?:input|select|textarea|button)\b([^>]*)>", re.I)
SKIP_PAGE_EXT = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|ico|css|woff2?|ttf|eot|pdf|zip|gz|mp4|mp3|webm|avi|mov|xml|rss|json|txt|map)(?:$|\?)", re.I)


def attrs(s: str) -> dict:
    return {m.group(1).lower(): html.unescape(m.group(2) or m.group(3) or m.group(4) or "")
            for m in ATTR_RE.finditer(s)}


def parse_html(page_url: str, text: str) -> dict:
    scripts, inline, links, forms = [], [], [], []
    base = page_url
    m = re.search(r"<base\b[^>]*href\s*=\s*[\"']([^\"']+)", text, re.I)
    if m:
        base = urllib.parse.urljoin(page_url, m.group(1))
    for m in SCRIPT_TAG_RE.finditer(text):
        a = attrs(m.group(1))
        if a.get("src"):
            u = norm_url(a["src"], base)
            if u:
                scripts.append(u)
        elif m.group(2).strip():
            inline.append({"type": a.get("type", ""), "id": a.get("id", ""), "text": m.group(2)})
    for m in LINK_TAG_RE.finditer(text):
        a = attrs(m.group(1))
        rel = a.get("rel", "").lower()
        href = a.get("href", "")
        if href and (("modulepreload" in rel) or (a.get("as") == "script") or
                     (("prefetch" in rel or "preload" in rel) and JS_EXT_RE.search(href))):
            u = norm_url(href, base)
            if u:
                scripts.append(u)
    for m in A_TAG_RE.finditer(text):
        u = norm_url(attrs(m.group(1)).get("href", ""), base)
        if u:
            links.append(u)
    for m in FORM_RE.finditer(text):
        a = attrs(m.group(1))
        inputs = [attrs(i.group(1)).get("name") for i in INPUT_RE.finditer(m.group(2))]
        forms.append({"action": norm_url(a.get("action", "") or page_url, base) or page_url,
                      "method": (a.get("method") or "GET").upper(),
                      "enctype": a.get("enctype", ""),
                      "inputs": sorted({i for i in inputs if i})})
    handlers = [{"tag": "", "attr": m.group(1), "id": "", "code": html.unescape(m.group(2) or m.group(3))}
                for m in re.finditer(r"""\s(on[a-z]+)\s*=\s*(?:"([^"]{4,4000})"|'([^']{4,4000})')""", text, re.I)]
    handlers += [{"tag": "a", "attr": "href", "id": "", "code": html.unescape(m.group(1))}
                 for m in re.finditer(r"""=\s*["'](javascript:[^"']{12,4000})["']""", text, re.I)]
    comments = [c.strip()[:2000] for c in re.findall(r"<!--(.*?)-->", text, re.S) if len(c.strip()) > 3]
    return {"page": page_url, "scripts": list(dict.fromkeys(scripts)), "inline": inline,
            "links": list(dict.fromkeys(links)), "forms": forms, "handlers": handlers,
            "comments": comments, "html": text}


# ------------------------------------------------------------------ storing
def record_page(ws: Workspace, page: dict, source: str):
    pages = ws.read_json("pages.json", {})
    cur = pages.get(page["page"], {"scripts": [], "forms": [], "links": [], "sources": []})
    cur["scripts"] = sorted(set(cur["scripts"]) | set(page.get("scripts", [])))
    cur["links"] = sorted(set(cur.get("links", [])) | set(page.get("links", [])))[:2000]
    seen = {json.dumps(f, sort_keys=True) for f in cur["forms"]}
    for f in page.get("forms", []):
        if json.dumps(f, sort_keys=True) not in seen:
            cur["forms"].append(f)
    cur["sources"] = sorted(set(cur["sources"]) | {source})
    if page.get("status") is not None:
        cur["status"] = page["status"]
    pages[page["page"]] = cur
    ws.write_json("pages.json", pages)


def store_inline(ws: Workspace, page_url: str, items: list):
    n = 0
    for i, it in enumerate(items):
        text = it["text"] if isinstance(it, dict) else it
        typ = (it.get("type", "") if isinstance(it, dict) else "").lower()
        if "ld+json" in typ or len(text.strip()) < 40:
            continue
        ident = (it.get("id") if isinstance(it, dict) else "") or f"inline{i}"
        p = urllib.parse.urlsplit(page_url)
        slug = re.sub(r"[^A-Za-z0-9]+", "_", p.path).strip("_") or "root"
        ext = "json" if "json" in typ else "js"
        fake = f"{p.scheme}://{p.netloc}/{slug}__{ident}.{ext}"
        if ws.add_file(text.encode("utf-8", "replace"), fake, "inline", found_on=page_url):
            n += 1
    return n


def store_page_extras(ws: Workspace, page_url: str, cap: dict):
    """Everything on a page that is JavaScript but not a <script>: handler
    attributes, javascript: URLs, the HTML itself (for secrets and comments),
    and the bundler's runtime chunk table when the browser could read it."""
    p = urllib.parse.urlsplit(page_url)
    slug = (re.sub(r"[^A-Za-z0-9]+", "_", p.path + ("_" + p.query if p.query else "")).strip("_") or "root")[:70]
    base = f"{p.scheme}://{p.netloc}"
    n = 0
    hs = cap.get("handlers") or []
    if hs:
        body = "\n".join(f"/* <{h.get('tag','')} {h.get('attr','')}{' id=' + h['id'] if h.get('id') else ''}> */\n{h.get('code','')}\n"
                         for h in hs)
        if ws.add_file(body.encode("utf-8", "replace"), f"{base}/{slug}__event-handlers.js", "inline", found_on=page_url,
                       note="inline event-handler attributes and javascript: URLs"):
            n += 1
    if cap.get("html"):
        ws.add_file(cap["html"].encode("utf-8", "replace"), f"{base}/{slug}.html", "html", found_on=page_url)
    if cap.get("comments"):
        allc = ws.read_json("html-comments.json", {})
        allc[page_url] = sorted(set(cap["comments"]))[:400]
        ws.write_json("html-comments.json", allc)
    first_party = [s for s in cap.get("scripts", []) if s and urllib.parse.urlsplit(s).netloc == p.netloc]
    for w in cap.get("webpack") or []:
        if not w.get("u"):
            continue
        pub = w.get("p") or ""
        hint = urllib.parse.urljoin(page_url, pub) if pub and pub != "auto" else (first_party[0] if first_party else page_url)
        text = f"/* webpack runtime read live from {page_url} (global {w.get('global')}, {w.get('modules')} modules) */\n" \
               f"r.p={json.dumps(pub)};\nr.u={w['u']};\n"
        if ws.add_file(text.encode("utf-8", "replace"), f"{base}/__webpack_runtime_{w.get('global')}.js", "inline",
                       found_on=page_url, base_hint=hint, note="chunk-filename function read from the live runtime"):
            n += 1
    if cap.get("nextRoutes"):
        r = set(ws.read_json("framework-routes.json", [])) | set(cap["nextRoutes"])
        ws.write_json("framework-routes.json", sorted(r))
    if cap.get("frameworks"):
        fw = ws.read_json("frameworks-seen.json", {})
        for k, v in cap["frameworks"].items():
            if v and not fw.get(k):
                fw[k] = v
        ws.write_json("frameworks-seen.json", fw)
    return n


def download_scripts(ws: Workspace, urls: list[str], kind: str, found_on: str | None = None,
                     delay: float = 0.0, workers: int = 6, quiet: bool = False) -> tuple[int, list]:
    """Download script URLs not yet in the workspace. Returns (stored, failed)."""
    todo = [u for u in dict.fromkeys(urls) if u and not ws.have_url(u)]
    blocked = ws.read_json("blocked.json", {})
    stored, failed = 0, []

    def one(u):
        st, hd, body = fetch(u, delay=delay)
        return u, st, hd, body

    with ThreadPoolExecutor(max_workers=workers) as ex:
        for u, st, hd, body in ex.map(one, todo):
            if st == 200 and looks_like_js(body, hd):
                if ws.add_file(body, u, kind, found_on=found_on,
                               map_header=hd.get("sourcemap") or hd.get("x-sourcemap")):
                    stored += 1
                blocked.pop(u, None)
            else:
                failed.append((u, st))
                # Only genuine script URLs are worth a browser retry.
                if kind in ("live", "lazy") and st in (0, 401, 403, 406, 429, 503):
                    blocked[u] = {"status": st, "kind": kind, "found_on": found_on}
    ws.write_json("blocked.json", blocked)
    ws.save()
    if not quiet and todo:
        print(f"  scripts: {stored} stored, {len(failed)} failed of {len(todo)} new ({kind})")
    return stored, failed


# -------------------------------------------------------------------- crawl
def cmd_crawl(ws: Workspace, a):
    start = norm_url(a.url if "://" in a.url else "https://" + a.url)
    host = urllib.parse.urlsplit(start).netloc
    ws.meta.setdefault("target", start)
    ws.meta.setdefault("host", host)
    queue, seen = [start], {start}
    # sitemap + robots give pages the homepage does not link to
    for extra in ("/robots.txt", "/sitemap.xml"):
        st, _, body = fetch(urllib.parse.urljoin(start, extra), delay=a.delay)
        if st == 200:
            txt = body.decode("utf-8", "replace")
            for u in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", txt)[: a.max_pages]:
                u = norm_url(html.unescape(u))
                if u and u not in seen and same_site(u, host):
                    seen.add(u)
                    queue.append(u)
            robots = ws.read_json("robots-paths.json", [])
            for path in re.findall(r"(?im)^\s*(?:dis)?allow:\s*(\S+)", txt):
                if path not in robots:
                    robots.append(path)
            ws.write_json("robots-paths.json", robots)
    done = 0
    while queue and done < a.max_pages:
        url = queue.pop(0)
        st, hd, body = fetch(url, delay=a.delay)
        done += 1
        if st != 200 or "html" not in hd.get("content-type", "html"):
            record_page(ws, {"page": url, "status": st}, "http")
            print(f"[{done}] {st} {url}")
            if st in (401, 403, 429, 503) and done == 1:
                print("  ! start page blocked for plain HTTP - use the browser spider instead")
            continue
        page = parse_html(url, body.decode("utf-8", "replace"))
        page["status"] = st
        record_page(ws, page, "browser-fetch" if tlib.BROWSER else "http")
        n_inline = store_inline(ws, url, page["inline"]) + store_page_extras(ws, url, page)
        stored, _ = download_scripts(ws, page["scripts"], "live", found_on=url, delay=a.delay, quiet=True)
        print(f"[{done}] {st} {url}  scripts={len(page['scripts'])} new={stored} inline={n_inline}")
        for link in page["links"]:
            if (link not in seen and urllib.parse.urlsplit(link).netloc == host
                    and not SKIP_PAGE_EXT.search(link)):
                seen.add(link)
                queue.append(link)
    ws.save()
    print(f"crawl done: {done} pages, {len(ws.manifest)} files in workspace, {len(queue)} links left unvisited")


# ------------------------------------------------------------------- ingest
def cmd_ingest(ws: Workspace, a):
    for f in a.capture:
        cap = json.loads(Path(f).read_text(encoding="utf-8-sig"))
        if isinstance(cap, dict) and "value" in cap and "page" not in cap:
            cap = cap["value"]
        if isinstance(cap, str):
            cap = json.loads(cap)
        page_url = norm_url(cap.get("page") or cap.get("url") or "")
        if not page_url:
            print(f"skip {f}: no page url")
            continue
        ws.meta.setdefault("target", page_url)
        ws.meta.setdefault("host", urllib.parse.urlsplit(page_url).netloc)
        scripts = [norm_url(u, page_url) for u in cap.get("scripts", [])]
        res = cap.get("resources", [])
        observed = []
        for r in res:
            if isinstance(r, str):
                r = {"url": r, "type": ""}
            u = norm_url(r.get("url", ""), page_url)
            if not u:
                continue
            t = (r.get("type") or "").lower()
            if t == "script" or JS_EXT_RE.search(u):
                scripts.append(u)
            elif t in ("fetch", "xmlhttprequest", "beacon", "eventsource", "websocket"):
                observed.append({"url": u, "method": r.get("method", ""), "via": t, "page": page_url})
        for r in cap.get("requests", []):
            u = norm_url(r.get("url", ""), page_url)
            if u:
                observed.append({"url": u, "method": (r.get("method") or "").upper(),
                                 "via": r.get("via", "browser"), "page": page_url})
        scripts = [s for s in dict.fromkeys(scripts) if s]
        page = {"page": page_url, "scripts": scripts,
                "links": [u for u in (norm_url(x, page_url) for x in cap.get("links", [])) if u],
                "forms": cap.get("forms", []), "status": 200}
        record_page(ws, page, "browser")
        n_inline = store_inline(ws, page_url, cap.get("inline", [])) + store_page_extras(ws, page_url, cap)
        add_observed(ws, observed)
        stored, failed = download_scripts(ws, scripts, "live", found_on=page_url, delay=a.delay, quiet=True)
        print(f"ingest {page_url}: scripts={len(scripts)} new={stored} failed={len(failed)} "
              f"inline={n_inline} observed_requests={len(observed)}")
    ws.save()


def add_observed(ws: Workspace, items: list):
    obs = ws.read_json("observed.json", [])
    seen = {(o["method"], o["url"]) for o in obs}
    for it in items:
        k = (it.get("method", ""), it["url"])
        if k not in seen:
            seen.add(k)
            obs.append(it)
    ws.write_json("observed.json", obs)


def body_shape(body, ctype: str):
    """Keep only parameter NAMES from a request body - never the values, which
    may be the user's own data from an authenticated session."""
    if not body:
        return []
    if isinstance(body, (dict, list)):
        obj = body
    else:
        try:
            obj = json.loads(body)
        except Exception:  # noqa: BLE001
            if "=" in str(body) and "{" not in str(body)[:2]:
                return sorted({k for k, _ in urllib.parse.parse_qsl(str(body), keep_blank_values=True)})
            return []
    names = set()

    def walk(o, prefix=""):
        if isinstance(o, dict):
            for k, v in o.items():
                names.add(prefix + str(k))
                if len(names) < 200:
                    walk(v, prefix + str(k) + ".")
        elif isinstance(o, list) and o:
            walk(o[0], prefix)
    walk(obj)
    return sorted(names)


def cmd_net(ws: Workspace, a):
    """Interceptor `net log --format json` (a list) or a HAR file."""
    raw = json.loads(Path(a.netlog).read_text(encoding="utf-8-sig"))
    entries = raw.get("entries", []) if isinstance(raw, dict) else raw
    if isinstance(raw, dict) and "log" in raw:      # HAR
        entries = []
        for e in raw["log"].get("entries", []):
            rq = e.get("request", {})
            entries.append({"url": rq.get("url"), "method": rq.get("method"),
                            "status": e.get("response", {}).get("status"),
                            "request": {"headers": {h["name"]: "" for h in rq.get("headers", [])},
                                        "body": (rq.get("postData") or {}).get("text"),
                                        "ctype": (rq.get("postData") or {}).get("mimeType", "")}})
    items, scripts = [], []
    for e in entries:
        if not isinstance(e, dict):
            continue
        u = norm_url(e.get("url") or "")
        if not u:
            continue
        if JS_EXT_RE.search(u):
            scripts.append(u)
            continue
        rq = e.get("request") or {}
        hdrs = rq.get("headers") or {}
        ctype = rq.get("ctype") or next((v for k, v in hdrs.items() if k.lower() == "content-type"), "")
        items.append({"url": u, "method": (e.get("method") or "GET").upper(),
                      "status": e.get("status"), "via": e.get("source", "net"),
                      "header_names": sorted(hdrs.keys()),
                      "content_type": ctype if isinstance(ctype, str) else "",
                      "body_params": body_shape(rq.get("body"), str(ctype))})
    add_observed(ws, items)
    stored, _ = download_scripts(ws, scripts, "lazy", found_on="network log", quiet=True)
    ws.save()
    print(f"net: {len(items)} observed requests recorded (names only, no values), {stored} new scripts")


# --------------------------------------------------------------------- lazy
STR_JS_RE = re.compile(r"""["'`]((?:\.{0,2}/)?[A-Za-z0-9_@$~.\-/\[\]]{1,200}\.(?:m?js|cjs))["'`]""")
WP_U_RE = re.compile(r"""\b[A-Za-z_$][\w$]{0,3}\.u\s*=\s*(?:function\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\{\s*return\s*|\(?\s*([A-Za-z_$][\w$]*)\s*\)?\s*=>\s*)""")
WP_P_RE = re.compile(r"""\b[A-Za-z_$][\w$]{0,3}\.p\s*=\s*["']([^"']*)["']""")
MAP_RE = re.compile(r"""\{\s*(?:(?:\d+|"[^"]+"|'[^']+'|[A-Za-z_$][\w$-]*)\s*:\s*"[^"]*"\s*,?\s*)+\}""")
MAP_PAIR_RE = re.compile(r"""(\d+|"[^"]+"|'[^']+'|[A-Za-z_$][\w$-]*)\s*:\s*"([^"]*)\"""")
STR_LIT_RE = re.compile(r'"((?:[^"\\]|\\.)*)"|\'((?:[^\'\\]|\\.)*)\'')


def balanced_expr(text: str, start: int, limit: int = 400000) -> str:
    """Return the expression starting at `start` up to the point where the
    enclosing bracket closes or a top-level , ; } ends it."""
    depth, i, n = 0, start, min(len(text), start + limit)
    quote = None
    while i < n:
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = None
        elif c in "\"'`":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1
        elif c in ",;" and depth == 0:
            break
        i += 1
    return text[start:i]


def webpack_chunks(text: str, brute: int = 0) -> tuple[list[str], str | None]:
    """Statically resolve webpack's chunk-filename function (`__webpack_require__.u`).
    The function is string concatenation over id->name / id->hash maps, so it can
    be computed without executing any of the site's code."""
    out: list[str] = []
    for m in WP_U_RE.finditer(text):
        var = m.group(1) or m.group(2)
        expr = balanced_expr(text, m.end())
        if ".js" not in expr and ".mjs" not in expr:
            continue
        maps = []
        for mm in MAP_RE.finditer(expr):
            d = {k.strip("\"'"): v for k, v in MAP_PAIR_RE.findall(mm.group(0))}
            maps.append((mm.start(), mm.end(), d))
        keys = set()
        for _, _, d in maps:
            keys |= set(d)
        # ids special-cased with ternaries:  123===e?"name":...
        keys |= set(re.findall(r"(\d+)\s*===?\s*" + re.escape(var), expr))
        keys |= set(re.findall(re.escape(var) + r"\s*===?\s*(\d+)", expr))
        v = re.escape(var)
        # ({names}[e]||e) means ids missing from the name map are still valid chunks;
        # when asked, also try plain integers (jxscout's brute-force mode).
        if brute and re.search(r"\|\|\s*" + v + r"\b|\+\s*" + v + r"\s*\+", expr):
            keys |= {str(i) for i in range(brute)}
        for key in sorted(keys):
            e = expr
            # substitute maps from the right so offsets stay valid
            for s, en, d in sorted(maps, reverse=True):
                tail = e[en:]
                tm = re.match(r"\s*\[\s*" + v + r"\s*\]\s*(\|\|\s*" + v + r")?", tail)
                if not tm:
                    continue
                if key in d:
                    val = d[key]
                elif tm.group(1):
                    val = key
                else:
                    val = None
                rep = json.dumps(val) if val is not None else '"\x00"'
                e = e[:s] + rep + tail[tm.end():]
            # ternaries on the id
            def tern(mt, key=key):
                return mt.group(2) if mt.group(1) == key else mt.group(3)
            for _ in range(40):
                e2 = re.sub(r"(?:\(?\s*)(\d+)\s*===?\s*" + v + r"\s*\?\s*(\"[^\"]*\")\s*:\s*(\"[^\"]*\"|[^,;]+)$", tern, e)
                e2 = re.sub(r"(\d+)\s*===?\s*" + v + r"\s*\?\s*(\"[^\"]*\")\s*:\s*(\"[^\"]*\")", tern, e2)
                if e2 == e:
                    break
                e = e2
            e = re.sub(r"(?<![\w$.\"'])" + v + r"(?![\w$\"'])", json.dumps(key), e)
            parts = [a if a else b for a, b in STR_LIT_RE.findall(e)]
            name = "".join(parts)
            if "\x00" in name or not re.search(r"\.m?js$", name) or len(name) > 300:
                continue
            out.append(name)
    pm = WP_P_RE.search(text)
    return list(dict.fromkeys(out)), (pm.group(1) if pm else None)


def overlap_url(file_url: str, name: str) -> str | None:
    """jxscout's derivation: if the chunk path's first segment already appears in
    the referring script's path, splice there (avoids static/js/static/js/)."""
    p = urllib.parse.urlsplit(file_url)
    segs = p.path.split("/")
    first = next((x for x in name.split("/") if x and x != "."), None)
    if not first or first.startswith(".."):
        return None
    for i in range(len(segs) - 2, 0, -1):
        if segs[i] == first:
            return f"{p.scheme}://{p.netloc}" + "/".join(segs[:i]) + "/" + name.lstrip("./")
    return None


def chunk_candidates(text: str, file_url: str, origin: str, brute: int = 0) -> list[list[str]]:
    """Each candidate is a list of alternative absolute URLs for one referenced
    chunk; the first alternative that returns JavaScript wins."""
    cands: list[list[str]] = []
    wp, public = webpack_chunks(text, brute)
    script_dir = file_url.rsplit("/", 1)[0] + "/"
    for name in wp:
        alts = []
        if public and public not in ("", "auto"):
            alts.append(urllib.parse.urljoin(urllib.parse.urljoin(file_url, public), name))
        if "/_next/" in file_url:
            alts.append(file_url.split("/_next/")[0] + "/_next/" + name.lstrip("/"))
        alts += [overlap_url(file_url, name), urllib.parse.urljoin(script_dir, name),
                 urllib.parse.urljoin(origin + "/", name.lstrip("/")),
                 urllib.parse.urljoin(script_dir, "../" + name)]
        cands.append(list(dict.fromkeys(a for a in alts if a)))
    for m in STR_JS_RE.finditer(text):
        s = m.group(1)
        if "[" in s or s.startswith("//") or s.count(".") > 6 or s in (".js", ".mjs"):
            continue
        alts = []
        if s.startswith("/"):
            alts.append(origin + s)
        elif s.startswith("."):
            alts.append(urllib.parse.urljoin(file_url, s))
        else:
            if "/_next/" in file_url:
                alts.append(file_url.split("/_next/")[0] + "/_next/" + s)
            alts += [overlap_url(file_url, s), urllib.parse.urljoin(script_dir, s), origin + "/" + s]
            # Vite: "assets/x.js" referenced from a file already inside /assets/
            alts.append(urllib.parse.urljoin(script_dir, "../" + s))
        cands.append(list(dict.fromkeys(a for a in alts if a)))
    return cands


def cmd_lazy(ws: Workspace, a):
    host = ws.meta.get("host", "")
    scanned = set(ws.meta.get("lazy_scanned", []))
    tried = set(ws.read_json("lazy-tried.json", []))
    probes = total_new = 0
    for rnd in range(1, a.rounds + 1):
        batch = [m for m in ws.manifest if m["sha256"] not in scanned
                 and m["kind"] in ("live", "lazy", "inline") and m.get("url")]
        if not batch:
            break
        cands: list[tuple[list[str], str]] = []
        for m in batch:
            scanned.add(m["sha256"])
            text = read_text(ws.root / m["path"])
            base_url = (m.get("base_hint") or m.get("found_on")) if m["kind"] == "inline" else m["url"]
            if not base_url or not base_url.startswith("http"):
                continue
            p = urllib.parse.urlsplit(base_url)
            origin = f"{p.scheme}://{p.netloc}"
            for alts in chunk_candidates(text, base_url, origin, a.bruteforce):
                alts = [u for u in alts if u not in tried and not ws.have_url(u)
                        and (a.third_party or same_site(u, host)
                             or urllib.parse.urlsplit(u).netloc == p.netloc)]
                if alts:
                    cands.append((alts, m["url"]))
        new = 0

        def probe(item):
            alts, parent = item
            for u in alts:
                st, hd, body = fetch(u, delay=a.delay)
                if st == 200 and looks_like_js(body, hd):
                    return u, body, parent, alts
            return None, None, parent, alts

        cands = cands[: max(0, a.max_probes - probes)]
        if tlib.BROWSER is not None:
            hits = tlib.BROWSER.probe_many([c[0] for c in cands])
            misses = []
            for (alts, parent), hit in zip(cands, hits):
                probes += 1
                if hit and ws.add_file(hit[1], hit[0], "lazy", found_on=parent, discovered="chunk-map", via="browser"):
                    new += 1
                    tried.update(alts)
                elif not hit:
                    misses.append((alts, parent))
            # cross-origin chunk hosts refuse in-page fetch (CORS); retry those over HTTP
            misses = [(alts, par) for alts, par in misses
                      if any(urllib.parse.urlsplit(u).netloc != urllib.parse.urlsplit(tlib.BROWSER.origin or "").netloc for u in alts)]
            saved, tlib.BROWSER = tlib.BROWSER, None
            try:
                with ThreadPoolExecutor(max_workers=a.workers) as ex:
                    for u, body, parent, alts in ex.map(probe, misses):
                        if u and ws.add_file(body, u, "lazy", found_on=parent, discovered="chunk-map", via="http-fallback"):
                            new += 1
            finally:
                tlib.BROWSER = saved
            for alts, _ in cands:
                tried.update(alts)
        else:
            with ThreadPoolExecutor(max_workers=a.workers) as ex:
                for u, body, parent, alts in ex.map(probe, cands):
                    probes += 1
                    tried.update(alts)
                    if u and ws.add_file(body, u, "lazy", found_on=parent, discovered="chunk-map"):
                        new += 1
        total_new += new
        print(f"lazy round {rnd}: scanned {len(batch)} files, probed {len(cands)} references, {new} new chunks")
        ws.meta["lazy_scanned"] = sorted(scanned)
        ws.write_json("lazy-tried.json", sorted(tried))
        ws.save()
        if not new or probes >= a.max_probes:
            break
    print(f"lazy done: {total_new} lazy-loaded chunks added ({probes} probes)")


# --------------------------------------------------------------------- maps
SM_RE = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)\s*$", re.M)


def cmd_maps(ws: Workspace, a):
    done = set(ws.meta.get("maps_checked", []))
    pkgs = set(ws.read_json("sourcemap-packages.json", []))
    found = unpacked = 0
    targets = [m for m in ws.manifest if m["kind"] in ("live", "lazy", "historical")
               and m["sha256"] not in done and m.get("url", "").startswith("http")]

    def one(m):
        text = read_text(ws.root / m["path"])
        tail = text[-4000:]
        mm = SM_RE.search(tail)
        raw = None
        map_url = None
        if mm and mm.group(1).startswith("data:"):
            try:
                raw = base64.b64decode(mm.group(1).split(",", 1)[1])
            except Exception:  # noqa: BLE001
                raw = None
            map_url = m["url"] + "#inline-map"
        else:
            tries = []
            if mm:
                tries.append(urllib.parse.urljoin(m["url"], mm.group(1)))
            if m.get("map_header"):
                tries.append(urllib.parse.urljoin(m["url"], m["map_header"]))
            if m["kind"] != "historical":
                bare = m["url"].split("?")[0].split("#")[0]
                tries.append(bare + ".map")                               # app.js.map
                tries.append(re.sub(r"\.(m?js|cjs)$", ".map", bare))       # app.map
                if "?" in m["url"]:
                    tries.append(bare + ".map?" + m["url"].split("?", 1)[1])
            elif m.get("archive_url") and mm:
                # the archived copy of the map that shipped with the archived script
                tries.append(urllib.parse.urljoin(m["archive_url"], mm.group(1)))
                tries.append(m["archive_url"].split("?")[0] + ".map")
            for u in dict.fromkeys(tries):
                st, _, body = fetch(u, delay=a.delay)
                if st == 200 and body.lstrip()[:1] == b"{":
                    raw, map_url = body, u
                    break
        return m, raw, map_url

    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        for m, raw, map_url in ex.map(one, targets):
            done.add(m["sha256"])
            m["map_checked"] = True
            if not raw:
                continue
            try:
                sm = json.loads(raw)
            except Exception:  # noqa: BLE001
                continue
            sections = [s.get("map", {}) for s in sm.get("sections", [])] or [sm]
            got = 0
            for sec in sections:
                srcs = sec.get("sources") or []
                contents = sec.get("sourcesContent") or []
                for i, src in enumerate(srcs):
                    src = str(src)
                    pm = re.search(r"node_modules/((?:@[^/]+/)?[^/]+)", src)
                    if pm:
                        pkgs.add(pm.group(1))
                        continue
                    if i < len(contents) and contents[i]:
                        clean = re.sub(r"^(?:webpack|ng|vite|turbopack)://[^/]*/", "", src).lstrip("./")
                        fake = f"sourcemap://{m['id']}/{clean}"
                        if ws.add_file(contents[i].encode("utf-8", "replace"), fake, "source",
                                       found_on=m["url"], map_url=map_url, original_path=clean):
                            got += 1
            m["sourcemap"] = map_url
            m["sourcemap_sources"] = got
            found += 1
            unpacked += got
    ws.meta["maps_checked"] = sorted(done)
    ws.write_json("sourcemap-packages.json", sorted(pkgs))
    ws.save()
    print(f"maps done: {found} sourcemaps found, {unpacked} original source files unpacked, "
          f"{len(pkgs)} npm packages named")


def cmd_blocked(ws: Workspace, a):
    b = ws.read_json("blocked.json", {})
    for u, info in b.items():
        print(f"{info.get('status')}\t{u}")
    print(f"# {len(b)} script URLs need a browser fetch", file=sys.stderr)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ws", required=True, help="workspace directory for this target")
    ap.add_argument("--delay", type=float, default=0.15, help="min seconds between requests per host")
    ap.add_argument("--workers", type=int, default=6)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--browser", metavar="GROUP", default=None,
                        help="fetch through Interceptor first, using this tab group (plain HTTP only as fallback)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("crawl", parents=[common]); s.add_argument("url"); s.add_argument("--max-pages", type=int, default=40)
    s = sub.add_parser("ingest", parents=[common]); s.add_argument("capture", nargs="+")
    s = sub.add_parser("net", parents=[common]); s.add_argument("netlog")
    s = sub.add_parser("lazy", parents=[common]); s.add_argument("--rounds", type=int, default=6)
    s.add_argument("--max-probes", type=int, default=1500)
    s.add_argument("--third-party", action="store_true", help="also follow chunks on other sites (CDNs)")
    s.add_argument("--bruteforce", type=int, default=0, metavar="N",
                   help="also try numeric chunk ids 0..N when the runtime allows unnamed chunks")
    sub.add_parser("maps", parents=[common])
    sub.add_parser("blocked")
    a = ap.parse_args()
    ws = Workspace(a.ws)
    if a.browser and a.cmd in ("crawl", "ingest", "lazy", "maps"):
        b = Browser(a.browser)
        ok, why = b.available()
        target = ws.meta.get("target") or getattr(a, "url", None)
        if ok and target and b.open(target if "://" in target else "https://" + target):
            set_browser(b)
        else:
            print(f"! browser fetch unavailable ({why}) - falling back to plain HTTP")
    {"crawl": cmd_crawl, "ingest": cmd_ingest, "net": cmd_net, "lazy": cmd_lazy,
     "maps": cmd_maps, "blocked": cmd_blocked}[a.cmd](ws, a)
    if tlib.STATS:
        print("fetch routes:", dict(tlib.STATS))


if __name__ == "__main__":
    main()
