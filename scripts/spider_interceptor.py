"""JS Titan browser spider, driven through the Interceptor CLI: the user's real,
signed-in browser, in a background tab group that never steals focus.

For each same-host page it: opens the page, scrolls through it in steps and
opens safe UI toggles (tabs, menus, accordions) so lazy-loaded features pull
their code, runs capture.js, and writes captures/page-NNN.json. Afterwards the
passive network log is exported and everything is ingested into the workspace,
with script bodies downloaded through the same browser.

Usage:
  spider_interceptor.py --ws <workspace> <url> [--max-pages 40] [--keep-open]
  spider_interceptor.py --ws <workspace> --capture-current   # re-capture the tab as it is now
                                                             # (after you clicked through a feature)
Exit code 3 means Interceptor is not usable here -> fall back to Claude in Chrome.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE))
from tlib import Browser, Workspace, looks_like_js, norm_url  # noqa: E402

SKIP_EXT = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|ico|css|woff2?|ttf|pdf|zip|gz|mp4|mp3|webm|xml|rss|json|txt|js|map|exe|dmg|csv|xlsx?|docx?)(?:$|\?)", re.I)
# Never auto-visit links that change session or account state.
DANGER = re.compile(r"(log-?out|sign-?out|signoff|delete|remove|destroy|unsubscribe|deactivate|revoke|cancel|purchase|checkout/complete)", re.I)

# Opens UI that typically lazy-loads code. Only disclosure-style controls are
# touched; anything in a form, any submit, and anything whose label suggests a
# state change is skipped.
INTERACT_JS = r"""
(async()=>{const bad=/delete|remove|log ?out|sign ?out|pay|buy|purchase|order|submit|send|confirm|save|cancel|unsubscribe|accept|agree|invite|share|publish|post|deactivate|reset|upgrade|subscribe/i;
const sel='[role="tab"],[aria-haspopup]:not(input),[aria-expanded="false"],summary,[data-toggle],[data-bs-toggle],[data-state="closed"]';
let n=0;const seen=new Set();
for(const el of document.querySelectorAll(sel)){ if(n>=MAXN)break;
 if(el.closest('form')||el.type==='submit'||el.tagName==='A'&&el.href&&!el.href.startsWith(location.href.split('#')[0]+'#'))continue;
 const label=(el.innerText||el.getAttribute('aria-label')||el.title||'').trim().slice(0,60);
 if(bad.test(label)||seen.has(label+el.tagName))continue; seen.add(label+el.tagName);
 const r=el.getBoundingClientRect(); if(!r.width||!r.height)continue;
 try{el.dispatchEvent(new MouseEvent('mouseover',{bubbles:true}));el.click();n++;await new Promise(r=>setTimeout(r,250));}catch(e){}
}
return n})()
"""
SCROLL_JS = ("(async()=>{const h=()=>Math.max(document.body?document.body.scrollHeight:0,document.documentElement.scrollHeight);"
             "let y=0,i=0;while(y<h()&&i<40){y+=Math.max(400,innerHeight*0.9);scrollTo(0,y);i++;"
             "await new Promise(r=>setTimeout(r,180));}scrollTo(0,0);return i})()")


def shape(url: str) -> str:
    """Collapse /product?id=1 and /product?id=2, /post/12 and /post/13 to one
    shape so the page budget is spent on different templates, not on siblings."""
    p = urllib.parse.urlsplit(url)
    path = re.sub(r"/(?:\d+|[0-9a-f]{8,}|[0-9a-f-]{32,})(?=/|$)", "/{id}", p.path)
    keys = ",".join(sorted(k for k, _ in urllib.parse.parse_qsl(p.query, keep_blank_values=True)))
    return f"{path}?{keys}"


def capture(b: Browser, lite=False) -> dict | None:
    code = (HERE / "capture.js").read_text(encoding="utf-8")
    code = code[code.index("(() =>"):].rstrip().rstrip(";")
    if lite:
        code = "(window.__titanLite=true," + code + ")"
    n, err = b.eval(code)
    if not isinstance(n, int):
        print(f"  capture failed: {err}")
        return None
    raw = b.pull("window.__titan", n)
    try:
        return json.loads(raw.decode("utf-8", "replace")) if raw else None
    except Exception:  # noqa: BLE001
        return None


def fetch_blocked(b: Browser, ws: Workspace) -> int:
    """Last resort for scripts neither in-page fetch nor plain HTTP could get
    (cross-origin without CORS, behind a WAF): navigate the tab to the script
    itself and read the text the browser renders."""
    blocked = ws.read_json("blocked.json", {})
    ok = 0
    back = b.origin
    for u, info in list(blocked.items()):
        if not b.open(u, 10000):
            continue
        n, _ = b.eval("(document.body?document.body.innerText:'').length")
        if isinstance(n, int) and n > 20:
            body = b.pull("document.body.innerText", n)
            if body and looks_like_js(body):
                ws.add_file(body, u, info.get("kind", "live"), found_on=info.get("found_on"), via="browser-navigation")
                blocked.pop(u)
                ok += 1
    if back:
        b.open(back + "/")
    ws.write_json("blocked.json", blocked)
    ws.save()
    print(f"browser navigation fetch: {ok} blocked scripts recovered, {len(blocked)} still unavailable")
    return ok


def ingest(ws_dir: str, files: list[str], netlog: str | None, group: str):
    py = sys.executable
    if files:
        subprocess.run([py, str(HERE / "collect.py"), "--ws", ws_dir, "--browser", group, "ingest", *files])
    if netlog and Path(netlog).exists():
        subprocess.run([py, str(HERE / "collect.py"), "--ws", ws_dir, "net", netlog])


def group_for(host: str) -> str:
    return ("jstitan-" + re.sub(r"[^a-z0-9]+", "-", host.lower()).strip("-"))[:40]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("url", nargs="?")
    ap.add_argument("--ws", required=True)
    ap.add_argument("--max-pages", type=int, default=40)
    ap.add_argument("--settle", type=float, default=1.5, help="seconds to wait after scrolling / interacting")
    ap.add_argument("--group", default=None, help="Interceptor tab-group label (default jstitan-<host>)")
    ap.add_argument("--keep-open", action="store_true", help="leave the tab group open for later stages / manual follow-up")
    ap.add_argument("--capture-current", action="store_true")
    ap.add_argument("--no-interact", action="store_true", help="do not open tabs/menus/accordions on pages")
    ap.add_argument("--max-clicks", type=int, default=20)
    ap.add_argument("--per-shape", type=int, default=1, help="pages to visit per URL template")
    ap.add_argument("--include", default=None, help="only visit URLs matching this regex")
    ap.add_argument("--exclude", default=None, help="never visit URLs matching this regex")
    a = ap.parse_args()

    ws = Workspace(a.ws)
    capdir = ws.root / "captures"
    host = urllib.parse.urlsplit(a.url if a.url and "://" in a.url else "https://" + (a.url or "")).netloc \
        or ws.meta.get("host", "site")
    group = a.group or group_for(host)
    b = Browser(group)
    ok, why = b.available()
    if not ok:
        print(why)
        sys.exit(3)
    idx = len(list(capdir.glob("page-*.json")))
    netlog = str(capdir / "netlog.json")

    if a.capture_current:
        cap = capture(b)
        if not cap:
            sys.exit("could not capture the current tab (open a page in this group first)")
        f = capdir / f"page-{idx + 1:03d}.json"
        f.write_text(json.dumps(cap), encoding="utf-8")
        b.run("net", "log", "--format", "json", "--limit", "5000", "--out", netlog)
        ingest(a.ws, [str(f)], netlog, group)
        print(f"captured {cap.get('page')}: scripts={len(cap.get('scripts', []))} inline={len(cap.get('inline', []))}")
        return

    start = norm_url(a.url if "://" in a.url else "https://" + a.url)
    ws.meta["target"] = ws.meta.get("target") or start
    ws.meta["host"] = ws.meta.get("host") or host
    ws.meta["spider"] = "interceptor"
    ws.save()
    queue, seen, files = [start], {start}, []
    shapes: dict[str, int] = {}
    inc = re.compile(a.include) if a.include else None
    exc = re.compile(a.exclude) if a.exclude else None
    b.run("net", "clear")
    visited = 0
    while queue and visited < a.max_pages:
        url = queue.pop(0)
        visited += 1
        if not b.open(url):
            print(f"[{visited}] open failed: {url}")
            if visited == 1:
                print("First page would not open through Interceptor.")
                sys.exit(3)
            continue
        b.eval(SCROLL_JS, timeout=60)
        clicks = 0
        if not a.no_interact:
            n, _ = b.eval(INTERACT_JS.replace("MAXN", str(a.max_clicks)), timeout=60)
            clicks = n if isinstance(n, int) else 0
        time.sleep(a.settle)
        cap = capture(b) or capture(b, lite=True)
        if not cap:
            print(f"[{visited}] no capture: {url}")
            continue
        idx += 1
        f = capdir / f"page-{idx:03d}.json"
        f.write_text(json.dumps(cap), encoding="utf-8")
        files.append(str(f))
        new = 0
        for link in cap.get("links", []):
            link = norm_url(link)
            if (not link or link in seen or urllib.parse.urlsplit(link).netloc != host
                    or SKIP_EXT.search(link) or DANGER.search(link)
                    or (inc and not inc.search(link)) or (exc and exc.search(link))):
                continue
            seen.add(link)
            sh = shape(link)
            shapes[sh] = shapes.get(sh, 0) + 1
            if shapes[sh] > a.per_shape:
                continue
            queue.append(link)
            new += 1
        print(f"[{visited}] {cap.get('page')}  scripts={len(cap.get('scripts', []))} inline={len(cap.get('inline', []))} "
              f"handlers={len(cap.get('handlers', []))} toggles_opened={clicks} "
              f"webpack_runtime={'yes' if any(w.get('u') for w in cap.get('webpack', [])) else 'no'} +{new} links")
    b.run("net", "log", "--format", "json", "--limit", "5000", "--out", netlog)
    b.open(start)
    ingest(a.ws, files, netlog, group)
    ws = Workspace(a.ws)
    if ws.read_json("blocked.json", {}):
        fetch_blocked(b, ws)
    ws.write_json("spider-unvisited.json", queue[:500])
    ws.save()
    print(f"spider done: {visited} pages visited, {len(queue)} same-host links left unvisited "
          f"(data/spider-unvisited.json)")
    if a.keep_open:
        print(f"tab group left open: {group}")
    else:
        b.close()


if __name__ == "__main__":
    main()
