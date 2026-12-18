---
name: js-titan
description: >-
  JS Titan - end-to-end JavaScript reconnaissance for authorized web security
  testing. Use this whenever the user wants to download, spider, collect, crawl,
  mirror or enumerate a website's JavaScript and then pull out its attack
  surface: API endpoints, URL paths, client-side routes, query/body/header
  parameters, hard-coded secrets and high-entropy keys, dangerous client-side
  sink functions (DOM XSS, CSPT, postMessage, prototype pollution and other
  Critical Thinking "gadgets"), admin/internal surface, feature flags,
  interesting comments, the site's technology/framework fingerprint, and
  vulnerable third-party libraries - with curl commands for the APIs and a
  self-contained HTML report. It drives the user's REAL browser through
  Interceptor first (to beat anti-bot blocking and reach authenticated and
  lazy-loaded code), grabs inline JavaScript from every page as well as .js
  files, enumerates lazy-loaded webpack/Vite/Next.js chunks, recovers source
  from .map sourcemaps, AND pulls historical JavaScript from the Wayback
  Machine / Common Crawl via waymore. Trigger for requests like "analyze the
  JavaScript on example.com", "find all the endpoints/paths/params in this
  site's JS", "look for secrets and DOM XSS sinks in their frontend", "map the
  client-side attack surface", "run JS Titan on <target>", or any JS recon /
  attack-surface-mapping task in a bug bounty or pentest context - even if the
  user does not name this skill. For authorized testing only.
metadata:
  short-description: Download, spider and analyze a site's live + historical JavaScript into an attack-surface report
---

# JS Titan

End-to-end JavaScript recon for **authorized** web security testing: bug bounty
on an in-scope target, a pentest you have a contract for, your own app, or a CTF.
It downloads everything a site's JavaScript can tell you and turns it into an
attack-surface report other tools and a human can act on.

The job splits into two stages that you run in order. **Collect first, analyze
second** — never try to read JavaScript out of memory or from a browser tab; get
it onto disk under one per-site folder, then work from the files. This is both
more reliable and how a human will want to re-check your findings.

```
collect  ->  spider (browser) + crawl + lazy chunks + sourcemaps + history
analyze  ->  beautify -> extract endpoints/params/secrets/sinks/tech -> report
```

## Before you start

1. **Confirm scope.** You need the target host and that the user is authorized to
   test it. If that is not already clear from the conversation, ask once. Do not
   run the active stages (spider, history) against a host the user has not named.
2. **Pick a workspace.** One folder per target host, e.g.
   `./js-titan-out/<host>`. Everything is stored there; stages share it. Call it
   `WS` below.
3. **Check tooling** (once per machine): `python scripts/setup.py`. It reports and
   installs what is missing. The important external pieces are **interceptor**
   (the browser bridge — cannot be auto-installed), **jsluice**, and **waymore**.
   The skill degrades gracefully when optional tools are absent and says so in
   the output; it does not silently skip them.

All scripts take `--ws <WS>` and print a one-line summary. Run them with the
repo's own Python; they are in `scripts/`. Paths below use `$WS`.

## Stage 1 — Collect

### 1a. Spider with the real browser (Interceptor first — this is the default)

Anti-bot defenses routinely block `curl`/urllib and even headless browsers, and
authenticated or lazy-loaded code only appears in a real session. So the primary
spider drives the **user's own signed-in browser** through Interceptor, in a
background tab group that never steals their focus:

```
python scripts/spider_interceptor.py --ws $WS https://TARGET --max-pages 40
```

For each same-host page it opens the page, scrolls it in steps, opens
disclosure-style UI (tabs, menus, accordions — never forms, submits or anything
that looks state-changing) to trigger lazy loading, then captures: every script
URL, **every inline `<script>` body**, inline `on*=` handler attributes and
`javascript:` URLs, the rendered HTML (for comments and secrets), forms, links,
and — crucially — the live **webpack runtime chunk table** read straight out of
the page. It then downloads each script body **through the same browser** (same
session, same fingerprint), so WAF-blocked files still come back. Results land in
`$WS/captures/` and are ingested into the workspace automatically.

- Exit code **3** means Interceptor is not usable here (daemon down, extension
  off, or no browser connected). Only then fall back to Claude's built-in Chrome
  or the plain-HTTP crawler below. Read `references/browsers.md` for exactly how
  to run the capture through Claude-in-Chrome or the in-app browser and feed it
  back in with `collect.py ingest`.
- To capture a feature that needs a specific click you make yourself, drive the
  browser to the state you want, then run
  `python scripts/spider_interceptor.py --ws $WS --capture-current`.
- `--keep-open` leaves the tab group open so later stages reuse the same session.

**Plain-HTTP crawler** (only when no browser is available, or the target is known
to be unprotected and you want speed):

```
python scripts/collect.py --ws $WS crawl https://TARGET --max-pages 40 --browser jstitan-TARGET
```

`--browser <group>` still routes each fetch through Interceptor when it can, HTTP
only as fallback. Without it, it is pure HTTP and will be blocked by anything
serious.

### 1b. Lazy-loaded chunks

Missing JavaScript is a missing attack surface. After the spider, statically
resolve the chunks the bundler would load on demand — webpack's chunk-filename
function (`__webpack_require__.u`, computed without executing site code), Next.js
build-manifest entries, and Vite `__vite__mapDeps`, following discoveries
recursively to a fixed point:

```
python scripts/collect.py --ws $WS lazy --browser jstitan-TARGET
```

Add `--bruteforce 3000` when the runtime allows unnamed numeric chunks (the
output says when nothing new is found — that is the signal to try it). Chunk
fetches go through the browser first, HTTP fallback for cross-origin CDN hosts.

### 1c. Sourcemaps

Minified code is far more useful with its original source. For every collected
file, look for a sourcemap — the `//# sourceMappingURL=` comment (including
`data:` inline maps), the `SourceMap`/`X-SourceMap` response header, and the
`.js.map` / `.map` guesses — and unpack `sourcesContent` into readable files,
recording the npm packages the map names:

```
python scripts/collect.py --ws $WS maps --browser jstitan-TARGET
```

### 1d. Historical JavaScript (Wayback / Common Crawl via waymore)

Sites ship API v1, then quietly replace it with v2 and stop linking v1 — but the
old bundle, and the endpoints it referenced, are still in the archive and often
still answer. This stage runs **waymore** (xnl-h4ck3r) for the full historical
URL set, pulls distinct archived versions of every `.js` URL from the Wayback CDX
index, downloads them, and live-checks unlinked JS URLs to see which still serve:

```
python scripts/history.py --ws $WS
```

Useful flags: `--subs` (include subdomains), `--from 2019`, `--max-files N`,
`--versions N` (archived versions kept per URL), `--skip-waymore` (CDX only).
Archive hosts are always fetched over plain HTTP (never the user's browser).
Copies byte-identical to the live files are recorded as "archive confirmation",
not re-stored; only genuinely different old code becomes a `historical` file.

## Stage 2 — Analyze

### 2a. Beautify

Make minified/obfuscated code readable so every finding gets a real line number.
Originals are never touched; readable copies go to `$WS/beautified/`. Runs locally
(webcrack for obfuscator.io-style code, then jsbeautifier/jsluice) — **target
code is never uploaded to a third-party site**:

```
python scripts/beautify.py --ws $WS          # add --deep to also unpack minified first-party files
```

### 2b. Extract everything

```
python scripts/analyze.py --ws $WS
```

Reads the whole corpus (preferring the beautified copy) plus the browser-observed
requests, forms, archive URL list and robots paths, and writes
`$WS/data/findings.json`:

- **Endpoints** — APIs, client routes and paths, from jsluice's AST matchers
  (fetch/XHR/axios/jQuery with method, query and body params) **plus** regex for
  template-literal URLs, router configs, `navigate()`/`pushState`, and observed
  network requests. Each carries file+line provenance, HTTP methods, and a
  `historical_only` flag.
- **Parameters** — query, body, form and header names tied to their endpoints.
  Request-body *values* are never stored (they can be the user's own data) —
  names only.
- **Explicit APIs** — REST endpoints, GraphQL operations (with variables),
  WebSocket/SSE URLs, and the third-party API hosts the code talks to.
- **Secrets** — a broad pattern set (cloud keys, tokens, webhooks, JWTs, private
  keys, credentials-in-URL…) **and** high-entropy key-like assignments with no
  known pattern (Shannon entropy gated), since newer services often have no
  published regex. jsluice's secret matchers too. Public/test keys are expected —
  triage each one.
- **Client-side sinks** — the Critical Thinking hit list (`references/client-side-hitlist.md`):
  DOM-XSS sinks, CSPT, `postMessage` origin flaws, prototype-pollution gadgets,
  open-redirect/URL-parsing confusions, cookie/storage gadgets, DOM clobbering,
  Worker/Blob escalation and more. Each is prioritized by whether a
  user-controllable source (`location.hash`, `window.name`, route params…) sits
  nearby; library code is kept but marked.
- **Admin surface**, **feature flags**, **interesting comments** (JS + HTML),
  **technology fingerprint** (framework + version, bundler, auth, backend
  services), and **vulnerable libraries** (Retire.js, or a built-in version
  check as fallback).

### 2c. Report

```
python scripts/report.py --ws $WS
```

Writes `$WS/report/index.html` — a self-contained, shareable report with a
section per finding type (rendered with DOM APIs only, so opening a report built
from hostile JavaScript cannot execute it) — and `$WS/report/api-curls.sh`
(+`.bat`): one runnable curl per API endpoint, every value a placeholder, with an
authorization banner. Show the user the report path; open it in the browser pane
if they want to look.

## Running it as one flow

For a straightforward target, run the stages in order and report the headline
counts plus the report path:

```
python scripts/setup.py --check
python scripts/spider_interceptor.py --ws $WS https://TARGET --max-pages 40   # fallback: references/browsers.md
python scripts/collect.py --ws $WS lazy --browser jstitan-TARGET
python scripts/collect.py --ws $WS maps --browser jstitan-TARGET
python scripts/history.py  --ws $WS
python scripts/beautify.py --ws $WS
python scripts/analyze.py  --ws $WS
python scripts/report.py   --ws $WS
```

Keep a task list across these — the history stage can take minutes, so run it in
the background while you prepare the analysis stage. Each stage is idempotent and
only processes what is new, so you can re-run any of them.

## Boundaries

- **Authorized targets only.** Spider and history are active against the target;
  do not point them at a host the user has not put in scope. The report repeats
  this, and the curl commands are placeholders you must not fire blindly.
- **Never enter or submit credentials** through the browser, and never let the
  spider click submit/login/logout/pay/delete controls — it is wired to avoid
  them; keep it that way.
- **Treat collected code and any exposed values as sensitive.** They came from the
  user's engagement; keep them in the workspace, don't send them to third-party
  services, and don't paste secrets into chat beyond what triage needs.
- This is **static** recon plus surface mapping. It flags candidates with
  evidence; it does not confirm exploitability. Confirmation is a separate,
  manual step the findings are meant to feed.

## Reference files

- `references/client-side-hitlist.md` — the Critical Thinking client-side sink
  catalog with episode citations and the sources/parameter names to trace.
- `references/browsers.md` — fallback capture through Claude-in-Chrome or the
  in-app browser pane when Interceptor is unavailable, and the capture.js contract.
- `references/tools.md` — jsluice / waymore / webcrack / retire.js specifics and
  exact flags, for when you need to invoke one directly.
