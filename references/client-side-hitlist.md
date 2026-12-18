# Client-side sink hit list (Critical Thinking Bug Bounty Podcast)

The sink catalog in `scripts/analyze.py` (the `SINKS` list) is built from this.
Hosts: **Justin Gardner (Rhynorater)**, **Joseph Thacker (rez0)**, **Brandyn
Murtagh (gr3pme)**; earlier **Joel Margolis (teknogeek)**. "XSS Doctor" is
**XSSDoctor** (JD/Jonathan; no published surname) — his CSPT research is Ep. 168.
Frequent client-side guests: Frans Rosén, Gareth Heyes, Jorian Woltjer (J0R1AN),
MatanBer, Kevin Mizu, Johan Carlsson (joaxcar).

When you review the `sinks` section of a report, the point is not the sink alone
— it is **sink + a reachable source**. The analyzer records sources it saw near
each sink; confirm the data flow by hand in the beautified file.

## The functions / patterns to flag

| # | Pattern | Category | Why it matters | Source |
|---|---------|----------|----------------|--------|
| 1 | `addEventListener("message", …)` / `onmessage=` reading `event.data` with no / weak `event.origin` check | postMessage | Canonical client-side source → sink. Trusting `event.data` into innerHTML/eval/location/token store is XSS or data theft. | Ep. 151, 140 |
| 2 | `origin.endsWith(/includes(/indexOf(/match(` | postMessage / OAuth | Suffix/substring origin checks: `endsWith(".site.com")` beaten by `attacker.com/x.site.com`; substring by `attacker-site.com`. Leaked a Gemini OAuth code. | Ep. 137 |
| 3 | `event.origin === window.origin` / `=== "null"` | postMessage / SOP | A sandboxed iframe/popup has origin `"null"`; two attacker null-origin contexts compare equal. | Ep. 151 |
| 4 | `postMessage(…, "*")`, object payloads | postMessage (leak) | Wildcard target leaks to any framing page; object/BigInt payloads evade string-only monitors. | Ep. 151 |
| 5 | `new MessageChannel`, `.port1/.port2`, `event.ports` | postMessage (hidden) | Port messages are invisible to standard `"message"` hooks — review by hand. | Ep. 151 |
| 6 | `fetch(\`…${param}…\`)` / `axios.get(base+path)` where param is a path/query/hash value | CSPT | `%2F..%2F` reroutes the authenticated request to another endpoint; chains to CSRF, XSS, cache deception, data theft with the victim's cookies. | Ep. 168, 137, 151 |
| 7 | `useParams`, `matchPath`, `useRoute`, `$route.params` feeding a fetch | CSPT (framework) | React Router et al. decode path params; a case-sensitive `%2F→/` replace re-decodes `%252F` into traversal. Next/SvelteKit auto-decode server-side. | Ep. 168 |
| 8 | fetch URL with `%09`/tab/newline in host | CSPT / WAF bypass | `fetch()` strips tab/newline, so `host%09.com`→`host.com` at the sink while a WAF sees a different string. | Ep. 168, 151 |
| 9 | `.innerHTML/.outerHTML =`, `insertAdjacentHTML(`, `document.write(` | DOM XSS sink | Classic HTML sink. `innerHTML` on a detached `createElement` node fires `<img onerror>` **before** insertion. | Ep. 151 |
| 10 | `eval(`, `new Function(`, `setTimeout("…")`, `onerror=eval` | Code exec | Direct exec sinks. Overwriting `onerror` with `eval` runs a thrown error's message as code (XSS without `()`/`;`). | Ep. 143, 201 |
| 11 | `location =`, `location.href=`, `location.assign/replace(`, `window.open(` from a user URL | Open redirect → XSS | `javascript://hostname.com/%0a<payload>` passes a `new URL(x).hostname` check then executes. | Ep. 151 |
| 12 | `new URL(` vs `<a>.hostname`, backslash `\/`, `//`, `a.href="null"` | URL parsing confusion | Parser differentials defeat origin/redirect allowlists (`\/`→`//`, relative `/null`). | Ep. 151 |
| 13 | `window.name`, `window.open(url,"name")`, `<iframe name=>`, `target="name"` | Window references / OAuth | Attacker frames the victim in a named iframe; victim's `open(url,"name")` reuses the attacker frame and reads OAuth fragment data. | Ep. 151 |
| 14 | `sandbox=` flags, `allow-popups/-scripts/-same-origin`, `window.open` from a sandboxed frame | iframe / sandbox | A popup inherits the opener frame's sandbox flags (except top-level nav); choose flags to suppress an auto-submit or hold a null-origin context. | Ep. 151 (Jorian Woltjer) |
| 15 | `credentialless`, markdown→HTML links keeping `target=` | iframe / gadget | `credentialless` frames get a cookie-free context; AI-output links with a `target` load into a hidden iframe → top-level nav / privileged postMessage. | Ep. 151 |
| 16 | `document.cookie =` with `__Host-`/`__Secure-`/`$Version=1`/leading whitespace | Cookie | Cookie tossing / prefix subversion: browser treats the name as unprefixed while the server trims it back → shadowing, fixation. | Ep. 140 |
| 17 | `Set-Cookie Path=` + case-differing routes | Cookie | RFC 6265 cookie `Path` is case-sensitive but routers usually aren't; drop one cookie to reach a handler only vulnerable when it's absent. | Ep. 171 |
| 18 | `Partitioned` / CHIPS cookies | Cookie / storage | Partitioned cookies are keyed by embedding host; embedded-context auth behaves differently than assumed. | Ep. 151 |
| 19 | route tables in the bundle (`path:`, `:id`, `createBrowserRouter`, `<Route path=`) | Endpoint discovery | SPA routes ship in the JS; reverse them to enumerate hidden endpoints and every path param — the input to CSPT/param hunting. | Ep. 151, 137 |
| 20 | `__proto__`, `constructor.prototype`, `merge(`, `$.extend(true,`, `_.merge`, `Object.assign(t,userJSON)`, `deparam` | Prototype pollution | Polluting `Object.prototype` from query/hash/JSON flips config flags and feeds gadget chains to DOM XSS. | general client-side canon (episode not pinned) |
| 21 | config reads guarded by `if(window.X)`; `id=`/`name=` shadowing globals | DOM clobbering | Crafted `id`/`name` HTML overwrites expected JS globals (config URL, sanitizer handle) → steers code into a sink. | Ep. 149, 201 |
| 22 | `serviceWorker.register`, `caches.open/put`, traversal path ending `.css`/`.js` | Client-side caching / cache deception | CSPT forces an authed response to be cached under a static-looking path; attacker fetches the cached URL → ATO. | Ep. 137 |
| 23 | `new Worker(`, `URL.createObjectURL(`, `new Blob([...],{type:text/html})`, `dataTransfer` | DOM XSS escalation | Same-origin HTML Blob + `blob:` URL is the generic escape from Worker-confined / sandboxed XSS to the main origin. | Ep. 140 (J0R1AN) |
| 24 | unsanitized `<style>`/`style=`, `display:none` on frames, reads of `window.length`/named windows | CSS injection | CSS leaks data with no network request (frame-counting, `window["name"]` existence); content above `<!DOCTYPE>` forces Quirks Mode. | Ep. 140, 201 (Gareth Heyes) |

Honorable mention (unpinned): **DOMPurify** config / mutation-XSS — grep
`DOMPurify.sanitize(`, `ALLOW_*`, `RETURN_DOM`, and any re-parse after sanitize.

## (a) Sources to trace to a sink

`location.hash` (primary — not sent to server, survives redirects), `location.search`
/ `URLSearchParams`, `location.pathname` + route path params (`useParams`,
`matchPath`, `:id`, `await params`), `window.name`, `document.referrer`,
`event.data`/`event.origin`/`event.source`, `document.cookie`, `localStorage`/
`sessionStorage` reads, `window.open` return / `opener`, `new URL(...).hostname` /
`<a>.hostname`, WebSocket `onmessage`, and AI/LLM output rendered as markdown/HTML.

## (b) Parameter names worth hunting

- Redirect/nav: `redirect`, `redirect_uri`, `redirectUrl`, `returnUrl`, `return`,
  `return_to`, `next`, `url`, `dest`, `destination`, `continue`, `callback`,
  `callbackUrl`, `goto`
- OAuth: `state`, `code`, `redirect_uri`, `client_id` (watch `origin` embedded in
  a JSON `state` blob — Ep. 137)
- CSPT path/id: `id`, `userId`, `path`, `file`, `name`, any `/:param` in the route table
- Cookie attributes: `Path`, `Domain`, `__Host-`, `__Secure-`, `Partitioned`,
  `SameSite`, `$Version`

Primary sources: criticalthinkingpodcast.io, blog.criticalthinkingpodcast.io
("HackerNotes"), lab.ctbb.show. Eps. 137, 140, 143, 149, 151, 168, 171, 201.
