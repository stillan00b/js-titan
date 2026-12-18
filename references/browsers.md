# Browser capture — Interceptor first, then fallbacks

The spider's whole point is to see what a **real, signed-in browser** sees, so
anti-bot blocking, auth-gated code and lazy-loaded chunks don't hide from you.
Order of preference:

1. **Interceptor** (`scripts/spider_interceptor.py`) — default, uses the user's
   real browser via the `interceptor` CLI. Try this for every target.
2. **Claude in Chrome** (`mcp__claude-in-chrome__*`) — the extension in the user's
   Chrome. Use if Interceptor exits 3.
3. **Built-in browser pane** (`mcp__Claude_Browser__*`) — isolated in-app browser.
   Last resort; may hit the same blocks as plain HTTP for protected sites, but
   fine for unprotected targets and local files.
4. **Plain HTTP** (`collect.py crawl`) — only for known-unprotected targets.

A browser is "unavailable" only when its tools aren't present or its calls keep
failing — a login page or a blocked site does not count. If the user named one
browser, don't silently switch; say so.

## The capture contract

`scripts/capture.js` is the page-side read. It is evaluated in the page's MAIN
world and returns the **length** of a JSON string it stores in `window.__titan`;
you then read that string out (in slices if your tool caps output) and parse it.
Shape:

```
{ page, title, scripts:[url...], inline:[{type,id,text}...],
  handlers:[{tag,attr,id,code}...], comments:[...], html:"...",
  resources:[{url,type}...], links:[...], forms:[{action,method,enctype,inputs}],
  webpack:[{global,u,p,miniCss,modules}...], nextRoutes:[...], frameworks:{...} }
```

Set `window.__titanLite = true` first to drop `inline`, `handlers` and `html`
when the result must fit a small tool-output budget.

## Fallback: Claude in Chrome

Load the tools in one call:
`ToolSearch select:mcp__claude-in-chrome__tabs_context_mcp,mcp__claude-in-chrome__navigate,mcp__claude-in-chrome__computer,mcp__claude-in-chrome__read_page,mcp__claude-in-chrome__javascript_tool,mcp__claude-in-chrome__read_network_requests`

For each page:
1. `navigate` to the URL (open a fresh tab with `tabs_create_mcp` so you don't
   disturb the user's current tab).
2. Scroll to the bottom and back, and open a few tabs/accordions, to trigger lazy
   loading. Give it a second to settle.
3. `javascript_tool` with the body of `capture.js`. It returns the length; then
   call `javascript_tool` with `window.__titan.slice(0,150000)`, repeating with
   increasing offsets until you have the whole string. Concatenate and save to
   `$WS/captures/page-NNN.json`.
4. Optionally `read_network_requests` and save the list to
   `$WS/captures/netlog.json` (array of `{url,method,...}`), for the observed-
   requests pass.

Then ingest what you captured:

```
python scripts/collect.py --ws $WS ingest $WS/captures/page-*.json
python scripts/collect.py --ws $WS net    $WS/captures/netlog.json     # if you saved one
```

`collect.py ingest` reads the capture JSON, records the page/forms/handlers/HTML/
webpack-runtime, and downloads the script bodies (over HTTP, or add `--browser
<group>` only if an Interceptor session is also available).

## Fallback: built-in browser pane

Same idea with `mcp__Claude_Browser__navigate` + `mcp__Claude_Browser__javascript_tool`
(the `action:"javascript_exec"`, `text:` form, which returns the last expression).
Read `window.__titan` back in slices the same way, save to `captures/`, ingest.

## Discovering lazy chunks without a live runtime

When you only have files on disk (historical, or an HTTP-only crawl), the
`collect.py lazy` static resolver still works — it reads `__webpack_require__.u`
out of the downloaded bundle text and computes chunk names without executing
anything. The live `webpack` table from `capture.js` is an accuracy boost (exact
public path and module map), not a requirement.

## Downloading blocked scripts

If plain HTTP got a script URL but the body was an HTML block page or a 403,
`collect.py` records it in `$WS/data/blocked.json`. The Interceptor spider
retries these two ways automatically: in-page `fetch()` (same session), then, if
that fails, navigating the tab to the script URL and reading the rendered text.
With a Chrome/pane fallback you can do the same by navigating to the script URL
and reading `document.body.innerText`.
