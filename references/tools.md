# External tools JS Titan uses

`scripts/setup.py` checks and installs these. Here is what each is for and the
exact invocation, for when you need to run one directly or debug a stage.

## interceptor (browser bridge) — required for the real-browser spider
Drives the user's signed-in Chrome/Brave/Edge from a CLI, in a background tab
group. Cannot be auto-installed (github.com/Hacker-Valley-Media/Interceptor).
Check: `interceptor status` (want `daemon: running`) and `interceptor contexts`
(want at least one browser). The skill wraps it in `tlib.Browser`; key verbs it
uses: `open <url> --text-only`, `eval <js> --main --no-reload --json`,
`save --json --out <abspath> <expr>` (page bytes straight to disk — on Windows the
path must be drive-less-absolute, which `tlib` handles), `net log --format json
--out`, `group close`. If `save` is unavailable the wrapper falls back to reading
strings out in slices.

## jsluice (BishopFox) — AST endpoint + secret extraction
`go install github.com/BishopFox/jsluice/cmd/jsluice@latest` (needs Go **and** a C
compiler — it uses tree-sitter via cgo; on Windows that means gcc/MinGW). No
prebuilt binaries. The analyzer pipes the file list to:
`jsluice urls -c 6` and `jsluice secrets -c 6` (JSONL out). `urls` gives
`{url, method, queryParams[], bodyParams[], headers{}, contentType, type, filename}`.
String concatenation collapses with an `EXPR` placeholder; template literals
collapse to a bare `EXPR` and are weak — the analyzer's own regex covers
`${…}` template URLs to compensate. Custom secret patterns: `-p patterns.json`
(array of `{name,severity,value,key,object}`), RE2 syntax.

## waymore (xnl-h4ck3r) — historical URLs
`pip install waymore`. Config at `%APPDATA%\waymore\config.yml` on Windows
(not `~/.config`). Optional free API keys (URLSCAN, VIRUSTOTAL) widen coverage;
without them Wayback + Common Crawl still work. `history.py` runs:
`waymore -i <host> -mode U -oU <file> -ow -lcc 1 -p 4 [-n] [-from <date>] [-xcc]`.
Index of downloaded responses (if you ever use `-mode R`) is `waymore_index.txt`,
lines `<hash>,<archiveUrl> ,<datetime>` (note the space before the 2nd comma).
`history.py` instead queries the Wayback **CDX** API directly for distinct `.js`
versions (`collapse=digest`) and downloads the `…id_/` raw form.

## webcrack (node) — deobfuscation / unminification
Installed into `skills/js-titan/node/` with `npm install webcrack --ignore-scripts`
(the `--ignore-scripts` skips an optional native sandbox build it doesn't need
here). `beautify.py` calls `node scripts/webcrack_run.mjs <in> <out>` with
`cwd=node/`. Runs locally — nothing is uploaded. It undoes obfuscator.io string
arrays, `!0`→`true`, `void 0`→`undefined`, comma-sequences→statements, and
re-indents. `mangle`/`unpack` are left off so output stays one file with original
identifiers. jsbeautifier (pip) and `jsluice format` are the re-indent fallbacks.

## retire.js (node) — vulnerable libraries
`npm install -g retire`. `analyze.py` runs
`retire --path <ws>/js --outputformat json --exitwith 0` and maps results back to
files. If absent, a small built-in version check (`VULN_LIB_FALLBACK` in
analyze.py) covers jQuery/AngularJS/Lodash/Moment/Bootstrap/DOMPurify so the
section is never empty-by-omission — it says which source it used.

## Everything degrades
No tool is a hard dependency except Python. Each stage prints what it could not do
(missing tool, API error, blocked host) and continues, so a run always produces a
report — just a thinner one. Report missing tools to the user with the one-line
install command `setup.py` prints.
