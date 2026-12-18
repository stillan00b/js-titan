"""JS Titan report: render findings.json into a shareable HTML report + curl file.

Writes into <workspace>/report/:
  index.html    self-contained report (overview, endpoints, params, APIs, secrets,
                client-side sinks, admin surface, feature flags, comments, tech,
                vulnerable libs, file inventory). Data is embedded as JSON and
                rendered with DOM APIs only - never innerHTML - so opening a
                report built from hostile JavaScript cannot run that code in your
                browser.
  api-curls.sh  ready-to-run curl commands, one per discovered API endpoint,
                with placeholder params. {curl.txt mirrors it for Windows.}

Usage: report.py --ws <workspace> [--open]
"""
from __future__ import annotations

import argparse
import json
import shlex
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from tlib import Workspace  # noqa: E402


# ------------------------------------------------------------------- curls
def build_curls(res: dict) -> tuple[str, str]:
    host = res["meta"].get("host", "")
    base = "https://" + host
    sh = ["#!/usr/bin/env bash",
          "# JS Titan - curl commands for discovered API endpoints.",
          "# Values are PLACEHOLDERS. Review every request before sending it, and only",
          "# run these against a target you are authorized to test. {id}, {x} etc. mark",
          "# parameters JS Titan found but whose values it did not (and should not) capture.",
          f"BASE={shlex.quote(base)}", 'AUTH="Authorization: Bearer REPLACE_ME"', ""]
    bat = ["@echo off", "REM JS Titan - curl commands (PowerShell/cmd). Placeholders only.",
           f"set BASE={base}", ""]
    n = 0
    for ep in res["endpoints"]:
        if ep["category"] != "api":
            continue
        n += 1
        url = ep["url"]
        if url.startswith("/"):
            full = "$BASE" + url
            full_bat = "%BASE%" + url
        elif url.startswith("http"):
            full = full_bat = url
        else:
            full = "$BASE/" + url.lstrip("./")
            full_bat = "%BASE%/" + url.lstrip("./")
        methods = ep["methods"] or ["GET"]
        q = "&".join(f"{p}={{{p}}}" for p in ep["query_params"][:12])
        for method in methods:
            u = full + (("?" + q) if q and method == "GET" else "")
            ub = full_bat + (("?" + q) if q and method == "GET" else "")
            parts = ["curl", "-sS", "-X", method, shlex.quote(u), '-H', '"$AUTH"']
            for h in ep["headers"][:8]:
                if h.lower() != "authorization":
                    parts += ["-H", shlex.quote(f"{h}: REPLACE_ME")]
            body_names = ep["body_params"][:20]
            if method in ("POST", "PUT", "PATCH"):
                if "application/x-www-form-urlencoded" in " ".join(ep.get("content_types", [])):
                    for b in body_names:
                        parts += ["--data-urlencode", shlex.quote(f"{b}={{{b}}}")]
                else:
                    body = "{" + ", ".join(f'"{b}": "{{{b}}}"' for b in body_names) + "}" if body_names else "{}"
                    parts += ["-H", '"Content-Type: application/json"', "--data", shlex.quote(body)]
            cmt = f"# {method} {ep['url']}"
            if ep.get("historical_only"):
                cmt += "   [historical - not linked live; may still answer]"
            if ep.get("interesting"):
                cmt += "   [looks sensitive]"
            sh += [cmt, " ".join(parts), ""]
            bat += [cmt.replace("#", "REM"), " ".join(parts).replace('"$AUTH"', '"%AUTH%"'), ""]
    sh.insert(5, f"# {n} API endpoints below.\n")
    return "\n".join(sh), "\r\n".join(bat)


# -------------------------------------------------------------------- html
TEMPLATE = r"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>__TITLE__</title>
<style>
:root{--bg:#0d1117;--panel:#161b22;--panel2:#1c2330;--line:#2d3748;--fg:#e6edf3;--mut:#8b949e;
--acc:#58a6ff;--api:#d29922;--route:#3fb950;--path:#79c0ff;--ext:#8b949e;
--crit:#f85149;--high:#f85149;--med:#d29922;--low:#58a6ff;--info:#8b949e;}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
code,pre,.mono{font-family:"SFMono-Regular",Consolas,"Liberation Mono",Menlo,monospace}
header{padding:20px 28px;border-bottom:1px solid var(--line);background:linear-gradient(180deg,#161b22,#0d1117)}
header h1{margin:0;font-size:22px;letter-spacing:.3px}header h1 b{color:var(--acc)}
header .sub{color:var(--mut);margin-top:4px;font-size:13px}
.wrap{display:flex;min-height:calc(100vh - 78px)}
nav{width:210px;border-right:1px solid var(--line);padding:14px 0;position:sticky;top:0;height:calc(100vh - 78px);overflow:auto;flex:none}
nav a{display:flex;justify-content:space-between;padding:7px 20px;color:var(--mut);text-decoration:none;cursor:pointer;border-left:2px solid transparent}
nav a:hover{color:var(--fg);background:var(--panel)}
nav a.on{color:var(--fg);border-left-color:var(--acc);background:var(--panel)}
nav a .c{color:var(--mut);font-size:12px;background:var(--panel2);border-radius:10px;padding:0 7px}
main{flex:1;padding:22px 28px;overflow:auto;max-width:1150px}
section{display:none}section.on{display:block}
h2{font-size:18px;margin:0 0 4px;border-bottom:1px solid var(--line);padding-bottom:8px}
.hint{color:var(--mut);margin:0 0 16px;font-size:13px}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:12px;margin:14px 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px 14px}
.card .n{font-size:26px;font-weight:600}.card .l{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.4px}
.row{background:var(--panel);border:1px solid var(--line);border-radius:8px;margin:9px 0;padding:11px 13px}
.row.hl{border-color:var(--med)}.row.crit{border-color:var(--crit)}
.tag{display:inline-block;font-size:11px;padding:1px 7px;border-radius:10px;border:1px solid var(--line);color:var(--mut);margin-right:5px;white-space:nowrap}
.tag.api{color:var(--api);border-color:var(--api)}.tag.route{color:var(--route);border-color:var(--route)}
.tag.path{color:var(--path);border-color:var(--path)}.tag.external{color:var(--ext)}
.tag.crit,.tag.critical{color:#fff;background:var(--crit);border-color:var(--crit)}
.tag.high{color:var(--high);border-color:var(--high)}.tag.medium,.tag.med{color:var(--med);border-color:var(--med)}
.tag.low{color:var(--low);border-color:var(--low)}.tag.info{color:var(--info)}
.tag.m{color:var(--fg);border-color:var(--acc);font-weight:600}
.tag.hist{color:#d2a8ff;border-color:#8957e5}.tag.lib{color:var(--mut);opacity:.8}
.u{font-family:"SFMono-Regular",Consolas,monospace;word-break:break-all;font-size:13px}
.prov{color:var(--mut);font-size:12px;margin-top:5px}
.prov code{background:var(--panel2);padding:1px 5px;border-radius:4px}
.ctx{background:#0b0f16;border:1px solid var(--line);border-radius:6px;padding:7px 9px;margin-top:6px;font-size:12px;white-space:pre-wrap;word-break:break-word;color:#c9d1d9;max-height:130px;overflow:auto}
.pill{font-size:11px;color:var(--mut);margin-left:6px}
.bar{display:flex;gap:8px;align-items:center;margin:10px 0;flex-wrap:wrap}
input[type=search]{background:var(--panel);border:1px solid var(--line);color:var(--fg);border-radius:6px;padding:7px 10px;width:280px}
.toggle{color:var(--mut);cursor:pointer;font-size:12px;border:1px solid var(--line);border-radius:6px;padding:4px 9px;user-select:none}
.toggle.on{color:var(--fg);border-color:var(--acc)}
.chips span{margin-right:6px}
table{border-collapse:collapse;width:100%;font-size:13px}td,th{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mut);font-weight:600}
pre.curl{background:#0b0f16;border:1px solid var(--line);border-radius:8px;padding:14px;overflow:auto;font-size:12.5px;white-space:pre}
a.ext{color:var(--acc)}.muted{color:var(--mut)}.small{font-size:12px}
details summary{cursor:pointer;color:var(--acc)}
.sev-dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px}
</style></head>
<body>
<header><h1><b>JS</b> Titan &middot; <span id="h-host"></span></h1>
<div class="sub" id="h-sub"></div></header>
<div class="wrap"><nav id="nav"></nav><main id="main"></main></div>
<script id="data" type="application/json">__DATA__</script>
<script>
const D=JSON.parse(document.getElementById('data').textContent);
const $=(t,c,txt)=>{const e=document.createElement(t);if(c)e.className=c;if(txt!=null)e.textContent=txt;return e;};
const sev=s=>({critical:'crit',high:'high',medium:'medium',low:'low',info:'info',unknown:'info'}[(s||'').toLowerCase()]||'info');
const fileName=id=>{const f=(D.files||[]).find(x=>x.id===id);return f?(f.url||f.path).split('/').slice(-1)[0].split('#')[0]||f.path:id;};
const fileOf=id=>(D.files||[]).find(x=>x.id===id);
function prov(src){const w=$('div','prov');const f=fileOf(src.file)||{};
  const nm=f.url?f.url.replace(/^https?:\/\//,''):(f.path||src.file);
  w.appendChild($('code',null,nm.split('#')[0]));
  if(src.line)w.appendChild(document.createTextNode(' :'+src.line));
  if(src.via){w.appendChild(document.createTextNode('  '));const t=$('span','tag',src.via);w.appendChild(t);}
  return w;}
function ctx(t){if(!t)return null;const p=$('div','ctx');p.textContent=t;return p;}

const SECTIONS=[];
function addSection(id,title,count,hint,build){SECTIONS.push({id,title,count,hint,build});}

/* ---- overview ---- */
addSection('overview','Overview',null,'',m=>{
  const g=$('div','cards');
  const api=D.endpoints.filter(e=>e.category==='api').length;
  const routes=D.endpoints.filter(e=>e.category==='route').length;
  const hist=D.endpoints.filter(e=>e.historical_only).length;
  const cards=[['Endpoints',D.endpoints.length],['APIs',api],['Routes',routes],
    ['Parameters',D.params.length],['Secrets',D.secrets.length],
    ['Client-side sinks',D.sinks.filter(s=>!s.vendor).length],['Historical-only',hist],
    ['Feature flags',(D.flags||[]).length],['Admin hits',(D.admin||[]).length],
    ['Vulnerable libs',(D.vuln_libs||[]).length],['Files',D.files.length]];
  cards.forEach(([l,n])=>{const c=$('div','card');c.appendChild($('div','n',String(n)));c.appendChild($('div','l',l));g.appendChild(c);});
  m.appendChild(g);
  const fc=D.meta.file_counts||{};
  m.appendChild($('p','hint','Corpus: '+Object.entries(fc).map(([k,v])=>v+' '+k).join(', ')+
    ' = '+(D.meta.total_bytes/1024/1024).toFixed(1)+' MB. jsluice AST pass: '+(D.meta.jsluice?'on':'off')+
    '. Spider: '+(D.meta.spider||'http')+'.'));
  // tech fingerprint
  if(D.tech.length){m.appendChild($('h2',null,'Technology fingerprint'));
    const byc={};D.tech.forEach(t=>(byc[t.category]=byc[t.category]||[]).push(t));
    Object.entries(byc).forEach(([cat,items])=>{const r=$('div','row');
      r.appendChild($('span','muted small',cat+': '));
      items.forEach(t=>{const s=$('span','tag m',t.name+(t.versions&&t.versions.length?' '+t.versions.join('/'):''));r.appendChild(s);});
      m.appendChild(r);});}
  const warn=$('p','hint');warn.textContent='Scope: only test hosts you are authorized to. Secrets and parameter values the site exposed are shown for triage; treat them as sensitive.';
  m.appendChild(warn);
});

/* ---- endpoints ---- */
function endpointRow(e){
  const r=$('div','row'+(e.interesting?' hl':''));
  const head=$('div');
  head.appendChild($('span','tag '+e.category,e.category.toUpperCase()));
  (e.methods||[]).forEach(mm=>head.appendChild($('span','tag m',mm)));
  if(e.historical_only)head.appendChild($('span','tag hist','HISTORICAL'));
  if(e.interesting)head.appendChild($('span','tag medium','SENSITIVE'));
  if(!e.first_party)head.appendChild($('span','tag external','3rd-party'));
  if(e.confidence==='low')head.appendChild($('span','tag','low-confidence'));
  const u=$('span','u',' '+e.url);head.appendChild(u);
  r.appendChild(head);
  if(e.query_params.length||e.body_params.length||e.headers.length){
    const p=$('div','prov chips');
    if(e.query_params.length){p.appendChild($('span','muted','query: '));e.query_params.forEach(x=>p.appendChild($('span','tag',x)));}
    if(e.body_params.length){p.appendChild($('span','muted',' body: '));e.body_params.forEach(x=>p.appendChild($('span','tag',x)));}
    if(e.headers.length){p.appendChild($('span','muted',' headers: '));e.headers.forEach(x=>p.appendChild($('span','tag',x)));}
    r.appendChild(p);}
  if(e.content_types&&e.content_types.length)r.appendChild($('div','prov','content-type: '+e.content_types.join(', ')));
  const src=(e.sources||[])[0];
  if(src){const pr=prov(src);if((e.sources||[]).length>1)pr.appendChild($('span','pill','+'+(e.sources.length-1)+' more'));r.appendChild(pr);
    if(src.ctx)r.appendChild(ctx(src.ctx));}
  return r;
}
function endpointSection(m,cats,title,hint){
  m.appendChild($('h2',null,title));m.appendChild($('p','hint',hint));
  const bar=$('div','bar');const s=$('input');s.type='search';s.placeholder='filter '+title.toLowerCase()+'...';bar.appendChild(s);
  const tHist=$('span','toggle on','historical');const tLib=$('span','toggle','3rd-party');
  bar.appendChild(tHist);bar.appendChild(tLib);m.appendChild(bar);
  const list=$('div');m.appendChild(list);
  const items=D.endpoints.filter(e=>cats.includes(e.category));
  function draw(){list.textContent='';const q=s.value.toLowerCase();
    items.forEach(e=>{if(e.historical_only&&!tHist.classList.contains('on'))return;
      if(!e.first_party&&!tLib.classList.contains('on'))return;
      if(q&&!(e.url+' '+e.query_params.join(' ')+' '+e.body_params.join(' ')).toLowerCase().includes(q))return;
      list.appendChild(endpointRow(e));});
    if(!list.children.length)list.appendChild($('p','muted','none'));}
  s.oninput=draw;tHist.onclick=()=>{tHist.classList.toggle('on');draw();};tLib.onclick=()=>{tLib.classList.toggle('on');draw();};
  draw();
}
addSection('apis','APIs',()=>D.endpoints.filter(e=>e.category==='api').length,'',m=>
  endpointSection(m,['api'],'API endpoints','Explicit API calls (fetch/XHR/axios/jQuery, jsluice AST, observed network, forms). The curl tab turns these into runnable requests.'));
addSection('routes','Routes',()=>D.endpoints.filter(e=>e.category==='route').length,'',m=>
  endpointSection(m,['route'],'Client routes & pages','SPA router paths and crawled pages - the navigable surface.'));
addSection('paths','Paths',()=>D.endpoints.filter(e=>['path','external'].includes(e.category)).length,'',m=>
  endpointSection(m,['path','external'],'Paths & URLs','Every other path/URL string found in the code, first- and third-party.'));

/* ---- admin ---- */
addSection('admin','Admin surface',()=>(D.admin||[]).length,'',m=>{
  m.appendChild($('h2',null,'Admin / internal surface'));
  m.appendChild($('p','hint','References to admin, internal, staff or role/permission checks in client code - prime IDOR / forced-browsing targets. Grouped here on purpose.'));
  if(!(D.admin||[]).length){m.appendChild($('p','muted','No admin/internal references matched.'));return;}
  (D.admin||[]).forEach(a=>{const r=$('div','row hl');
    r.appendChild($('span','tag medium','ADMIN'));r.appendChild($('span','u',' '+a.match));
    r.appendChild(prov(a));if(a.context)r.appendChild(ctx(a.context));m.appendChild(r);});
});

/* ---- params ---- */
addSection('params','Parameters',()=>D.params.length,'',m=>{
  m.appendChild($('h2',null,'Parameters'));
  m.appendChild($('p','hint','Query, body, form and header parameter names tied to the endpoints that use them. Values are never captured.'));
  const t=$('table');const hd=$('tr');['Parameter','Where','Endpoints','Files'].forEach(h=>hd.appendChild($('th',null,h)));
  t.appendChild(hd);
  D.params.forEach(p=>{const tr=$('tr');
    const c1=$('td');c1.appendChild($('span','tag m',p.name));tr.appendChild(c1);
    tr.appendChild($('td','small',p.where.join(', ')));
    tr.appendChild($('td','small muted',p.endpoints.slice(0,4).map(e=>e).join('  ')+(p.endpoints.length>4?'  +'+(p.endpoints.length-4):'')));
    tr.appendChild($('td','small muted',String(p.files.length)));
    t.appendChild(tr);});
  m.appendChild(t);
});

/* ---- secrets ---- */
addSection('secrets','Secrets',()=>D.secrets.length,'',m=>{
  m.appendChild($('h2',null,'Hard-coded secrets & high-entropy strings'));
  m.appendChild($('p','hint','Pattern matches, jsluice secret matchers, and high-entropy key-like assignments with no known pattern. Verify each - public/test keys are expected to appear. Rotate anything real.'));
  if(!D.secrets.length){m.appendChild($('p','muted','No secrets matched.'));return;}
  D.secrets.forEach(s=>{const r=$('div','row'+(['critical','high'].includes(s.severity)?' crit':''));
    const h=$('div');h.appendChild($('span','tag '+sev(s.severity),s.severity.toUpperCase()));
    h.appendChild($('span','tag',s.kind));if(s.entropy)h.appendChild($('span','pill','entropy '+s.entropy));
    if(s.via)h.appendChild($('span','pill',s.via));r.appendChild(h);
    const v=$('div','u');v.style.marginTop='6px';v.textContent=s.value;r.appendChild(v);
    r.appendChild(prov(s));if(s.also_in&&s.also_in.length)r.appendChild($('div','prov','also in '+s.also_in.length+' other file(s)'));
    if(s.context)r.appendChild(ctx(s.context));m.appendChild(r);});
});

/* ---- sinks ---- */
addSection('sinks','Client-side sinks',()=>D.sinks.filter(s=>!s.vendor).length,'',m=>{
  m.appendChild($('h2',null,'Dangerous client-side functions (Critical Thinking hit list)'));
  m.appendChild($('p','hint','DOM-XSS sinks, CSPT, postMessage, prototype pollution, redirects, storage/cookie and gadget patterns. Priority reflects whether a user-controllable source sits nearby. Library hits are hidden by default.'));
  const bar=$('div','bar');const tLib=$('span','toggle','show library code');bar.appendChild(tLib);
  const s=$('input');s.type='search';s.placeholder='filter...';bar.appendChild(s);m.appendChild(bar);
  const list=$('div');m.appendChild(list);
  function draw(){list.textContent='';const q=s.value.toLowerCase();
    D.sinks.forEach(k=>{if(k.vendor&&!tLib.classList.contains('on'))return;
      if(q&&!(k.sink+' '+k.category+' '+k.context).toLowerCase().includes(q))return;
      const r=$('div','row'+(k.priority==='high'?' crit':k.priority==='medium'?' hl':''));
      const h=$('div');h.appendChild($('span','tag '+sev(k.severity),k.severity.toUpperCase()));
      h.appendChild($('span','tag',k.category));h.appendChild($('span','tag m',k.sink));
      if(k.priority==='high'||k.priority==='medium')h.appendChild($('span','tag '+(k.priority==='high'?'high':'medium'),k.priority+'-priority'));
      if(k.vendor)h.appendChild($('span','tag lib','library'));r.appendChild(h);
      r.appendChild($('div','prov',k.why));
      if(k.sources_nearby&&k.sources_nearby.length){const p=$('div','prov');p.appendChild($('span','muted','sources nearby: '));
        k.sources_nearby.forEach(x=>p.appendChild($('span','tag',x)));r.appendChild(p);}
      if(k.note)r.appendChild($('div','prov','note: '+k.note));
      r.appendChild(prov(k));if(k.context)r.appendChild(ctx(k.context));list.appendChild(r);});
    if(!list.children.length)list.appendChild($('p','muted','none'));}
  s.oninput=draw;tLib.onclick=()=>{tLib.classList.toggle('on');draw();};draw();
});

/* ---- graphql / realtime ---- */
addSection('apis2','GraphQL & realtime',()=>D.graphql.length+(D.realtime||[]).length,'',m=>{
  m.appendChild($('h2',null,'GraphQL operations'));
  if(!D.graphql.length)m.appendChild($('p','muted','none'));
  D.graphql.forEach(g=>{const r=$('div','row');r.appendChild($('span','tag m',g.type));r.appendChild($('span','u',' '+g.name));
    if(g.historical_only)r.appendChild($('span','tag hist','HISTORICAL'));
    if(g.variables.length){const p=$('div','prov');p.appendChild($('span','muted','vars: '));g.variables.forEach(v=>p.appendChild($('span','tag',(v[0]||'')+':'+(v[1]||''))));r.appendChild(p);}
    if(g.body)r.appendChild(ctx(g.body));m.appendChild(r);});
  m.appendChild($('h2',null,'WebSocket / SSE'));
  if(!(D.realtime||[]).length)m.appendChild($('p','muted','none'));
  (D.realtime||[]).forEach(w=>{const r=$('div','row');r.appendChild($('span','tag m',w.type));r.appendChild($('span','u',' '+w.url));m.appendChild(r);});
});

/* ---- flags ---- */
addSection('flags','Feature flags',()=>(D.flags||[]).length,'',m=>{
  m.appendChild($('h2',null,'Feature flags'));
  m.appendChild($('p','hint','Flag names defined or checked in the client. Worth probing for gated/unpaid functionality you can switch on, or endpoints that exist behind a disabled flag.'));
  if(!(D.flags||[]).length){m.appendChild($('p','muted','none found'));return;}
  (D.flags||[]).forEach(f=>{const r=$('div','row');r.appendChild($('span','tag m',f.name));r.appendChild($('span','pill',f.count+'x'));
    const s=(f.samples||[])[0];if(s){r.appendChild(prov(s));if(s.context)r.appendChild(ctx(s.context));}m.appendChild(r);});
});

/* ---- comments ---- */
addSection('comments','Comments',()=>(D.comments||[]).length,'',m=>{
  m.appendChild($('h2',null,'Interesting comments'));
  m.appendChild($('p','hint','Comments in JS and HTML matching TODO/FIXME/security/deprecated/credential-style keywords. License boilerplate is filtered out.'));
  if(!(D.comments||[]).length){m.appendChild($('p','muted','none'));return;}
  (D.comments||[]).forEach(c=>{const r=$('div','row');r.appendChild($('span','tag',c.source));
    const t=$('div','ctx');t.textContent=c.text;r.appendChild(t);r.appendChild(prov(c));m.appendChild(r);});
});

/* ---- libs ---- */
addSection('libs','Vulnerable libraries',()=>(D.vuln_libs||[]).length,'',m=>{
  m.appendChild($('h2',null,'Vulnerable / outdated libraries'));
  m.appendChild($('p','hint','From Retire.js when installed, else a small built-in version check. Low priority but easy wins.'));
  if(!(D.vuln_libs||[]).length){m.appendChild($('p','muted','none flagged'));}
  (D.vuln_libs||[]).forEach(v=>{const r=$('div','row');r.appendChild($('span','tag '+sev(v.severity),(v.severity||'').toUpperCase()));
    r.appendChild($('span','tag m',(v.component||'?')+' '+(v.version||'')));
    const ids=v.identifiers||{};const cve=(ids.CVE||ids.cve||[]);if(cve.length)r.appendChild($('span','pill',cve.join(', ')));
    r.appendChild($('span','pill',v.source));
    (v.info||[]).forEach(i=>r.appendChild($('div','prov',i)));m.appendChild(r);});
  if(D.packages&&D.packages.length){m.appendChild($('h2',null,'npm packages (from sourcemaps)'));
    const r=$('div','row chips');D.packages.forEach(p=>r.appendChild($('span','tag',p)));m.appendChild(r);}
});

/* ---- hosts ---- */
addSection('hosts','Hosts',()=>(D.hosts||[]).length,'',m=>{
  m.appendChild($('h2',null,'Hosts the code talks to'));
  const t=$('table');const hd=$('tr');['Host','Party','Refs'].forEach(h=>hd.appendChild($('th',null,h)));t.appendChild(hd);
  (D.hosts||[]).forEach(h=>{const tr=$('tr');tr.appendChild($('td','u',h.host));
    tr.appendChild($('td','small',h.first_party?'first-party':'third-party'));tr.appendChild($('td','small muted',String(h.count)));t.appendChild(tr);});
  m.appendChild(t);
});

/* ---- curls ---- */
addSection('curl','curl commands',null,'',m=>{
  m.appendChild($('h2',null,'API curl commands'));
  m.appendChild($('p','hint','One request per API endpoint, placeholders for every value. Review before sending; authorized targets only. Also written to report/api-curls.sh.'));
  const pre=$('pre','curl');pre.textContent=D._curls||'(none)';m.appendChild(pre);
});

/* ---- files ---- */
addSection('files','Files',()=>D.files.length,'',m=>{
  m.appendChild($('h2',null,'Collected files'));
  m.appendChild($('p','hint','Every JavaScript body on disk, with where it came from. live=linked, lazy=chunk-loaded, historical=from the archive, inline=in-page, source=from a sourcemap.'));
  const t=$('table');const hd=$('tr');['Kind','File / URL','Size','Notes'].forEach(h=>hd.appendChild($('th',null,h)));t.appendChild(hd);
  D.files.forEach(f=>{const tr=$('tr');tr.appendChild($('td').appendChild($('span','tag '+(f.kind==='historical'?'hist':f.vendor?'lib':'m'),f.kind))&&tr.lastChild);
    const c=$('td','u');c.textContent=(f.url||f.path).replace(/^https?:\/\//,'');tr.appendChild(c);
    tr.appendChild($('td','small muted',(f.size/1024).toFixed(1)+'K'));
    const notes=$('td','small muted');const bits=[];if(f.obfuscated)bits.push('obfuscated');
    if(f.pretty)bits.push('beautified');if(f.sourcemap)bits.push('sourcemap:'+(f.sourcemap_sources||0)+' src');
    if(f.still_live===false)bits.push('gone');if(f.discovered)bits.push(f.discovered);if(f.via)bits.push(f.via);
    notes.textContent=bits.join(', ');tr.appendChild(notes);t.appendChild(tr);});
  m.appendChild(t);
});

/* ---- build nav + routing ---- */
const nav=document.getElementById('nav'),main=document.getElementById('main');
document.getElementById('h-host').textContent=D.meta.host||D.meta.target||'';
document.getElementById('h-sub').textContent='Generated '+(D.meta.generated||'')+' · '+D.files.length+' files · '+
  D.endpoints.length+' endpoints · authorized testing only';
document.title='JS Titan - '+(D.meta.host||'report');
SECTIONS.forEach((s,i)=>{const a=$('a',null);a.appendChild($('span',null,s.title));
  let c=typeof s.count==='function'?s.count():s.count;if(c!=null)a.appendChild($('span','c',String(c)));
  a.onclick=()=>show(i);nav.appendChild(a);s._a=a;
  const sec=$('section');sec.id='sec-'+s.id;main.appendChild(sec);s._sec=sec;});
function show(i){SECTIONS.forEach((s,j)=>{s._a.classList.toggle('on',i===j);s._sec.classList.toggle('on',i===j);
  if(i===j&&!s._built){s.build(s._sec);s._built=true;}});location.hash=SECTIONS[i].id;}
const start=Math.max(0,SECTIONS.findIndex(s=>s.id===location.hash.slice(1)));
show(start<0?0:start);
</script></body></html>"""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ws", required=True)
    a = ap.parse_args()
    ws = Workspace(a.ws)
    res = ws.read_json("findings.json")
    if not res:
        sys.exit("no findings.json - run analyze.py first")
    sh, bat = build_curls(res)
    (ws.root / "report" / "api-curls.sh").write_text(sh, encoding="utf-8")
    (ws.root / "report" / "api-curls.bat").write_text(bat, encoding="utf-8")
    res["_curls"] = sh
    host = res["meta"].get("host", "site")
    html = TEMPLATE.replace("__TITLE__", f"JS Titan - {host}").replace(
        "__DATA__", json.dumps(res).replace("</", "<\\/"))
    out = ws.root / "report" / "index.html"
    out.write_text(html, encoding="utf-8")
    (ws.root / "report" / "findings.json").write_text(json.dumps(res, indent=1), encoding="utf-8")
    api = sum(1 for e in res["endpoints"] if e["category"] == "api")
    print(f"report: {out}")
    print(f"  {len(res['endpoints'])} endpoints ({api} API), {len(res['secrets'])} secrets, "
          f"{sum(1 for s in res['sinks'] if not s['vendor'])} client-side sinks, api-curls.sh ({api} APIs)")


if __name__ == "__main__":
    main()
