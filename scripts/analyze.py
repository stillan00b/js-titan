"""JS Titan analysis: turn the collected JavaScript corpus into findings.json.

Extracts, with file + line provenance for everything:
  endpoints / paths / client routes   (jsluice AST matches + regex, incl. template literals)
  parameters                          (query, body, form, header names tied to endpoints)
  explicit APIs                       (REST, GraphQL operations, WebSocket/SSE, third-party API hosts)
  hard-coded secrets                  (jsluice + pattern set + entropy-gated generic assignments)
  dangerous client-side functions     (DOM XSS sinks, redirects, postMessage, prototype pollution...)
  technology fingerprint              (frameworks, bundler, auth, backend services, versions)
  historical-only surface             (things referenced only by old JS / archive URL lists)

Usage: analyze.py --ws <workspace> [--no-jsluice]
"""
from __future__ import annotations

import argparse
import json
import math
import re
import shutil
import subprocess
import sys
import urllib.parse
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from tlib import Workspace, read_text, registrable  # noqa: E402

# ------------------------------------------------------------------ helpers
VENDOR_RE = re.compile(
    r"(?:^|[/_.-])(?:react(?:-dom)?|angular|jquery|vue|lodash|underscore|moment|polyfills?|"
    r"vendors?|chunk-vendors|framework|bootstrap|backbone|ember|d3|three|core-js|zone|rxjs|"
    r"modernizr|popper|swiper|gsap|hls|video|pdf|chart|highcharts|recaptcha|gtm|gtag|analytics|"
    r"sentry|datadog|hotjar|intercom|optimizely|onetrust|stripe|paypal|node_modules)(?:[/_.@-]|\d|$)", re.I)
STATIC_EXT = re.compile(r"\.(?:js|mjs|cjs|css|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|eot|otf|mp4|mp3|webm|"
                        r"wav|map|ts|tsx|jsx|vue|scss|less|md|wasm)(?:$|[?#])", re.I)
MIME_RE = re.compile(r"^(?:text|application|image|audio|video|font|multipart|model|message)/[\w.+*-]+$", re.I)
API_HINT = re.compile(r"(?:^|/)(?:api|apis|rest|graphql|gql|rpc|ajax|v\d+(?:\.\d+)?|oauth2?|auth|token|"
                      r"service|services|svc|wp-json|odata|_api|jsonrpc|query|internal|private|admin|"
                      r"backend|gateway|webhook|trpc)(?:/|$|\?)|\.(?:json|php|aspx?|ashx|asmx|jsp|do|action|cgi)(?:$|\?)", re.I)
INTERESTING = re.compile(r"admin|internal|debug|staging|test|dev|backup|private|secret|config|export|"
                         r"upload|import|token|password|reset|invite|impersonat|sudo|swagger|openapi|"
                         r"actuator|graphql|console|legacy|deprecated|beta|/v1/|/old", re.I)
NOISE_PATH = re.compile(r"^(?:/+|\./|\.\./|//|/\*|\*/|/>|</|/\$|[MDYHmdyhs]{1,4}/[MDYHmdyhs]{1,4}(?:/[MDYHmdyhs]{1,4})?|"
                        r"\d+/\d+(?:/\d+)?|[a-z]/[a-z]|n/a|N/A|and/or|/g|/gi|/i|/m)$")
NOISE_HOST = re.compile(r"(?:^|\.)(?:w3\.org|schema\.org|xmlns\.com|reactjs\.org|react\.dev|fb\.me|"
                        r"angular(?:js)?\.(?:io|org|dev)|vuejs\.org|mozilla\.org|whatwg\.org|ecma-international\.org|"
                        r"github\.com|githubusercontent\.com|npmjs\.(?:com|org)|stackoverflow\.com|jquery\.(?:com|org)|"
                        r"opensource\.org|apache\.org|creativecommons\.org|example\.(?:com|org)|localhost|"
                        r"wikipedia\.org|purl\.org|lodash\.com|momentjs\.com|feross\.org|mths\.be|goo\.gl|bit\.ly)$", re.I)
TPL_RE = re.compile(r"\$\{([^{}\n]{0,80})\}")
HTTP_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")


def tpl_name(m: re.Match) -> str:
    ids = re.findall(r"[A-Za-z_$][\w$]*", m.group(1))
    name = ids[-1] if ids else "x"
    return "{" + (name if len(name) > 1 else "x") + "}"


def line_starts(text: str) -> list[int]:
    out = [0]
    for m in re.finditer(r"\n", text):
        out.append(m.end())
    return out


def pos_of(starts: list[int], off: int) -> tuple[int, int]:
    import bisect
    i = bisect.bisect_right(starts, off) - 1
    return i + 1, off - starts[i] + 1


def snippet(text: str, s: int, e: int, pad: int = 90) -> str:
    a, b = max(0, s - pad), min(len(text), e + pad)
    return re.sub(r"\s+", " ", text[a:b]).strip()[:320]


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    return -sum(n / len(s) * math.log2(n / len(s)) for n in c.values())


# ----------------------------------------------------------- endpoint regex
Q = r"[\"'`]"
STR_URL_RE = re.compile(
    r"(?<![\w$\\])[\"'`]("
    r"(?:(?:https?|wss?|ftp)://|//)[A-Za-z0-9_.{}\-]+(?::\d+)?(?:[/?#][^\"'`\s<>\\]*)?"         # absolute
    r"|(?:\.{0,2}/)[A-Za-z0-9_{}\[\]:@$~.\-][^\"'`\s<>\\|()^*;,]{0,300}"                          # /path ./path
    r"|[A-Za-z0-9_\-{}]{1,60}/[A-Za-z0-9_\-/.{}:]{1,200}(?:\?[^\"'`\s<>\\]{0,200})?"                # rel/path
    r"|[A-Za-z0-9_\-]{1,80}\.(?:php|aspx?|jsp|json|action|do|cgi|ashx|asmx|graphql|xml)(?:\?[^\"'`\s<>\\]{0,200})?"
    r")[\"'`]")
CALL_RE = re.compile(
    r"(?<![\w$])(?P<obj>[\w$.]{0,60})\.(?P<m>get|post|put|patch|delete|head|options|request|getJSON|ajax|load)"
    r"\s*(?:<[^>()]{0,80}>)?\(\s*[\"'`](?P<u>[^\"'`\s\\]{1,400})[\"'`]", re.I)
FETCH_RE = re.compile(r"(?<![\w$.])(?:fetch|useFetch|\$fetch|ofetch|ky|got|superagent|request)\s*\(\s*[\"'`](?P<u>[^\"'`\s\\]{1,400})[\"'`]")
XHR_RE = re.compile(r"\.open\s*\(\s*[\"'](?P<m>GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[\"']\s*,\s*[\"'`](?P<u>[^\"'`\s\\]{1,400})[\"'`]", re.I)
URLKEY_RE = re.compile(r"(?<![\w$])(?:url|uri|endpoint|baseURL|baseUrl|apiUrl|api_url|href|action|path|route)\s*[:=]\s*[\"'`](?P<u>[^\"'`\s\\]{1,400})[\"'`]")
METHOD_NEAR = re.compile(r"(?:method|type)\s*:\s*[\"'`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[\"'`]", re.I)
ROUTE_RE = re.compile(r"(?<![\w$])path\s*:\s*[\"'`](?P<u>[^\"'`\s\\]{0,200})[\"'`]\s*,\s*(?:component|loadChildren|loadComponent|"
                      r"element|redirectTo|children|canActivate|pathMatch|name|meta|exact|render|lazy|data|title|resolve)\b")
JSX_ROUTE_RE = re.compile(r"(?:Route|Link|NavLink|Redirect|Navigate)\s*,\s*\{[^{}]{0,120}?(?:path|to|href)\s*:\s*[\"'`](?P<u>/[^\"'`\s\\]{0,200})[\"'`]")
NAV_RE = re.compile(r"(?:navigate|navigateByUrl|router\.push|router\.replace|history\.push|history\.replace|\$router\.push|pushState|replaceState)\s*\(\s*(?:\[\s*)?[\"'`](?P<u>/[^\"'`\s\\]{0,200})[\"'`]")
WS_RE = re.compile(r"new\s+(?P<k>WebSocket|EventSource|SockJS)\s*\(\s*[\"'`](?P<u>[^\"'`\s\\]{1,300})[\"'`]")
GQL_RE = re.compile(r"\b(?P<k>query|mutation|subscription)\s+(?P<n>[A-Za-z_]\w{1,80})\s*(?:\((?P<a>[^)]{0,400})\))?\s*\{")
BODY_OBJ = re.compile(r"(?:JSON\.stringify\s*\(\s*|(?<![\w$])(?:data|body|params|json|payload|variables|form|query)\s*:\s*)\{(?P<o>[^{}]{1,600})\}")
OBJ_KEY = re.compile(r"(?:^|,)\s*[\"']?([A-Za-z_$][\w$-]{0,50})[\"']?\s*(?::|,|$)")
FORMDATA = re.compile(r"\.(?:append|set)\s*\(\s*[\"']([A-Za-z_][\w.\[\]-]{0,60})[\"']\s*,")
SEARCHPARAM = re.compile(r"(?:searchParams|URLSearchParams\([^)]{0,80}\)|params|query|urlParams|queryParams)\.(?:get|getAll|has|append|set)\s*\(\s*[\"']([A-Za-z_][\w.\[\]-]{0,60})[\"']")
HEADER_KV = re.compile(r"[\"']((?:X-|x-)[A-Za-z0-9-]{2,50}|Authorization|authorization|Api-Key|apikey|x-api-key)[\"']\s*[:,]")

# ------------------------------------------------------------------ secrets
SECRET_PATTERNS = [
    ("AWS access key id", "high", r"\b((?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[0-9A-Z]{16})\b"),
    ("AWS secret access key", "high", r"(?i)aws.{0,20}?secret.{0,20}?[\"'`]([A-Za-z0-9/+=]{40})[\"'`]"),
    ("Google API key", "medium", r"\b(AIza[0-9A-Za-z_\-]{35})\b"),
    ("Google OAuth client secret", "high", r"\b(GOCSPX-[0-9A-Za-z_\-]{20,40})\b"),
    ("Stripe live secret key", "critical", r"\b((?:sk|rk)_live_[0-9A-Za-z]{16,})\b"),
    ("Stripe publishable key", "info", r"\b(pk_(?:live|test)_[0-9A-Za-z]{16,})\b"),
    ("Stripe test secret key", "medium", r"\b(sk_test_[0-9A-Za-z]{16,})\b"),
    ("GitHub token", "critical", r"\b((?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{36,}|github_pat_[0-9A-Za-z_]{60,})\b"),
    ("GitLab token", "critical", r"\b(glpat-[0-9A-Za-z_\-]{20,})\b"),
    ("Slack token", "critical", r"\b(xox[abposr]-[0-9A-Za-z-]{10,})\b"),
    ("Slack webhook", "high", r"(https://hooks\.slack\.com/services/T[0-9A-Z]+/B[0-9A-Z]+/[0-9A-Za-z]+)"),
    ("Discord webhook", "high", r"(https://discord(?:app)?\.com/api/webhooks/\d+/[0-9A-Za-z_\-]+)"),
    ("Twilio API key", "high", r"\b(SK[0-9a-f]{32})\b"),
    ("Twilio account SID", "low", r"\b(AC[0-9a-f]{32})\b"),
    ("SendGrid API key", "critical", r"\b(SG\.[0-9A-Za-z_\-]{16,}\.[0-9A-Za-z_\-]{16,})\b"),
    ("Mailgun API key", "high", r"\b(key-[0-9a-f]{32})\b"),
    ("Mailchimp API key", "high", r"\b([0-9a-f]{32}-us\d{1,2})\b"),
    ("OpenAI API key", "critical", r"\b(sk-(?:proj-)?[0-9A-Za-z_\-]{32,})\b"),
    ("Anthropic API key", "critical", r"\b(sk-ant-[0-9A-Za-z_\-]{32,})\b"),
    ("npm token", "critical", r"\b(npm_[0-9A-Za-z]{36})\b"),
    ("Square token", "high", r"\b(sq0(?:atp|csp)-[0-9A-Za-z_\-]{22,})\b"),
    ("Shopify token", "critical", r"\b(shp(?:at|ss|ca|pa)_[0-9a-fA-F]{32})\b"),
    ("Mapbox secret token", "high", r"\b(sk\.eyJ[0-9A-Za-z_\-]{20,}\.[0-9A-Za-z_\-]{10,})\b"),
    ("Mapbox public token", "info", r"\b(pk\.eyJ[0-9A-Za-z_\-]{20,}\.[0-9A-Za-z_\-]{10,})\b"),
    ("Algolia admin-style key assignment", "medium", r"(?i)algolia.{0,40}?(?:admin|write).{0,20}?[\"'`]([0-9a-f]{32})[\"'`]"),
    ("Sentry DSN", "info", r"(https://[0-9a-f]{32}(?::[0-9a-f]{32})?@[\w.-]*sentry[\w.-]*/\d+)"),
    ("Firebase database URL", "low", r"(https://[\w-]+(?:-default-rtdb)?\.(?:firebaseio\.com|firebasedatabase\.app))"),
    ("JSON Web Token", "medium", r"\b(eyJ[0-9A-Za-z_\-]{10,}\.eyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,})\b"),
    ("Private key block", "critical", r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----)"),
    ("Credentials in URL", "high", r"\b((?:https?|ftp|mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqp)://[^\s\"'`/:@{}$]{2,40}:[^\s\"'`/@{}$]{3,60}@[\w.-]+)"),
    ("Hard-coded Bearer token", "high", r"[\"'`](Bearer\s+[0-9A-Za-z_\-.=]{20,})[\"'`]"),
    ("Hard-coded Basic auth", "high", r"[\"'`](Basic\s+[0-9A-Za-z+/=]{16,})[\"'`]"),
    ("S3 bucket", "info", r"\b([a-z0-9.\-]{3,63}\.s3[.-](?:[a-z0-9-]+\.)?amazonaws\.com)\b"),
    ("Azure storage SAS / connection", "high", r"((?:DefaultEndpointsProtocol=https?;AccountName=[^;\"']+;AccountKey=[^;\"']+)|(?:[?&]sig=[0-9A-Za-z%+/=]{30,}))"),
    ("Internal IP address", "info", r"(?<![\d.])((?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3})(?![\d.])"),
]
SECRET_PATTERNS = [(n, s, re.compile(r)) for n, s, r in SECRET_PATTERNS]
GENERIC_SECRET = re.compile(
    r"(?i)(?<![\w$])[\"']?([\w$.-]{0,30}(?:api[_-]?key|apikey|secret|passw(?:or)?d|pwd|token|auth[_-]?key|"
    r"access[_-]?key|private[_-]?key|client[_-]?secret|credential|signing[_-]?key|encryption[_-]?key)[\w$-]{0,20})[\"']?"
    r"\s*[:=]\s*[\"'`]([^\"'`\s]{8,120})[\"'`]")
PLACEHOLDER = re.compile(r"(?i)^(?:x{4,}|\*{4,}|\.{3,}|your[_-]|my[_-]|<|\{|\$|%|example|sample|test|dummy|changeme|placeholder|"
                         r"password|passwd|secret|token|null|undefined|true|false|none|string|required|invalid|"
                         r"[a-z]+(?:[A-Z][a-z]+)+$|[a-z_]+$|[A-Z_]+$|[a-z]+(?:-[a-z]+)+$|[a-z]+(?:\.[a-z]+)+$)")

# -------------------------------------------------------------------- sinks
SOURCES = re.compile(r"location\.(?:hash|search|href|pathname)|document\.(?:URL|documentURI|referrer|baseURI|cookie)|"
                     r"window\.name|URLSearchParams|searchParams|\.data\b|event\.data|e\.data|postMessage|"
                     r"localStorage|sessionStorage|getItem\(|decodeURI(?:Component)?\(|\.hash\b|\.search\b|route\.(?:params|query)|"
                     r"useParams|useSearchParams|\$route|\$location")
SINKS = [
    # (id, category, severity, regex, why)
    ("innerHTML", "DOM XSS", "high", r"\.(?:innerHTML|outerHTML)\s*(?:\+?=)(?!=)", "HTML is parsed from a string; attacker-controlled input executes."),
    ("insertAdjacentHTML", "DOM XSS", "high", r"\.insertAdjacentHTML\s*\(", "Parses a string as HTML."),
    ("document.write", "DOM XSS", "high", r"\bdocument\.write(?:ln)?\s*\(", "Writes raw markup into the document."),
    ("eval", "Code execution", "high", r"(?<![\w$.])eval\s*\(", "Executes a string as code."),
    ("new Function", "Code execution", "high", r"\bnew\s+Function\s*\(", "Compiles a string into code."),
    ("setTimeout/setInterval string", "Code execution", "medium", r"\bset(?:Timeout|Interval)\s*\(\s*[\"'`]", "A string first argument is evaluated as code."),
    ("dangerouslySetInnerHTML", "DOM XSS", "high", r"dangerouslySetInnerHTML", "React escape hatch that injects raw HTML."),
    ("v-html", "DOM XSS", "high", r"\bv-html\b|\binnerHTML\s*:\s*[\w$.]+", "Vue raw HTML binding."),
    ("Angular bypassSecurityTrust", "DOM XSS", "high", r"bypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)", "Disables Angular's sanitizer for the value."),
    ("AngularJS $sce.trustAs", "DOM XSS", "high", r"\$sce\.trustAs(?:Html|Js|Url|ResourceUrl)?\s*\(|ng-bind-html", "Marks a value as trusted HTML in AngularJS."),
    ("jQuery html()/append()", "DOM XSS", "medium", r"(?:\$|jQuery)\([^)]{0,80}\)\.(?:html|append|prepend|after|before|replaceWith|wrap)\s*\(\s*(?![\"'`)])", "jQuery parses non-literal arguments as HTML."),
    ("jQuery selector from input", "DOM XSS", "high", r"(?:\$|jQuery)\(\s*(?:window\.)?location\.(?:hash|search|href)", "$(location.hash) creates elements from the URL."),
    ("createContextualFragment", "DOM XSS", "high", r"createContextualFragment\s*\(", "Parses a string to live DOM nodes."),
    ("DOMParser/srcdoc", "DOM XSS", "medium", r"\.srcdoc\s*=|parseFromString\s*\(", "String-to-document parsing; dangerous when the result is inserted."),
    ("script src assignment", "Script injection", "medium", r"\.src\s*=\s*(?![\"'`])[\w$.\[\]]+\s*(?:\+|;|,|\))|importScripts\s*\(|\.setAttribute\s*\(\s*[\"']src[\"']", "A script/iframe URL built from a variable."),
    ("location assignment", "Open redirect / javascript: URL", "medium", r"(?:(?:window|document|self|top|parent)\.)?location(?:\.href)?\s*=\s*(?![=\"'`])|location\.(?:assign|replace)\s*\(\s*(?![\"'`])", "Navigation target comes from a variable: open redirect or javascript: URL XSS."),
    ("window.open", "Open redirect", "low", r"\bwindow\.open\s*\(\s*(?![\"'`)])", "Opens a variable URL."),
    ("postMessage listener", "postMessage", "medium", r"addEventListener\s*\(\s*[\"']message[\"']|\.onmessage\s*=", "Receives cross-window messages; check the origin validation."),
    ("postMessage wildcard target", "postMessage", "medium", r"\.postMessage\s*\([^;]{0,300}?,\s*[\"']\*[\"']", "Sends data to any origin."),
    ("document.domain", "Same-origin relaxation", "medium", r"document\.domain\s*=", "Relaxes the same-origin policy."),
    ("prototype pollution gadget", "Prototype pollution", "medium", r"__proto__|\[\s*[\"']constructor[\"']\s*\]\s*\[\s*[\"']prototype[\"']\s*\]|(?:\$|jQuery)\.extend\s*\(\s*(?:true|!0)\s*,|\bdeparam\b|(?:merge|defaultsDeep|extend|assignIn|set(?:With)?)\s*\(\s*[\w$.]+\s*,\s*(?:JSON\.parse|[\w$.]*(?:query|params|hash|search))", "Recursive merge / key assignment from user-controlled keys."),
    ("token in web storage", "Sensitive storage", "low", r"(?:localStorage|sessionStorage)\.setItem\s*\(\s*[\"'][^\"']{0,40}(?:token|jwt|auth|session|secret|password|credential)[^\"']{0,40}[\"']", "Credentials in web storage are readable by any XSS."),
    ("cookie write", "Cookie handling", "low", r"document\.cookie\s*=", "Cookie set from script (cannot be HttpOnly)."),
    ("JSONP / dynamic script", "Script injection", "medium", r"[?&](?:callback|jsonp|cb)=|createElement\s*\(\s*[\"']script[\"']\s*\)", "JSONP endpoints and dynamically created scripts."),
    ("client-side template compile", "Template injection", "medium", r"\$compile\s*\(|\$interpolate\s*\(|Handlebars\.compile\s*\(|_\.template\s*\(|new\s+Vue\s*\(\s*\{[^}]{0,200}template\s*:", "Compiles a template string at runtime."),
    ("href javascript:", "DOM XSS", "low", r"[\"'`]javascript:(?!void|;|\s*$)", "A javascript: URL in code."),
    ("target=_blank / opener", "Tabnabbing", "info", r"window\.opener\b", "Uses window.opener."),
    ("RegExp from input", "ReDoS / logic", "info", r"new\s+RegExp\s*\(\s*(?:[\w$.]*(?:query|param|input|search|hash|value))", "Regex built from input."),
    ("fetch with dynamic path", "Client-side path traversal", "medium", r"(?:fetch|axios(?:\.\w+)?|\.(?:get|post|put|delete))\s*\(\s*(?:`[^`]{0,200}\$\{[^`]{0,200}`|[\"'][^\"']{1,200}[\"']\s*\+\s*[\w$.]+)", "CT ep.168/137: request path built from a variable. If the variable traces to a route/path param, %2F..%2F reroutes the authenticated request (CSPT)."),
    ("route path param (CSPT source)", "Client-side path traversal", "medium", r"\b(?:useParams|matchPath|useRoute|\$route\.params|route\.params)\b", "CT ep.168: framework path params feed fetch()/axios. React Router et al. decode these; a case-sensitive %2F->/ replace re-decodes %252F into traversal."),
    ("URL hostname allowlist (parser differential)", "Open redirect / URL confusion", "medium", r"(?:new\s+URL\s*\([^)]{1,120}\)|[\w$]+)\.hostname\s*(?:===?|!==?|\.(?:endsWith|includes|indexOf|startsWith|match))", "CT ep.151: hostname checked then the raw URL is used. new URL vs <a>.hostname vs backslash differences, and javascript://host/%0a payloads, defeat the allowlist."),
    ("loose postMessage origin check", "postMessage", "high", r"(?:event|e|msg|ev)\.origin\s*\.(?:endsWith|includes|indexOf|startsWith|match|search)\s*\(", "CT ep.137: origin validated by suffix/substring. origin.endsWith('.site.com') is beaten by attacker.com/x.site.com; substring by attacker-site.com."),
    ("postMessage origin vs null", "postMessage", "medium", r"(?:event|e|msg|ev)\.origin\s*(?:===?|!==?)\s*\w+\.origin", "CT ep.151: a sandboxed iframe/popup has origin 'null', so origin===window.origin can pass between two attacker-controlled null-origin contexts."),
    ("MessageChannel / MessagePort", "postMessage", "low", r"new\s+MessageChannel\b|\.port[12]\b|\bevent\.ports\b", "CT ep.151: messages over a MessagePort are invisible to standard 'message' hooks - review the port handler by hand."),
    ("window.name data carrier", "Window references", "low", r"\bwindow\.name\b", "CT ep.151: window.name survives cross-origin navigation; used to carry data and to hijack named windows/iframes (OAuth fragment theft)."),
    ("named window.open target reuse", "Window references", "low", r"window\.open\s*\([^)]{0,200},\s*[\"'][\w-]{2,40}[\"']", "CT ep.151: opening into a named target can reuse an attacker-created iframe of the same name."),
    ("Worker from Blob / object URL", "DOM XSS escalation", "low", r"new\s+Worker\s*\(|URL\.createObjectURL\s*\(", "CT ep.140: a same-origin HTML Blob + blob: URL is the generic escape from Worker-confined or sandboxed XSS to the main origin."),
    ("service worker / Cache API", "Client-side caching", "low", r"navigator\.serviceWorker\.register\s*\(|caches\.(?:open|match)\s*\(|\bcache\.put\s*\(", "CT ep.137: service workers and the Cache API broaden request forging and enable cache-deception chains (authed response cached under a static path)."),
    ("cookie prefix / tossing", "Cookie", "medium", r"document\.cookie\s*=\s*[^;\n]{0,120}(?:__Host-|__Secure-|\$Version|Domain\s*=)", "CT ep.140/171: cookie-prefix subversion and cookie tossing - leading whitespace or $Version=1 makes the browser treat a name as unprefixed while the server trims it back, enabling shadowing/fixation."),
    ("markdown / sanitizer render", "DOM XSS sink", "low", r"(?:marked|markdownit|MarkdownIt|micromark|remark|snarkdown)\s*\(|\brenderMarkdown\b|DOMPurify\.sanitize\s*\(", "CT ep.151/143: markdown->HTML renderers (and DOMPurify configs) are a frequent mutation-XSS / target-attribute gadget surface; check the sanitizer config and any post-sanitize re-parsing."),
]
SINKS = [(i, c, s, re.compile(r), w) for i, c, s, r, w in SINKS]

# ------------------------------------------------- admin / flags / comments
ADMIN_RE = re.compile(
    r"(?:(?:[\"'`/])(?:admin|administrator|superuser|super-admin|superadmin|backoffice|back-office|"
    r"internal|staff|moderator|sysadmin|rootadmin|console|manage(?:ment)?|dashboard/admin|controlpanel|"
    r"control-panel|cpanel|wp-admin|impersonate|god-?mode|elevated|privileged)(?:[\"'`/?#]|$)"
    r"|is[_]?(?:admin|superuser|staff|internal|privileged|moderator)\b|role\s*(?:===?|!==?|:)\s*[\"'`](?:admin|superuser|staff|owner|root)[\"'`]"
    r"|(?:hasRole|requireRole|checkRole|can|permission|scope)\s*\(\s*[\"'`](?:admin|manage|write|delete|impersonate|superuser)[^\"'`]*[\"'`])", re.I)
FLAG_RE = re.compile(
    r"(?:(?P<n>[A-Za-z_][\w.]{2,50})\s*[:=]\s*(?:useFeatureFlag|useFlag|isFeatureEnabled|isEnabled|featureFlag|flag)\b"
    r"|(?:isFeatureEnabled|isEnabled|hasFeature|featureEnabled|checkFlag|getFlag|useFeatureFlag|useFlag|treatment|variation|isTreatment)\s*\(\s*[\"'`](?P<n2>[A-Za-z0-9_.\-]{3,60})[\"'`]"
    r"|[\"'`](?P<n3>(?:ff|feat|feature|flag|enable|allow|show|is|has|use|beta|experiment|rollout|gate)[A-Za-z0-9_.\-]{2,50})[\"'`]\s*:\s*(?:true|false|!0|!1)\b"
    r"|(?:flags?|features?|featureFlags?|toggles?|gates?)\s*(?:\[\s*[\"'`](?P<n4>[A-Za-z0-9_.\-]{3,60})[\"'`]\s*\]|\.(?P<n5>[A-Za-z_][\w]{2,50})))")
# capture the first present named group
_FLAG_GROUPS = ("n", "n2", "n3", "n4", "n5")
COMMENT_RE = re.compile(r"/\*(.*?)\*/|(?://[ \t]?(.*)$)", re.S | re.M)
COMMENT_HOT = re.compile(r"(?i)\b(?:TODO|FIXME|XXX|HACK|BUG|NOTE|WARNING|DEPRECATED|REMOVE|TEMP|TEMPORARY|WORKAROUND|"
                         r"insecure|vulnerab|security|do ?not|don't|hardcod|backdoor|bypass|disable[d]?|"
                         r"legacy|old|unused|internal|secret|password|token|api[_ ]?key|credential|private|"
                         r"admin|debug|test(?:ing)? only|for now|should (?:be|not)|not (?:yet )?(?:done|implemented|safe)|"
                         r"review|audit|refactor|broken|dangerous|unsafe|dirty|quick fix|placeholder)\b")
COMMENT_SKIP = re.compile(r"(?i)copyright|\(c\)\s*\d|license|licensed under|all rights reserved|permission is hereby|"
                          r"@license|eslint|prettier|webpack|sourceMappingURL|jshint|tslint|istanbul ignore|"
                          r"@flow|use strict|polyfill|\bMIT\b|Apache License|BSD|GPL|terms and conditions")
VULN_LIB_FALLBACK = [  # a minimal retire-less check so some result exists without node
    ("jQuery", r"jquery[.-]?(\d+\.\d+\.\d+)", lambda v: v < (3, 5, 0), "XSS/prototype issues fixed in 3.5.0 (CVE-2020-11022/11023); older still have selector XSS"),
    ("AngularJS", r"angular(?:js)?[^\n]{0,40}?v?(1\.\d+\.\d+)", lambda v: True, "AngularJS 1.x is end-of-life; client-side template injection sandbox is not a security boundary"),
    ("Lodash", r"lodash[^\n]{0,40}?(\d+\.\d+\.\d+)", lambda v: v < (4, 17, 21), "prototype pollution fixed in 4.17.21 (CVE-2020-8203 etc.)"),
    ("Moment.js", r"moment[^\n]{0,40}?(\d+\.\d+\.\d+)", lambda v: v < (2, 29, 4), "path traversal/ReDoS fixed in 2.29.4"),
    ("Bootstrap", r"bootstrap[^\n]{0,40}?v?(\d+\.\d+\.\d+)", lambda v: v < (4, 3, 1), "XSS in data-* attributes fixed in 3.4.1/4.3.1"),
    ("DOMPurify", r"dompurify[^\n]{0,40}?(\d+\.\d+\.\d+)", lambda v: v < (3, 1, 3), "mXSS bypasses fixed in various 2.x/3.x; keep current"),
]

# --------------------------------------------------------------------- tech
TECH = [
    # (name, category, regex, version regex or None)
    ("React", "Framework", r"react-dom|__REACT_DEVTOOLS_GLOBAL_HOOK__|createElement\(|react\.production|jsx-runtime", r"(?:react|React)[^\n]{0,60}?version\s*[:=]\s*[\"'](\d+\.\d+\.\d+)|[\"'](1[5-9]\.\d+\.\d+)[\"']\s*;[^\n]{0,40}__REACT_DEVTOOLS"),
    ("Next.js", "Framework", r"__NEXT_DATA__|/_next/static|next/dist|__next_f|__N_SSP", r"next[\"']?\s*[:,]\s*[\"']?version[\"']?\s*[:=]\s*[\"'](\d+\.\d+\.\d+)"),
    ("Vue", "Framework", r"__VUE__|Vue\.component|createApp\(|vue-router|__vue_app__|\bv-if\b", r"Vue[^\n]{0,40}?version\s*[:=]\s*[\"'](\d+\.\d+\.\d+)"),
    ("Nuxt", "Framework", r"__NUXT__|/_nuxt/|\$nuxt", None),
    ("Angular", "Framework", r"ng-version|@angular/core|ɵɵdefineComponent|platformBrowser|ngZone", r"@angular/core[^\n]{0,80}?(\d+\.\d+\.\d+)|new\s+\w+\.Version\([\"'](\d+\.\d+\.\d+)[\"']\)"),
    ("AngularJS (1.x)", "Framework", r"angular\.module\(|ng-app|\$scope\b|\$rootScope|angular\.element", r"full\s*:\s*[\"'](1\.\d+\.\d+)[\"']|AngularJS v(1\.\d+\.\d+)"),
    ("Svelte / SvelteKit", "Framework", r"__svelte|svelte/internal|_app/immutable|__sveltekit", None),
    ("Remix", "Framework", r"__remixContext|__remixManifest", None),
    ("Astro", "Framework", r"astro-island|/_astro/", None),
    ("Ember", "Framework", r"Ember\.Application|ember-source|__ember", None),
    ("Backbone", "Framework", r"Backbone\.(?:Model|View|Router)", r"Backbone\.VERSION\s*=\s*[\"'](\d+\.\d+\.\d+)"),
    ("jQuery", "Library", r"jQuery\.fn|jquery:\s*[\"']|\$\.ajax\(|jQuery v\d", r"jQuery v(\d+\.\d+\.\d+)|jquery\s*:\s*[\"'](\d+\.\d+\.\d+)"),
    ("Lodash", "Library", r"lodash\.com|__lodash_hash_undefined__", r"lodash[^\n]{0,60}?VERSION\s*=\s*[\"'](\d+\.\d+\.\d+)"),
    ("Moment.js", "Library", r"moment\.version|_isAMomentObject", r"moment\.version\s*=\s*[\"'](\d+\.\d+\.\d+)"),
    ("DOMPurify", "Security library", r"DOMPurify|dompurify", r"DOMPurify[^\n]{0,60}?version\s*=\s*[\"'](\d+\.\d+\.\d+)"),
    ("Bootstrap", "UI", r"bootstrap\.bundle|data-bs-toggle|Bootstrap v\d", r"Bootstrap v(\d+\.\d+\.\d+)"),
    ("Material UI", "UI", r"MuiButton|@mui/material|makeStyles", None),
    ("Tailwind CSS", "UI", r"tailwindcss|--tw-", None),
    ("webpack", "Bundler", r"__webpack_require__|webpackChunk|webpackJsonp", None),
    ("Vite", "Bundler", r"__vite__mapDeps|__vitePreload|/@vite/|import\.meta\.env", None),
    ("Rollup", "Bundler", r"Object\.freeze\(\{__proto__:null,\[Symbol\.toStringTag\]", None),
    ("Parcel", "Bundler", r"parcelRequire", None),
    ("Turbopack", "Bundler", r"TURBOPACK|__turbopack", None),
    ("Redux", "State", r"redux|@@redux/INIT|__REDUX_DEVTOOLS_EXTENSION__", None),
    ("MobX", "State", r"mobx|__mobxGlobals", None),
    ("Pinia / Vuex", "State", r"pinia|vuex|__vuex__", None),
    ("TanStack Query / SWR", "Data", r"react-query|@tanstack/query|QueryClient|useSWR", None),
    ("axios", "HTTP client", r"axios\.(?:create|get|post|defaults)|isAxiosError|AxiosError", r"axios/(\d+\.\d+\.\d+)|VERSION\s*=\s*[\"'](\d+\.\d+\.\d+)[\"'][^\n]{0,200}axios"),
    ("GraphQL", "API style", r"/graphql|__typename|gql`|graphql-tag|\bquery\s+\w+\s*[({]", None),
    ("Apollo Client", "API style", r"ApolloClient|apollo-client|@apollo/client|__APOLLO_STATE__", None),
    ("Relay / urql", "API style", r"relay-runtime|RelayModernEnvironment|urql", None),
    ("tRPC", "API style", r"@trpc/|trpc\.[a-z]+\.[a-zA-Z]+\.(?:useQuery|useMutation|query|mutate)|/trpc/", None),
    ("gRPC-Web / protobuf", "API style", r"grpc-web|application/grpc|protobufjs|jspb\.Message", None),
    ("Socket.IO", "Realtime", r"socket\.io|engine\.io|io\.connect\(", None),
    ("SignalR", "Realtime", r"signalr|HubConnectionBuilder", None),
    ("Pusher / Ably", "Realtime", r"pusher\.com|Pusher\(|ably\.io|Ably\.Realtime", None),
    ("Auth0", "Auth", r"auth0\.com|auth0-js|@auth0/|Auth0Client", None),
    ("Okta", "Auth", r"okta\.com|oktapreview|OktaAuth", None),
    ("AWS Cognito / Amplify", "Auth", r"cognito-idp|amazoncognito|aws-amplify|CognitoUser|userPoolId", None),
    ("Firebase", "Backend service", r"firebaseapp\.com|firebaseio\.com|firebase\.initializeApp|initializeApp\(|firebasestorage", None),
    ("Supabase", "Backend service", r"supabase\.co|createClient\([^)]{0,80}supabase|@supabase/", None),
    ("Microsoft MSAL / Entra", "Auth", r"msal|login\.microsoftonline\.com|PublicClientApplication", None),
    ("Keycloak", "Auth", r"keycloak|/auth/realms/|/realms/[\w-]+/protocol/openid-connect", None),
    ("Clerk", "Auth", r"clerk\.(?:com|dev|accounts)|@clerk/", None),
    ("OAuth / OIDC", "Auth", r"oidc-client|openid-configuration|response_type=|code_challenge|/oauth2?/(?:authorize|token)", None),
    ("JWT handling", "Auth", r"jwt-decode|jwtDecode|jsonwebtoken|\.split\([\"']\.[\"']\)\[1\]", None),
    ("AWS (S3 / API Gateway / AppSync)", "Cloud", r"amazonaws\.com|execute-api|appsync-api|aws-sdk|AWS\.config", None),
    ("Google Cloud / Maps", "Cloud", r"googleapis\.com|storage\.googleapis|maps\.google|cloudfunctions\.net|run\.app", None),
    ("Azure", "Cloud", r"azurewebsites\.net|blob\.core\.windows\.net|azure-api\.net|azureedge\.net|applicationinsights", None),
    ("Cloudflare", "Cloud", r"cdn-cgi|cloudflareinsights|workers\.dev|pages\.dev|turnstile", None),
    ("Vercel", "Hosting", r"vercel\.app|_vercel/|vercel-insights|__vercel", None),
    ("Netlify", "Hosting", r"netlify\.app|\.netlify/functions|netlify-identity", None),
    ("Algolia", "Search", r"algolia\.net|algolianet\.com|algoliasearch", None),
    ("Elasticsearch", "Search", r"_search\?|elasticsearch|/_msearch", None),
    ("Stripe", "Payments", r"js\.stripe\.com|Stripe\(|pk_(?:live|test)_", None),
    ("PayPal / Braintree", "Payments", r"paypal\.com/sdk|braintree|paypalobjects", None),
    ("Sentry", "Monitoring", r"sentry\.io|Sentry\.init|@sentry/|sentry_key", None),
    ("Datadog RUM", "Monitoring", r"datadoghq|DD_RUM|datadog-rum", None),
    ("New Relic", "Monitoring", r"newrelic|NREUM|nr-data\.net", None),
    ("LogRocket / FullStory / Hotjar", "Session replay", r"logrocket|fullstory|hotjar|_hjSettings|clarity\.ms", None),
    ("Google Analytics / GTM", "Analytics", r"googletagmanager|google-analytics|gtag\(|GTM-[A-Z0-9]{4,}|G-[A-Z0-9]{8,}", None),
    ("Segment / Amplitude / Mixpanel", "Analytics", r"segment\.(?:com|io)|analytics\.track|amplitude|mixpanel", None),
    ("LaunchDarkly / feature flags", "Feature flags", r"launchdarkly|LDClient|split\.io|unleash|growthbook|optimizely|featureFlags?\b", None),
    ("Intercom / Zendesk / Drift", "Support widget", r"intercom|zendesk|zdassets|drift\.com|crisp\.chat|hubspot", None),
    ("reCAPTCHA / hCaptcha", "Anti-bot", r"recaptcha|hcaptcha|grecaptcha", None),
    ("WordPress", "CMS", r"wp-content|wp-includes|wp-json|wpApiSettings|admin-ajax\.php", None),
    ("Shopify", "CMS / commerce", r"cdn\.shopify\.com|Shopify\.(?:shop|theme|routes)|myshopify\.com", None),
    ("Drupal", "CMS", r"drupalSettings|Drupal\.behaviors|/sites/default/files", None),
    ("Contentful / Sanity / Strapi", "Headless CMS", r"contentful\.com|cdn\.sanity\.io|sanity\.io|strapi", None),
    ("Salesforce", "Platform", r"force\.com|salesforce\.com|lightning|aura\.(?:context|token)|visualforce", None),
    ("Service worker / PWA", "Platform", r"serviceWorker\.register|workbox", None),
    ("WebAssembly", "Platform", r"WebAssembly\.(?:instantiate|compile)|\.wasm[\"'`]", None),
    ("TypeScript (from sourcemaps)", "Language", r"__esDecorate|tslib|__awaiter|__decorate\(", None),
    ("i18n (i18next / react-intl)", "Library", r"i18next|react-intl|vue-i18n|formatMessage", None),
]
TECH = [(n, c, re.compile(r), re.compile(v) if v else None) for n, c, r, v in TECH]


# ----------------------------------------------------------------- analysis
class Analyzer:
    def __init__(self, ws: Workspace, use_jsluice: bool = True):
        self.ws = ws
        self.host = (ws.meta.get("host") or "").lower()
        self.site = registrable(self.host)
        self.scheme_host = "https://" + self.host
        self.endpoints: dict[str, dict] = {}
        self.params: dict[str, dict] = {}
        self.secrets: list[dict] = []
        self.sinks: list[dict] = []
        self.graphql: dict[str, dict] = {}
        self.realtime: dict[str, dict] = {}
        self.tech: dict[str, dict] = {}
        self.hosts: dict[str, dict] = {}
        self.files: list[dict] = []
        self.admin: list[dict] = []
        self.flags: dict[str, dict] = {}
        self.comments: list[dict] = []
        self.use_jsluice = use_jsluice and shutil.which("jsluice")
        self.seen_secret = set()
        self.seen_flag = set()

    # ---- endpoint bookkeeping
    def clean(self, raw: str) -> str | None:
        u = raw.strip()
        u = TPL_RE.sub(tpl_name, u)
        u = re.sub(r"\bEXPR\b", "{x}", u)
        u = u.replace("\\/", "/").replace("\\u002F", "/").replace("\\x2f", "/").replace("&amp;", "&")
        if len(u) < 2 or len(u) > 400 or " " in u or "\\" in u:
            return None
        if MIME_RE.match(u) or NOISE_PATH.match(u):
            return None
        if u.startswith(("data:", "javascript:", "blob:", "about:", "mailto:", "tel:", "#")):
            return None
        if re.search(r"[<>^|]|\*\*|\$\{|&&|\|\||==|=>|\)\(|;\s*$", u):
            return None
        if u.count("{") != u.count("}") or u.count("(") != u.count(")"):
            return None
        if re.fullmatch(r"[\W\d_{}x]+", u):
            return None
        if not re.search(r"[A-Za-z]{2}", u):
            return None
        return u

    def add_endpoint(self, raw: str, f: dict, line: int, col: int, via: str, method: str = "",
                     ctx: str = "", confidence: str = "medium", base: str | None = None,
                     forced_cat: str | None = None, query_params=(), body_params=(), headers=()):
        u = self.clean(raw)
        if not u:
            return None
        vendor = f.get("vendor")
        absolute = None
        if re.match(r"^(?:https?|wss?):\/\/", u):
            absolute = u
        elif u.startswith("//"):
            absolute = "https:" + u
        host = ""
        if absolute:
            try:
                sp = urllib.parse.urlsplit(absolute)
            except ValueError:
                return None
            host = sp.netloc.lower()
            if not host or "{" in host.split(".")[-1] or NOISE_HOST.search(host.split(":")[0]):
                return None
            path, query = sp.path or "/", sp.query
            first = registrable(host) == self.site
        else:
            if vendor and via in ("string", "jsluice:stringLiteral") and not API_HINT.search(u):
                return None       # stray strings inside libraries are noise
            p, _, query = u.partition("?")
            path = p.split("#")[0]
            first = True
        if STATIC_EXT.search(path) and forced_cat != "route":
            cat = "asset"
        elif forced_cat:
            cat = forced_cat
        elif not first:
            cat = "external"
        elif method or via.startswith(("call", "fetch", "xhr", "jsluice:fetch", "jsluice:XMLHttpRequest",
                                       "jsluice:$", "jsluice:jQuery", "observed", "form")) or API_HINT.search(u):
            cat = "api"
        else:
            cat = "path"
        if cat == "asset":
            return None
        if cat == "path" and not u.startswith(("/", ".", "http")):
            if not re.search(r"/.+/|\?|\.\w{2,5}$", u) or confidence == "low" and vendor:
                confidence = "low"
        key_path = path if absolute is None else f"{sp.scheme}://{host}{path}"
        if absolute is None and not path.startswith(("/", ".")) and cat != "route":
            key_path = path
        key = key_path.rstrip("/") or "/"
        ep = self.endpoints.get(key)
        if not ep:
            ep = self.endpoints[key] = {
                "key": key, "url": key_path, "host": host if absolute else "", "first_party": first,
                "category": cat, "methods": [], "query_params": [], "body_params": [], "headers": [],
                "sources": [], "kinds": [], "confidence": confidence, "content_types": []}
        rank = {"api": 4, "route": 3, "path": 2, "external": 1}
        if rank.get(cat, 0) > rank.get(ep["category"], 0):
            ep["category"] = cat
        if {"low": 0, "medium": 1, "high": 2}[confidence] > {"low": 0, "medium": 1, "high": 2}[ep["confidence"]]:
            ep["confidence"] = confidence
        m = (method or "").upper()
        if m in HTTP_METHODS and m not in ep["methods"]:
            ep["methods"].append(m)
        qp = [k for k, _ in urllib.parse.parse_qsl(query, keep_blank_values=True)] if query else []
        for name in list(qp) + list(query_params):
            self.add_param(name, "query", ep, f, line)
        for name in body_params:
            self.add_param(name, "body", ep, f, line)
        for h in headers:
            if h not in ep["headers"]:
                ep["headers"].append(h)
        if f["kind"] not in ep["kinds"]:
            ep["kinds"].append(f["kind"])
        if len(ep["sources"]) < 12:
            ep["sources"].append({"file": f["id"], "line": line, "col": col, "via": via, "ctx": ctx[:300]})
        if host:
            h = self.hosts.setdefault(host, {"host": host, "first_party": first, "count": 0, "files": []})
            h["count"] += 1
            if f["id"] not in h["files"] and len(h["files"]) < 8:
                h["files"].append(f["id"])
        return ep

    def add_param(self, name: str, where: str, ep: dict | None, f: dict, line: int):
        name = (name or "").strip()
        if not name or len(name) > 60 or not re.match(r"^[A-Za-z_$\[][\w$.\[\]-]*$", name) or name in ("EXPR", "x"):
            return
        if ep is not None:
            lst = ep["query_params" if where in ("query", "form-get") else "body_params"]
            if name not in lst:
                lst.append(name)
        p = self.params.setdefault(name, {"name": name, "where": [], "endpoints": [], "files": [], "count": 0})
        p["count"] += 1
        if where not in p["where"]:
            p["where"].append(where)
        if ep is not None and ep["key"] not in p["endpoints"] and len(p["endpoints"]) < 40:
            p["endpoints"].append(ep["key"])
        if f["id"] not in p["files"] and len(p["files"]) < 10:
            p["files"].append(f["id"])

    # ---- per-file passes
    def scan_file(self, f: dict):
        # read the beautified copy when there is one, so line numbers point at
        # something a human can actually read in the report.
        raw = read_text(self.ws.root / (f.get("pretty") or f["path"]))
        text = TPL_RE.sub(tpl_name, raw)
        starts = line_starts(text)

        def near(off, before=60, after=420):
            return text[max(0, off - before): off + after]

        def harvest(ep, window, line):
            if not ep:
                return
            for bm in BODY_OBJ.finditer(window):
                kind = "query" if re.match(r"(?:params|query)\s*:", bm.group(0)) else "body"
                for k in OBJ_KEY.findall(bm.group("o")):
                    self.add_param(k, kind, ep, f, line)
            for h in HEADER_KV.findall(window):
                if h not in ep["headers"]:
                    ep["headers"].append(h)

        claimed = set()
        for m in XHR_RE.finditer(text):
            ln, col = pos_of(starts, m.start("u"))
            ep = self.add_endpoint(m.group("u"), f, ln, col, "xhr.open", m.group("m"), snippet(text, m.start(), m.end()), "high")
            harvest(ep, near(m.end()), ln)
            claimed.add(m.start("u"))
        for m in FETCH_RE.finditer(text):
            ln, col = pos_of(starts, m.start("u"))
            win = near(m.end(), 0)
            mm = METHOD_NEAR.search(win[:300])
            ep = self.add_endpoint(m.group("u"), f, ln, col, "fetch", mm.group(1) if mm else "GET",
                                   snippet(text, m.start(), m.end()), "high")
            harvest(ep, win[:400], ln)
            claimed.add(m.start("u"))
        for m in CALL_RE.finditer(text):
            verb = m.group("m").lower()
            obj = m.group("obj")
            u = m.group("u")
            # .get("name") on Maps / headers / params is not HTTP: require a URL-ish argument
            if not re.search(r"^(?:https?:)?/|/|\?|\.(?:json|php|aspx?)$", u):
                continue
            if re.search(r"(?:^|\.)(?:headers|searchParams|params|map|cache|storage|cookies?|formData|attributes|"
                         r"classList|dataset|localStorage|sessionStorage|store|registry|injector|route)$", obj, re.I):
                continue
            method = {"getjson": "GET", "load": "GET", "ajax": "", "request": ""}.get(verb, verb.upper())
            win = near(m.end(), 0)
            if not method:
                mm = METHOD_NEAR.search(win[:300])
                method = mm.group(1) if mm else ""
            ln, col = pos_of(starts, m.start("u"))
            ep = self.add_endpoint(u, f, ln, col, f"call:{(obj + '.' if obj else '')[-30:]}{verb}", method,
                                   snippet(text, m.start(), m.end()), "high")
            harvest(ep, win[:400], ln)
            claimed.add(m.start("u"))
        for m in URLKEY_RE.finditer(text):
            if m.start("u") in claimed:
                continue
            u = m.group("u")
            if not re.search(r"/|\?", u):
                continue
            win = near(m.start(), 250, 400)
            mm = METHOD_NEAR.search(win)
            ln, col = pos_of(starts, m.start("u"))
            is_route = m.group(0).startswith(("path", "route"))
            ep = self.add_endpoint(u, f, ln, col, "assign:" + m.group(0).split(":")[0].split("=")[0].strip()[:12],
                                   mm.group(1) if (mm and not is_route) else "", snippet(text, m.start(), m.end()),
                                   "medium", forced_cat=None)
            if mm and not is_route:
                harvest(ep, win, ln)
            claimed.add(m.start("u"))
        for rx, via in ((ROUTE_RE, "router-config"), (JSX_ROUTE_RE, "jsx-route"), (NAV_RE, "navigate")):
            for m in rx.finditer(text):
                u = m.group("u")
                if via == "router-config":
                    if not u or u in ("**", "*"):
                        continue
                    if not u.startswith("/"):
                        u = "/" + u
                ln, col = pos_of(starts, m.start("u"))
                self.add_endpoint(u, f, ln, col, via, "", snippet(text, m.start(), m.end()), "high",
                                  forced_cat="route")
                claimed.add(m.start("u"))
        for m in WS_RE.finditer(text):
            ln, col = pos_of(starts, m.start("u"))
            u = self.clean(m.group("u"))
            if u:
                r = self.realtime.setdefault(u, {"url": u, "type": m.group("k"), "sources": [], "kinds": []})
                r["sources"].append({"file": f["id"], "line": ln, "col": col, "ctx": snippet(text, m.start(), m.end())})
                if f["kind"] not in r["kinds"]:
                    r["kinds"].append(f["kind"])
        for m in re.finditer(r"[\"'`](wss?://[^\"'`\s\\]{3,300})[\"'`]", text):
            u = self.clean(m.group(1))
            if u and u not in self.realtime:
                ln, col = pos_of(starts, m.start(1))
                self.realtime[u] = {"url": u, "type": "WebSocket URL", "kinds": [f["kind"]],
                                    "sources": [{"file": f["id"], "line": ln, "col": col, "ctx": snippet(text, m.start(), m.end())}]}
        for m in GQL_RE.finditer(text):
            name = m.group("n")
            if name in ("function", "return", "typeof", "string", "selector") or f.get("vendor"):
                continue
            # confirm it sits inside a string/template, not ordinary code
            pre = text[max(0, m.start() - 3): m.start()]
            if not re.search(r"[\"'`\n]\s*$|^\s*$", pre) and "gql" not in text[max(0, m.start() - 12): m.start()]:
                continue
            ln, col = pos_of(starts, m.start())
            g = self.graphql.setdefault(f"{m.group('k')} {name}", {
                "type": m.group("k"), "name": name, "variables": [], "sources": [], "kinds": [], "body": ""})
            for v in re.findall(r"\$([A-Za-z_]\w*)\s*:\s*([\[\]\w!]+)", m.group("a") or ""):
                if list(v) not in g["variables"]:
                    g["variables"].append(list(v))
            if not g["body"]:
                g["body"] = re.sub(r"\s+", " ", raw[m.start(): m.start() + 700].split("`")[0].split('"')[0])[:600] \
                    if text is raw else re.sub(r"\s+", " ", text[m.start(): m.start() + 700].split("`")[0])[:600]
            if len(g["sources"]) < 5:
                g["sources"].append({"file": f["id"], "line": ln, "col": col})
            if f["kind"] not in g["kinds"]:
                g["kinds"].append(f["kind"])
        # generic string literals last, at lower confidence
        for m in STR_URL_RE.finditer(text):
            if m.start(1) in claimed:
                continue
            u = m.group(1)
            ln, col = pos_of(starts, m.start(1))
            conf = "medium" if u.startswith(("/", "http", "//", "ws")) else "low"
            self.add_endpoint(u, f, ln, col, "string", "", snippet(text, m.start(), m.end(), 60), conf)
        # loose parameter names
        if not f.get("vendor"):
            for m in SEARCHPARAM.finditer(text):
                self.add_param(m.group(1), "query", None, f, pos_of(starts, m.start())[0])
            for m in FORMDATA.finditer(text):
                if re.search(r"(?i)form|fd|data|body|payload|params", text[max(0, m.start() - 30): m.start()]):
                    self.add_param(m.group(1), "body", None, f, pos_of(starts, m.start())[0])
        self.scan_secrets(f, raw)
        self.scan_sinks(f, text, starts)
        self.scan_tech(f, raw)
        self.scan_admin_flags_comments(f, raw, starts)

    def scan_secrets(self, f: dict, raw: str):
        starts = line_starts(raw)
        vendor = f.get("vendor")
        for name, sev, rx in SECRET_PATTERNS:
            if vendor and sev in ("info", "low"):
                continue
            for m in rx.finditer(raw):
                val = m.group(1)
                if name == "Internal IP address" and re.search(r"[\d.]{3}\.\d+\.\d+\.\d+\.\d|version|\bv\d", snippet(raw, m.start(), m.end(), 20)):
                    continue
                if name in ("Twilio API key", "Twilio account SID", "Mailchimp API key", "Mailgun API key") and \
                        not re.search(r"(?i)twilio|mailchimp|mailgun|api|key|sid|token", snippet(raw, m.start(), m.end(), 80)):
                    continue
                if name == "OpenAI API key" and (entropy(val) < 3.5 or re.search(r"sk-[a-z]+-[a-z]+-", val)):
                    continue
                self.add_secret(name, sev, val, f, raw, starts, m.start(1), m.end(1), "pattern")
        if vendor:
            return
        for m in GENERIC_SECRET.finditer(raw):
            key, val = m.group(1), m.group(2)
            if PLACEHOLDER.search(val) or len(set(val)) < 6 or entropy(val) < 3.2:
                continue
            if re.search(r"^(?:https?:|/|\.|#|data:)|\.(?:js|json|html|png|svg)$|[(){}<>]|\s", val):
                continue
            if re.search(r"(?i)token(?:s|ize|izer|type|_type|url|uri|endpoint|name|key|field|header|prefix|expir)|"
                         r"password(?:field|input|label|placeholder|hint|error|reset|strength|rule|policy|min|max|confirm)|"
                         r"secret(?:name|label|field)|keyboard|keyword|keyframe|keypress|keydown|keyup|"
                         r"public[_-]?key|sitekey|site_key|recaptcha", key):
                continue
            self.add_secret(f"Generic secret assignment ({key[-40:]})", "medium", val, f, raw, starts,
                            m.start(2), m.end(2), "generic")

    def add_secret(self, kind, sev, val, f, raw, starts, s, e, via, context=None):
        k = (kind.split(" (")[0], val)
        if k in self.seen_secret:
            for sec in self.secrets:
                if sec["kind"].split(" (")[0] == k[0] and sec["value"] == val and len(sec["also_in"]) < 10 \
                        and f["id"] not in sec["also_in"] and f["id"] != sec["file"]:
                    sec["also_in"].append(f["id"])
            return
        self.seen_secret.add(k)
        ln, col = pos_of(starts, s) if starts else (0, 0)
        self.secrets.append({"kind": kind, "severity": sev, "value": val[:300], "file": f["id"], "line": ln, "col": col,
                             "file_kind": f["kind"], "via": via, "entropy": round(entropy(val), 2),
                             "context": context or (snippet(raw, s, e, 110) if raw else ""), "also_in": []})

    def scan_sinks(self, f: dict, text: str, starts: list[int]):
        per = Counter()
        for sid, cat, sev, rx, why in SINKS:
            for m in rx.finditer(text):
                per[sid] += 1
                if per[sid] > (4 if f.get("vendor") else 40):
                    break
                ctx = snippet(text, m.start(), m.end(), 160)
                src = sorted(set(SOURCES.findall(text[max(0, m.start() - 500): m.end() + 500])))[:6]
                note = ""
                if sid == "postMessage listener":
                    body = text[m.start(): m.start() + 1500]
                    if not re.search(r"\.origin\b", body):
                        note = "no .origin check seen within the handler"
                        src = src or ["event.data"]
                    else:
                        note = "origin is referenced - verify the comparison is strict"
                ln, col = pos_of(starts, m.start())
                tainted = bool(src) and sid not in ("cookie write", "token in web storage")
                self.sinks.append({"sink": sid, "category": cat, "severity": sev, "why": why, "file": f["id"],
                                   "file_kind": f["kind"], "vendor": bool(f.get("vendor")), "line": ln, "col": col,
                                   "context": ctx, "sources_nearby": src, "note": note,
                                   "priority": ("high" if tainted and sev == "high" else
                                                "medium" if tainted or sev == "high" else "low")
                                   if not f.get("vendor") else "library"})

    def scan_admin_flags_comments(self, f: dict, raw: str, starts: list[int]):
        vendor = f.get("vendor")
        if not vendor:
            for m in ADMIN_RE.finditer(raw):
                frag = m.group(0)
                if re.search(r"(?i)administrator@|admin\.(?:css|js|png|svg)|adminer|badmin|/gadmin", frag):
                    continue
                ln, col = pos_of(starts, m.start())
                self.admin.append({"match": frag[:80], "file": f["id"], "file_kind": f["kind"],
                                   "line": ln, "col": col, "context": snippet(raw, m.start(), m.end(), 110)})
                if len(self.admin) > 400:
                    break
            for m in FLAG_RE.finditer(raw):
                name = next((m.group(g) for g in _FLAG_GROUPS if m.group(g)), None)
                if not name or len(name) < 3 or name.lower() in ("true", "false", "enabled", "disabled", "default", "value", "key", "name", "type", "features", "flags", "toggle"):
                    continue
                k = name.lower()
                if k in self.seen_flag and len(self.flags.get(name, {}).get("files", [])) > 4:
                    continue
                self.seen_flag.add(k)
                ln, col = pos_of(starts, m.start())
                fl = self.flags.setdefault(name, {"name": name, "files": [], "samples": [], "count": 0})
                fl["count"] += 1
                if f["id"] not in fl["files"] and len(fl["files"]) < 8:
                    fl["files"].append(f["id"])
                if len(fl["samples"]) < 3:
                    fl["samples"].append({"file": f["id"], "line": ln, "context": snippet(raw, m.start(), m.end(), 90)})
                if len(self.flags) > 600:
                    break
        # interesting comments (skip license/vendor boilerplate)
        limit = 2 if vendor else 60
        got = 0
        for m in COMMENT_RE.finditer(raw):
            if got >= limit:
                break
            body = (m.group(1) or m.group(2) or "").strip()
            if len(body) < 8 or len(body) > 1500 or not COMMENT_HOT.search(body) or COMMENT_SKIP.search(body):
                continue
            if re.match(r"^[=*\-#/\s]+$", body) or body.count("*") > len(body) // 3:
                continue
            got += 1
            ln, col = pos_of(starts, m.start())
            self.comments.append({"text": re.sub(r"\s+", " ", body)[:400], "file": f["id"], "file_kind": f["kind"],
                                  "line": ln, "source": "code"})

    def scan_tech(self, f: dict, raw: str):
        for name, cat, rx, vrx in TECH:
            ms = rx.findall(raw)
            if not ms:
                continue
            t = self.tech.setdefault(name, {"name": name, "category": cat, "hits": 0, "files": [], "versions": [],
                                            "evidence": []})
            t["hits"] += len(ms)
            if f["id"] not in t["files"] and len(t["files"]) < 8:
                t["files"].append(f["id"])
            if len(t["evidence"]) < 3:
                m = rx.search(raw)
                t["evidence"].append(snippet(raw, m.start(), m.end(), 40)[:140])
            if vrx:
                for vm in vrx.finditer(raw):
                    v = next((g for g in vm.groups() if g), None)
                    if v and v not in t["versions"] and len(t["versions"]) < 4:
                        t["versions"].append(v)

    # ---- jsluice
    def run_jsluice(self, files: list[dict]):
        if not self.use_jsluice:
            print("jsluice: not found on PATH - skipping the AST pass (go install github.com/BishopFox/jsluice/cmd/jsluice@latest)")
            return
        by_path = {str((self.ws.root / f["path"]).resolve()).lower(): f for f in files}
        listing = "\n".join(str((self.ws.root / f["path"]).resolve()) for f in files if f["size"] < 12_000_000)
        for mode in ("urls", "secrets"):
            try:
                r = subprocess.run(["jsluice", mode, "-c", "6"], input=listing, capture_output=True, text=True,
                                   timeout=900, encoding="utf-8", errors="replace")
            except Exception as e:  # noqa: BLE001
                print(f"jsluice {mode}: failed ({e})")
                continue
            n = 0
            for ln in r.stdout.splitlines():
                try:
                    j = json.loads(ln)
                except Exception:  # noqa: BLE001
                    continue
                f = by_path.get(str(Path(j.get("filename", "")).resolve()).lower())
                if not f:
                    continue
                n += 1
                if mode == "urls":
                    typ = j.get("type", "")
                    if len(typ) > 40 or "(" in typ:
                        typ = "call"
                    conf = "medium" if typ == "stringLiteral" else "high"
                    hdrs = list((j.get("headers") or {}).keys())
                    ep = self.add_endpoint(j.get("url", ""), f, 0, 0, "jsluice:" + typ, j.get("method", ""),
                                           "", conf, query_params=j.get("queryParams") or [],
                                           body_params=j.get("bodyParams") or [], headers=hdrs)
                    if ep and j.get("contentType") and j["contentType"] not in ep["content_types"]:
                        ep["content_types"].append(j["contentType"])
                else:
                    data = j.get("data")
                    val = json.dumps(data) if not isinstance(data, str) else data
                    self.add_secret("jsluice: " + j.get("kind", "secret"), j.get("severity", "info"), val, f,
                                    "", [], 0, 0, "jsluice",
                                    context=json.dumps(j.get("context"))[:300] if j.get("context") else "")
            print(f"jsluice {mode}: {n} matches")

    # ---- vulnerable libraries
    def run_retire(self, files: list[dict]) -> list[dict]:
        out: list[dict] = []
        if shutil.which("retire"):
            jsdir = self.ws.root / "js"
            try:
                r = subprocess.run(["retire", "--path", str(jsdir), "--outputformat", "json", "--exitwith", "0"],
                                   capture_output=True, text=True, timeout=600, encoding="utf-8", errors="replace",
                                   shell=(sys.platform == "win32"))
                data = json.loads(r.stdout or "{}")
                by_path = {str((self.ws.root / f["path"]).resolve()).lower(): f for f in files}
                for item in (data.get("data") or data if isinstance(data, list) else data.get("data", [])):
                    fid = by_path.get(str(Path(item.get("file", "")).resolve()).lower(), {}).get("id")
                    for res in item.get("results", []):
                        for v in res.get("vulnerabilities", []) or [{}]:
                            out.append({"component": res.get("component"), "version": res.get("version"),
                                        "severity": (v.get("severity") or "unknown"),
                                        "identifiers": v.get("identifiers", {}),
                                        "info": (v.get("info") or [])[:3], "file": fid, "source": "retire.js"})
                if out or r.returncode == 0:
                    return out
            except Exception as e:  # noqa: BLE001
                print(f"retire.js: could not run ({str(e)[:120]}) - using the built-in fallback check")
        else:
            print("retire.js: not installed (npm i -g retire) - using a small built-in version check instead")
        # fallback
        seen = set()
        for f in files:
            if f["kind"] == "source":
                continue
            raw = read_text(self.ws.root / f["path"])[:200000]
            for comp, rx, bad, why in VULN_LIB_FALLBACK:
                m = re.search(rx, raw, re.I)
                if not m:
                    continue
                try:
                    ver = tuple(int(x) for x in m.group(1).split("."))
                except Exception:  # noqa: BLE001
                    continue
                if bad(ver) and (comp, m.group(1)) not in seen:
                    seen.add((comp, m.group(1)))
                    out.append({"component": comp, "version": m.group(1), "severity": "medium",
                                "identifiers": {}, "info": [why], "file": f["id"], "source": "builtin"})
        return out

    # ---- non-JS inputs
    def add_external_inputs(self):
        pseudo = lambda i, k: {"id": i, "kind": k, "vendor": False}  # noqa: E731
        fobs = pseudo("browser-observed", "observed")
        for o in self.ws.read_json("observed.json", []):
            ep = self.add_endpoint(o["url"], fobs, 0, 0, "observed:" + (o.get("via") or "browser"),
                                   o.get("method") or "GET", "seen on " + (o.get("page") or "network log"), "high",
                                   body_params=o.get("body_params") or [], headers=o.get("header_names") or [])
            if ep and o.get("content_type") and o["content_type"] not in ep["content_types"]:
                ep["content_types"].append(o["content_type"])
        fform = pseudo("html-forms", "form")
        fpage = pseudo("crawled-pages", "page")
        for url, pg in self.ws.read_json("pages.json", {}).items():
            self.add_endpoint(url, fpage, 0, 0, "page", "", "crawled page", "high", forced_cat="route")
            for fm in pg.get("forms", []):
                where = "body" if fm.get("method", "GET") != "GET" else "query"
                self.add_endpoint(fm["action"], fform, 0, 0, "form", fm.get("method", "GET"), "form on " + url, "high",
                                  query_params=fm["inputs"] if where == "query" else [],
                                  body_params=fm["inputs"] if where == "body" else [])
            for link in pg.get("links", []):
                if registrable(urllib.parse.urlsplit(link).netloc) == self.site and "?" in link:
                    self.add_endpoint(link, fpage, 0, 0, "link", "GET", "link on " + url, "high")
        farch = pseudo("archive-urls", "archive")
        for u in self.ws.read_json("historical-urls.json", []):
            if STATIC_EXT.search(u):
                continue
            self.add_endpoint(u, farch, 0, 0, "waymore", "", "historical URL (waymore / Wayback)", "high")
        frob = pseudo("robots.txt", "page")
        for pth in self.ws.read_json("robots-paths.json", []):
            if pth.startswith("/") and "*" not in pth and len(pth) > 1:
                self.add_endpoint(pth, frob, 0, 0, "robots.txt", "", "listed in robots.txt", "high")
        for url, items in self.ws.read_json("html-comments.json", {}).items():
            for c in items:
                if len(c) >= 8 and COMMENT_HOT.search(c) and not COMMENT_SKIP.search(c):
                    self.comments.append({"text": re.sub(r"\s+", " ", c)[:400], "file": "html:" + url,
                                          "file_kind": "html", "line": 0, "source": "html comment"})

    # ---- run
    def run(self):
        man = self.ws.manifest
        for m in man:
            url = m.get("original_url") or m.get("url") or ""
            host = urllib.parse.urlsplit(url).netloc
            third = bool(host) and registrable(host) != self.site and not url.startswith("sourcemap://")
            name = (m.get("original_path") or urllib.parse.urlsplit(url).path)
            f = {"id": m["id"], "kind": m["kind"], "path": m["path"], "url": url, "size": m["size"],
                 "vendor": bool(VENDOR_RE.search(name)) or third, "third_party": third,
                 "found_on": m.get("found_on"), "wayback_ts": m.get("wayback_ts"),
                 "still_live": m.get("still_live"), "sourcemap": m.get("sourcemap"),
                 "sourcemap_sources": m.get("sourcemap_sources"), "discovered": m.get("discovered"),
                 "pretty": m.get("pretty"), "obfuscated": m.get("obfuscated"), "beautifier": m.get("beautifier"),
                 "still_live_note": m.get("note"), "via": m.get("via"),
                 "aliases": m.get("aliases", [])}
            self.files.append(f)
        print(f"analyzing {len(self.files)} files...")
        self.run_jsluice([f for f in self.files if f["kind"] != "source" or f["path"].endswith((".js", ".mjs", ".jsx"))])
        for i, f in enumerate(self.files, 1):
            try:
                self.scan_file(f)
            except Exception as e:  # noqa: BLE001
                print(f"  ! {f['path']}: {e}")
            if i % 50 == 0:
                print(f"  {i}/{len(self.files)}")
        self.add_external_inputs()
        self.vuln_libs = self.run_retire([f for f in self.files if f["kind"] != "source"])
        return self.finish()

    def finish(self) -> dict:
        current = {"live", "lazy", "inline", "source", "observed", "form", "page", "html"}
        for ep in self.endpoints.values():
            ep["historical_only"] = not (set(ep["kinds"]) & current)
            ep["interesting"] = bool(INTERESTING.search(ep["key"]))
            ep["methods"].sort()
        for coll in (self.realtime, self.graphql):
            for v in coll.values():
                v["historical_only"] = not (set(v["kinds"]) & current)
        eps = sorted(self.endpoints.values(), key=lambda e: (
            {"api": 0, "route": 1, "path": 2, "external": 3}[e["category"]], e["key"]))
        pkgs = self.ws.read_json("sourcemap-packages.json", [])
        sev = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        pri = {"high": 0, "medium": 1, "low": 2, "library": 3}
        self.secrets.sort(key=lambda s: (sev.get(s["severity"], 5), s["kind"]))
        self.sinks.sort(key=lambda s: (pri[s["priority"]], sev.get(s["severity"], 5), s["sink"]))
        out = {
            "meta": {**self.ws.meta, "generated": __import__("time").strftime("%Y-%m-%d %H:%M:%S"),
                     "file_counts": dict(Counter(f["kind"] for f in self.files)),
                     "total_bytes": sum(f["size"] for f in self.files),
                     "jsluice": bool(self.use_jsluice)},
            "files": self.files, "endpoints": eps,
            "params": sorted(self.params.values(), key=lambda p: (-len(p["endpoints"]), p["name"].lower())),
            "secrets": self.secrets, "sinks": self.sinks,
            "graphql": sorted(self.graphql.values(), key=lambda g: (g["type"], g["name"])),
            "realtime": list(self.realtime.values()),
            "tech": sorted(self.tech.values(), key=lambda t: (t["category"], -t["hits"])),
            "hosts": sorted(self.hosts.values(), key=lambda h: (not h["first_party"], -h["count"])),
            "admin": self.admin,
            "flags": sorted(self.flags.values(), key=lambda x: (-x["count"], x["name"].lower())),
            "comments": self.comments,
            "vuln_libs": sorted(getattr(self, "vuln_libs", []),
                                key=lambda v: sev.get((v.get("severity") or "").lower(), 5)),
            "packages": pkgs,
            "historical_js": self.ws.read_json("historical-js.json", {}),
            "pages": sorted(self.ws.read_json("pages.json", {}).keys()),
            "blocked": self.ws.read_json("blocked.json", {}),
        }
        return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ws", required=True)
    ap.add_argument("--no-jsluice", action="store_true")
    a = ap.parse_args()
    ws = Workspace(a.ws)
    if not ws.manifest:
        sys.exit("no JavaScript collected yet - run collect.py first")
    res = Analyzer(ws, not a.no_jsluice).run()
    ws.write_json("findings.json", res)
    c = Counter(e["category"] for e in res["endpoints"])
    print(f"endpoints: {len(res['endpoints'])} ({dict(c)}), historical-only: "
          f"{sum(1 for e in res['endpoints'] if e['historical_only'])}")
    print(f"params: {len(res['params'])}  secrets: {len(res['secrets'])}  sinks: {len(res['sinks'])} "
          f"(non-library {sum(1 for s in res['sinks'] if not s['vendor'])})  graphql ops: {len(res['graphql'])}")
    print(f"admin hits: {len(res['admin'])}  feature flags: {len(res['flags'])}  comments: {len(res['comments'])}  "
          f"vuln libs: {len(res['vuln_libs'])}  tech: {len(res['tech'])}")
    print("wrote", ws.data("findings.json"))


if __name__ == "__main__":
    main()
