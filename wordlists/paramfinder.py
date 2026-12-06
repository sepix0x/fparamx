#!/usr/bin/env python3

import argparse
import json
import logging
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlsplit, urlunsplit, urlencode, parse_qs, parse_qsl

try:
    from curl_cffi import requests
    _CFFI = True
except ImportError:
    import requests
    _CFFI = False
import urllib3
from bs4 import BeautifulSoup

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
logging.getLogger("urllib3").setLevel(logging.CRITICAL)

DEFAULT_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")

BROWSER_HEADERS = {
    "User-Agent": DEFAULT_UA,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate",
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
    "sec-ch-ua": '"Chromium";v="126", "Not?A_Brand";v="24"',
    "sec-ch-ua-mobile": "?0",
    "sec-ch-ua-platform": '"Windows"',
    "Connection": "keep-alive",
}

SEC_FETCH_DEST_BY_EXT = {
    ".js": "script", ".mjs": "script", ".cjs": "script",
    ".css": "style",
    ".png": "image", ".jpg": "image", ".jpeg": "image", ".gif": "image",
    ".svg": "image", ".webp": "image", ".ico": "image", ".avif": "image",
    ".json": "empty", ".xml": "empty",
    ".woff": "font", ".woff2": "font", ".ttf": "font", ".otf": "font",
}


def sec_fetch_dest_for(url):
    ext = os.path.splitext(urlsplit(url).path.lower())[1]
    return SEC_FETCH_DEST_BY_EXT.get(ext, "document")

JS_RESERVED = frozenset("""
abstract arguments as async await boolean break byte case catch char class const
continue debugger default delete do double else enum eval export extends false
final finally float for function get goto if implements import in instanceof int
interface let long native new null of package private protected public return set
short static super switch synchronized this throw throws transient true try
typeof undefined NaN Infinity var void volatile while with yield
""".split())

JS_IDENT_CATEGORIES = frozenset({
    "jsvar", "jsparam", "jsfunc", "jsdestruct", "jsimport", "jsforin",
    "jscatch", "jsprop", "jsassign", "jsmethod",
})

BUILTIN_PROPS = frozenset("""
length name constructor prototype call apply bind toString valueOf hasOwn
log error warn info debug trace table dir dirxml assert count countReset group
groupCollapsed groupEnd time timeEnd timeLog timeStamp profileEnd clear
getElementById getElementsByTagName getElementsByClassName getElementsByName
querySelector querySelectorAll createElement createElementNS createTextNode
createDocumentFragment createComment createEvent createRange importNode adoptNode
appendChild removeChild insertBefore replaceChild cloneNode normalize contains
hasChildNodes isConnected getRootNode compareDocumentPosition getBoundingClientRect
getClientRects scrollIntoView focus blur click
addEventListener removeEventListener dispatchEvent getAttribute setAttribute
removeAttribute hasAttribute toggleAttribute getAttributeNS setAttributeNS
removeAttributeNS getAttributeNode setAttributeNode hasAttributeNS attributes
namespaceURI localName prefix classList dataset style parentElement children
childNodes firstElementChild lastElementChild nextElementSibling
previousElementSibling childElementCount innerHTML outerHTML textContent innerText
hidden contentEditable isContentEditable draggable spellcheck tabIndex accessKey
setTimeout setInterval clearTimeout clearInterval setImmediate clearImmediate
queueMicrotask requestAnimationFrame cancelAnimationFrame requestIdleCallback
cancelIdleCallback
then catch finally resolve reject all allSettled any race
push pop shift unshift splice slice concat join reverse sort indexOf lastIndexOf
includes find findIndex filter map forEach reduce reduceRight some every fill
flat flatMap copyWithin entries keys values toLocaleString toReversed toSorted
toSpliced with at findLast findLastIndex append prepend add remove toggle has
charAt charCodeAt codePointAt endsWith localeCompare match matchAll normalize
padEnd padStart repeat replace replaceAll startsWith substring toLowerCase
toUpperCase toLocaleLowerCase toLocaleUpperCase trim trimStart trimEnd trim raw
fromCodePoint fromCharCode anchor big blink bold fontcolor fontsize italics link
small strike sub sup
abs cbrt ceil clz32 cos exp floor fround hypot imul log log10 log2 max min pow
random round sign sin sinh sqrt tan tanh trunc atan asin acos atan2 cosh asinh
acosh PI E LN2 LN10 LOG2E LOG10E SQRT1_2 SQRT2
parse stringify isFinite isNaN fromEntries defineProperty defineProperties freeze
seal preventExtensions isFrozen isSealed isExtensible getPrototypeOf
setPrototypeOf getOwnPropertyDescriptor getOwnPropertyDescriptors
getOwnPropertyNames getOwnPropertySymbols assign create getPrototypeOf hasOwn
createObjectURL revokeObjectURL
readFile readFileSync writeFile writeFileSync appendFile appendFileSync mkdir
mkdirSync rmdir rmdirSync readdir readdirSync rm rmSync unlink unlinkSync exists
existsSync stat statSync lstat lstatSync chmod chmodSync chown chownSync
realpath realpathSync readlink readlinkSync symlink symlinkSync rename
renameSync copyFile copyFileSync createReadStream createWriteStream watch
watchFile unwatchFile open openSync close closeSync truncate truncateSync fsync
fsyncSync fdatasync utimes utimesSync constants promises
join resolve normalize relative dirname basename extname sep delimiter posix
win32 parse format isAbsolute isRelative toNamespacedPath toPortablePath
emit emitWarning once prependOnceListener removeListener removeAllListeners
setMaxListeners getMaxListeners listeners rawListeners eventNames off on
assign cwd chdir exit argv argv0 env execPath execArgv platform pid title
version versions config exec nextTick hrtime memoryUsage uptime umask getuid
getgid
getItem setItem removeItem set get remove clear
getContext measureText save restore translate rotate scale drawImage fillRect
strokeRect clearRect fillText strokeText beginPath closePath moveTo lineTo arc
arcTo bezierCurveTo quadraticCurveTo fill stroke clip rect canvas toDataURL
toBlob
send open abort setRequestHeader getResponseHeader getAllResponseHeaders
overrideMimeType onreadystatechange readyState status statusText response
responseText responseXML responseURL timeout withCredentials
ajax get post put delete patch head getJSON getScript param serialize
serializeArray
""".split())

BRACKET_SKIP = frozenset({
    "module", "process", "exports", "require", "console", "Math", "JSON",
    "Array", "Object", "String", "Number", "Boolean", "Date", "Promise",
    "RegExp", "Symbol", "Set", "Map", "WeakMap", "WeakSet", "Function",
    "Error", "ArrayBuffer", "Uint8Array", "DataView", "global", "globalThis",
    "import", "require", "Intl",
})

SINK_CATEGORIES = frozenset({
    "name", "id", "for", "urlparam", "fragparam", "domref", "attrcall",
    "storage", "cookie", "upread", "route", "bracket", "formdata", "req",
    "elemsel", "collection",
})


def is_valid_candidate(name):
    if not name:
        return False
    if len(name) > 256:
        return False
    if re.search(r'[\s"\'`<>\\{}]', name):
        return False
    if any(ord(c) < 32 or ord(c) == 127 for c in name):
        return False
    if re.fullmatch(r"[0-9]+", name):
        return False
    return True



def is_ident_start(c):
    return c.isalpha() or c in "_$"


def skip_ws(s, i):
    while i < len(s) and s[i] in " \t\r\n":
        i += 1
    return i


def match_balanced(s, start, o="(", c=")"):
    """Return index of the closing char for a balanced group starting at s[start]==o."""
    depth = 0
    i = start
    n = len(s)
    instr = None
    while i < n:
        ch = s[i]
        if instr:
            if ch == "\\":
                i += 2
                continue
            if ch == instr:
                instr = None
        else:
            if ch in "'\"`":
                instr = ch
            elif ch == o:
                depth += 1
            elif ch == c:
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return n - 1


def split_top_commas(s):
    """Split on commas at brace/bracket/paren depth 0 (respects strings)."""
    parts = []
    depth = 0
    cur = []
    instr = None
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if instr:
            if ch == "\\":
                i += 2
                continue
            if ch == instr:
                instr = None
        else:
            if ch in "'\"`":
                instr = ch
            elif ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif ch == "," and depth == 0:
                parts.append("".join(cur))
                cur = []
                i += 1
                continue
        cur.append(ch)
        i += 1
    if cur:
        parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip()]



def extract_template_exprs(js):
    """Return the ${...} bodies of template literals (brace-balanced, string-aware)."""
    exprs = []
    i = 0
    n = len(js)
    while True:
        idx = js.find("${", i)
        if idx < 0:
            break
        depth = 1
        j = idx + 2
        while j < n and depth > 0:
            c = js[j]
            if c in "'\"`":
                q = c
                j += 1
                while j < n:
                    if js[j] == "\\":
                        j += 2
                        continue
                    if js[j] == q:
                        j += 1
                        break
                    j += 1
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        exprs.append(js[idx + 2:j])
        i = j + 1
    return exprs


_REGEX_PREV = set("(,=[{:;!&|?+*%~^<>")

def sanitize_js(js):
    """Blank out comments and string literals while PRESERVING ${...} template
    expressions, so identifier regexes don't fire inside strings.

    State-machine based (code / 'sq' / "dq" / `tpl` / // line / /* block */ /
    regex), NOT regex-based: a quote only ever closes what it opened, so
    apostrophes inside double-quoted strings ("Veteran's Administration") or
    quotes in comments can never mis-pair and delete large regions of code.
    """
    out = []
    i = 0
    n = len(js)
    state = "code"
    prev = None
    while i < n:
        c = js[i]
        if state == "code":
            if c == "'":
                state = "sq"
                out.append(" ")
            elif c == '"':
                state = "dq"
                out.append(" ")
            elif c == "`":
                state = "tpl"
                out.append(" ")
            elif c == "/" and i + 1 < n and js[i + 1] == "/" and prev not in _REGEX_PREV:
                state = "line"
                out.append("  ")
                i += 1
            elif c == "/" and i + 1 < n and js[i + 1] == "*" and prev not in _REGEX_PREV:
                state = "block"
                out.append("  ")
                i += 1
            elif c == "/" and (prev in _REGEX_PREV or prev is None):
                state = "regex"
                out.append(" ")
            else:
                out.append(c)
                if not c.isspace():
                    prev = c
        elif state == "sq":
            if c == "\\":
                out.append("  ")
                i += 1
            elif c == "'":
                state = "code"
                prev = c
                out.append(" ")
            else:
                out.append(" ")
        elif state == "dq":
            if c == "\\":
                out.append("  ")
                i += 1
            elif c == '"':
                state = "code"
                prev = c
                out.append(" ")
            else:
                out.append(" ")
        elif state == "tpl":
            if c == "\\":
                out.append("  ")
                i += 1
            elif c == "$" and i + 1 < n and js[i + 1] == "{":
                k = i + 2
                d = 1
                while k < n and d > 0:
                    if js[k] == "{":
                        d += 1
                    elif js[k] == "}":
                        d -= 1
                    k += 1
                out.append(js[i:k])
                i = k - 1
                prev = "}"
            elif c == "`":
                state = "code"
                prev = c
                out.append(" ")
            else:
                out.append(" ")
        elif state == "regex":
            if c == "\\":
                out.append("  ")
                i += 1
            elif c == "/":
                state = "code"
                prev = c
                out.append(" ")
            else:
                out.append(" ")
        elif state == "line":
            if c == "\n":
                state = "code"
                out.append(c)
            else:
                out.append(" ")
        elif state == "block":
            if c == "*" and i + 1 < n and js[i + 1] == "/":
                state = "code"
                out.append("  ")
                i += 1
            else:
                out.append(" ")
        i += 1
    return "".join(out)



ABS_URL_RE = re.compile(r"""https?://[^\s<>"'`]+""")
REL_URL_RE = re.compile(r"""(?<![\w@])(?:/?[\w.~-]+/)*[\w.~-]+(?:\.[a-zA-Z0-9]+)?\?[^\s<>"'`]+""")
BARE_QUERY_RE = re.compile(r"""\?([A-Za-z_][\w.\[\]-]*(?:&[A-Za-z_][\w.\[\]-]*)*)(?=\s*[=&]|\s*$|[#"'`])""")

HTML_STR_RE = re.compile(r"""(["'`])(.*?)\1""", re.S)
JSON_STR_RE = re.compile(r"""["'](\{(?:.*)\}|\[(?:.*)\])["']""", re.S)

DECL_KEYWORD_RE = re.compile(r"""(?<![\w$.])\b(?:var|let|const)\b""")
LOOPVAR_RE = re.compile(r"""\bfor\s*\(\s*(?:const|let|var\s+)?([A-Za-z_$][\w$]*)\s+(?:of|in)\b""")
CATCH_RE = re.compile(r"""\bcatch\s*\(\s*([A-Za-z_$][\w$]*)\s*\)""")
FUNC_KEYWORD_RE = re.compile(r"""(?<![\w$.])\bfunction\b""")
ARROW_PAREN_RE = re.compile(r"""\(([^()]*)\)\s*=>""")
ARROW_IDENT_RE = re.compile(r"""(?<![\w$.])([A-Za-z_$][\w$]*)\s*=>\s*(?![\w$.])""")

PROP_RE = re.compile(r"""(?=([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*))""")
OBJ_KEY_QUOTED_RE = re.compile(r"""[{,]\s*["']([A-Za-z_$][\w$]*)["']\s*:""")
OBJ_KEY_RE = re.compile(r"""[{,]\s*([A-Za-z_$][\w$]*)\s*:\s*(?![=:;])""")
OBJ_SHORTHAND_RE = re.compile(r"""[{,]\s*([A-Za-z_$][\w$]*)\s*[,}]\s*(?!=)""")
OBJ_METHOD_RE = re.compile(r"""[{,]\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*\(([^()]*)\)\s*\{""")
OBJ_COMPUTED_KEY_RE = re.compile(r"""\[["']([^"']+)["']\]\s*:""")
IMPORT_BIND_RE = re.compile(
    r"""\bimport\s*(?:([A-Za-z_$][\w$]*)\s*,\s*)?\{([^}]*)\}\s*from\b"""
    r"""|\bimport\s+([A-Za-z_$][\w$]*)\s*from\b"""
    r"""|\bimport\s*\*\s*as\s+([A-Za-z_$][\w$]*)""")

DOM_REF_RE = re.compile(
    r"""\bgetElementById\(\s*["']([^"']+)["']\s*\)"""
    r"""|\bgetElementsByName\(\s*["']([^"']+)["']\s*\)"""
    r"""|\bgetElementsByTagName\(\s*["']([^"']+)["']\s*\)""")
QUERY_RE = re.compile(r"""\b(?:querySelector|querySelectorAll)\(\s*["']([^"']+)["']\s*\)""")
JQ_RE = re.compile(r"""(?:\$|jQuery)\(\s*["']([^"']+)["']\s*\)""")
ATTR_CALL_RE = re.compile(r"""\b(?:get|set|remove|has|toggle)Attribute(?:NS)?\(\s*["']([^"']+)["']\s*""")
STORAGE_RE = re.compile(
    r"""\b(?:localStorage|sessionStorage)\s*\.\s*(?:getItem|setItem|removeItem|get|set|remove|has)\(\s*["']([^"']+)["']\s*\)""")
COOKIE_RE = re.compile(
    r"""\bdocument\.cookie\s*(?:=|\+=)\s*["']([^=;"']+)"""
    r"""|\bgetCookie\(\s*["']([^"']+)["']\s*\)"""
    r"""|\b(?:cookie|cookies)\s*\[\s*["']([^"']+)["']\s*\]""")
USP_GET_RE = re.compile(
    r"""\b(?:new\s+)?URLSearchParams\s*\([^)]*\)\s*\.\s*(?:get|getAll|has|delete|getFirst)\(\s*["']([^"']+)["']\s*\)"""
    r"""|\bURL\([^)]*\)\s*\.searchParams\s*\.\s*(?:get|getAll|has|delete|getFirst)\(\s*["']([^"']+)["']\s*\)"""
    r"""|\.searchParams\s*\.\s*(?:get|getAll|has|delete|getFirst)\(\s*["']([^"']+)["']\s*\)""")
COLLECTION_GET_RE = re.compile(
    r"""\.\s*(?:get|getAll|set|has|delete)\s*\(\s*["']([^"']+)["']\s*\)""")
HELPER_GET_RE = re.compile(
    r"""\b(?:getParameterByName|getUrlParameter|getURLParameter|getQueryParam(?:eter)?|getParam|getUrlVar|urlParam|qsParam|getQueryString|getQueryVar|getHashParam)\s*\(\s*["']([^"']+)["']\s*\)""")
ROUTEPARAM_RE = re.compile(
    r"""\$routeParams\s*\[\s*["']([^"']+)["']\s*\]"""
    r"""|\$routeParams\s*\.\s*([A-Za-z_$][\w$]*)"""
    r"""|\$location\.search\(\)\s*\[\s*["']([^"']+)["']\s*\]"""
    r"""|\$route\.(?:query|params)\s*\.\s*([A-Za-z_$][\w$]*)"""
    r"""|\$route\.(?:query|params)\s*\[\s*["']([^"']+)["']\s*\]"""
    r"""|useParams\(\s*\)\s*\.\s*([A-Za-z_$][\w$]*)"""
    r"""|\buseSearchParams\(\s*\)\s*\.\s*get\(\s*["']([^"']+)["']\s*\)""")
STR_BRACKET_RE = re.compile(r"""(?<![\w$.])([A-Za-z_$][\w$]*)\s*\[\s*["']([^"']+)["']\s*\]""")
REQ_DOT_RE = re.compile(
    r"""\b(?:req|request|ctx|context)\.(?:query|params|body|headers|cookies)\s*\.\s*([A-Za-z_$][\w$]*)""")
REQ_BRACKET_RE = re.compile(
    r"""\b(?:req|request|ctx|context)\.(?:query|params|body|headers|cookies)\s*\[\s*["']([^"']+)["']\s*\]""")
FD_APPEND_RE = re.compile(
    r"""\b(?:new\s+)?FormData\s*\([^)]*\)\s*\.\s*append\(\s*["']([^"']+)["']\s*""")
ELEM_ASSIGN_RE = re.compile(r"""\.\s*(?:name|id)\s*=\s*["']([^"']+)["']""")
FORMS_RE = re.compile(
    r"""\bdocument\.forms\s*\[\s*["']([^"']+)["']\s*\]"""
    r"""|\bdocument\.forms\s*\.\s*([A-Za-z_$][\w$]*)""")

ATTR_URL_KEYS = frozenset({
    "href", "src", "action", "data-src", "data-href", "formaction", "poster",
    "cite", "profile", "ping", "background", "srcset", "imagesrcset", "longdesc",
    "usemap", "data-url", "data-endpoint", "data-ajax", "data-action",
})
ATTR_NAME_VALUE_KEYS = frozenset({"name", "id", "for", "ref", "itemprop", "property", "http-equiv", "key"})
TPL_ATTR_PREFIXES = (":", "@", "v-", "ng-", "bind:", "on:", "x-bind:", "x-on:")



class Extractor:
    def __init__(self, no_props=False, include_paths=False):
        self.candidates = {}
        self.paths = set()
        self.no_props = no_props
        self.include_paths = include_paths
        self.base_url = None

    def add(self, name, category):
        if not is_valid_candidate(name):
            return
        if category in JS_IDENT_CATEGORIES and name in JS_RESERVED:
            return
        self.candidates.setdefault(name, set()).add(category)



def extract_url_params(text, ex, base_url=None):
    if not text:
        return
    for u in set(ABS_URL_RE.findall(text)) | set(REL_URL_RE.findall(text)):
        u = u.rstrip(".,;:!?'\"`)]")
        if not u:
            continue
        try:
            if base_url and not u.startswith(("http://", "https://")):
                u = urljoin(base_url, u)
            parts = urlsplit(u)
            if parts.query:
                for k in parse_qs(parts.query, keep_blank_values=True):
                    ex.add(k, "urlparam")
            if parts.fragment and "=" in parts.fragment:
                for k in parse_qs(parts.fragment, keep_blank_values=True):
                    ex.add(k, "fragparam")
            if ex.include_paths:
                for seg in parts.path.split("/"):
                    if re.fullmatch(r"[A-Za-z_][\w-]*", seg or ""):
                        ex.paths.add(seg)
        except Exception:
            pass
    for q in set(BARE_QUERY_RE.findall(text)):
        try:
            for k in parse_qs(q.lstrip("?"), keep_blank_values=True):
                ex.add(k, "urlparam")
        except Exception:
            pass


def walk_json(node, ex, category):
    if isinstance(node, dict):
        for k, v in node.items():
            ex.add(str(k), category)
            walk_json(v, ex, category)
    elif isinstance(node, list):
        for item in node:
            walk_json(item, ex, category)


def try_extract_json(text, ex, category):
    if not text:
        return
    try:
        data = json.loads(text)
    except Exception:
        return
    walk_json(data, ex, category)



def extract_lhs_idents(lhs, ex):
    lhs = lhs.strip()
    if not lhs:
        return
    if lhs[0] in "[{":
        for ident in re.findall(r"[A-Za-z_$][\w$]*", lhs):
            ex.add(ident, "jsdestruct")
        return
    if " as " in lhs:
        lhs = lhs.split(" as ")[1].strip()
    lhs = lhs.split(":", 1)[0].strip()
    if re.fullmatch(r"[A-Za-z_$][\w$]*", lhs):
        ex.add(lhs, "jsvar")


def extract_decl(js, ex):
    """var/let/const — multi-declarator and destructuring via a statement scanner."""
    for m in DECL_KEYWORD_RE.finditer(js):
        i = skip_ws(js, m.end())
        if i >= len(js):
            continue
        if not (js[i] in "[{" or is_ident_start(js[i])):
            continue
        depth = 0
        j = i
        n = len(js)
        instr = None
        while j < n:
            ch = js[j]
            if instr:
                if ch == "\\":
                    j += 2
                    continue
                if ch == instr:
                    instr = None
            else:
                if ch in "'\"`":
                    instr = ch
                elif ch in "([{":
                    depth += 1
                elif ch in ")]}":
                    depth -= 1
                elif ch == ";" and depth == 0:
                    break
            j += 1
        stmt = js[i:j]
        for part in split_top_commas(stmt):
            lhs = part.split("=", 1)[0].strip()
            if lhs:
                extract_lhs_idents(lhs, ex)


def extract_param(p, ex):
    p = p.strip()
    if not p:
        return
    if p[0] in "[{":
        for ident in re.findall(r"[A-Za-z_$][\w$]*", p):
            ex.add(ident, "jsdestruct")
        return
    if p.startswith("..."):
        p = p[3:]
    p = p.split("=", 1)[0].strip()
    p = p.split(":", 1)[0].strip()
    if p.endswith("?"):
        p = p[:-1]
    p = p.strip()
    if re.fullmatch(r"[A-Za-z_$][\w$]*", p):
        ex.add(p, "jsparam")


def extract_function_params(js, ex):
    for m in FUNC_KEYWORD_RE.finditer(js):
        i = skip_ws(js, m.end())
        nm = re.match(r"[A-Za-z_$][\w$]*", js[i:])
        if nm:
            ex.add(nm.group(0), "jsfunc")
            i = skip_ws(js, i + nm.end())
        if i < len(js) and js[i] == "(":
            end = match_balanced(js, i, "(", ")")
            for p in split_top_commas(js[i + 1:end]):
                extract_param(p, ex)
    for m in ARROW_PAREN_RE.finditer(js):
        for p in split_top_commas(m.group(1)):
            extract_param(p, ex)
    for m in ARROW_IDENT_RE.finditer(js):
        ex.add(m.group(1), "jsparam")


def extract_query_selector(sel, ex):
    sel = sel.strip()
    if not sel:
        return
    for mm in re.finditer(r"#([A-Za-z_][\w-]*)", sel):
        ex.add(mm.group(1), "domref")
    for mm in re.finditer(r"\.([A-Za-z_][\w-]*)", sel):
        ex.add(mm.group(1), "domref")
    for mm in re.finditer(r"\[([^\]\s=~^$*|]+)", sel):
        ex.add(mm.group(1), "domref")


def extract_js(js, ex, base_url=None, depth=0):
    if not js or depth > 4:
        return
    extract_url_params(js, ex, base_url)
    for expr in extract_template_exprs(js):
        extract_js(expr, ex, base_url, depth + 1)
    for m in HTML_STR_RE.finditer(js):
        inner = m.group(2)
        if "<" in inner and ">" in inner:
            try:
                extract_html(BeautifulSoup(inner, "html.parser"), ex, base_url)
            except Exception:
                pass
    for m in JSON_STR_RE.finditer(js):
        try:
            walk_json(json.loads(m.group(1)), ex, "json")
        except Exception:
            pass

    san = sanitize_js(js)

    extract_decl(san, ex)
    extract_function_params(san, ex)
    for mm in LOOPVAR_RE.finditer(san):
        ex.add(mm.group(1), "jsforin")
    for mm in CATCH_RE.finditer(san):
        ex.add(mm.group(1), "jscatch")
    if not ex.no_props:
        for mm in PROP_RE.finditer(san):
            if mm.group(2) in BUILTIN_PROPS:
                continue
            ex.add(mm.group(2), "jsprop")
    for mm in OBJ_KEY_RE.finditer(san):
        ex.add(mm.group(1), "jskey")
    for mm in OBJ_SHORTHAND_RE.finditer(san):
        ex.add(mm.group(1), "jskey")
    for mm in OBJ_METHOD_RE.finditer(san):
        ex.add(mm.group(1), "jsmethod")
        for p in split_top_commas(mm.group(2)):
            extract_param(p, ex)
    for mm in IMPORT_BIND_RE.finditer(san):
        if mm.group(2):
            for ident in re.findall(r"[A-Za-z_$][\w$]*", mm.group(2)):
                ex.add(ident, "jsimport")
        for g in (mm.group(1), mm.group(3), mm.group(4)):
            if g:
                ex.add(g, "jsimport")

    for mm in OBJ_KEY_QUOTED_RE.finditer(js):
        ex.add(mm.group(1), "jskey")
    for mm in DOM_REF_RE.finditer(js):
        for g in mm.groups():
            if g:
                ex.add(g, "domref")
    for mm in QUERY_RE.finditer(js):
        extract_query_selector(mm.group(1), ex)
    for mm in JQ_RE.finditer(js):
        extract_query_selector(mm.group(1), ex)
    for mm in ATTR_CALL_RE.finditer(js):
        ex.add(mm.group(1), "attrcall")
    for mm in COLLECTION_GET_RE.finditer(js):
        ex.add(mm.group(1), "collection")
    for mm in OBJ_COMPUTED_KEY_RE.finditer(js):
        ex.add(mm.group(1), "jskey")
    for mm in STORAGE_RE.finditer(js):
        ex.add(mm.group(1), "storage")
    for mm in COOKIE_RE.finditer(js):
        for g in mm.groups():
            if g:
                ex.add(g, "cookie")
    for mm in USP_GET_RE.finditer(js):
        for g in mm.groups():
            if g:
                ex.add(g, "upread")
    for mm in HELPER_GET_RE.finditer(js):
        ex.add(mm.group(1), "upread")
    for mm in ROUTEPARAM_RE.finditer(js):
        for g in mm.groups():
            if g:
                ex.add(g, "route")
    for mm in STR_BRACKET_RE.finditer(js):
        if mm.group(1) in BRACKET_SKIP:
            continue
        ex.add(mm.group(2), "bracket")
    for mm in REQ_DOT_RE.finditer(js):
        ex.add(mm.group(1), "req")
    for mm in REQ_BRACKET_RE.finditer(js):
        ex.add(mm.group(1), "req")
    for mm in FD_APPEND_RE.finditer(js):
        ex.add(mm.group(1), "formdata")
    for mm in ELEM_ASSIGN_RE.finditer(js):
        ex.add(mm.group(1), "elemsel")
    for mm in FORMS_RE.finditer(js):
        for g in mm.groups():
            if g:
                ex.add(g, "domref")



def extract_html(soup, ex, base_url=None):
    for tag in soup.find_all(True):
        tname = tag.name
        if tname and "-" in tname:
            ex.add(tname, "tag")
        attrs = tag.attrs or {}
        for key, val in attrs.items():
            ex.add(key, "attr")
            if key.startswith("data-") and len(key) > 5:
                ex.add(key[5:], "data-suffix")
            if isinstance(val, str):
                if key in ATTR_URL_KEYS:
                    extract_url_params(val, ex, base_url)
                if key.startswith("on"):
                    extract_js(val, ex, base_url)
                if key.startswith(TPL_ATTR_PREFIXES):
                    extract_js(val, ex, base_url)
                if key in ATTR_NAME_VALUE_KEYS and val.strip():
                    for piece in val.split():
                        ex.add(piece, "name" if key == "name" else key)
                if key == "class" and val.strip():
                    for piece in val.split():
                        ex.add(piece, "class")
                if key == "content" and tname == "meta":
                    extract_url_params(val, ex, base_url)
                    try_extract_json(val, ex, "meta")



def process_html_bytes(raw, ex):
    soup = BeautifulSoup(raw, "html.parser")
    extract_html(soup, ex, ex.base_url)
    for script in soup.find_all("script"):
        stype = (script.get("type") or "").lower()
        txt = script.string or ""
        if "json" in stype:
            try_extract_json(txt, ex, "jsonld")
        elif "html" in stype or "template" in stype:
            try:
                extract_html(BeautifulSoup(txt, "html.parser"), ex, ex.base_url)
            except Exception:
                pass
            extract_js(txt, ex, ex.base_url)
        else:
            extract_js(txt, ex, ex.base_url)


def process_content(r, ex):
    text = r.text
    ex.base_url = r.url
    extract_url_params(r.url, ex, None)
    ctype = (r.headers.get("content-type") or "").lower()
    if "json" in ctype:
        try_extract_json(text, ex, "json")
    process_html_bytes(r.content, ex)
    extract_js(text, ex, r.url)


def process_local(path, ex):
    if not os.path.isfile(path):
        err(f"[!] file not found: {path}")
        return
    with open(path, "rb") as f:
        raw = f.read()
    text = raw.decode("utf-8", "replace")
    ext = os.path.splitext(path)[1].lower()
    if ext in (".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".vue", ".svelte"):
        extract_js(text, ex)
    elif ext in (".json",):
        try_extract_json(text, ex, "json")
    else:
        process_html_bytes(raw, ex)
        extract_js(text, ex)
        try_extract_json(text, ex, "json")


def fetch(url, args):
    if _CFFI:
        sess = requests.Session(impersonate="chrome", verify=False)
    else:
        sess = requests.Session()
    sess.headers.update(BROWSER_HEADERS)

    if getattr(args, "user_agent", None) and args.user_agent != DEFAULT_UA:
        sess.headers["User-Agent"] = args.user_agent

    sess.headers["Sec-Fetch-Dest"] = sec_fetch_dest_for(url)

    if getattr(args, "cookie", None):
        sess.headers["Cookie"] = args.cookie
    for k, v in getattr(args, "header", None) or []:
        sess.headers[k] = v

    if not _CFFI:
        sess.verify = bool(getattr(args, "verify_tls", False))
    if getattr(args, "delay", 0):
        time.sleep(args.delay)
    return sess.get(url, timeout=args.timeout, allow_redirects=True)


def process_url(url, ex, args):
    r = fetch(url, args)
    r.raise_for_status()
    process_content(r, ex)


def process_url_file(path, ex, args):
    if not os.path.isfile(path):
        err(f"[!] url file not found: {path}")
        return
    urls = [l.strip() for l in open(path, errors="replace") if l.strip() and not l.startswith("#")]

    def work(u):
        local = Extractor(no_props=ex.no_props, include_paths=ex.include_paths)
        try:
            process_url(u, local, args)
        except Exception as e:
            return u, None, str(e)
        return u, local.candidates, None

    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        for u, cands, errmsg in pool.map(work, urls):
            if errmsg:
                err(f"[!] {u}: {errmsg}")
            elif cands:
                for n, cats in cands.items():
                    ex.candidates.setdefault(n, set()).update(cats)



def out(s):
    try:
        print(s)
    except BrokenPipeError:
        sys.exit(0)


def err(s):
    print(s, file=sys.stderr)


def emit(ex, verbose, min_len, sinks_only):
    count = 0
    for name in sorted(ex.candidates, key=lambda s: s.lower()):
        if len(name) < min_len:
            continue
        cats = ex.candidates[name]
        if sinks_only and not (cats & SINK_CATEGORIES):
            continue
        if verbose:
            out(f"{name}\t[{','.join(sorted(cats))}]")
        else:
            out(name)
        count += 1
    if ex.include_paths and not sinks_only:
        for p in sorted(ex.paths, key=lambda s: s.lower()):
            if len(p) < min_len:
                continue
            out(p)
            count += 1
    if verbose:
        err(f"# total candidates: {count}")


def build_url_batches(base_url, params, batch, value):
    """Yield URLs, each carrying up to `batch` of the found params.

    Existing query params on `base_url` are preserved; found params are
    appended in chunks of `batch` so every candidate appears across the set:
        base?orig=1&p1=x&p2=x&...&p25=x
        base?orig=1&p26=x&p27=x&...&p50=x
        ...
    """
    sp = urlsplit(base_url)
    orig_qs = parse_qsl(sp.query, keep_blank_values=True)
    existing = {k for k, _ in orig_qs}
    fresh = [p for p in params if p not in existing]
    n = max(len(fresh), 1)
    for i in range(0, n, batch):
        chunk = list(orig_qs) + [(p, value) for p in fresh[i:i + batch]]
        yield urlunsplit((sp.scheme, sp.netloc, sp.path, urlencode(chunk),
                          sp.fragment))


def emit_urls(ex, base_urls, batch, value, min_len, sinks_only, verbose):
    params = [name for name in sorted(ex.candidates, key=lambda s: s.lower())
              if len(name) >= min_len
              and not (sinks_only and not (ex.candidates[name] & SINK_CATEGORIES))]
    count = 0
    for base in base_urls:
        for u in build_url_batches(base, params, batch, value):
            out(u)
            count += 1
    if verbose:
        err(f"# {count} urls, {len(params)} params, batch={batch}")



def parse_header_arg(s):
    """'Name: value' -> (Name, value) for -H/--header."""
    if ":" not in s:
        raise argparse.ArgumentTypeError(f"header must look like 'Name: value', got {s!r}")
    k, v = s.split(":", 1)
    if not k.strip():
        raise argparse.ArgumentTypeError(f"empty header name in {s!r}")
    return k.strip(), v.strip()


def main():
    ap = argparse.ArgumentParser(
        description="Extract XSS parameter-name candidates from HTML/JS with near-zero miss rate.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--url", help="URL to process")
    g.add_argument("--file", help="local HTML/JS/JSON file to process")
    g.add_argument("--url-file", help="file containing one URL per line")
    ap.add_argument("-v", "--verbose", action="store_true", help="show source category per candidate")
    ap.add_argument("--sinks", action="store_true", help="only sink-relevant candidates (URL params, form names, DOM/storage/cookie/route reads)")
    ap.add_argument("--no-props", action="store_true", help="skip obj.foo property-name candidates")
    ap.add_argument("--paths", action="store_true", help="also emit URL path segments (endpoints)")
    ap.add_argument("--min-len", type=int, default=1, help="minimum candidate length")
    ap.add_argument("--url-out", nargs="?", const=25, type=int, default=None,
                    metavar="N", help="emit fuzz URLs with N params each (default 25) "
                    "instead of bare names; needs a target URL (--url/--url-file/--base-url)")
    ap.add_argument("--value", default="x", help="value each param gets in --url-out URLs")
    ap.add_argument("--base-url", default=None,
                    help="base URL to attach params to in --url-out mode when using --file")
    ap.add_argument("--threads", type=int, default=8, help="threads for --url-file")
    ap.add_argument("--timeout", type=float, default=15.0, help="HTTP timeout (s)")
    ap.add_argument("--delay", type=float, default=0.0, help="delay between requests (s) — rate limiting")
    ap.add_argument("--user-agent", default=DEFAULT_UA, help="User-Agent header")
    ap.add_argument("-H", "--header", action="append", default=[], type=parse_header_arg,
                    metavar="'Name: value'", help="extra request header; repeatable")
    ap.add_argument("--cookie", default=None,
                    help="Cookie header value, e.g. 'SESSION=abc; csrftoken=def'")
    ap.add_argument("--verify-tls", action="store_true",
                    help="verify TLS certificates (default: off, as before)")
    args = ap.parse_args()

    ex = Extractor(no_props=args.no_props, include_paths=args.paths)
    base_urls = []

    def norm(u):
        u = u.strip()
        if u and not u.startswith(("http://", "https://")):
            u = "https://" + u
        return u

    if args.url:
        url = norm(args.url)
        base_urls = [url]
        try:
            process_url(url, ex, args)
        except Exception as e:
            err(f"[!] {url}: {e}")
            sys.exit(1)
    elif args.file:
        process_local(args.file, ex)
        if args.url_out is not None:
            if not args.base_url:
                err("[!] --url-out with --file needs --base-url (or use --url)")
                sys.exit(1)
            base_urls = [norm(args.base_url)]
    else:
        if not os.path.isfile(args.url_file):
            err(f"[!] url file not found: {args.url_file}")
            sys.exit(1)
        with open(args.url_file, errors="replace") as f:
            base_urls = [norm(l) for l in f
                         if l.strip() and not l.startswith("#")]
        process_url_file(args.url_file, ex, args)

    if args.url_out is not None:
        emit_urls(ex, base_urls, args.url_out, args.value,
                  args.min_len, args.sinks, args.verbose)
    else:
        emit(ex, args.verbose, args.min_len, args.sinks)


if __name__ == "__main__":
    main()
