#!/usr/bin/env python3

import argparse
import atexit
import base64
import hashlib
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

try:
    from curl_cffi import requests
except ImportError:
    import requests

import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

__version__ = "1.0.0"

MARKER = "1337fparamx"
VALUE_MAX = 128
VALUE_PAYLOAD_RE = re.compile(
    r"(?i)(<\s*script|javascript\s*:|"
    r"on(?:error|load|click|mouseover|focus|submit)\s*=|"
    r"<\s*(?:svg|img|iframe|body|object|embed|video|audio|math)\b|"
    r"\balert\s*\(|\bprompt\s*\(|\bconfirm\s*\(|data\s*:\s*text/html)")


def probe_value_error(value):
    if not value:
        return "empty"
    if len(value) > VALUE_MAX:
        return f"too long (max {VALUE_MAX} chars)"
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value) or ")" in value:
        return "control characters or ')' are not allowed"
    if VALUE_PAYLOAD_RE.search(value):
        return "looks like an executable XSS payload"
    return ""
QUIET = False


def display_value(label=MARKER):
    return f'<{label}"\'>'
URLISH = re.compile(r"(?i)(url|uri|redirect|return|next|goto|dest|"
                    r"pageurl|callback|continue|link|href|back)")


def implicit_prefix(name):
    return "https://" if URLISH.search(name) else ""


CHUNK = 25
PARAM_RE = re.compile(r"^[A-Za-z_][][A-Za-z0-9_.-]*$")
ASSET_EXT = re.compile(
    r"\.(?:js|mjs|css|map|json|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|"
    r"pdf|zip|gz|tgz|mp4|webm|mp3)$", re.I)


CACHE_EXTENSIONS = (
    "css", "js", "mjs", "map", "json", "xml", "txt", "csv", "html", "htm",
    "jpg", "jpeg", "png", "gif", "bmp", "webp", "avif", "svg", "ico", "tif",
    "tiff", "woff", "woff2", "ttf", "otf", "eot", "pdf", "zip", "gz", "tgz",
    "tar", "rar", "7z", "mp3", "mp4", "webm", "ogg", "wav", "flv", "swf",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "rtf", "apk", "dmg", "exe",
    "bin", "iso", "wasm", "webmanifest", "rss", "atom", "vtt", "srt", "jsx",
    "tsx", "ts",
)
CACHE_SEPARATORS = (
    ";", "%0a", "%0d%0a", "%00", "%09", "%20", "%23", "%3f", "%2f", "%5c",
    "/", ";%0a", "%0a;", "%0d", "%0c", "%0b",
)
_CACHE_EXT_RE = "|".join(re.escape(ext) for ext in CACHE_EXTENSIONS)
CACHE_SUFFIX_RE = re.compile(
    r"^(.*?)((?:;|%0a|%0d%0a|%00|%09|%20|%23|%3f|%2f|%5c|/|;%0a|%0a;|%0d|"
    r"%0c|%0b))\.?(" + _CACHE_EXT_RE + r")$", re.I)


DYNAMIC_EXT = re.compile(
    r"\.(?:jsp|jspx|php|phtml|asp|aspx|ashx|do|action|cgi|pl|cfm)$", re.I)


def cache_template_cases(url, label=MARKER):
    sp = urlsplit(url)
    path = sp.path or "/"
    head, _, last = path.rpartition("/")
    match = CACHE_SUFFIX_RE.match(last)
    base_last = match.group(1) if match else last
    if not base_last or not DYNAMIC_EXT.search(base_last):
        return []
    base = (head + "/" if head else "/") + base_last
    probe = name_probes([label])[0]
    pair = f"{quote(probe, safe='')}=1"
    query = "&".join(x for x in (sp.query, pair) if x)
    cases = []
    for sep in CACHE_SEPARATORS:
        for ext in CACHE_EXTENSIONS:
            variant = base + sep + "." + ext
            cases.append(("{{RootURL}}" + variant + "?" + query,
                          urlunsplit((sp.scheme, sp.netloc, variant,
                                      query, ""))))
    return cases


def write_cache_template(outdir, tid, cases, probe):
    paths = "".join(f'      - "{tpl}"\n' for tpl, _ in cases)
    text = (
        f"id: {tid}\n"
        "info:\n"
        f"  name: {tid}\n"
        "  author: fparamx\n"
        "  severity: medium\n"
        "  tags: fuzzer,generic\n"
        "http:\n"
        "  - method: GET\n"
        "    path:\n"
        f"{paths}"
        "    matchers-condition: or\n"
        "    matchers:\n"
        "      - type: word\n"
        '        name: "__cache_name"\n'
        "        part: body\n"
        f'        words: ["{yq(probe)}"]\n'
    )
    p = outdir / f"{tid}.yaml"
    p.write_text(text)
    return p


def cache_row_url(row, target_url):
    orig = urlsplit(target_url)
    matched = row.get("matched-at") or row.get("url") or ""
    if matched:
        sp = urlsplit(matched)
        if sp.path:
            return urlunsplit((orig.scheme, orig.netloc, sp.path, sp.query, ""))
    request = row.get("request") or ""
    first = request.splitlines()[0] if request else ""
    m = re.match(r"GET\s+(\S+)\s+HTTP", first)
    if m:
        sp = urlsplit(m.group(1))
        return urlunsplit((orig.scheme, orig.netloc, sp.path, sp.query, ""))
    return target_url


def is_static_asset(url):
    name = urlsplit(url).path.rsplit("/", 1)[-1]
    name = re.split(r"(?i);|%3b", name, maxsplit=1)[0]
    return bool(ASSET_EXT.search(name))
LINK_RE = re.compile(r'(?:href|src|action)\s*=\s*["\']([^"\']+)["\']', re.I)
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")

VERBOSE = False
PRINT_LOCK = threading.Lock()
RESULTS_LOCK = threading.Lock()


def log(msg):
    with PRINT_LOCK:
        print(f"[{time.strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)


def vlog(msg):
    if VERBOSE:
        log(msg)


def _paint(text, code, stream=None):
    stream = stream or sys.stderr
    if stream.isatty() and not os.environ.get("NO_COLOR"):
        return f"\033[{code}m{text}\033[0m"
    return text


_LOGO_LINES = [
    ' _____ ____   _    ____      _    __  ____  __',
    '|  ___|  _ \\ / \\  |  _ \\    / \\  |  \\/  \\ \\/ /',
    '| |_  | |_) / _ \\ | |_) |  / _ \\ | |\\/| |\\  /',
    '|  _| |  __/ ___ \\|  _ <  / ___ \\| |  | |/  \\',
    '|_|   |_| /_/   \\_\\_| \\_\\/_/   \\_\\_|  |_/_/\\_\\',
]
_TAGLINE = "reflected XSS parameter hunter"
_LOGO_WIDTH = max(len(line) for line in _LOGO_LINES)
_LOGO_COLORS = ("38;5;51", "38;5;45", "38;5;39", "38;5;33", "38;5;27")
BANNER = "\n".join(_LOGO_LINES + ["", _TAGLINE.center(_LOGO_WIDTH).rstrip()])


def print_banner():
    if QUIET:
        return
    if sys.stderr.isatty() and not os.environ.get("NO_COLOR"):
        for index, line in enumerate(BANNER.splitlines()):
            code = (_LOGO_COLORS[index] if index < len(_LOGO_LINES)
                    else "1;32")
            print(_paint(line, code), file=sys.stderr)
    else:
        print(BANNER, file=sys.stderr)
    sys.stderr.flush()


def normalize_target(raw):
    s = raw.strip()
    if not s or s.startswith("#"):
        return None
    if "://" not in s:
        s = "https://" + s
    sp = urlsplit(s)
    if not sp.hostname:
        return None
    path = sp.path or "/"
    return urlunsplit((sp.scheme.lower(), sp.netloc, path, sp.query, ""))


def load_targets(args):
    out = []

    def add_file(path):
        for line in Path(path).read_text(errors="replace").splitlines():
            n = normalize_target(line)
            if n:
                out.append(n)

    for t in args.targets:
        p = Path(t)
        if p.is_file():
            add_file(p)
        else:
            n = normalize_target(t)
            if n:
                out.append(n)
    if args.list:
        add_file(args.list)
    for t in (getattr(args, "url", None) or []):
        n = normalize_target(t)
        if n:
            out.append(n)
    seen, uniq = set(), []
    for t in out:
        if t not in seen:
            seen.add(t)
            uniq.append(t)
    return uniq


def run_cmd(cmd, timeout, env=None, stream=False):
    try:
        if stream:
            p = subprocess.run(cmd, timeout=timeout, env=env,
                               stdin=subprocess.DEVNULL)
            return p.returncode, "", ""
        p = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                           timeout=timeout, env=env, stdin=subprocess.DEVNULL)
        return p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except FileNotFoundError as e:
        return 127, "", str(e)


def fetch_page_params(url):
    names = set()
    try:
        kw = dict(timeout=12, verify=False, allow_redirects=True,
                  headers={"User-Agent": UA})
        r = requests.get(url, **kw)
        body = r.text or ""
    except Exception:
        return names
    for m in LINK_RE.finditer(body):
        q = urlsplit(m.group(1)).query
        for k, _ in parse_qsl(q, keep_blank_values=True):
            if k:
                names.add(k)
    return names


def harvest(url, scripts_dir, env, timeout=60):
    urlp = [k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True) if k]

    def do_fall():
        f = Path(tempfile.mkstemp(prefix="fall-", suffix=".txt")[1])
        fall = shutil.which("fallparams") or "fallparams"
        cmd = [fall, "-u", url, "-o", str(f), "-duc"]
        rc, _out, err = run_cmd(cmd, timeout, env)
        if rc != 0 and ("flag provided but not defined" in err
                        or "unknown flag" in err):
            rc, _out, err = run_cmd([fall, "-u", url, "-o", str(f)],
                                    timeout, env)
        txt = f.read_text(errors="replace") if f.exists() else ""
        f.unlink(missing_ok=True)
        vlog(f"harvest fallparams rc={rc} lines={len(txt.splitlines())} {err[:80]}")
        return txt

    def do_pf():
        rc, out, err = run_cmd([sys.executable, str(scripts_dir / "paramfinder.py"),
                                "--url", url, "--timeout", "10"], timeout, env)
        vlog(f"harvest paramfinder rc={rc} lines={len(out.splitlines())} {err[:80]}")
        return out

    with ThreadPoolExecutor(max_workers=2) as ex:
        f_fall = ex.submit(do_fall)
        f_pf = ex.submit(do_pf)
        linkp = fetch_page_params(url)
        blobs = [f_pf.result(), f_fall.result()]

    names = set(urlp) | set(linkp)
    for blob in blobs:
        for line in blob.splitlines():
            n = line.strip()
            if n:
                names.add(n)

    valid = {n for n in names if PARAM_RE.match(n) and len(n) <= 64}
    ordered = []
    for n in urlp + sorted(linkp):
        if n in valid and n not in ordered:
            ordered.append(n)
    ordered += [n for n in sorted(valid) if n not in ordered]
    vlog(f"harvest: {len(ordered)} params")
    return ordered


def marker(i, label=MARKER):
    return f"%3C{quote(label, safe='')}_{i}_%22%22%27%27%3E"


def yq(s):
    return s.replace("\\", "\\\\").replace('"', '\\"')


def build_query(url, params, values=None, label=MARKER):
    values = values or {}
    sp = urlsplit(url)
    pairs = parse_qsl(sp.query, keep_blank_values=True)
    idx = {p: i for i, p in enumerate(params)}
    out, present = [], set()

    def injected(i, name):
        pre = quote(values.get(name) or implicit_prefix(name), safe=":/")
        return pre + marker(i, label)

    for name, v in pairs:
        present.add(name)
        if name in idx:
            out.append(f"{quote(name, safe='[]')}={injected(idx[name], name)}")
        else:
            out.append(f"{quote(name, safe='[]')}={quote(v, safe='')}")
    for i, p in enumerate(params):
        if p not in present:
            out.append(f"{quote(p, safe='[]')}={injected(i, p)}")
    return "&".join(out)


def matchers_yaml(params, label=MARKER):
    safe = re.escape(label)
    yaml_safe = safe.replace("'", "''")
    rows = [
        '      - type: regex\n'
        '        name: "__unattributed"\n'
        '        part: body\n'
        "        regex: ['<" + yaml_safe + "_[0-9]+_']"
    ]
    for i, p in enumerate(params):
        m = f"<{safe}_{i}_"
        my = m.replace("'", "''")
        tq = "\\047\\047"
        rows.append(
            '      - type: regex\n'
            f'        name: "{yq(p)}__{i}__raw"\n'
            '        part: body\n'
            f"        regex: ['{my}\"\"{tq}>', '{my}\"\"']\n"
            '      - type: regex\n'
            f'        name: "{yq(p)}__{i}__sq"\n'
            '        part: body\n'
            f"        regex: ['{my}{tq}']\n"
            '      - type: regex\n'
            f'        name: "{yq(p)}__{i}__tag"\n'
            '        part: body\n'
            f"        regex: ['{my}']"
        )
    return "\n".join(rows)


def write_chunk_template(outdir, tid, method, url, params, values=None,
                         label=MARKER, sink="query"):
    qs = build_query(url, params, values, label)
    if method == "GET" or sink == "query":
        req = (
            "http:\n"
            f"  - method: {method}\n"
            "    path:\n"
            f'      - "{{{{BaseURL}}}}?{qs}"'
        )
    else:
        req = (
            "http:\n"
            "  - method: POST\n"
            "    path:\n"
            '      - "{{BaseURL}}"\n'
            "    headers:\n"
            "      Content-Type: application/x-www-form-urlencoded\n"
            f'    body: "{qs}"'
        )
    return _write_template(outdir, tid, req, params, label)


def _write_template(outdir, tid, req, params, label=MARKER):
    text = (
        f"id: {tid}\n"
        "info:\n"
        f"  name: {tid}\n"
        "  author: fparamx\n"
        "  severity: medium\n"
        "  tags: fuzzer,generic\n"
        f"{req}\n"
        "    matchers-condition: or\n"
        "    matchers:\n"
        f"{matchers_yaml(params, label)}\n"
    )
    p = outdir / f"{tid}.yaml"
    p.write_text(text)
    return p


def make_path_cases(url, label=MARKER):
    sp = urlsplit(url)
    segs = (sp.path or "/").split("/")
    if segs and segs[-1] == "":
        segs = segs[:-1] or [""]
    idx = len(segs) - 1
    real = marker(0, label)
    disp = quote(display_value(label), safe="")
    q = quote(sp.query, safe="=&%") if sp.query else ""

    def parts_url(parts):
        p = "/".join(parts) or "/"
        if not p.startswith("/"):
            p = "/" + p
        return urlunsplit((sp.scheme, sp.netloc, p, sp.query, ""))

    def tpl_url(parts):
        p = "/".join(parts) or "/"
        if not p.startswith("/"):
            p = "/" + p
        return "{{RootURL}}" + p + (("?" + q) if q else "")

    variants = []
    if idx >= 0 and segs[idx]:
        a = list(segs); a[idx] = real; variants.append(a)
    b = list(segs) + [real]; variants.append(b)
    if idx >= 0:
        c = list(segs); c[idx] = segs[idx] + real; variants.append(c)

    out, seen = [], set()
    for parts in variants:
        dparts = [p.replace(real, disp) for p in parts]
        durl = parts_url(dparts)
        if durl in seen:
            continue
        seen.add(durl)
        out.append((str(len(out)), tpl_url(parts), durl))
    return out


def write_path_template(outdir, tid, method, tpl_url, label=MARKER):
    req = (
        "http:\n"
        f"  - method: {method}\n"
        "    path:\n"
        f'      - "{tpl_url}"'
    )
    return _write_template(outdir, tid, req, ["PATH"], label)


class Nuclei:
    def __init__(self, args, tpl_dir, shim_port, env):
        self.a = args
        self.tpl = tpl_dir
        self.shim = f"http://127.0.0.1:{shim_port}" if shim_port else None
        self.env = env
        self.bin = shutil.which("nuclei")

    def target(self, url, with_query=True):
        sp = urlsplit(url)
        tail = sp.path or "/"
        if with_query and sp.query:
            tail += "?" + sp.query
        base = self.shim if self.shim else f"{sp.scheme}://{sp.netloc}"
        return base + tail

    def run(self, template, url, out_jsonl, concurrency=1, with_query=True,
            timeout=None, max_time=None, retry=True, rate_limit=None):
        if not self.bin:
            vlog("nuclei not on PATH")
            return [], 127
        target = self.target(url, with_query)
        tmo = timeout or self.a.nuclei_timeout
        mx = max_time or self.a.nuclei_timeout_max
        cmd = [self.bin, "-t", str(template), "-u", target,
               "-nh", "-nc", "-duc", "-ni", "-fr",
               "-timeout", str(tmo),
               "-c", str(max(1, concurrency)),
               "-rl", str(rate_limit or self.a.rate_limit),
               "-jle", str(out_jsonl)]
        cmd.append("-v" if self.a.nuclei_verbose else "-silent")
        if self.shim:
            cmd += ["-H", f"X-Shim-Origin: {sp_origin(url)}"]
        if self.a.verbose:
            log("nuclei " + " ".join(cmd))
        rc, out, err = run_cmd(cmd, mx, self.env,
                               stream=self.a.nuclei_verbose)
        if rc == 124 and retry:
            vlog(f"nuclei {Path(template).name}: timed out, retrying once")
            rc, out, err = run_cmd(cmd, mx, self.env,
                                   stream=self.a.nuclei_verbose)
        vlog(f"nuclei {Path(template).name if Path(template).is_file() else Path(template).name + '/'} "
             f"rc={rc} jsonl={out_jsonl}")
        rows = []
        if Path(out_jsonl).exists():
            for line in Path(out_jsonl).read_text(errors="replace").splitlines():
                line = line.strip()
                if line.startswith("{"):
                    try:
                        rows.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
        return rows, rc


def sp_origin(url):
    sp = urlsplit(url)
    return f"{sp.scheme}://{sp.netloc}"


CTX_ORDER = {"raw": 3, "sq": 2, "tag": 1, None: 0}

WAF_BODY_SIGS = [
    ("cloudflare", re.compile(
        r"(?i)(attention required|cf-error-details|cloudflare ray id|"
        r"just a moment|checking your browser)")),
    ("akamai", re.compile(r"(?i)(reference\s*#\s*\d|akamai ghost|access denied.*akamai)")),
    ("imperva", re.compile(r"(?i)(incapsula incident id|powered by incapsula)")),
    ("sucuri", re.compile(r"(?i)(sucuri website firewall|sucuri cloudproxy)")),
    ("aws-waf", re.compile(r"(?i)(request blocked|<title>\s*403 forbidden\s*</title>)")),
    ("f5", re.compile(r"(?i)(the requested url was rejected|support id\s*[:#])")),
    ("cloudfront", re.compile(r"(?i)the request could not be satisfied")),
    ("azure-fd", re.compile(r"(?i)our services aren.t available right now")),
    ("barracuda", re.compile(r"(?i)barracuda networks")),
    ("fortiweb", re.compile(r"(?i)fortiweb")),
]
GENERIC_BLOCK = re.compile(
    r"(?i)(access denied|request (was )?blocked|request rejected|not acceptable|"
    r"too many requests|security policy|forbidden)")
BLOCK_STATUS = {403, 405, 406, 429, 503}


def waf_kind(row, needle=MARKER):
    resp = row.get("response") or ""
    if not resp:
        return None
    head, _, body = resp.partition("\r\n\r\n")
    hlow, blow = head.lower(), body.lower()
    if "cf-ray" in hlow and any(s in blow for s in
                                ("attention required", "cf-error", "ray id",
                                 "just a moment", "checking your browser")):
        return "cloudflare"
    for name, pat in WAF_BODY_SIGS:
        if pat.search(body):
            return name
    try:
        status = int(row.get("status-code") or 0)
    except (TypeError, ValueError):
        status = 0
    if status in BLOCK_STATUS and GENERIC_BLOCK.search(body) and needle in body:
        return f"http-{status}"
    return None


def marker_stats(body, name, idx, prefix="", label=MARKER):
    tok = f"<{label}_{idx}_"
    expected = name + "=" + (prefix or implicit_prefix(name))
    total = echo = 0
    start = 0
    while True:
        j = body.find(tok, start)
        if j < 0:
            break
        total += 1
        k = j - len(expected)
        if k >= 0 and body[k:j] == expected:
            before = body[k - 1] if k else "?"
            if before in "?&;":
                echo += 1
            elif k >= 5 and body[k - 5:k] == "&amp;":
                echo += 1
        start = j + len(tok)
    return total, echo


def parse_dynamic(rows, prefixes=None, drop_echo=True, always_keep=None,
                  label=MARKER):
    prefixes = prefixes or {}
    always_keep = always_keep or set()
    hits, escaped, echoed = {}, set(), set()
    unattributed = False
    groups = {}
    for r in rows:
        wk = waf_kind(r, f"<{label}_")
        if wk:
            return {}, set(), set(), False, wk
        groups.setdefault((r.get("template-id"), r.get("request")), []).append(r)

    for grp in groups.values():
        body = (grp[0].get("response") or "").partition("\r\n\r\n")[2]
        stats, best = {}, {}
        genuine, echo_only = set(), set()
        for r in grp:
            name = r.get("matcher-name") or ""
            if name == "__unattributed":
                unattributed = True
                continue
            try:
                param, idx_s, kind = name.rsplit("__", 2)
                idx = int(idx_s)
            except ValueError:
                continue
            if kind not in CTX_ORDER:
                continue
            if CTX_ORDER[kind] > CTX_ORDER.get(best.get(param), 0):
                best[param] = kind
            if kind in ("raw", "sq"):
                if idx not in stats:
                    stats[idx] = marker_stats(body, param, idx,
                                              prefixes.get(param, ""), label)
                total, echo = stats[idx]
                if total > echo:
                    genuine.add(param)
                elif total == echo:
                    echo_only.add(param)

        query_only = echo_only - genuine
        if drop_echo and len(query_only) >= 2:
            echoed |= (query_only - always_keep)
            genuine |= (query_only & always_keep)
        else:
            genuine |= query_only
        for p, k in best.items():
            if k in ("raw", "sq") and p in genuine:
                hits[p] = k
            elif k == "tag" and p not in genuine:
                escaped.add(p)

    escaped -= set(hits)
    unattr = unattributed and not hits and not escaped and not echoed
    return hits, escaped, echoed, unattr, None


STATIC_TOKEN = "<" + MARKER


def load_static_params(path, method):
    txt = Path(path).read_text(errors="replace")
    if method == "GET":
        blobs = re.findall(r'\{\{BaseURL\}\}/?\?([^"\n]+)', txt)
    else:
        blobs = re.findall(r'^\s*body:\s*"([^"]*)"\s*$', txt, re.M)
    words, values = [], {}
    for blob in blobs:
        for k, v in parse_qsl(blob, keep_blank_values=True):
            if not k or k in values:
                continue
            if not PARAM_RE.match(k) or len(k) > 64:
                continue
            i = v.find(STATIC_TOKEN)
            values[k] = v[:i] if i > 0 else ""
            words.append(k)
    return words, values


_STATIC_CACHE = {}


def cached_static(tpl_dir, name, method):
    p = Path(tpl_dir) / name
    try:
        mtime = p.stat().st_mtime
    except OSError:
        return [], {}
    key = (str(p), method, mtime)
    if key not in _STATIC_CACHE:
        _STATIC_CACHE[key] = load_static_params(p, method)
    return _STATIC_CACHE[key]


def read_wordlist(path):
    words, seen = [], set()
    for line in Path(path).read_text(errors="replace").splitlines():
        w = line.strip()
        if not w or w.startswith("#"):
            continue
        if PARAM_RE.match(w) and len(w) <= 64 and w not in seen:
            seen.add(w)
            words.append(w)
    return words


def finding_line(method, url, param=None, value=None):
    if param:
        shown = display_value() if value is None else value
        return f"{method} {url}  (body: {param}={shown})"
    return f"{method} {url}"


def emit_finding(line):
    if not (sys.stdout.isatty() and not os.environ.get("NO_COLOR")):
        print(line, flush=True)
        return
    match = re.match(r"^(GET|POST)\s+(.*)$", line)
    if not match:
        print(line, flush=True)
        return
    method, rest = match.group(1), match.group(2)
    suffix = ""
    mark = rest.find("  (")
    if mark >= 0:
        suffix, rest = rest[mark:], rest[:mark]
    code = "1;32" if method == "GET" else "1;36"
    out = f"{_paint(method.ljust(4), code, sys.stdout)} {rest}"
    out += suffix
    print(out, flush=True)


def name_probes(labels):
    return ([f'"><{label}"\'>' for label in labels]
            + [f"'><{label}\"'>" for label in labels])


def name_finding_line(method, url, probe, in_body=False):
    where = "body param name" if in_body else "param name"
    return f"{method} {url}  ({where}: {probe})"


def name_reflection(body, probe):
    total = echo = 0
    start = 0
    while True:
        j = body.find(probe, start)
        if j < 0:
            break
        total += 1
        after = body[j + len(probe):j + len(probe) + 1]
        before = body[j - 1] if j else ""
        if after == "=" and (before in "?&;" or
                             body[max(0, j - 5):j] == "&amp;"):
            echo += 1
        start = j + len(probe)
    return total, echo


def probe_param_name(url, method, sink, name, shim, timeout=15):
    sp = urlsplit(url)
    path = sp.path or "/"
    pairs = parse_qsl(sp.query, keep_blank_values=True)
    original = "&".join(f"{quote(k, safe='')}={quote(v, safe='')}"
                        for k, v in pairs)
    probe_pair = f"{quote(name, safe='')}=1"
    if shim:
        target = shim.rstrip("/") + path
        headers = {"X-Shim-Origin": f"{sp.scheme}://{sp.netloc}"}
    else:
        target = f"{sp.scheme}://{sp.netloc}{path}"
        headers = {}
    headers["User-Agent"] = UA
    if sink == "body":
        headers["Content-Type"] = "application/x-www-form-urlencoded"
        resp = requests.request("POST", target, data=probe_pair, headers=headers,
                                timeout=timeout, verify=False,
                                allow_redirects=True)
        shown = urlunsplit((sp.scheme, sp.netloc, path, sp.query, ""))
    else:
        query = "&".join(x for x in (original, probe_pair) if x)
        resp = requests.request(method, target + "?" + query, headers=headers,
                                timeout=timeout, verify=False,
                                allow_redirects=True)
        shown = urlunsplit((sp.scheme, sp.netloc, path, query, ""))
    return resp, shown


def scan_param_names(url, labels, nucl, args):
    found, suppressed = set(), 0
    shim = getattr(nucl, "shim", None)
    timeout = max(10, args.nuclei_timeout)
    for probe in name_probes(labels):
        for method, sink in (("GET", "query"), ("POST", "query"),
                         ("POST", "body")):
            try:
                resp, shown = probe_param_name(url, method, sink, probe,
                                               shim, timeout)
            except Exception as exc:
                vlog(f"{url}: name probe failed: {exc}")
                continue
            body = resp.text or ""
            total, echo = name_reflection(body, probe)
            if total <= echo:
                suppressed += total
                continue
            row = {"response": f"HTTP/1.1 {resp.status_code} X\r\n\r\n{body}",
                   "status-code": resp.status_code}
            if waf_kind(row, probe):
                suppressed += 1
                continue
            found.add(name_finding_line(method, shown, probe,
                                        sink == "body"))
    if found:
        vlog(f"{url}: parameter-name injection: {len(found)} finding(s)")
    return found, suppressed


def finding_url(url, param, label=MARKER):
    if not param or param == "?":
        return url
    shown = display_value(label)
    sp = urlsplit(url)
    out, seen = [], False
    for k, v in parse_qsl(sp.query, keep_blank_values=True):
        if k == param:
            out.append(f"{quote(k, safe='[]')}={quote(shown, safe='')}")
            seen = True
        else:
            out.append(f"{quote(k, safe='[]')}={quote(v, safe='')}")
    if not seen:
        out.append(f"{quote(param, safe='[]')}={quote(shown, safe='')}")
    return urlunsplit((sp.scheme, sp.netloc, sp.path, "&".join(out), ""))


def scan_target(url, args, nucl, scripts_dir, env):
    if is_static_asset(url):
        vlog(f"{url}: static asset path, skipped")
        return set(), 0, False
    t0 = time.monotonic()
    h = hashlib.sha1(url.encode()).hexdigest()[:10]
    tmp = Path(tempfile.mkdtemp(prefix="fparamx-"))
    findings, suppressed = set(), 0
    urlp = {k for k, _ in parse_qsl(urlsplit(url).query, keep_blank_values=True) if k}

    params = harvest(url, scripts_dir, env, args.harvest_timeout)
    vlog(f"{url}: {len(params)} params harvested")

    sw_get, sv_get, sw_post, sv_post = [], {}, [], {}
    if args.static:
        if args.static_words is not None:
            sw_get = list(args.static_words)
            sw_post = list(args.static_words)
        else:
            sw_get, sv_get = cached_static(args.tpl_dir, "xss.yaml", "GET")
            sw_post, sv_post = cached_static(args.tpl_dir, "xss-post.yaml", "POST")
        for label, w in (("GET", sw_get), ("POST", sw_post)):
            if not w:
                vlog(f"static {label}: wordlist empty/missing")

    if args.static:
        dyn_get = [p for p in params if p not in set(sw_get)]
        dyn_post = [p for p in params if p not in set(sw_post)]
        if len(dyn_get) == 1:
            dyn_get = list(params)
        if len(dyn_post) == 1:
            dyn_post = list(params)
    else:
        dyn_get, dyn_post = list(params), list(params)

    labels = list(getattr(args, "labels", None) or [MARKER])
    meta = {}
    specs = [
        ("dynamic", "GET", dyn_get, None, "query"),
        ("dynamic", "POST", dyn_post, None, "body"),
        ("dynamic", "POST", dyn_post, None, "query"),
    ]
    if args.static:
        sw_post_all = list(dict.fromkeys(list(sw_get) + list(sw_post)))
        sv_post_all = {**sv_get, **sv_post}
        specs += [
            ("static", "GET", sw_get, sv_get, "query"),
            ("static", "POST", sw_post_all, sv_post_all, "body"),
            ("static", "POST", sw_post_all, sv_post_all, "query"),
        ]
    try:
        for source, method, plist, values, sink in specs:
            plist = [p for p in plist if p != "__unattributed"]
            sid = "d" if source == "dynamic" else "s"
            for li, label in enumerate(labels):
                for c in range(0, len(plist), CHUNK):
                    chunk = plist[c:c + CHUNK]
                    tid = (f"fpx-{h}-{sid}-{method.lower()}-{sink}-"
                           f"{li}-{c // CHUNK}")
                    write_chunk_template(tmp, tid, method, url, chunk, values,
                                         label, sink)
                    meta[tid] = {"source": source, "method": method,
                                 "values": values or {}, "disp": None,
                                 "label": label, "sink": sink}

        if not args.no_path:
            for method in ("GET", "POST"):
                for li, label in enumerate(labels):
                    for suf, tpl_u, disp_u in make_path_cases(url, label):
                        tid = f"fpx-{h}-p-{method.lower()}-{li}-{suf}"
                        write_path_template(tmp, tid, method, tpl_u, label)
                        meta[tid] = {"source": "path", "method": method,
                                     "values": {}, "disp": disp_u,
                                     "label": label}

        cache_cases = cache_template_cases(url, labels[0])
        if not meta and not cache_cases:
            vlog(f"{url}: nothing to test (no params)")
            return findings, suppressed, True

        if meta:
            rows, rc = nucl.run(tmp, url, tmp / "scan.jsonl",
                                concurrency=args.concurrency,
                                with_query=False)
        else:
            rows, rc = [], 0

        by_tid = {}
        for r in rows:
            by_tid.setdefault(r.get("template-id"), []).append(r)

        counts = {}
        for tid, grp in by_tid.items():
            m = meta.get(tid) or {}
            source = m.get("source", "?")
            method = m.get("method", "?")
            values = m.get("values") or {}
            disp = m.get("disp")
            label = m.get("label", MARKER)
            sink = m.get("sink", "query")
            hits, escaped, echoed, unattr, waf = parse_dynamic(
                grp, values, drop_echo=not args.keep_url_echo,
                always_keep=urlp, label=label)
            c = counts.setdefault((source, method),
                                  {"hit": 0, "esc": 0, "echo": 0, "waf": None})
            c["hit"] += len(hits)
            c["esc"] += len(escaped)
            c["echo"] += len(echoed)
            for p in sorted(hits):
                if source == "path":
                    findings.add(finding_line(method, disp))
                elif method == "POST" and sink == "body":
                    prefix = values.get(p) or implicit_prefix(p)
                    findings.add(finding_line(method, url, p,
                                              prefix + display_value(label)))
                else:
                    findings.add(finding_line(method, finding_url(url, p, label)))
            suppressed += len(escaped) + len(echoed)
            if waf:
                c["waf"] = waf
            elif unattr:
                findings.add(finding_line(method, disp or url))

        if cache_cases:
            probe = name_probes([labels[0]])[0]
            chunk_size = 250
            chunks = [cache_cases[i:i + chunk_size]
                      for i in range(0, len(cache_cases), chunk_size)]

            def run_cache_chunk(idx, chunk):
                cdir = tmp / f"cache-{idx}"
                cdir.mkdir()
                tid = f"fpx-{h}-cache-{idx}"
                write_cache_template(cdir, tid, chunk, probe)
                crows, crc = nucl.run(
                    cdir, url, cdir / "scan.jsonl",
                    concurrency=max(40, args.concurrency),
                    with_query=False, timeout=4, max_time=120, retry=False,
                    rate_limit=max(100, args.rate_limit))
                hits, sup = set(), 0
                for r in crows:
                    body = (r.get("response") or "").partition("\r\n\r\n")[2]
                    total, echo = name_reflection(body, probe)
                    if total <= echo:
                        sup += total
                        continue
                    if waf_kind(r, probe):
                        sup += 1
                        continue
                    hits.add(name_finding_line(
                        "GET", cache_row_url(r, url), probe))
                return hits, sup, crc, idx

            cache_hits = 0
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(run_cache_chunk, i, c)
                           for i, c in enumerate(chunks)]
                for future in as_completed(futures):
                    hits, sup, crc, idx = future.result()
                    findings |= hits
                    suppressed += sup
                    cache_hits += len(hits)
                    if crc == 124:
                        vlog(f"{url}: cache chunk {idx} timed out")
            if cache_hits:
                vlog(f"{url}: cache-deception templates: {cache_hits} finding(s)")

        for (source, method), c in sorted(counts.items()):
            vlog(f"{url}: {source} {method}: {c['hit']} param(s) reflect"
                 + (f", {c['esc']} escaped" if c["esc"] else "")
                 + (f", {c['echo']} url-echo" if c["echo"] else "")
                 + (f", WAF: {c['waf']}" if c["waf"] else ""))

        if not getattr(args, "no_name", False):
            name_findings, name_suppressed = scan_param_names(
                url, labels, nucl, args)
            findings |= name_findings
            suppressed += name_suppressed

        if rc != 0:
            log(f"! {url}: nuclei rc={rc}")
        vlog(f"{url}: {len(findings)} finding(s), {suppressed} suppressed, "
             f"{time.monotonic() - t0:.1f}s")
        return findings, suppressed, rc == 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def start_shim(args, scripts_dir, env):
    port = int(os.environ.get("SHIM_PORT") or 0) or free_port()
    script = scripts_dir / "edgeproxy.py"
    if not script.exists():
        log(f"[!] edgeproxy.py not found in {scripts_dir}; direct mode")
        return None, None
    proc = subprocess.Popen([sys.executable, str(script), "--origin", "http://127.0.0.1",
                             "--threads", "64", "--port", str(port)],
                            env=env, stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                vlog(f"shim listening on {port}")
                return port, proc
        except OSError:
            time.sleep(0.1)
    log("[!] shim did not start; direct mode")
    proc.terminate()
    return None, None


def build_env(args):
    env = dict(os.environ)
    proxy = args.proxy
    if proxy is True:
        proxy = os.environ.get("FPARAMX_PROXY", "socks5h://127.0.0.1:10808")
    if proxy:
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                  "http_proxy", "https_proxy", "all_proxy"):
            env[k] = proxy
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["no_proxy"] = "127.0.0.1,localhost"
    os.environ.update({k: env[k] for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
                                           "http_proxy", "https_proxy", "all_proxy",
                                           "NO_PROXY", "no_proxy") if k in env})
    return env


_EMBEDDED_ZIP = ""


def _materialize_embedded():
    d = Path(tempfile.mkdtemp(prefix="fparamx-deps-"))
    with zipfile.ZipFile(io.BytesIO(base64.b64decode(_EMBEDDED_ZIP))) as z:
        z.extractall(d)
    atexit.register(shutil.rmtree, d, True)
    return d


def resolve_dirs(args):
    here = Path(__file__).resolve().parent
    scripts = Path(os.environ["FPARAMX_SCRIPTS"]) if os.environ.get("FPARAMX_SCRIPTS") else None
    tpl = Path(os.environ["FPARAMX_TPL"]) if os.environ.get("FPARAMX_TPL") else (
        Path(args.tpl) if args.tpl else None)
    for candidate in (here / "wordlists", here / "fparamx"):
        if scripts is None and (candidate / "paramfinder.py").exists():
            scripts = candidate
        if tpl is None and (candidate / "xss.yaml").exists():
            tpl = candidate
    if scripts is None or tpl is None:
        embedded = _materialize_embedded()
        scripts = scripts or embedded
        tpl = tpl or embedded
    args.tpl_dir = tpl
    return scripts


def parse_args(argv=None):
    ap = argparse.ArgumentParser(
        description=(
            "fparamx - reflected XSS parameter hunter.\n\n"
            "Harvests parameter names, then runs static and dynamic GET,\n"
            "POST-body and POST-query probes through nuclei, with per-parameter\n"
            "attribution and path-segment injection. Reports raw reflections."),
        epilog=(
            "examples:\n"
            "  fparamx.py -u https://target/app?x=1\n"
            "  fparamx.py -l targets.txt --workers 8 -o hits.txt --resume\n"
            "  fparamx.py -u https://target --value staging --value 'test<x\"'\n"
            "  fparamx.py -u https://target --no-static --no-shim -v\n\n"
            "authorized testing only: you are responsible for your targets."),
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("targets", nargs="*", help="domain(s) or URL(s)")
    ap.add_argument("-u", "--url", action="append", default=None, metavar="URL",
                    help="single target URL (repeatable)")
    ap.add_argument("-l", "--list", help="file with one target per line")
    ap.add_argument("--proxy", nargs="?", const=True, default=None,
                    help="proxy URL (bare --proxy uses FPARAMX_PROXY or "
                         "socks5h://127.0.0.1:10808)")
    ap.add_argument("--workers", type=int, default=4, help="targets in parallel (default 4)")
    ap.add_argument("--concurrency", type=int, default=20,
                    help="nuclei -c: chunk templates in flight (default 20)")
    ap.add_argument("--rate-limit", type=int, default=100,
                    help="nuclei -rl requests/sec per process (default 100)")
    ap.add_argument("--harvest-timeout", type=int, default=60,
                    help="budget per harvest tool in seconds (default 60)")
    ap.add_argument("--resume", action="store_true",
                    help="skip targets already completed in the -o FILE.done state")
    ap.add_argument("--no-path", action="store_true",
                    help="skip path-segment injection (3 variants, GET+POST)")
    ap.add_argument("--no-name", action="store_true",
                    help="skip parameter-name injection probes")
    ap.add_argument("--keep-url-echo", action="store_true",
                    help="report params that appear only as part of an echoed "
                         "request URL (default: suppress them, except params "
                         "from the input URL)")
    ap.add_argument("--value", action="append", default=None, metavar="VALUE",
                    help="benign marker value that REPLACES the built-in "
                         "<1337fparamx\"'> probe; repeat for several values. "
                         "Quotes/angle brackets are allowed; executable XSS "
                         "payloads are rejected.")
    ap.add_argument("--wordlist",
                    help="custom static wordlist (one param per line, GET + POST)")
    ap.add_argument("-o", "--output", help="also save findings (METHOD URL) to this file")
    ap.add_argument("--static", action="store_true", default=True,
                    help="run the static wordlists (default: on)")
    ap.add_argument("--no-static", dest="static", action="store_false")
    ap.add_argument("--no-shim", action="store_true",
                    help="talk to targets directly (no browser-fingerprint shim)")
    ap.add_argument("--tpl", help="external wordlist directory (default: built-in)")
    ap.add_argument("--timeout", dest="nuclei_timeout", type=int, default=8,
                    help="per-request nuclei timeout (s)")
    ap.add_argument("--max-time", dest="nuclei_timeout_max", type=int, default=180,
                    help="per-target nuclei budget (s)")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="fparamx's own verbose log (commands, counts, timings)")
    ap.add_argument("-nv", "--nuclei-verbose", action="store_true",
                    help="pass -v to nuclei (live requests / findings)")
    ap.add_argument("-q", "--quiet", action="store_true",
                    help="suppress the banner and progress output")
    ap.add_argument("--version", action="version",
                    version=f"%(prog)s {__version__}")
    return ap.parse_args(argv)


def read_lines(path):
    try:
        return {l.strip() for l in Path(path).read_text(errors="replace").splitlines()
                if l.strip()}
    except OSError:
        return set()


def main(argv=None):
    global VERBOSE, QUIET
    args = parse_args(argv)
    VERBOSE = args.verbose
    QUIET = args.quiet
    started = time.monotonic()
    print_banner()

    labels = []
    for item in (args.value or []):
        label = str(item).strip()
        if not label:
            continue
        error = probe_value_error(label)
        if error:
            print(f"[!] --value must be a benign marker value ({error}); "
                  f"e.g. --value 'test<x\"'", file=sys.stderr)
            return 2
        if label not in labels:
            labels.append(label)
    args.labels = labels or [MARKER]

    targets = load_targets(args)
    if not targets:
        print("[!] no targets (pass -u URL, URLs, or -l file)",
              file=sys.stderr)
        return 2
    if not QUIET:
        log(f"scanning {len(targets)} target(s)")

    scripts_dir = resolve_dirs(args)
    env = build_env(args)

    if args.wordlist:
        if not Path(args.wordlist).is_file():
            print(f"[!] wordlist not found: {args.wordlist}", file=sys.stderr)
            return 2
        args.static_words = read_wordlist(args.wordlist)
        if not args.static_words:
            print("[!] wordlist has no valid parameter names", file=sys.stderr)
            return 2
    else:
        args.static_words = None

    output = Path(args.output) if args.output else None
    prior, done = set(), set()
    if args.resume:
        if output:
            prior = read_lines(output)
            done = read_lines(Path(str(output) + ".done"))
        else:
            log("--resume needs -o FILE; every target will be scanned")
    elif output:
        Path(str(output) + ".done").write_text("")

    shim_port, shim_proc = (None, None)
    if not args.no_shim:
        shim_port, shim_proc = start_shim(args, scripts_dir, env)

    nucl = Nuclei(args, args.tpl_dir, shim_port, env)
    vlog(f"{len(targets)} target(s), static={'on' if args.static else 'off'}, "
        f"shim={'on' if shim_port else 'off'}, workers={args.workers}, "
        f"concurrency={args.concurrency}, rl={args.rate_limit}"
        + (", resume" if args.resume else "")
        + (f", wordlist={len(args.static_words)}" if args.static_words else ""))

    findings = set()
    lock = threading.Lock()

    def job(t):
        if t in done:
            vlog(f"{t}: done, skipped (--resume)")
            return
        try:
            f, sup, ok = scan_target(t, args, nucl, scripts_dir, env)
        except Exception as e:
            log(f"! {t}: {type(e).__name__}: {e}")
            return
        with lock:
            new_findings = [x for x in f if x not in findings]
            findings.update(f)
            for line in sorted(new_findings):
                emit_finding(line)
                if output:
                    with open(output, "a", encoding="utf-8") as fh:
                        fh.write(line + "\n")
            if ok and output:
                with open(str(output) + ".done", "a") as fh:
                    fh.write(t + "\n")

    try:
        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as ex:
            futs = {ex.submit(job, t): t for t in targets}
            for f in as_completed(futs):
                f.result()
    finally:
        if shim_proc:
            shim_proc.terminate()
            try:
                shim_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                shim_proc.kill()

    lines = (prior | findings) if args.resume else findings
    ordered = sorted(lines)
    if output:
        output.write_text("".join(f"{line}\n" for line in ordered))
    vlog(f"{len(ordered)} finding(s)" + (f" -> {output}" if output else ""))
    if not QUIET:
        log(f"done · {len(ordered)} finding(s) · "
            f"{time.monotonic() - started:.1f}s")
    return 0



_EMBEDDED_ZIP = (
    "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"
    "hdVoq+s+Qe3u3QYkg8I/pTaPy/FEu4RF6Sbb7hThtuhyWVb7g3Qfo7bW7GlXneikwn9qo6eGtxod6shFF66Wihfm4nX1U8Tzo8NG"
    "t2w6Pprp2qiT2l27Mn+r6D0Uvf5E7N6RGD/8jP5W1aMYOG8N1mSNgLwTS16lG6XviSKIGH0wr3vm5USpvxrGmVNC9OLAjC3/3PTe"
    "5YFa1tkRw2pEwSeGQo66NfMvlLe+dIrXE25t0LlYgrtaah7q5R4SjeG9NvWbXtGyOIZo/k0E9M8a2yrvENQMzudfeYwkhtrsp+94"
    "JlCMhfn6mjp94O84luavioKDGK1RnOvE6G5tQb6h63W83i+kiObFGG55aCpjSdDRPVYur1kpJk1M75l4tAFRzD1it4qHVsWX1kQp"
    "jueoFqtS+mNqO/9E6SObe322mwee0BWrvD7SNylhmm8UCYgx33eDPWX8m2ItreLNWBOxj1WVkw+/0+WlxCrByVv9pLhLMVb19UrI"
    "HzU9KmNO5sl5E5p1M92um+SzJdn8+1QPddeH/llVVRfTvXsLpBNAo2gFECWUc1joQieNZve0yiCmyqwWujMmaXRJI1wx1bcW5t9o"
    "Wj7EuriZPxy6bau4xybW2Pm0pjYXKfGqiHirqlIXEMRaziQ37cOKhlhiHXJTO2omZ1any6ghprp678tKJ1udzCp3wqKGdZ7vfB2t"
    "ins9SllriEp6n1Aba1iuVFU4mjdWSbCF2gTDbzqLhm0KVcEb3ldFMiyJsSoAacymLAxDxaqERqgNcJraOHpnT1V6w7boqgSEUZto"
    "2MlIVVa0yXtVJlp8UpW1WZiNLegFSZUt6WUIlbWGEV1lnaE311lv3qjNPV+7aag2QQmrFVUnCGFNuw5UcpPlhio0BNNS0qrkvJj2"
    "Iq3kzsod1Sk8//2eKhV+f9dRrcLpf3ykaoW3//RE9Qpf/3CgipVbKY9Us3LO2lPVioM/UN3Csz9Rp7WCV//8TLUrjQ7p7VSVnKXy"
    "SyOrwswzv5tR2s5TncNDP5+p0uGYv7xQrcMvf32laodTfrlQvcMbf3ujiq+qL9w5C/+L8mgFx1xVm1TBLVek9VfpllzW09kFX7zh"
    "3gb88JXCSnOCVslZqcIK65LCSvJYuFWluMiogm/NDxSrJOsStYJH/aiwwrqksMK6pLDCuqSwwrqksMK6pLDCuqSwwrqksMK6pLCq"
    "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"
)

if __name__ == "__main__":
    sys.exit(main())

