#!/usr/bin/env python3
"""fparamx - simple XSS reflection hunter.

Flow (per target):
  1. harvest parameter names: fallparams + paramfinder.py (+ URL/href params)
  2. run the static wordlists (xss.yaml GET / xss-post.yaml POST), re-chunked
     and attributed exactly like the dynamic pass
  3. run the dynamic templates: harvested params, 25 per request, GET query,
     POST body and POST query
  4. path-segment injection: replace / append / concatenate the last segment
     (GET + POST), reported as the mutated URL
  5. parameter-name injection: benign `"><label` / `'><label` names in GET
     query, POST body and POST query, for pages that echo the NAME
  6. cache-deception templates: the full separator x extension cross-product
     for dynamic targets (.jsp/.php/...), generated as nuclei templates and
     run by default in 250-path chunks
  7. report each reflected parameter/name with its escape context

Probe values:
  With no --value, the built-in probe <1337fparamx"'> is used (double + single
  quote, then >). Supplying --value REPLACES it; repeat for several values.
  Quotes, angle brackets and spaces are allowed, but executable XSS payloads
  are rejected. Each parameter still gets a unique marker:
      --value staging --value 'test<x"'
  Raw reflections are reported; escaped reflections are counted with -v.

False positives are suppressed (counted; shown only with -v):
  - escaped reflections (`tag`: quotes escaped/removed, not exploitable)
  - CDN/WAF block pages that echo the payload (Cloudflare, Akamai, Imperva,
    Sucuri, AWS WAF, F5, CloudFront, Azure FD, Barracuda, FortiWeb)
  - static-asset targets (.js/.css/.png/... URLs are not reflection surfaces)
Raw reflections that sit in an echoed request URL are suppressed only when at
least two such params appear in one response, and never for params present in
the input URL (the operator's chosen surface). --keep-url-echo reports them
all. Standalone reflections are always reported, however many.

Attribution is done by nuclei itself: each parameter value carries a unique
marker and each marker has its own matcher, so `matcher-name` in the JSONL
output names the parameter. No bisection pass.

Output:
  stdout is findings only. The full URL is always shown, and POST-body
  reflections name the vulnerable parameter explicitly:
    GET  https://t/app?param=<1337fparamx"'>            GET query
    POST https://t/app?param=<1337fparamx"'>            POST query
    POST https://t/app  (body: param=<1337fparamx"'>)   POST body
    GET  https://t/app/<1337fparamx"'>                  path reflection
    GET  https://t/app?%22%3E%3C1337fparamx%22%27%3E=1  (param name: "><1337fparamx"'>)
    POST https://t/app  (body param name: "><1337fparamx"'>)
  -o FILE also saves those lines; -o FILE.done tracks --resume state.
  Progress/warnings go to stderr, and only with -v.

Usage:
  fparamx.py -u https://target/path?x=1
  fparamx.py -l targets.txt --workers 8 --proxy -o hits.txt --resume
  fparamx.py targets.txt                 # positional file is read as a list
  fparamx.py https://t/ --wordlist params.txt
  fparamx.py https://t/ -v               # fparamx's own debug log
  fparamx.py https://t/ -nv              # nuclei's verbose output (live)
  fparamx.py https://t/ --no-static --no-shim
  fparamx.py https://t/ --value staging --value 'test<x"' -v

Performance:
  one nuclei process per target (all chunks share -c/-rl); the dynamic pass
  only tests harvested params the static wordlists do not already cover.
  --workers (targets), --concurrency (nuclei -c), --rate-limit (nuclei -rl)
  are the load knobs; defaults are deliberately moderate.
  --resume skips targets completed in a previous -o run (FILE.done);
  a nuclei error leaves it unmarked so --resume retries it.
  --no-path disables the path-segment pass; --no-name disables the
  parameter-name injection pass.
  Cache-deception templates are always generated for dynamic targets
  (.jsp/.php/...): every extension x every separator (976 paths), split into
  250-path chunks, two chunks in parallel (c40, 4s request timeout).
  --proxy takes any HTTP/SOCKS URL; bare --proxy uses FPARAMX_PROXY or
  socks5h://127.0.0.1:10808 (handy for a host/VPN proxy).

Env:
  FPARAMX_TPL      external wordlist directory (default: built-in)
  FPARAMX_SCRIPTS  external helper directory (default: built-in)
  SHIM_PORT        fixed shim port (default: random free port)

Rules: rate limits stay modest; no DoS, no destructive requests.
"""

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
    """Return why a --value probe is unusable, or '' when it is fine."""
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
    """Value shown in reported URLs: <label"'> (double + single quote)."""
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
    """Every separator x extension variant as (nuclei_path, display_url).

    Only dynamic targets (.jsp/.php/...) are expanded; the base extension is
    kept (`app.jsp;.css` -> `app.jsp%0a.js`, ...). Full cross-product.
    """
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
    """Recover the target-origin URL from a nuclei row (shim-aware)."""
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
    """True only for real static files.

    `;` starts a path parameter (e.g. `/app.jsp;.css` or `;jsessionid=…`), so
    the extension before the first `;` is the resource's real one. Skipping
    the whole URL on the trailing `.css` hid dynamic JSP endpoints.
    """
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
    """Return parameter names: URL params first, then link/form params, then
    fallparams/paramfinder output (sorted)."""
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
    """Full query for a chunk: original params preserved, tested params get a
    unique marker (a duplicate appended after the original would be ignored by
    most apps). `values` maps a wordlist param to a value prefix (e.g. the
    `https://` in front of `url`'s marker); `label` selects the probe label."""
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
    """GET always uses the query; POST is tested in the body and in the query.

    Each surface is isolated: POST-body templates send the marks only in the
    form body (clean path), while POST-query templates put the marks on the
    path and send no body. That way a body-only or query-only reflection is
    attributed to the right place.
    """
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
    """3 path-segment variants: (suffix, template_path, display_url).

    path-based reflections are common when the value is in the path, not a
    query parameter (e.g. /ds/yado/kumamoto/<marker>)."""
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
    """Return the WAF/CDN name when the response is a block page, else None."""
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
    """(total occurrences of this param's marker, occurrences in query form).

    Query form = `<name>=<prefix>` immediately followed by the marker, with
    `?`, `&`, `;` or `&amp;` before the name -- i.e. the response is echoing
    the request URL/query. `prefix` is the wordlist value prefix (the
    `https://` sent in front of `url`'s marker). A genuine reflection puts the
    value on its own (text, attribute, JS string, ...), so it counts as
    non-echo even when all 25 parameters are vulnerable.
    """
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
    """matcher-name = '<param>__<idx>__raw|__sq|__tag'.

    Per parameter: raw/sq wins over tag (a raw reflection matches the tag
    pattern too). Tag-only = `escaped` (JSON/JS-escaped quotes), suppressed.
    Query-form (`name=<marker>`) params are a URL echo when at least two of
    them appear in one response -- suppressed, except parameters that were in
    the input URL (`always_keep`), which are the operator's chosen surface.
    Standalone reflections are always kept; `drop_echo=False` disables echo
    suppression entirely. A WAF/CDN block page voids the chunk.
    """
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
    """Params from a static wordlist template, plus any value prefix (the
    `https://` in front of `url`'s marker). The old -N suffixes are dropped:
    our per-chunk markers are unique already."""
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
    """Parse a wordlist template once per process (mtime-aware)."""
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
    """One output line. POST-body hits name the vulnerable parameter."""
    if param:
        shown = display_value() if value is None else value
        return f"{method} {url}  (body: {param}={shown})"
    return f"{method} {url}"


def emit_finding(line):
    """Print a finding; color it only on an interactive stdout."""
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
    """Benign parameter-name breakout markers (never XSS payloads).

    Each probe is `">` + the exact default value `<label"'>`, so findings
    show the same `<label"'>` marker as value probes.
    """
    return ([f'"><{label}"\'>' for label in labels]
            + [f"'><{label}\"'>" for label in labels])


def name_finding_line(method, url, probe, in_body=False):
    """One output line for a parameter-NAME reflection."""
    where = "body param name" if in_body else "param name"
    return f"{method} {url}  ({where}: {probe})"


def name_reflection(body, probe):
    """(total, echo) occurrences of a parameter-name probe."""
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
    """Send a parameter-NAME probe; return (response, display_url)."""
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
    """Test whether the server reflects injected parameter NAMES.

    Benign breakout markers only: `"><label` and `'><label`. One request per
    probe/surface, so attribution is exact. URL-echo-only hits are suppressed.
    """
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
    """Target URL with the reflected parameter set to the visible probe."""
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
    """Return (finding_lines, suppressed_count, completed)."""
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
    """Extract the built-in paramfinder/edgeproxy/wordlists to a temp dir."""
    d = Path(tempfile.mkdtemp(prefix="fparamx-deps-"))
    with zipfile.ZipFile(io.BytesIO(base64.b64decode(_EMBEDDED_ZIP))) as z:
        z.extractall(d)
    atexit.register(shutil.rmtree, d, True)
    return d


def resolve_dirs(args):
    """Locate support files: env override, ./wordlists, ./fparamx, embedded."""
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
    "BiSDwj+lNo/L8US7hEXpJtvuFOG26HJZVvuDdB+jttbsaVed6KTCf2qjp4a3Gh3qyEUXrpaKF+bidfVTxPOjw0a3bDo+munaqJPa"
    "Xbsyf6voPRS9/kTs3pEYP/yM/lbVoxg4bw3WZI2AvBNLXqUbpe+JIogYfTCve+blRKm/GsaZU0L04sCMLf/c9N7lgVrW2RHDakTB"
    "J4ZCjro18y+Ut750itcTbm3QuViCu1pqHurlHhKN4b029Zte0bI4hmj+TQT0zxrbKu8Q1AzO5195jCSG2uyn73gmUIyF+fqaOn3g"
    "7ziW5q+KgoMYrVGc68Tobm1BvqHrdbzeL6SI5sUYbnloKmNJ0NE9Vi6vWSkmTUzvmXi0AVHMPWK3iodWxZfWRCmO56gWq1L6Y2o7"
    "/0TpI5t7fbabB57QFau8PtI3KWGabxQJiDHfd4M9ZfybYi2t4s1YE7GPVZWTD7/T5aXEKsHJW/2kuEsxVvX1SsgfNT0qY07myXkT"
    "mnUz3a6b5LMl2fz7VA9114f+WVVVF9O9ewukE0CjaAUQJZRzWOhCJ41m97TKIKbKrBa6MyZpdEkjXDHVtxbm32haPsS6uJk/HLpt"
    "q7jHJtbY+bSmNhcp8aqIeKuqUhcQxFrOJDftw4qGWGIdclM7aiZnVqfLqCGmunrvy0onW53MKnfCooZ1nu98Ha2Kez1KWWuISnqf"
    "UBtrWK5UVTiaN1ZJsIXaBMNvOouGbQpVwRveV0UyLImxKgBpzKYsDEPFqoRGqA1wmto4emdPVXrDtuiqBIRRm2jYyUhVVrTJe1Um"
    "WnxSlbVZmI0t6AVJlS3pZQiVtYYRXWWdoTfXWW/eqM09X7tpqDZBCasVVScIYU27DlRyk+WGKjQE01LSquS8mPYireTOyh3VKTz/"
    "/Z4qFX5/11Gtwul/fKRqhbf/9ET1Cl//cKCKlVspj1Szcs7aU9WKgz9Q3cKzP1GntYJX//xMtSuNDuntVJWcpfJLI6vCzDO/m1Ha"
    "zlOdw0M/n6nS4Zi/vFCtwy9/faVqh1N+uVC9wxt/e6OKr6ov3DkL/4vyaAXHXFWbVMEtV6T1V+mWXNbT2QVfvOHeBvzwlcJKc4JW"
    "yVmpwgrrksJK8li4VaW4yKiCb80PFKsk6xK1gkf9qLDCuqSwwrqksMK6pLDCuqSwwrqksMK6pLDCuqSwwrqksKrF3ydWqcC6pLDC"
    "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"
)

if __name__ == "__main__":
    sys.exit(main())

