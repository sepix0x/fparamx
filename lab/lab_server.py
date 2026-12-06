#!/usr/bin/env python3
"""Local reflection lab for fparamx.

Every endpoint reflects the first recognised parameter (p, search, q, query)
in a different sink, so the scanner can be tested against known ground truth.
Safe by construction: binds 127.0.0.1, no outbound requests, no state.

    python3 lab/lab_server.py --port 8099

Endpoints:
    /raw              raw HTML body reflection
    /attr-dq          raw inside a double-quoted attribute
    /attr-sq          raw inside a single-quoted attribute
    /script-raw       raw inside a <script> block
    /script-dq        inside a JS double-quoted string (quotes escaped)
    /json             JSON response (quotes escaped)
    /text             text/plain raw
    /html-escaped     HTML-escaped (not exploitable)
    /url-echo         echoes the full request URL raw
    /url-echo-esc     echoes the full request URL HTML-escaped
    /waf              403 Cloudflare-style block page echoing the URL
    /redirect         302 to /raw with the same query
    /trunc            reflects only the first 12 chars
    /mixed            p raw, q HTML-escaped
    /both             p and q raw (multi-parameter attribution)
    /static-raw       raw reflection of search/query/qs/name/q/p
    /post-only        POST body only (GET/query ignored)
    /post-query       POST query only (body/GET ignored)
    /post-split       POST body p and POST query q, separately
    /get-only         GET only (POST ignored)
    /path/<value>     raw reflection of the last path segment
    /no               no reflection
"""
from __future__ import annotations

import argparse
import html
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

PARAMS = ("p", "search", "query", "qs", "name", "q", "uniqueparam")


class Lab(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "fparamx-lab"

    def log_message(self, fmt, *args):
        if getattr(self.server, "verbose", False):
            sys.stderr.write("[lab] " + (fmt % args if args else fmt) + "\n")

    def _collect(self):
        sp = urlsplit(self.path)
        query_values = parse_qs(sp.query, keep_blank_values=True)
        body_values = {}
        if self.command in ("POST", "PUT", "PATCH"):
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            raw = self.rfile.read(length).decode("utf-8", "replace") if length else ""
            body_values = parse_qs(raw, keep_blank_values=True)
        values = {k: list(v) for k, v in body_values.items()}
        for k, vals in query_values.items():
            values.setdefault(k, []).extend(vals)
        return sp, values, query_values, body_values

    def _first(self, values):
        for name in PARAMS:
            if name in values and values[name]:
                return values[name][0]
        return ""

    def _send(self, body: str, status: int = 200,
              ctype: str = "text/html; charset=utf-8", headers=None):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _handle(self):
        sp, values, query_values, body_values = self._collect()
        v = self._first(values)
        path = sp.path

        if path == "/raw":
            return self._send(f"<html><body>RAW[{v}]</body></html>")
        if path == "/attr-dq":
            return self._send(f'<html><body><div data-v="{v}">x</div></body></html>')
        if path == "/attr-sq":
            return self._send(f"<html><body><div data-v='{v}'>x</div></body></html>")
        if path == "/script-raw":
            return self._send(f"<html><script>var v = {v};</script></html>")
        if path == "/script-dq":
            js = json.dumps(v)[1:-1]
            return self._send(f'<html><script>var v = "{js}";</script></html>')
        if path == "/json":
            body = json.dumps({"v": v})
            return self._send(body, ctype="application/json")
        if path == "/text":
            return self._send(f"text reflection: {v}",
                              ctype="text/plain; charset=utf-8")
        if path == "/html-escaped":
            return self._send(f"<html><body>ESC[{html.escape(v, quote=True)}]</body></html>")
        if path in ("/url-echo", "/url-echo-esc"):
            pairs = "&".join(f"{k}={v}" for k, vals in values.items() for v in vals)
            shown = f"/url-echo?{pairs}" if pairs else self.path
            if path == "/url-echo-esc":
                shown = html.escape(shown, quote=True)
            return self._send(f"<html><body>URL: {shown}</body></html>")
        if path == "/waf":
            pairs = "&".join(f"{k}={v}" for k, vals in values.items() for v in vals)
            shown = f"/waf?{pairs}" if pairs else self.path
            self._send("<html><head><title>Attention Required! | Cloudflare</title></head>"
                       f"<body>Access denied. Ray ID. URL: {shown}</body></html>",
                       status=403, headers={"cf-ray": "lab-1234"})
            return
        if path == "/redirect":
            query = ("?" + sp.query) if sp.query else ""
            self.send_response(302)
            self.send_header("Location", "/raw" + query)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/trunc":
            return self._send(f"<html><body>TRUNC[{v[:12]}]</body></html>")
        if path == "/mixed":
            p = values.get("p", [""])[0]
            q = values.get("q", [""])[0]
            return self._send(f"<html><body>p={p} q={html.escape(q, quote=True)}</body></html>")
        if path == "/both":
            p = values.get("p", [""])[0]
            q = values.get("q", [""])[0]
            return self._send(f"<html><body>[p={p}] [q={q}]</body></html>")
        if path == "/post-only":
            if self.command == "POST":
                bp = self._first(body_values)
                return self._send(f"<html><body>POSTONLY[{bp}]</body></html>")
            return self._send("<html><body>GET ignored</body></html>")
        if path == "/post-query":
            if self.command == "POST":
                q = self._first(query_values)
                return self._send(f"<html><body>POSTQUERY[{q}]</body></html>")
            return self._send("<html><body>GET ignored</body></html>")
        if path == "/post-split":
            if self.command == "POST":
                bp = body_values.get("p", [""])[0]
                qq = query_values.get("q", [""])[0]
                return self._send(f"<html><body>[p={bp}] [q={qq}]</body></html>")
            return self._send("<html><body>GET ignored</body></html>")
        if path.startswith("/name-reflect") or path == "/name-escaped":
            first = next(iter(values), "")
            val = values.get(first, [""])[0] if first else ""
            shown = (html.escape(first, quote=True)
                     if path == "/name-escaped" else first)
            return self._send(
                f'<html><body><input type="hidden" name="{shown}" '
                f'value="{html.escape(val, quote=True)}"/></body></html>')
        if path == "/get-only":
            if self.command == "GET":
                return self._send(f"<html><body>GETONLY[{v}]</body></html>")
            return self._send("<html><body>POST ignored</body></html>")
        if path == "/static-raw":
            return self._send(f"<html><body>STATIC[{v}]</body></html>")
        if path == "/no":
            return self._send("<html><body>nothing here</body></html>")
        if path.startswith("/path/"):
            seg = unquote(path[len("/path/"):])
            return self._send(f"<html><body>PATH[{seg}]</body></html>")
        if path in ("/", ""):
            return self._send("<html><body>fparamx lab. try /raw?p=1</body></html>")
        return self._send("<html><body>404</body></html>", status=404)

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()

    def do_PUT(self):
        self._handle()

    def do_PATCH(self):
        self._handle()


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8099)
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    ThreadingHTTPServer.allow_reuse_address = True
    srv = ThreadingHTTPServer((args.host, args.port), Lab)
    srv.daemon_threads = True
    srv.verbose = args.verbose
    print(f"[lab] http://{args.host}:{args.port}", file=sys.stderr, flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
