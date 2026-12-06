#!/usr/bin/env python3
"""Plain-HTTP forwarding shim: lets Go-based scanners (nuclei/ffuf/dalfox) reach
origins that fingerprint the TLS client and tarpit Go's crypto/tls.

nuclei  --(plain HTTP)-->  this shim  --(OpenSSL TLS via requests)-->  origin

Usage:
    python3 edgeproxy.py --origin https://components.arrow.com --port 8081
    nuclei -u 'http://127.0.0.1:8081/federationregistrationservice/fed_reset_password.jsp?k=x' \
           -t xss-checker.yaml -nh

Rewrite each target URL by replacing the origin with http://127.0.0.1:8081.
The Host header sent to the origin is the real one, so name-based routing works.
"""

import argparse
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from curl_cffi import requests
    _CFFI = True
except ImportError:
    import requests
    _CFFI = False
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

BROWSER_HEADERS = {
    "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
                   "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"),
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

HOP_BY_HOP = {
    "host", "connection", "proxy-connection", "keep-alive", "transfer-encoding",
    "te", "trailer", "upgrade", "content-length", "accept-encoding",
    "proxy-authorization",
}
FINGERPRINT_CRITICAL = {
    "user-agent", "accept", "accept-language", "upgrade-insecure-requests",
    "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user",
    "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform",
}
ORIGIN_HEADER = "x-shim-origin"
CLIENT_DROP = HOP_BY_HOP | FINGERPRINT_CRITICAL | {ORIGIN_HEADER}
RESP_DROP = {"content-encoding", "content-length", "transfer-encoding", "connection", "keep-alive"}


class Shim(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "edgeshim"

    def log_message(self, *a):
        if self.server.verbose:
            sys.stderr.write("[shim] %s\n" % (a[0] % a[1:] if len(a) > 1 else a[0]))

    def _forward(self, method):
        origin = self.headers.get(ORIGIN_HEADER) or self.server.origin
        url = origin.rstrip("/") + self.path
        headers = dict(BROWSER_HEADERS)
        for k, v in self.headers.items():
            if k.lower() not in CLIENT_DROP:
                headers[k] = v
        body = None
        if method in ("POST", "PUT", "PATCH"):
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length) if length else b""
        try:
            kw = dict(headers=headers, data=body, timeout=self.server.timeout,
                      allow_redirects=self.server.follow)
            if not _CFFI:
                kw["verify"] = False
            r = self.server.sess.request(method, url, **kw)
        except Exception as e:
            self.send_error(502, f"shim upstream error: {type(e).__name__}: {e}")
            return
        payload = r.content
        self.send_response(r.status_code)
        for k, v in r.headers.items():
            if k.lower() not in RESP_DROP:
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self._forward("GET")

    def do_POST(self):
        self._forward("POST")

    def do_HEAD(self):
        self._forward("HEAD")

    def do_PUT(self):
        self._forward("PUT")

    def do_PATCH(self):
        self._forward("PATCH")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--origin", required=True, help="real origin, e.g. https://components.arrow.com")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8081)
    ap.add_argument("--timeout", type=float, default=25.0)
    ap.add_argument("--threads", type=int, default=16)
    ap.add_argument("--no-follow", action="store_true", help="pass 3xx back to the client")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()

    ThreadingHTTPServer.request_queue_size = 64
    srv = ThreadingHTTPServer((a.host, a.port), Shim)
    srv.daemon_threads = True
    srv.origin = a.origin.rstrip("/")
    srv.timeout = a.timeout
    srv.follow = not a.no_follow
    srv.verbose = a.verbose
    if _CFFI:
        srv.sess = requests.Session(impersonate="chrome", verify=False)
    else:
        srv.sess = requests.Session()
    srv.sess.headers.update(BROWSER_HEADERS)

    print(f"[shim] {a.origin} -> http://{a.host}:{a.port}", file=sys.stderr)
    print(f"[shim] point nuclei at http://{a.host}:{a.port}/<path>?<query>", file=sys.stderr)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
