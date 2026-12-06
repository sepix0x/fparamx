#!/usr/bin/env python3
"""End-to-end lab suite for fparamx.

Starts the local reflection lab, runs fparamx against every known sink, and
asserts the exact finding set. Exit code 0 means all cases passed.

    python3 lab/run_lab.py            # all cases
    python3 lab/run_lab.py -k custom  # only cases whose name contains "custom"
"""
from __future__ import annotations

import argparse
import importlib.util
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[1]
FPARAMX = ROOT / "fparamx.py"
LAB = ROOT / "lab" / "lab_server.py"
DISPLAY = '<1337fparamx"\'>'


def display_for(label: str) -> str:
    return f'<{label}"\'>'

spec = importlib.util.spec_from_file_location("fparamx", FPARAMX)
fpx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fpx)


def free_port() -> int:
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def wait_port(port: int, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"lab did not start on {port}")


def url_for(port: int, path: str) -> str:
    return f"http://127.0.0.1:{port}{path}"


def with_param(url: str, param: str, value: str) -> str:
    sp = urlsplit(url)
    out, seen = [], False
    for key, val in parse_qsl(sp.query, keep_blank_values=True):
        if key == param:
            out.append(f"{key}={quote(value, safe='')}")
            seen = True
        else:
            out.append(f"{key}={quote(val, safe='')}")
    if not seen:
        out.append(f"{param}={quote(value, safe='')}")
    return urlunsplit((sp.scheme, sp.netloc, sp.path, "&".join(out), ""))


def get_hits(urls, port, value=DISPLAY, params=None):
    expected = set()
    for path in urls:
        base = url_for(port, path)
        for param in (params or [None]):
            target = with_param(base, param, value) if param else base
            expected.add(f"GET {target}")
    return expected


def post_hits(urls, port, value=DISPLAY, params=None):
    """POST-body findings name the parameter; the URL is the target as sent."""
    expected = set()
    for path in urls:
        target = url_for(port, path)
        for param in (params or []):
            expected.add(f"POST {target}  (body: {param}={value})")
    return expected


def post_query_hits(urls, port, value=DISPLAY, params=None):
    """POST with the marked parameters in the query string."""
    expected = set()
    for path in urls:
        base = url_for(port, path)
        for param in (params or [None]):
            target = with_param(base, param, value) if param else base
            expected.add(f"POST {target}")
    return expected


def name_url(path, port, probe):
    base = url_for(port, path)
    sp = urlsplit(base)
    pair = f"{quote(probe, safe='')}=1"
    query = "&".join(x for x in (sp.query, pair) if x)
    return urlunsplit((sp.scheme, sp.netloc, sp.path, query, ""))


def name_hits(path, port, probes):
    base = url_for(port, path)
    expected = set()
    for probe in probes:
        target = name_url(path, port, probe)
        expected.add(f"GET {target}  (param name: {probe})")
        expected.add(f"POST {target}  (param name: {probe})")
        expected.add(f"POST {base}  (body param name: {probe})")
    return expected


def path_hits(path, port, label=None, methods=("GET", "POST")):
    base = url_for(port, path)
    expected = set()
    cases = fpx.make_path_cases(base, label) if label else fpx.make_path_cases(base)
    for method in methods:
        for _suffix, _tpl, display in cases:
            expected.add(f"{method} {display}")
    return expected


def run_fparamx(args, timeout=240):
    out = Path(tempfile.mkstemp(prefix="fpx-lab-", suffix=".txt")[1])
    cmd = [sys.executable, str(FPARAMX), *args, "-q", "-o", str(out),
           "--harvest-timeout", "3"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    found = set()
    if out.exists():
        found = {line.strip() for line in out.read_text().splitlines() if line.strip()}
        out.unlink(missing_ok=True)
        Path(str(out) + ".done").unlink(missing_ok=True)
    return found, proc


CASES = []


def case(name, args, expected, timeout=240):
    CASES.append((name, args, expected, timeout))


def build_cases(port: int):
    U = lambda p: url_for(port, p)
    dyn = ["--no-static", "--no-path", "--no-shim"]
    static_wl = ROOT / "tests" / "static-params.txt"
    abc_wl = ROOT / "tests" / "params-abc.txt"
    pq_wl = ROOT / "tests" / "params-pq.txt"

    def both(path, params, value=DISPLAY):
        return (get_hits([path], port, value=value, params=params)
                | post_hits([path], port, value=value, params=params)
                | post_query_hits([path], port, value=value, params=params))

    case("default/raw", [U("/raw?p=1")] + dyn, both("/raw?p=1", ["p"]))
    case("default/attr-dq", [U("/attr-dq?p=1")] + dyn, both("/attr-dq?p=1", ["p"]))
    case("default/attr-sq", [U("/attr-sq?p=1")] + dyn, both("/attr-sq?p=1", ["p"]))
    case("default/script-raw", [U("/script-raw?p=1")] + dyn, both("/script-raw?p=1", ["p"]))
    case("default/text", [U("/text?p=1")] + dyn, both("/text?p=1", ["p"]))
    case("default/script-dq", [U("/script-dq?p=1")] + dyn, set())
    case("default/json", [U("/json?p=1")] + dyn, set())
    case("default/html-escaped", [U("/html-escaped?p=1")] + dyn, set())
    case("default/no-reflection", [U("/no?p=1")] + dyn, set())
    case("default/truncated", [U("/trunc?p=1")] + dyn, set())
    case("default/redirect", [U("/redirect?p=1")] + dyn,
         get_hits(["/redirect?p=1"], port, params=["p"])
         | post_query_hits(["/redirect?p=1"], port, params=["p"]))
    case("default/post-only", [U("/post-only?p=1")] + dyn,
         post_hits(["/post-only?p=1"], port, params=["p"]))
    case("default/post-query", [U("/post-query?p=1")] + dyn,
         post_query_hits(["/post-query?p=1"], port, params=["p"]))
    case("default/post-split", [U("/post-split?q=1"), "--wordlist",
                                str(pq_wl), "--no-path", "--no-shim"],
         post_hits(["/post-split?q=1"], port, params=["p"])
         | post_query_hits(["/post-split?q=1"], port, params=["q"]))
    case("default/get-only", [U("/get-only?p=1")] + dyn,
         get_hits(["/get-only?p=1"], port, params=["p"]))
    case("default/both", [U("/both?p=1&q=2")] + dyn,
         both("/both?p=1&q=2", ["p", "q"]))
    case("default/mixed", [U("/mixed?p=1&q=2")] + dyn,
         both("/mixed?p=1&q=2", ["p"]))
    case("default/shim", [U("/raw?p=1"), "--no-static", "--no-path"],
         both("/raw?p=1", ["p"]))

    case("static/wordlist", [U("/static-raw"), "--wordlist", str(static_wl),
                             "--no-path", "--no-shim"],
         both("/static-raw", ["search"]))
    case("static/path", [U("/path/seg?p=1"), "--no-static", "--no-shim"],
         path_hits("/path/seg?p=1", port))
    case("static/asset-param", [U("/path/seg;.css"), "--no-static",
                                "--no-shim"],
         path_hits("/path/seg;.css", port))
    case("static/asset-skip", [U("/path/seg.css"), "--no-static",
                               "--no-shim"], set())
    case("static/url-echo", [U("/url-echo"), "--wordlist", str(abc_wl),
                             "--no-path", "--no-shim"], set())
    case("static/waf", [U("/waf?p=1")] + dyn, set())

    probes = fpx.name_probes([fpx.MARKER])
    case("name/reflect", [U("/name-reflect")] + dyn,
         name_hits("/name-reflect", port, probes))
    case("name/escaped", [U("/name-escaped")] + dyn, set())
    case("name/no-name", [U("/name-reflect"), "--no-name"] + dyn, set())

    lv = "mylabel"
    lvd = display_for(lv)
    case("label/raw", [U("/raw?p=1"), "--value", lv] + dyn,
         both("/raw?p=1", ["p"], value=lvd))
    case("label/attr-dq", [U("/attr-dq?p=1"), "--value", lv] + dyn,
         both("/attr-dq?p=1", ["p"], value=lvd))
    case("label/script-raw", [U("/script-raw?p=1"), "--value", lv] + dyn,
         both("/script-raw?p=1", ["p"], value=lvd))
    case("label/html-escaped", [U("/html-escaped?p=1"), "--value", lv] + dyn, set())
    case("label/script-dq", [U("/script-dq?p=1"), "--value", lv] + dyn, set())
    case("label/json", [U("/json?p=1"), "--value", lv] + dyn, set())
    case("label/no", [U("/no?p=1"), "--value", lv] + dyn, set())
    case("label/both", [U("/both?p=1&q=2"), "--value", lv, "--wordlist",
                        str(pq_wl), "--no-path", "--no-shim"],
         both("/both?p=1&q=2", ["p", "q"], value=lvd))
    case("label/url-echo", [U("/url-echo"), "--value", lv, "--wordlist",
                            str(abc_wl), "--no-path", "--no-shim"], set())
    case("label/path", [U("/path/seg?p=1"), "--value", lv, "--no-static",
                        "--no-shim"],
         path_hits("/path/seg?p=1", port, label=lv))
    case("label/multi", [U("/raw?p=1"), "--value", "alpha", "--value", "beta"] + dyn,
         both("/raw?p=1", ["p"], value=display_for("alpha"))
         | both("/raw?p=1", ["p"], value=display_for("beta")))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("-k", "--filter", default="",
                    help="only run cases whose name contains this string")
    ap.add_argument("--timeout", type=int, default=240, help="per-case timeout")
    args = ap.parse_args()

    port = free_port()
    lab = subprocess.Popen([sys.executable, str(LAB), "--port", str(port)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_port(port)
        build_cases(port)
        selected = [c for c in CASES if args.filter in c[0]]
        failed = 0
        for name, cmd, expected, timeout in selected:
            started = time.time()
            try:
                found, proc = run_fparamx(cmd, timeout=timeout or args.timeout)
            except subprocess.TimeoutExpired:
                print(f"FAIL {name}: timeout")
                failed += 1
                continue
            elapsed = time.time() - started
            if found == expected:
                print(f"PASS {name}  ({len(found)} findings, {elapsed:.1f}s)")
            else:
                failed += 1
                print(f"FAIL {name}  ({elapsed:.1f}s)")
                for line in sorted(expected - found):
                    print(f"   missing: {line}")
                for line in sorted(found - expected):
                    print(f"   extra:   {line}")
                if proc.returncode != 0:
                    tail = (proc.stderr or "").strip().splitlines()[-3:]
                    print("   stderr: " + " | ".join(tail))
        proc = subprocess.run(
            [sys.executable, str(FPARAMX), url_for(port, "/raw?p=1"),
             "--value", "<script>alert(1)</script>", "-q",
             "--no-static", "--no-path", "--no-shim"],
            capture_output=True, text=True, timeout=30)
        if proc.returncode == 2:
            print("PASS label/rejects-html-payload")
        else:
            failed += 1
            print(f"FAIL label/rejects-html-payload (rc={proc.returncode})")

        total = len(selected) + 1
        print(f"\n{total - failed}/{total} cases passed")
        return 1 if failed else 0
    finally:
        lab.terminate()
        try:
            lab.wait(timeout=3)
        except subprocess.TimeoutExpired:
            lab.kill()


if __name__ == "__main__":
    raise SystemExit(main())
