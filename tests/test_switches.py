#!/usr/bin/env python3
"""Exercise every fparamx CLI switch end to end against the local lab."""
from __future__ import annotations

import argparse
import importlib.util
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from urllib.parse import quote, urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[1]
FPX = ROOT / "fparamx.py"
LAB = ROOT / "lab" / "lab_server.py"
spec = importlib.util.spec_from_file_location("fparamx_switches", FPX)
fpx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fpx)

DYN = ["--no-static", "--no-path", "--no-shim", "--harvest-timeout", "2", "-q"]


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
    raise RuntimeError("lab did not start")


class SwitchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = free_port()
        cls.lab = subprocess.Popen(
            [sys.executable, str(LAB), "--port", str(cls.port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        wait_port(cls.port)

    @classmethod
    def tearDownClass(cls):
        cls.lab.terminate()
        try:
            cls.lab.wait(timeout=3)
        except subprocess.TimeoutExpired:
            cls.lab.kill()

    def url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"

    def run_fpx(self, args, timeout=180, cwd=ROOT):
        return subprocess.run([sys.executable, str(FPX), *args],
                              capture_output=True, text=True,
                              timeout=timeout, cwd=str(cwd))

    def run_out(self, args, timeout=180):
        out = Path(tempfile.mkstemp(prefix="sw-", suffix=".txt")[1])
        proc = self.run_fpx([*args, "-o", str(out)], timeout=timeout)
        lines = []
        if out.exists():
            lines = [ln.strip() for ln in out.read_text().splitlines() if ln.strip()]
            out.unlink(missing_ok=True)
            Path(str(out) + ".done").unlink(missing_ok=True)
        return proc, lines

    def tmpfile(self, text: str) -> Path:
        path = Path(tempfile.mkstemp(prefix="sw-", suffix=".txt")[1])
        path.write_text(text)
        self.addCleanup(path.unlink, missing_ok=True)
        return path

    def test_help(self):
        proc = self.run_fpx(["--help"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn("reflected XSS parameter hunter", proc.stdout)
        self.assertIn("--value", proc.stdout)

    def test_version(self):
        proc = self.run_fpx(["--version"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn(fpx.__version__, proc.stdout)

    def test_positional_url(self):
        proc, lines = self.run_out([self.url("/raw?p=1"), *DYN])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(any(x.startswith("GET ") and "/raw?p=" in x for x in lines))
        self.assertTrue(any(x.startswith("POST ") and "/raw?p=" in x for x in lines))
        self.assertTrue(any("(body: p=" in x for x in lines))

    def test_url_flag(self):
        proc, lines = self.run_out(["-u", self.url("/raw?p=1"), *DYN])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(any("/raw?p=" in x for x in lines))

    def test_positional_file(self):
        path = self.tmpfile(self.url("/raw?p=1") + "\n")
        proc, lines = self.run_out([str(path), *DYN])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(any("/raw?p=" in x for x in lines))

    def test_list_flag(self):
        path = self.tmpfile(self.url("/raw?p=1") + "\n")
        proc, lines = self.run_out(["-l", str(path), *DYN])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(any("/raw?p=" in x for x in lines))

    def test_workers(self):
        proc, lines = self.run_out(
            [self.url("/raw?p=1"), self.url("/text?p=1"),
             "--workers", "2", *DYN])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(any("/raw?p=" in x for x in lines))
        self.assertTrue(any("/text?p=" in x for x in lines))

    def test_concurrency_and_rate_limit(self):
        proc = self.run_fpx(
            [self.url("/raw?p=1"), "--no-static", "--no-path", "--no-shim",
             "--harvest-timeout", "2", "-v", "-q",
             "--concurrency", "7", "--rate-limit", "33"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("-c 7", proc.stderr)
        self.assertIn("-rl 33", proc.stderr)

    def test_harvest_timeout(self):
        proc = self.run_fpx(
            [self.url("/raw?p=1"), "--no-static", "--no-path", "--no-shim",
             "--harvest-timeout", "2", "-v", "-q"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("harvest", proc.stderr)

    def test_timeout_flag(self):
        proc = self.run_fpx(
            [self.url("/raw?p=1"), "--no-static", "--no-path", "--no-shim",
             "--harvest-timeout", "2", "-v", "-q", "--timeout", "3"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("-timeout 3", proc.stderr)

    def test_max_time(self):
        proc = self.run_fpx(
            [self.url("/raw?p=1"), "--no-static", "--no-path", "--no-shim",
             "--harvest-timeout", "2", "-q", "--max-time", "1"], timeout=30)
        self.assertEqual(proc.returncode, 0)
        self.assertNotIn("Traceback", proc.stderr)

    def test_resume(self):
        out = Path(tempfile.mkstemp(prefix="sw-", suffix=".txt")[1])
        self.addCleanup(out.unlink, missing_ok=True)
        self.addCleanup(Path(str(out) + ".done").unlink, missing_ok=True)
        base = [self.url("/raw?p=1"), *DYN, "-o", str(out)]
        first = self.run_fpx(base)
        self.assertEqual(first.returncode, 0, first.stderr)
        before = out.read_text()
        self.assertTrue(before.strip())
        second = self.run_fpx(base + ["--resume", "-v"])
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertIn("done, skipped", second.stderr)
        self.assertEqual(out.read_text(), before)

    def test_output_file_matches_stdout(self):
        out = Path(tempfile.mkstemp(prefix="sw-", suffix=".txt")[1])
        self.addCleanup(out.unlink, missing_ok=True)
        self.addCleanup(Path(str(out) + ".done").unlink, missing_ok=True)
        proc = self.run_fpx([self.url("/raw?p=1"), *DYN, "-o", str(out)])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        stdout = {ln for ln in proc.stdout.splitlines() if ln.strip()}
        file_lines = {ln for ln in out.read_text().splitlines() if ln.strip()}
        self.assertEqual(stdout, file_lines)
        self.assertTrue(file_lines)

    def test_path_and_no_path(self):
        _, on = self.run_out(
            [self.url("/path/seg?p=1"), "--no-static", "--no-shim",
             "--harvest-timeout", "2", "-q"])
        self.assertEqual(len(on), 6, on)
        _, off = self.run_out(
            [self.url("/path/seg?p=1"), "--no-static", "--no-path",
             "--no-shim", "--harvest-timeout", "2", "-q"])
        self.assertEqual(off, [])

    def test_cache_templates_default(self):
        probe = fpx.name_probes([fpx.MARKER])[0]
        base = self.url("/name-reflect.jsp;.css")
        cases = fpx.cache_template_cases(base)
        expected = {f"GET {disp}  (param name: {probe})" for _, disp in cases}
        proc, lines = self.run_out(
            [base, "--no-static", "--no-path", "--no-shim", "--no-name",
             "--harvest-timeout", "2", "-q"], timeout=300)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(set(lines), expected)

    def test_no_name(self):
        _, default = self.run_out([self.url("/name-reflect"), *DYN])
        self.assertTrue(any("param name:" in x for x in default), default)
        _, off = self.run_out([self.url("/name-reflect"), "--no-name", *DYN])
        self.assertEqual(off, [])

    def test_keep_url_echo(self):
        wl = self.tmpfile("a\nb\nc\n")
        base = [self.url("/url-echo"), "--wordlist", str(wl), "--no-path",
                "--no-shim", "--harvest-timeout", "2", "-q"]
        _, suppressed = self.run_out(base)
        self.assertEqual(suppressed, [])
        _, kept = self.run_out(base + ["--keep-url-echo"])
        self.assertGreater(len(kept), 0)

    def test_value_labels(self):
        _, lines = self.run_out([self.url("/raw?p=1"), "--value", "qa", *DYN])
        self.assertFalse(any("%3C1337fparamx%22%27%3E" in x for x in lines))
        self.assertTrue(any("%3Cqa%22%27%3E" in x for x in lines))

    def test_value_rejects_payloads(self):
        proc = self.run_fpx([self.url("/raw?p=1"), "--value",
                             "<script>alert(1)</script>", "-q"])
        self.assertEqual(proc.returncode, 2)
        self.assertIn("benign marker", proc.stderr)

    def test_value_custom_marker(self):
        proc, lines = self.run_out([self.url("/raw?p=1"),
                                    "--value", 'test<x"', *DYN])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertFalse(any("%3C1337fparamx%22%27%3E" in line for line in lines))
        self.assertTrue(any("test%3Cx%22" in line for line in lines), lines)

    def test_wordlist_and_static_flags(self):
        wl = self.tmpfile("search\n")
        base = [self.url("/static-raw"), "--wordlist", str(wl),
                "--no-path", "--no-shim", "--harvest-timeout", "2", "-q"]
        _, default = self.run_out(base)
        self.assertTrue(any("search=" in x for x in default))
        _, nostatic = self.run_out(base + ["--no-static"])
        self.assertEqual(nostatic, [])
        _, explicit = self.run_out(base + ["--static"])
        self.assertTrue(any("search=" in x for x in explicit))

    def test_custom_tpl(self):
        folder = Path(tempfile.mkdtemp(prefix="tpl-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(folder, True))
        (folder / "xss.yaml").write_text(
            "id: custom\n"
            "info:\n"
            "  name: custom\n"
            "  author: fparamx\n"
            "  severity: medium\n"
            "  tags: fuzzer,generic\n"
            "http:\n"
            "  - method: GET\n"
            "    path:\n"
            '      - "{{BaseURL}}?uniqueparam='
            '%3C1337fparamx%22%22%27%27%3E"\n')
        _, lines = self.run_out(
            [self.url("/static-raw"), "--tpl", str(folder), "--no-path",
             "--no-shim", "--harvest-timeout", "2", "-q"])
        self.assertTrue(any("uniqueparam" in x for x in lines), lines)

    def test_shim_toggle(self):
        _, with_shim = self.run_out(
            [self.url("/raw?p=1"), "--no-static", "--no-path",
             "--harvest-timeout", "2", "-q"])
        _, no_shim = self.run_out(
            [self.url("/raw?p=1"), "--no-static", "--no-path", "--no-shim",
             "--harvest-timeout", "2", "-q"])
        self.assertTrue(any("GET " in x for x in with_shim))
        self.assertTrue(any("GET " in x for x in no_shim))

    def test_quiet(self):
        proc = self.run_fpx([self.url("/raw?p=1"), *DYN])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("f p a r a m x", proc.stderr)
        self.assertNotIn("target(s)", proc.stderr)
        self.assertNotIn("scanning", proc.stderr)
        self.assertNotIn("done ·", proc.stderr)
        self.assertIn("GET ", proc.stdout)

    def test_verbose(self):
        proc = self.run_fpx([self.url("/raw?p=1"), "--no-static", "--no-path",
                             "--no-shim", "--harvest-timeout", "2", "-v", "-q"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("nuclei", proc.stderr)
        self.assertIn("harvest", proc.stderr)

    def test_nuclei_verbose(self):
        proc, lines = self.run_out(
            [self.url("/raw?p=1"), "--no-static", "--no-path", "--no-shim",
             "--harvest-timeout", "2", "-nv", "-q"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertTrue(any("GET " in x for x in lines))

    def test_progress_and_verbose(self):
        base = [self.url("/raw?p=1"), "--no-static", "--no-path",
                "--no-shim", "--harvest-timeout", "2"]
        default = self.run_fpx(base)
        self.assertEqual(default.returncode, 0, default.stderr)
        self.assertIn("scanning", default.stderr)
        self.assertIn("done", default.stderr)
        self.assertNotIn("static=", default.stderr)
        verbose = self.run_fpx(base + ["-v"])
        self.assertEqual(verbose.returncode, 0, verbose.stderr)
        self.assertIn("workers=", verbose.stderr)
        self.assertNotIn("probe", verbose.stderr.lower())
        self.assertNotIn("1337fparamx", verbose.stderr)

    def test_proxy_env(self):
        args = argparse.Namespace(proxy="http://127.0.0.1:9999")
        env = fpx.build_env(args)
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            self.assertEqual(env[key], "http://127.0.0.1:9999")
        self.assertIn("127.0.0.1", env["NO_PROXY"])

    def test_bare_proxy_env(self):
        old = os.environ.get("FPARAMX_PROXY")
        os.environ["FPARAMX_PROXY"] = "socks5h://127.0.0.1:9050"
        self.addCleanup(
            lambda: os.environ.pop("FPARAMX_PROXY", None)
            if old is None else os.environ.__setitem__("FPARAMX_PROXY", old))
        env = fpx.build_env(argparse.Namespace(proxy=True))
        self.assertEqual(env["HTTP_PROXY"], "socks5h://127.0.0.1:9050")


if __name__ == "__main__":
    unittest.main(verbosity=2)
