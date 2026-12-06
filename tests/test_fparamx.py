#!/usr/bin/env python3
"""Unit tests for fparamx's marker, template and parsing internals."""
from __future__ import annotations

import importlib.util
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FPX = ROOT / "fparamx.py"
spec = importlib.util.spec_from_file_location("fparamx", FPX)
fpx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fpx)


def row(body, matcher, tid="t", request="r", status=200):
    return {
        "template-id": tid,
        "request": request,
        "matcher-name": matcher,
        "response": f"HTTP/1.1 {status} OK\r\n\r\n{body}",
        "status-code": status,
    }


class MarkerTests(unittest.TestCase):
    def test_default_label(self):
        self.assertEqual(fpx.MARKER, "1337fparamx")
        self.assertEqual(fpx.marker(0), "%3C1337fparamx_0_%22%22%27%27%3E")

    def test_display_has_both_quotes(self):
        self.assertEqual(fpx.display_value(), "<1337fparamx\"'>")
        self.assertEqual(fpx.display_value("mylabel"), "<mylabel\"'>")

    def test_custom_label_marker(self):
        self.assertEqual(fpx.marker(3, "mylabel"),
                         "%3Cmylabel_3_%22%22%27%27%3E")

    def test_probe_value_validation(self):
        for good in ("1337fparamx", 'test<x"', "qa", "a b", "a'b"):
            self.assertEqual(fpx.probe_value_error(good), "", good)
        for bad in ("<script>alert(1)</script>", "javascript:alert(1)",
                    "onerror=alert(1)", "a\nb", "x)", "x" * 129):
            self.assertTrue(fpx.probe_value_error(bad), bad)


class TemplateTests(unittest.TestCase):
    def test_matchers_default(self):
        text = fpx.matchers_yaml(["a", "b"])
        self.assertIn("<1337fparamx_0_", text)
        self.assertIn("<1337fparamx_1_", text)
        self.assertIn("__unattributed", text)
        self.assertIn("[0-9]+_", text)
        self.assertNotIn("1337sepix", text)

    def test_matchers_label_with_quote(self):
        text = fpx.matchers_yaml(["a"], "a'b")
        self.assertIn("a''b_0_", text)

    def test_matchers_label_escaped(self):
        text = fpx.matchers_yaml(["a"], "my.label")
        self.assertIn(r"<my\.label_0_", text)

    def test_build_query_default(self):
        qs = fpx.build_query("https://t/?p=1&q=2", ["p", "q"])
        self.assertIn("p=%3C1337fparamx_0_", qs)
        self.assertIn("q=%3C1337fparamx_1_", qs)

    def test_build_query_custom_label(self):
        qs = fpx.build_query("https://t/", ["search"], None, "mylabel")
        self.assertIn("search=%3Cmylabel_0_", qs)

    def test_build_query_urlish_prefix(self):
        qs = fpx.build_query("https://t/", ["redirect"], None, "mylabel")
        self.assertIn("redirect=https://%3Cmylabel_0_", qs)

    def test_finding_url_default(self):
        url = fpx.finding_url("https://t/x?p=1", "p")
        self.assertTrue(url.endswith("p=%3C1337fparamx%22%27%3E"), url)

    def test_finding_url_label(self):
        url = fpx.finding_url("https://t/x?p=1", "p", "mylabel")
        self.assertTrue(url.endswith("p=%3Cmylabel%22%27%3E"), url)

    def test_finding_line_get(self):
        self.assertEqual(fpx.finding_line("GET", "https://t/x?p=1"),
                         "GET https://t/x?p=1")

    def test_finding_line_post_body(self):
        line = fpx.finding_line("POST", "https://t/x?p=1", "p",
                                '<1337fparamx"\'>')
        self.assertEqual(line,
                         'POST https://t/x?p=1  (body: p=<1337fparamx"\'>)')

    def test_path_cases_display(self):
        cases = fpx.make_path_cases("https://t/a/b?p=1", "mylabel")
        self.assertEqual(len(cases), 3)
        self.assertTrue(all("%3Cmylabel%22%27%3E" in d for _, _, d in cases))

    def test_post_body_template(self):
        folder = Path(tempfile.mkdtemp())
        path = fpx.write_chunk_template(folder, "t", "POST", "https://t/x?a=1",
                                        ["p"], None, fpx.MARKER, "body")
        text = path.read_text()
        self.assertIn("method: POST", text)
        self.assertIn('path:\n      - "{{BaseURL}}"', text)
        self.assertIn("body: ", text)
        self.assertIn("p=%3C1337fparamx_0_", text)

    def test_post_query_template(self):
        folder = Path(tempfile.mkdtemp())
        path = fpx.write_chunk_template(folder, "t", "POST", "https://t/x?a=1",
                                        ["p"], None, fpx.MARKER, "query")
        text = path.read_text()
        self.assertIn("method: POST", text)
        self.assertNotIn("body:", text)
        self.assertIn('path:\n      - "{{BaseURL}}?a=1&p=', text)


class AssetTests(unittest.TestCase):
    def test_real_assets_are_skipped(self):
        for url in ("https://t/a.css", "https://t/a.js?x=1",
                    "https://t/a.css;foo", "https://t/a.css%3Bfoo"):
            self.assertTrue(fpx.is_static_asset(url), url)

    def test_path_parameters_are_not_assets(self):
        for url in ("https://t/app.jsp;.css",
                    "https://t/app.jsp;jsessionid=abc",
                    "https://t/app.jsp%3B.css"):
            self.assertFalse(fpx.is_static_asset(url), url)


class NameProbeTests(unittest.TestCase):
    def test_probes_embed_default_value(self):
        self.assertEqual(
            fpx.name_probes(["1337fparamx"]),
            ['"><1337fparamx"\'>', "'><1337fparamx\"'>"])

    def test_name_reflection(self):
        probe = fpx.name_probes(["1337fparamx"])[0]
        self.assertEqual(
            fpx.name_reflection(f'name="{probe}" value="1"/>', probe), (1, 0))
        self.assertEqual(
            fpx.name_reflection(f'URL: /x?{probe}=1', probe), (1, 1))
        both = f'name="{probe}" value="1"/> ?{probe}=1'
        self.assertEqual(fpx.name_reflection(both, probe), (2, 1))

    def test_name_finding_line(self):
        probe = fpx.name_probes(["1337fparamx"])[0]
        self.assertEqual(
            fpx.name_finding_line("GET", "https://t/x", probe),
            f"GET https://t/x  (param name: {probe})")
        self.assertEqual(
            fpx.name_finding_line("POST", "https://t/x", probe, True),
            f"POST https://t/x  (body param name: {probe})")


class CacheDeceptionTests(unittest.TestCase):
    def test_full_cross_product(self):
        cases = fpx.cache_template_cases("https://t/app.jsp;.css")
        self.assertEqual(len(cases),
                         len(fpx.CACHE_EXTENSIONS) * len(fpx.CACHE_SEPARATORS))
        tpls = [tpl for tpl, _ in cases]
        self.assertIn("{{RootURL}}/app.jsp;.css?%22%3E%3C1337fparamx%22%27%3E=1", tpls)
        self.assertIn("{{RootURL}}/app.jsp%0a.css?%22%3E%3C1337fparamx%22%27%3E=1", tpls)
        self.assertIn("{{RootURL}}/app.jsp%3f.css?%22%3E%3C1337fparamx%22%27%3E=1", tpls)
        self.assertNotIn("jsp", fpx.CACHE_EXTENSIONS)

    def test_only_dynamic_targets(self):
        self.assertEqual(fpx.cache_template_cases("https://t/app.html"), [])
        self.assertTrue(fpx.cache_template_cases("https://t/app.php"))
        self.assertTrue(fpx.cache_template_cases("https://t/app.jsp;.css"))


class ParseTests(unittest.TestCase):
    def test_raw_hit(self):
        body = '<div>a=<1337fparamx_0_""\'\'></div>'
        hits, escaped, echoed, unattr, waf = fpx.parse_dynamic(
            [row(body, "a__0__raw")], always_keep=set())
        self.assertIn("a", hits)
        self.assertFalse(escaped or echoed or unattr or waf)

    def test_tag_only_is_escaped(self):
        body = '<div>a=&lt;1337fparamx_0_</div>'
        hits, escaped, echoed, _, _ = fpx.parse_dynamic(
            [row(body, "a__0__tag")], always_keep=set())
        self.assertFalse(hits)
        self.assertIn("a", escaped)

    def test_url_echo_suppressed(self):
        body = ('a=<1337fparamx_0_""\'\'>&'
                'b=<1337fparamx_1_""\'\'>')
        rows = [row(body, "a__0__raw"), row(body, "b__1__raw")]
        hits, _, echoed, _, _ = fpx.parse_dynamic(rows, always_keep=set())
        self.assertFalse(hits)
        self.assertEqual(echoed, {"a", "b"})

    def test_input_param_kept_on_echo(self):
        body = 'a=<1337fparamx_0_""\'\'>&b=<1337fparamx_1_""\'\'>'
        rows = [row(body, "a__0__raw"), row(body, "b__1__raw")]
        hits, _, echoed, _, _ = fpx.parse_dynamic(rows, always_keep={"a"})
        self.assertEqual(hits, {"a": "raw"})
        self.assertEqual(echoed, {"b"})

    def test_label_aware_parse(self):
        body = 'a=<mylabel_0_""\'\'>'
        hits, _, _, _, _ = fpx.parse_dynamic(
            [row(body, "a__0__raw")], always_keep=set(), label="mylabel")
        self.assertIn("a", hits)

    def test_truncated_prefix_is_not_unattributed(self):
        text = fpx.matchers_yaml(["a"])
        self.assertNotIn("regex: ['<1337fparamx']", text)


class WordlistTests(unittest.TestCase):
    def test_static_wordlist_marker(self):
        words, values = fpx.load_static_params(ROOT / "wordlists" / "xss.yaml",
                                               "GET")
        self.assertGreater(len(words), 100)
        text = (ROOT / "wordlists" / "xss.yaml").read_text()
        self.assertIn("1337fparamx", text)
        self.assertNotIn("1337sepix", text)
        self.assertIn("https://", values.values())

    def test_embedded_archive(self):
        folder = fpx._materialize_embedded()
        for name in ("paramfinder.py", "edgeproxy.py", "xss.yaml", "xss-post.yaml"):
            self.assertTrue((folder / name).is_file(), name)
        xss = (folder / "xss.yaml").read_text()
        self.assertIn("1337fparamx", xss)
        self.assertNotIn("1337sepix", xss)


class CliTests(unittest.TestCase):
    def test_version(self):
        proc = subprocess.run([sys.executable, str(FPX), "--version"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("1.0.0", proc.stdout)

    def test_payload_value_rejected(self):
        proc = subprocess.run(
            [sys.executable, str(FPX), "http://127.0.0.1:9/x",
             "--value", "<script>alert(1)</script>", "-q"],
            capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("benign marker", proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
