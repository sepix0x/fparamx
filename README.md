```
 _____ ____   _    ____      _    __  ____  __
|  ___|  _ \ / \  |  _ \    / \  |  \/  \ \/ /
| |_  | |_) / _ \ | |_) |  / _ \ | |\/| |\  /
|  _| |  __/ ___ \|  _ <  / ___ \| |  | |/  \
|_|   |_| /_/   \_\_| \_\/_/   \_\_|  |_/_/\_\

        reflected XSS parameter hunter
```

**fparamx** finds reflected XSS by injecting benign, uniquely marked values —
not exploit payloads. It harvests parameter names, tests GET/POST query and
body surfaces, path segments, parameter names, and cache-deception variants,
attributes every reflection to the exact parameter, and filters URL echoes,
WAF block pages and escaped reflections.

> **Authorized testing only.** You are responsible for every target you scan.
> fparamx never injects executable XSS payloads; probes are markers.

## Features

- **GET query, POST body and POST query** for every parameter, each surface
  isolated, plus path-segment injection.
- **Parameter-name injection** for pages that echo the parameter *name*
  (e.g. `name=""><1337fparamx"'>"`), using benign `"><label"'>` markers.
- **Cache-deception templates by default** for dynamic targets (`.jsp`, `.php`,
  …): every cacheable extension × every separator = **976 nuclei template
  paths**, run in 250-path chunks, two chunks in parallel.
- **Static + dynamic**: bundled parameter wordlists plus harvested names
  (URL, links, `fallparams`, `paramfinder.py`), 25 parameters per request with
  a unique marker per parameter.
- **Context-aware**: reports raw reflections, suppresses escaped ones and URL
  echoes; recognizes Cloudflare, Akamai, Imperva, Sucuri, AWS WAF, F5,
  CloudFront, Azure Front Door, Barracuda and FortiWeb block pages.
- **Redirect following**, proxy support, a browser-TLS shim, resume state,
  `-u` single-URL mode, and machine-readable `METHOD URL` output.

## Install

```bash
git clone https://github.com/sepix0x/fparamx.git
cd fparamx
python3 -m pip install -r requirements.txt

nuclei -version
```

`fparamx.py` is a single self-contained file: `paramfinder.py`,
`edgeproxy.py`, `xss.yaml` and `xss-post.yaml` are embedded. A `wordlists/`
directory next to the script takes precedence.

## Usage

```bash
# single URL
python3 fparamx.py -u https://target/app?x=1

# multiple targets, parallel, resumable output
python3 fparamx.py -l targets.txt --workers 8 -o hits.txt --resume

# custom benign probe values (replaces the built-in <1337fparamx"'>)
python3 fparamx.py -u https://target --value staging --value 'test<x"'

# skip static wordlists / the TLS shim / name injection
python3 fparamx.py -u https://target --no-static --no-shim --no-name

# custom static parameter list, or a full template directory
python3 fparamx.py -u https://target --wordlist params.txt
python3 fparamx.py -u https://target --tpl my-templates/

# proxy (bare --proxy uses FPARAMX_PROXY or socks5h://127.0.0.1:10808)
python3 fparamx.py -u https://target --proxy socks5h://127.0.0.1:10808
```

Targets may also be positional URLs or a positional file of URLs.

### Probe values

With no `--value`, the built-in value is `<1337fparamx"'>`. Supplying
`--value` **replaces** it; repeat the flag for several values. Values may
contain quotes, angle brackets and spaces. Executable XSS payloads are
rejected before any request.

| Probe | Injected per parameter | Shown in findings |
|---|---|---|
| no `--value` | `<1337fparamx_0_""''>` | `<1337fparamx"'>` |
| `--value staging` | `<staging_0_""''>` | `<staging"'>` |
| `--value 'test<x"'` | `<test<x_0_""''>` | `<test<x""'>` |

### Output

```
GET  https://target/app?param=%3C1337fparamx%22%27%3E
POST https://target/app?param=%3C1337fparamx%22%27%3E
POST https://target/app  (body: param=<1337fparamx"'>)
GET  https://target/app/%3C1337fparamx%22%27%3E
GET  https://target/app?%22%3E%3C1337fparamx%22%27%3E=1  (param name: "><1337fparamx"'>)
POST https://target/app  (body param name: "><1337fparamx"'>)
```

- **GET / POST query** — the parameter is in the URL.
- **POST body** — the full URL is shown, followed by the vulnerable body
  parameter.
- **Path** — the mutated path is shown.
- **Name** — the parameter name that reflected.

`-o FILE` saves the same lines; `FILE.done` tracks `--resume`. Escaped
reflections and URL echoes are counted on stderr with `-v`, never printed to
stdout. Findings are colored on a TTY; piped output stays plain.

## How it works

1. **Harvest** — URL parameters, `href/src/action` parameters, `fallparams`
   and the bundled `paramfinder.py`.
2. **Static templates** — bundled parameter wordlists for GET and POST.
3. **Dynamic templates** — harvested parameters, 25 per request, in three
   isolated passes: GET query, POST body, POST query.
4. **Path injection** — replace, append and concatenate the last path segment.
5. **Name injection** — benign `"><label"'>` / `'><label"'>` parameter names.
6. **Cache deception** — for dynamic targets, every extension × separator
   (976 paths: `;.css`, `%0a.js`, `%3f.png`, …) as nuclei templates.
7. **Filtering** — URL echoes, CDN/WAF blocks and escaped-only reflections are
   suppressed; parameters in the input URL are always kept.

### `--tpl` vs `--wordlist`

- `--wordlist FILE` — flat parameter names, same list for GET and POST, no
  value prefixes. If both are given, this wins.
- `--tpl DIR` — directory with `xss.yaml` (GET) and `xss-post.yaml` (POST) in
  nuclei path/body YAML. fparamx parses parameter names and value prefixes
  only; it generates its own matchers. Missing files mean an empty list for
  that method.

## Lab and tests

The repository ships a deterministic local reflection lab with 20+ sinks.

```bash
python3 lab/lab_server.py --port 8099
python3 lab/run_lab.py
python3 -m unittest discover -s tests -v
```

`run_lab.py` starts its own lab on a free port and asserts the exact finding
set for every sink. The switch suite exercises every flag, including `-u`,
`--resume`, `--wordlist`, `--tpl`, `--no-name`, custom values, the 976 cache
templates and proxy environment wiring.

## Repository layout

```
fparamx.py             single-file scanner (embedded helpers + wordlists)
wordlists/             source support files (embedded by tools/build_embed.py)
  paramfinder.py       parameter-name discovery helper
  edgeproxy.py         plain-HTTP -> browser-TLS shim for nuclei
  xss.yaml             static GET parameter wordlist
  xss-post.yaml        static POST parameter wordlist
lab/                   reflection lab + end-to-end suite
tests/                 unit and CLI-switch tests
tools/build_embed.py   rebuild the embedded archive in fparamx.py
```

After editing anything under `wordlists/`, run:

```bash
python3 tools/build_embed.py
```

## Limitations

- A reflection is not automatically an exploitable XSS. Confirm context and
  browser execution manually before reporting.
- Applications requiring a session, CSRF token or login may not reflect
  anonymous probes; supply a proxy/session workflow as needed.
- The static pass and the 976 cache paths cost requests; use `--no-static` for
  a fast harvested-parameter-only run.
- Rate limits are deliberately modest; do not raise them blindly.

## Credits

Built on [ProjectDiscovery nuclei]. Bundled helper scripts and wordlists are
included to keep the scanner a single file.

## License

MIT — see [LICENSE](LICENSE).

[nuclei]: https://github.com/projectdiscovery/nuclei
