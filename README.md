```
 _____ ____   _    ____      _    __  ____  __
|  ___|  _ \ / \  |  _ \    / \  |  \/  \ \/ /
| |_  | |_) / _ \ | |_) |  / _ \ | |\/| |\  /
|  _| |  __/ ___ \|  _ <  / ___ \| |  | |/  \
|_|   |_| /_/   \_\_| \_\/_/   \_\_|  |_/_/\_\

```

Have you ever wanted to build nuclei templates dynamically and integrate it in a workflow where finding reflected XSS vulnerabilities can become much faster and efficient?
I finally decided to put this into action and built **fparamx**
It uses Nuclei as its main engine and finds reflected XSS by injecting benign, uniquely marked values and not payloads and that's very important. It does not spray XSS payloads everywhere and it harmlessly searches for vulnerable parameters and paths for any vulnerable injection points.
Here is the main workflow:

Target is given to fparamx --> it searches the HTML for hidden parameters using fallparams and a built in parameter finder and merges these parameters together --> builds a dynamic template with these parameters --> searches for reflections (both with POST and GET methods) and matches the reflections with a built in nuclei matcher template --> outputs the vulnerable parameters.

> **Authorized testing only.** You are responsible for every target you scan.

## Features

- **GET query, POST body and POST query** for every parameter, each surface
  isolated, plus path-segment injection.
- **Parameter-name injection** for pages that echo the parameter *name*
  (e.g. `name=""><1337fparamx"'>"`), using benign `"><label"'>` markers.
- **Searches for reflections in path** so not only the parameters are probed, the value is also tested in the URL path as well.
- **Static + dynamic**: bundled parameter wordlists plus harvested names 25 parameters per request with
  a unique marker per parameter.
- **Context-aware**: reports raw reflections, suppresses escaped ones and URL
  echoes; recognizes Cloudflare, Akamai, Imperva, Sucuri, AWS WAF, F5,
  CloudFront, Azure Front Door, Barracuda and FortiWeb block pages.


## Install

```bash
git clone https://github.com/sepix0x/fparamx.git
cd fparamx
python3 -m pip install -r requirements.txt

nuclei -version

# optional: patched fallparams (fixes issue #9)
bash tools/build_fallparams.sh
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
GET  https://target.com/app?param=%3C1337fparamx%22%27%3E
POST https://target.com/app?param=%3C1337fparamx%22%27%3E
POST https://target.com/app  (body: param=<1337fparamx"'>)
GET  https://target.com/app/%3C1337fparamx%22%27%3E
GET  https://target.com/app?%22%3E%3C1337fparamx%22%27%3E=1  (param name: "><1337fparamx"'>)
POST https://target.com/app  (body param name: "><1337fparamx"'>)
```

- **GET / POST query** — the parameter is in the URL.
- **POST body** — the full URL is shown, followed by the vulnerable body
  parameter.
- **Path** — the mutated path is shown.
- **Name** — the parameter name that reflected.

`-o FILE` saves the same lines; `FILE.done` tracks `--resume`. Escaped
reflections and URL echoes are counted on stderr with `-v`, never printed to
stdout. Findings are colored on a TTY; piped output stays plain.


## Repository layout

```
fparamx.py             single-file scanner (embedded helpers + wordlists)
wordlists/             source support files (embedded by tools/build_embed.py)
  paramfinder.py       parameter-name discovery helper
  edgeproxy.py         plain-HTTP -> browser-TLS shim for nuclei
  xss.yaml             static GET parameter wordlist
  xss-post.yaml        static POST parameter wordlist
tools/build_embed.py   rebuild the embedded archive in fparamx.py
tools/build_fallparams.sh  build patched fallparams (issue #9)
```

After editing anything under `wordlists/`, run:

```bash
python3 tools/build_embed.py
```


## Credits

Built on [ProjectDiscovery nuclei]. Bundled helper scripts and wordlists are
included to keep the scanner a single file.

## License

MIT — see [LICENSE](LICENSE).

[nuclei]: https://github.com/projectdiscovery/nuclei
