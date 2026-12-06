```
 _____ ____   _    ____      _    __  ____  __
|  ___|  _ \ / \  |  _ \    / \  |  \/  \ \/ /
| |_  | |_) / _ \ | |_) |  / _ \ | |\/| |\  /
|  _| |  __/ ___ \|  _ <  / ___ \| |  | |/  \
|_|   |_| /_/   \_\_| \_\/_/   \_\_|  |_/_/\_\

```

Have you ever wanted to build nuclei templates dynamically and integrate them
into a workflow where finding reflected XSS vulnerabilities becomes much
faster and more efficient? I finally decided to put this into action and built
**fparamx**.

It uses Nuclei as its main engine and finds reflected XSS by injecting benign,
uniquely marked values — not payloads. That distinction matters: fparamx does
not spray XSS payloads everywhere. It harmlessly searches for vulnerable
parameters and paths, looking for reflection points.

Here is the main workflow:

1. A target is given to fparamx, which searches the HTML source for hidden
   parameters.
2. It uses **fallparams** and a built-in parameter finder, then merges the
   parameters.
3. It builds a dynamic template from those parameters by constructing dynamic
   URLs with them.
4. It sends HTTP requests through **Nuclei** for reflections using both POST
   and GET methods, and matches them with a built-in matcher template.
5. If vulnerable parameters are found, it prints the full URL, the vulnerable
   parameter and its value.

## Features

- **GET query, POST body and POST query** — every parameter, each surface
  isolated:

  ```text
  GET  https://target.com?parameter=<1337fparamx"'>
  POST https://target.com?parameter=<1337fparamx"'>
  POST https://target.com
  parameter=<1337fparamx"'>
  ```

- **Reflections in the path** — the value is also tested in the URL path, not
  just as a parameter:

  ```text
  GET  https://target.com/<1337fparamx"'>
  POST https://target.com/<1337fparamx"'>
  ```

- **Parameter-name injection** — pages that echo the parameter name
  (`name=""><1337fparamx"'>"`), using benign `"><label"'>` markers.

- **Static + dynamic** — bundled parameter wordlists plus harvested names,
  25 parameters per request sent through Nuclei, with a unique marker per
  parameter. The built-in private wordlist contains **1,534 parameters**
  gathered over the years; they are the names most likely to be vulnerable to
  XSS in web applications. Dynamic templates are also built with 25 parameters
  per request from the target's HTML source.

- **Context-aware** — reports raw reflections and suppresses escaped ones and
  URL echoes; recognizes Cloudflare, Akamai, Imperva, Sucuri, AWS WAF, F5,
  CloudFront, Azure Front Door, Barracuda and FortiWeb block pages.


## Install

```bash
git clone https://github.com/sepix0x/fparamx.git
cd fparamx
python3 -m pip install -r requirements.txt

nuclei -version

# required: self-checking; patches broken fallparams in place
bash tools/build_fallparams.sh
```

`fparamx.py` is a single self-contained file: `paramfinder.py`,
`edgeproxy.py`, `xss.yaml` and `xss-post.yaml` are embedded. A `wordlists/`
directory next to the script takes precedence.

fallparams is required for parameter discovery. `tools/build_fallparams.sh`
checks the installed binary and, if it panics (issue #9), builds and installs
the fixed version in place, silently. The build needs Go 1.21+.

## Usage

```bash
# single URL
python3 fparamx.py -u https://target.com/app?x=1

# multiple targets, parallel, resumable output
python3 fparamx.py -l targets.txt --workers 8 -o hits.txt --resume

# custom benign probe values (replaces the built-in <1337fparamx"'>)
python3 fparamx.py -u https://target.com --value staging --value 'test<x"'

# skip static wordlists / the TLS shim / name injection
python3 fparamx.py -u https://target.com --no-static --no-shim --no-name

# custom static parameter list, or a full template directory
python3 fparamx.py -u https://target.com --wordlist params.txt
python3 fparamx.py -u https://target.com --tpl my-templates/

# proxy (bare --proxy uses FPARAMX_PROXY or socks5h://127.0.0.1:10808)
python3 fparamx.py -u https://target.com --proxy socks5h://127.0.0.1:10808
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

```text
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
tools/build_fallparams.sh  self-check and patch fallparams (issue #9)
```

After editing anything under `wordlists/`, run:

```bash
python3 tools/build_embed.py
```


## Shoutouts

fparamx is a thin orchestration layer on top of other people's excellent
work. Huge thanks to:

- **[ProjectDiscovery](https://github.com/projectdiscovery) and
  [nuclei](https://github.com/projectdiscovery/nuclei)** — the scanning
  engine, HTTP templating and matcher system that make dynamic reflection
  detection possible.
- **[ImAyrix](https://github.com/ImAyrix) and
  [fallparams](https://github.com/ImAyrix/fallparams)** — the parameter
  discovery tool fparamx uses to find hidden parameters.

None of this would exist without their work. Please star their repositories.


## License

MIT — see [LICENSE](LICENSE).
