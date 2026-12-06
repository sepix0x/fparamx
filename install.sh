#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

python3 -m pip install -r requirements.txt
bash tools/build_fallparams.sh

if ! command -v nuclei >/dev/null 2>&1; then
    echo "nuclei not found. Install it from https://github.com/projectdiscovery/nuclei" >&2
fi
