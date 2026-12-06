#!/usr/bin/env bash
set -euo pipefail

GO="${GO:-/usr/local/go/bin/go}"
if [ ! -x "$GO" ]; then
    GO="$(command -v go || true)"
fi
if [ -z "$GO" ]; then
    echo "go not found; install Go 1.21+" >&2
    exit 1
fi

DEST="${1:-/usr/local/bin/fallparams}"
mkdir -p "$(dirname "$DEST")" 2>/dev/null || true
if [ ! -w "$(dirname "$DEST")" ]; then
    DEST="$HOME/.local/bin/fallparams"
fi
mkdir -p "$(dirname "$DEST")"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

git clone --depth 1 https://github.com/ImAyrix/fallparams.git "$TMP/src" >/dev/null 2>&1

python3 - "$TMP/src/funcs/utils/utils.go" <<'PY'
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
text = path.read_text()
pattern = re.compile(
    r'(?m)^(\s*)msg := ""\n'
    r'\s*if msg = fmt\.Sprintf\("an %soutdated%s", colorRed, colorReset\); '
    r're\.FindStringSubmatch\(body\)\[1\] == version \{\n')


def replacement(match):
    indent = match.group(1)
    return (f'{indent}matches := re.FindStringSubmatch(body)\n'
            f'{indent}msg := fmt.Sprintf("an %soutdated%s", colorRed, colorReset)\n'
            f'{indent}if len(matches) > 1 && matches[1] == version {{\n')


patched, count = pattern.subn(replacement, text)
if count != 1:
    raise SystemExit("fallparams source changed; cannot apply issue #9 guard")
path.write_text(patched)
PY

(cd "$TMP/src" && "$GO" build -o "$TMP/fallparams" .)
install -m 0755 "$TMP/fallparams" "$DEST"
echo "installed fixed fallparams at $DEST"
if "$DEST" -h 2>&1 | grep -q -- '-duc'; then
    echo "verified -duc"
fi
