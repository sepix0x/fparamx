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

EXISTING="$(command -v fallparams || true)"
BROKEN=0
if [ -n "$EXISTING" ]; then
    TMP_OUT="$(mktemp)"
    TMP_ERR="$(mktemp)"
    timeout 25 "$EXISTING" -u "https://example.com/?a=1" \
        -o "$TMP_OUT" >/dev/null 2>"$TMP_ERR" || true
    if grep -qiE 'panic:|index out of range|runtime error' "$TMP_ERR"; then
        BROKEN=1
    fi
    rm -f "$TMP_OUT" "$TMP_ERR"
else
    BROKEN=1
fi

if [ "$BROKEN" -eq 0 ]; then
    exit 0
fi

DEST="${1:-${EXISTING:-/usr/local/bin/fallparams}}"
TMP="$(mktemp -d)"
LOG="$(mktemp)"
trap 'rm -rf "$TMP" "$LOG"' EXIT

if ! {
    git clone --depth 1 https://github.com/ImAyrix/fallparams.git \
        "$TMP/src" >/dev/null 2>&1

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

    mkdir -p "$(dirname "$DEST")" 2>/dev/null || true
    if [ ! -w "$(dirname "$DEST")" ]; then
        DEST="$HOME/.local/bin/fallparams"
        mkdir -p "$(dirname "$DEST")"
    fi
    if [ -e "$DEST" ]; then
        cp -f "$DEST" "$DEST.bak-$(date +%Y%m%d-%H%M%S)"
    fi
    install -m 0755 "$TMP/fallparams" "$DEST"
} >"$LOG" 2>&1; then
    cat "$LOG" >&2
    exit 1
fi
