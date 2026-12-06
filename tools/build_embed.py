#!/usr/bin/env python3
"""Rebuild the embedded support-file archive inside fparamx.py.

    python3 tools/build_embed.py

Zips wordlists/{paramfinder.py,edgeproxy.py,xss.yaml,xss-post.yaml} with fixed
timestamps (reproducible build) and replaces the `_EMBEDDED_ZIP = (...)` block
in fparamx.py, keeping the single-file distribution in sync.
"""
from __future__ import annotations

import base64
import io
import pathlib
import re
import zipfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
FILES = ("paramfinder.py", "edgeproxy.py", "xss.yaml", "xss-post.yaml")


def main() -> int:
    src_dir = ROOT / "wordlists"
    missing = [name for name in FILES if not (src_dir / name).is_file()]
    if missing:
        raise SystemExit(f"missing support files: {', '.join(missing)}")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in FILES:
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, (src_dir / name).read_bytes())

    b64 = base64.b64encode(buf.getvalue()).decode("ascii")
    lines = [b64[i:i + 100] for i in range(0, len(b64), 100)]
    block = ("_EMBEDDED_ZIP = (\n"
             + "".join(f'    "{line}"\n' for line in lines)
             + ")\n")

    target = ROOT / "fparamx.py"
    text = target.read_text(encoding="utf-8")
    new, count = re.subn(r"_EMBEDDED_ZIP = \(.*?\n\)\n", block, text,
                         count=1, flags=re.S)
    if count != 1:
        raise SystemExit("could not locate the _EMBEDDED_ZIP block")
    target.write_text(new, encoding="utf-8")
    print(f"embedded {len(FILES)} files -> {len(b64)} base64 chars")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
