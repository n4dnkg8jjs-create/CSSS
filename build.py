#!/usr/bin/env python3
"""
build.py - produce a minified/obfuscated admin.min.html from admin.html.

Keeps the readable admin.html as your source of truth; ships admin.min.html
(JS mangled-compact, CSS collapsed, comments stripped) to coworkers. Re-run
this whenever you change the source.

    python3 build.py
"""
from __future__ import annotations

import base64
import re
import sys
from pathlib import Path

import rcssmin
import rjsmin

SRC = Path("admin.html")
OUT = Path("admin.min.html")


def minify_block(html: str, tag: str, fn) -> str:
    pattern = re.compile(rf"(<{tag}[^>]*>)(.*?)(</{tag}>)", re.DOTALL | re.IGNORECASE)

    def repl(m):
        return m.group(1) + fn(m.group(2)).strip() + m.group(3)

    return pattern.sub(repl, html)


def pack_script(html: str) -> str:
    """Minify the app's JS, then encode it into a self-decoding loader so the
    source logic is not visible in the shipped file. Runs identically via
    indirect eval in global scope. Deters casual copying; not unbreakable."""
    pattern = re.compile(r"(<script[^>]*>)(.*?)(</script>)", re.DOTALL | re.IGNORECASE)

    def repl(m):
        minified = rjsmin.jsmin(m.group(2))
        payload = base64.b64encode(minified.encode("utf-8")).decode("ascii")[::-1]
        loader = (
            'var _p="%s";'
            '(0,eval)(decodeURIComponent(escape(atob('
            '_p.split("").reverse().join("")))));' % payload
        )
        return m.group(1) + loader + m.group(3)

    return pattern.sub(repl, html)


def main() -> int:
    if not SRC.exists():
        print(f"ERROR: {SRC} not found.", file=sys.stderr)
        return 1

    html = SRC.read_text(encoding="utf-8")
    before = len(html)

    html = minify_block(html, "style", rcssmin.cssmin)
    html = pack_script(html)

    # Strip HTML comments (none sensitive here) and collapse blank-line runs.
    html = re.sub(r"<!--(?!\[if).*?-->", "", html, flags=re.DOTALL)
    html = re.sub(r"\n\s*\n+", "\n", html)

    OUT.write_text(html, encoding="utf-8")
    after = len(OUT.read_text(encoding="utf-8"))
    print(f"Wrote {OUT}  ({before} -> {after} bytes). JS logic is encoded/packed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
