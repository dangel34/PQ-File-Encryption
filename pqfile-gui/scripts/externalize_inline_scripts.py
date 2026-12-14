"""Trunk post_build hook: move every inline <script> into its own file.

The web app's Content-Security-Policy (index.html meta tag and
nginx/snippets/security-headers-pqfile.conf) allows scripts only from 'self',
with no 'unsafe-inline'. Trunk itself always emits inline scripts: the module
loader that starts the WASM (it embeds content-hashed file names, so it
changes on every build and can't be allow-listed by a fixed CSP hash), and,
under `trunk serve`, the auto-reload client (turned off in Trunk.toml, and
dropped here if it appears anyway: trunk fills in its placeholders only
inside the HTML response, so it can't work as an external file). This hook rewrites the staged
index.html so each inline script becomes an external file next to it:

    <script type="module">...</script>
 -> <script type="module" src="/inline-<sha256 prefix>.js"
            integrity="sha384-..." crossorigin="anonymous"></script>

The file name carries a content hash (so sw.js's cache-first rule for hashed
assets applies and a stale copy is never served), and the tag carries a
Subresource Integrity hash like trunk's own preloads. Execution order is
unchanged: an external classic script without async/defer runs at the same
point the inline one did, and module scripts are deferred either way.

Uses only the Python standard library. Trunk runs it with TRUNK_STAGING_DIR
and TRUNK_PUBLIC_URL set; see Trunk.toml.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import sys
from pathlib import Path

# An opening <script ...> tag with no src attribute, its body, and </script>.
# Trunk's output and our index.html never put '</script>' inside a script
# body, and the check after the rewrite catches anything this pattern misses.
SCRIPT_RE = re.compile(r"<script(?P<attrs>[^>]*)>(?P<body>.*?)</script\s*>", re.S | re.I)
SRC_RE = re.compile(r"\bsrc\s*=", re.I)


COMMENT_RE = re.compile(r"<!--.*?-->", re.S)


def outside_comments(html: str, fn) -> str:
    """Apply `fn` to every part of `html` that is not inside an HTML comment."""
    out, pos = [], 0
    for m in COMMENT_RE.finditer(html):
        out.append(fn(html[pos : m.start()]))
        out.append(m.group(0))
        pos = m.end()
    out.append(fn(html[pos:]))
    return "".join(out)


def without_comments(html: str) -> str:
    return COMMENT_RE.sub("", html)


def externalize(html: str, out_dir: Path, public_url: str) -> tuple[str, int]:
    count = 0

    def replace(m: re.Match[str]) -> str:
        nonlocal count
        attrs, body = m.group("attrs"), m.group("body")
        if SRC_RE.search(attrs):
            return m.group(0)
        if not body.strip():
            # An empty inline script does nothing; drop it.
            return ""
        if "{{__trunk_" in body:
            # trunk serve's auto-reload client. trunk fills in these
            # placeholders only inside the HTML response, so an external copy
            # can't work, and an inline one is blocked by the CSP. Trunk.toml
            # sets [serve] no_autoreload; this covers `--no-autoreload=false`.
            print(
                "externalize_inline_scripts: dropped trunk's auto-reload client "
                "(incompatible with the CSP); reload the page manually",
                file=sys.stderr,
            )
            return ""
        data = body.encode("utf-8")
        name = f"inline-{hashlib.sha256(data).hexdigest()[:16]}.js"
        (out_dir / name).write_bytes(data)
        sri = "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode("ascii")
        count += 1
        return (
            f'<script{attrs} src="{public_url}{name}" '
            f'integrity="{sri}" crossorigin="anonymous"></script>'
        )

    return outside_comments(html, lambda part: SCRIPT_RE.sub(replace, part)), count


def main() -> int:
    staging = os.environ.get("TRUNK_STAGING_DIR")
    if not staging:
        print("externalize_inline_scripts: TRUNK_STAGING_DIR is not set", file=sys.stderr)
        return 1
    public_url = os.environ.get("TRUNK_PUBLIC_URL") or "/"
    if not public_url.endswith("/"):
        public_url += "/"

    out_dir = Path(staging)
    index = out_dir / "index.html"
    html = index.read_text(encoding="utf-8")
    new_html, count = externalize(html, out_dir, public_url)

    # Fail the build rather than ship a page the CSP would break.
    live = without_comments(new_html)
    leftover = [m for m in SCRIPT_RE.finditer(live) if not SRC_RE.search(m.group("attrs"))]
    if leftover:
        print("externalize_inline_scripts: inline <script> left in index.html", file=sys.stderr)
        return 1
    if re.search(r"<[a-z][^>]*\son[a-z]+\s*=", live, re.I):
        print(
            "externalize_inline_scripts: inline event handler attribute (on...=) in "
            "index.html; the CSP blocks these, move the handler into bootstrap.js",
            file=sys.stderr,
        )
        return 1

    index.write_text(new_html, encoding="utf-8")
    print(f"externalize_inline_scripts: moved {count} inline script(s) to external files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
