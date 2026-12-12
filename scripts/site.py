#!/usr/bin/env python3
# Builds the GitHub Pages site into build/site: copies site/ and renders PRIVACY.md
# (English and Traditional Chinese) as privacy.html, so the page can't drift from it.
# Usage: python3 scripts/site.py   (make site). Needs only the standard library.
import html
import re
import shutil
from pathlib import Path

root = Path(__file__).resolve().parent.parent
out = root / "build" / "site"


def inline(text: str) -> str:
    text = html.escape(text, quote=False)
    text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", text)
    text = re.sub(r"(https://[^\s<),]+[^\s<),.])", r'<a href="\1">\1</a>', text)
    return re.sub(r"([\w.]+@[\w.]+\.\w+)", r'<a href="mailto:\1">\1</a>', text)


def render(markdown: str) -> str:
    parts, items = [], []
    for line in markdown.splitlines():
        if line.startswith("- "):
            items.append(f"<li>{inline(line[2:])}</li>")
            continue
        if items:
            parts.append("<ul>" + "".join(items) + "</ul>")
            items = []
        if line.startswith("# "):
            parts.append(f"<h1>{inline(line[2:])}</h1>")
        elif line.startswith("## "):
            parts.append(f"<h2>{inline(line[3:])}</h2>")
        elif line.strip() == "---":
            parts.append("<hr>")
        elif line.strip():
            parts.append(f"<p>{inline(line)}</p>")
    if items:
        parts.append("<ul>" + "".join(items) + "</ul>")
    return "\n".join(parts)


PAGE = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>WiFiDetect Privacy Policy · 隱私權政策</title>
  <link rel="icon" href="icon.png">
  <style>
    :root {{ color-scheme: light dark; --fg: #1c1c1e; --muted: #6e6e73; --bg: #fff; --accent: #0a63d6; }}
    @media (prefers-color-scheme: dark) {{ :root {{ --fg: #f2f2f7; --muted: #a1a1a6; --bg: #000; --accent: #5a9bff; }} }}
    body {{ margin: 0; font: 17px/1.6 -apple-system, BlinkMacSystemFont, "PingFang TC", "Noto Sans TC", sans-serif; color: var(--fg); background: var(--bg); -webkit-font-smoothing: antialiased; }}
    main {{ max-width: 760px; margin: 0 auto; padding: 48px 24px 64px; }}
    h1 {{ font-size: 30px; line-height: 1.2; text-wrap: balance; }}
    h2 {{ font-size: 20px; margin-top: 32px; }}
    p, li {{ text-wrap: pretty; }}
    li {{ margin: 8px 0; }}
    hr {{ border: 0; border-top: 1px solid color-mix(in srgb, var(--muted) 40%, transparent); margin: 56px 0; }}
    a {{ color: var(--accent); }}
    nav {{ font-size: 15px; }}
  </style>
</head>
<body>
<main>
<nav><a href="./">← WiFiDetect</a></nav>
{body}
</main>
</body>
</html>
"""

if out.exists():
    shutil.rmtree(out)
shutil.copytree(root / "site", out)
(out / "privacy.html").write_text(PAGE.format(body=render((root / "PRIVACY.md").read_text())))
print(f"site: {out}")
