"""Makes the small website behind the short line:  python3 .github/site.py FOLDER

The front page is install.ps1 and a web page at the same time. PowerShell sees the page as a comment, a browser sees the script as one.
/mac is install.sh."""
import html
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE = "https://blanco16management-svg.github.io/wra1th"
LINES = [("Windows", "Open PowerShell, paste this and press enter.", f"irm {SITE} | iex"),
         ("Windows, only once", "Removes itself when you quit.", f"$env:WRA1TH_MODE='once'; irm {SITE} | iex"),
         ("Mac", "Open Terminal, paste this and press enter.", f"curl -fsSL {SITE}/mac | sh")]
PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>WRA1TH</title>
<style>
body { margin: 0; font-size: 0; background: #120d10; color: #ebe5e7 }
main { max-width: 48rem; margin: 0 auto; padding: 12vh 1.25rem 4rem; font: 16px/1.55 system-ui, "Segoe UI", sans-serif }
h1 { margin: 0 0 .5rem; font: 800 2.6rem/1 ui-monospace, Consolas, monospace; color: #ff3b4e }
h2 { margin: 2.2rem 0 .1rem; font-size: 1.05rem }
p { margin: 0 0 .6rem; color: #b3a8ad }
a { color: #ff7482 }
div { display: flex; gap: .5rem; align-items: stretch }
code { flex: 1; min-width: 0; overflow-x: auto; white-space: nowrap; padding: .8rem 1rem; border: 1px solid #46303a; border-radius: 6px; font: 14px/1.5 ui-monospace, Consolas, monospace }
button { padding: 0 1rem; border: 0; border-radius: 6px; background: #d40f2b; color: #fff; font: 600 14px system-ui, "Segoe UI", sans-serif; cursor: pointer }
button:hover { background: #f01733 } button:focus-visible { outline: 2px solid #fff; outline-offset: 2px }
</style></head><body><main><h1>WRA1TH</h1><p>See what happened on a Windows PC, and keep the things you do every day one number away. A scan only reads, and it stays on your computer.</p>
BLOCKS
<h2>After that</h2><p>Type <b>wra1th</b> and pick a number. <a href="https://github.com/blanco16management-svg/wra1th">What it does, and the code</a></p></main>
<script>for (const b of document.querySelectorAll("button")) b.onclick = async () => { await navigator.clipboard.writeText(b.previousSibling.textContent); b.textContent = "Copied"; setTimeout(() => b.textContent = "Copy", 1500) }</script>
"""


def front():
    blocks = "\n".join(f"<h2>{html.escape(a)}</h2><p>{html.escape(b)}</p><div><code>{html.escape(c)}</code><button>Copy</button></div>" for a, b, c in LINES)
    page, script = PAGE.replace("BLOCKS", blocks), (ROOT / "install.ps1").read_text(encoding="utf-8")
    assert page.isascii() and script.isascii(), "older PowerShell versions would misread anything else"
    assert "#>" not in page and "<#" not in script and "#>" not in script and "--" + ">" not in script and "--!" + ">" not in script
    return f"<# {page}<!-- #>\n{script}\n<# --></body></html> #>\n"


if __name__ == "__main__":
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    (out / "index.html").write_bytes(front().encode())
    (out / "mac").write_bytes((ROOT / "install.sh").read_bytes())
    (out / ".nojekyll").touch()
    print(f"{len(list(out.iterdir()))} files in {out}")
