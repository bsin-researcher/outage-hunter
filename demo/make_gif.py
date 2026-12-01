"""Render demo/demo.gif from the scanner's real output.
Needs Node.js with Playwright (Chromium) and Python with Pillow. Run from the project root: python3 demo/make_gif.py"""
import html
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
out = subprocess.run([sys.executable, "skills/outage-hunter/scripts/outagehunt.py", "demo/acme-api", "--color"],
                     cwd=ROOT, capture_output=True, text=True).stdout.rstrip("\n").split("\n")

COL = {"31": "#ff6b6b", "32": "#69db7c", "33": "#ffd43b", "35": "#da77f2", "36": "#66d9e8", "2": "#8b949e"}


def ansi(s):
    parts, open_spans = [], 0
    for chunk in re.split(r"(\x1b\[[0-9;]*m)", s):
        m = re.match(r"\x1b\[([0-9;]*)m", chunk)
        if not m:
            parts.append(html.escape(chunk))
            continue
        codes = m.group(1).split(";")
        if codes == ["0"]:
            parts.append("</span>" * open_spans)
            open_spans = 0
            continue
        style = []
        for c in codes:
            if c == "1":
                style.append("font-weight:700")
            elif c in COL:
                style.append(f"color:{COL[c]}")
        parts.append(f'<span style="{";".join(style)}">')
        open_spans += 1
    return "".join(parts) + "</span>" * open_spans


PROMPT = '<span style="color:#69db7c">~/acme-api</span> <span style="color:#8b949e">$</span> '
COMMENT = '<span style="color:#8b949e"># {}</span>'
CMD = "python3 outagehunt.py ."
frames = []


def add(lines, seconds):
    frames.append((list(lines), seconds))


head = [COMMENT.format("does our code have the bug that took down GitHub? Cloudflare? Azure?")]
add(head + [PROMPT + "▋"], 1.4)
for i in range(0, len(CMD) + 1, 2):
    add(head + [PROMPT + html.escape(CMD[:i]) + "▋"], 0.07)
base = head + [PROMPT + html.escape(CMD), ""]
# reveal one finding (a block of lines) at a time
blocks, cur = [], []
for line in out:
    cur.append(line)
    if line == "":
        blocks.append(cur)
        cur = []
if cur:
    blocks.append(cur)
shown = []
for b in blocks:
    shown += b
    add(base + [ansi(x) for x in shown], 0.9)
add(base + [ansi(x) for x in shown], 7.0)

TPL = """<html><body style="margin:0;background:#0d1117"><div style="width:1320px;height:{h}px;box-sizing:border-box;
padding:20px 24px;background:#0d1117;color:#e6edf3;font:13.5px/1.42 'DejaVu Sans Mono',monospace;white-space:pre;overflow:hidden">
<div style="margin-bottom:10px"><span style="color:#ff5f56">●</span> <span style="color:#ffbd2e">●</span> <span style="color:#27c93f">●</span></div>{body}</div></body></html>"""
H = 1180
NODE = r"""
const { chromium } = require('playwright');
const fs = require('fs');
(async () => {
  const [, , jobFile, outDir] = process.argv;
  const pages = JSON.parse(fs.readFileSync(jobFile, 'utf8'));
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1320, height: %d } });
  for (let i = 0; i < pages.length; i++) {
    await page.setContent(pages[i]);
    await page.screenshot({ path: `${outDir}/f${String(i).padStart(4, '0')}.png` });
  }
  await browser.close();
})();
""" % H
with tempfile.TemporaryDirectory() as tmp:
    job = Path(tmp) / "pages.json"
    job.write_text(json.dumps([TPL.format(h=H, body="\n".join(lines)) for lines, _ in frames]))
    (Path(tmp) / "render.js").write_text(NODE)
    subprocess.run(["node", str(Path(tmp) / "render.js"), str(job), tmp], check=True)
    images = [Image.open(Path(tmp) / f"f{i:04d}.png").convert("RGB") for i in range(len(frames))]
    pal = [im.quantize(colors=64, method=Image.Quantize.MEDIANCUT) for im in images]
    gif = ROOT / "demo" / "demo.gif"
    pal[0].save(gif, save_all=True, append_images=pal[1:], duration=[int(sec * 1000) for _, sec in frames],
                loop=0, optimize=True)
print(f"wrote demo/demo.gif: {len(frames)} frames, {gif.stat().st_size // 1024} KB")
