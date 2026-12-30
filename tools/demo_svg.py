"""Render `huntsig demo` output as a terminal-style SVG for the README (python tools/demo_svg.py > assets/demo.svg)."""

import html
import io
import re
import sys
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from huntsig import cli  # noqa: E402

buf = io.StringIO()
with redirect_stdout(buf):
    cli.main(["demo"])
lines = ["$ huntsig demo"] + [re.sub(r"\x1b\[[0-9;]*m", "", ln) for ln in buf.getvalue().splitlines()]
lines = [ln for i, ln in enumerate(lines) if ln.strip() or 0 < i < len(lines) - 1]

W, LH, PAD, TOP = 860, 24, 22, 46
H = TOP + LH * len(lines) + PAD
out = [
    f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="15">',
    f'<rect width="{W}" height="{H}" rx="10" fill="#0d1117"/>',
    '<circle cx="22" cy="20" r="6" fill="#ff5f56"/><circle cx="42" cy="20" r="6" fill="#ffbd2e"/><circle cx="62" cy="20" r="6" fill="#27c93f"/>',
]
for i, ln in enumerate(lines):
    y = TOP + LH * i + 4
    color = "#c9d1d9"
    if ln.startswith("$"):
        color = "#8b949e"
    elif "✔" in ln:
        color = "#3fb950"
    elif "✘" in ln:
        color = "#f85149"
    elif "huntsig ·" in ln:
        color = "#d2a8ff"
    mark = "ok" if "✔" in ln else "bad" if "✘" in ln else None
    x = PAD
    if mark:
        ln = ln.replace("✔", "").replace("✘", "").strip()
        cx, cy = PAD + 14, y - 5
        if mark == "ok":
            out.append(f'<circle cx="{cx}" cy="{cy}" r="8" fill="#3fb950"/><path d="M{cx-4} {cy} l3 3 l5 -6" stroke="#0d1117" stroke-width="2" fill="none"/>')
        else:
            out.append(f'<circle cx="{cx}" cy="{cy}" r="8" fill="#f85149"/><path d="M{cx-3.5} {cy-3.5} l7 7 M{cx+3.5} {cy-3.5} l-7 7" stroke="#0d1117" stroke-width="2"/>')
        x = PAD + 30
    text = html.escape(ln)
    if "→" in text:
        head, tail = text.split("→", 1)
        out.append(f'<text x="{x}" y="{y}" fill="{color}" xml:space="preserve">{head}<tspan fill="#8b949e">→{tail}</tspan></text>')
    else:
        out.append(f'<text x="{x}" y="{y}" fill="{color}" xml:space="preserve">{text}</text>')
out.append("</svg>")
print("\n".join(out))
